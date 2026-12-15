"""Request handling: routing, authentication, validation order, idempotency and endpoints.

`Service.handle` takes a parsed request and returns (status, body_bytes). Everything runs under
one lock, so check, apply, fsync and respond are atomic with respect to other requests.
"""
from __future__ import annotations

import bisect
import json
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote

import history
import validation as v
from model import FORMAT, State, canonical, fix_days
from planner import make_plan
from store import Store
from dashboard import asset
from ecosystems import sort_key
from versions import is_ident


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def dump(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass
class Request:
    method: str
    path: str
    query: str
    headers: dict          # lower-cased names
    body: bytes


@dataclass
class Outcome:
    """What an endpoint decided: a response and the operations that persist its effect."""
    status: int
    body: Any
    ops: list


@dataclass
class Route:
    method: str
    pattern: re.Pattern
    callers: frozenset
    handler: Callable
    keyed: bool = False
    public: bool = False


ALL_READERS = frozenset({"team", "ops"})


class Service:
    def __init__(self, store: Store):
        self.store = store
        self.lock = threading.RLock()
        self.state = store.load()
        self.routes = self._routes()

    # ---- routing -----------------------------------------------------------------------

    def _routes(self) -> list[Route]:
        def route(method, pattern, callers, handler, keyed=False, public=False):
            return Route(method, re.compile(pattern), frozenset(callers), handler, keyed, public)

        seg = r"([^/]+)"
        return [
            route("GET", r"/health", (), self._health, public=True),
            route("POST", r"/_test/reset", (), self._reset, public=True),
            route("GET", r"/_test/export", (), self._export, public=True),
            route("POST", r"/_test/import", (), self._import, public=True),
            route("POST", r"/tokens", ("ops",), self._tokens, keyed=True),
            route("POST", r"/releases", ("feed",), self._releases, keyed=True),
            route("POST", r"/advisories", ("feed",), self._advisories, keyed=True),
            route("POST", rf"/advisories/{seg}/exploited", ("feed",), self._exploited,
                  keyed=True),
            route("GET", rf"/advisories/{seg}", ("ops",), self._get_advisory),
            route("GET", rf"/deployments/{seg}", ("team", "ops"), self._get_deployment),
            route("POST", rf"/deployments/{seg}/scans", ("scanner",), self._scans, keyed=True),
            route("POST", rf"/deployments/{seg}/changes", ("ops",), self._changes, keyed=True),
            route("GET", r"/exposures", ("team", "ops"), self._exposures),
            route("GET", r"/summary", ("ops",), self._summary),
            route("POST", r"/plans", ("ops",), self._plans, keyed=True),
            route("POST", r"/yanks", ("feed",), self._yanks, keyed=True),
            route("POST", r"/freezes", ("team", "ops"), self._freezes, keyed=True),
        ]

    def handle(self, req: Request) -> tuple[int, bytes, dict | None]:
        """(status, body, extra headers). Extra headers are set only for dashboard assets."""
        try:
            page = asset(req.method, req.path)
            if page is not None:
                return page
            status, body = self._handle(req)
            return status, body, None
        except ApiError as exc:
            return exc.status, dump(error_body(exc.code, exc.message)), None
        except v.Invalid as exc:
            return 422, dump(error_body("validation_failed", str(exc))), None
        except Exception:  # noqa: BLE001 - a request must never take the server down
            return 500, dump(error_body("internal_error", "internal error")), None

    def _handle(self, req: Request) -> tuple[int, bytes]:
        matched = None
        known_path = False
        for route in self.routes:
            found = route.pattern.fullmatch(req.path)
            if found:
                known_path = True
                if route.method == req.method:
                    matched = (route, [unquote(g) for g in found.groups()])
                    break
        if matched is None:
            if known_path:
                raise ApiError(405, "method_not_allowed", "method not allowed")
            raise ApiError(404, "not_found", "no such route")
        route, args = matched
        with self.lock:
            ctx = Context(self, req, args)
            if route.public:
                status, body = route.handler(ctx)
                return status, b"" if body is None else dump(body)
            ctx.authenticate()
            if ctx.kind not in route.callers:
                raise ApiError(403, "forbidden", "not allowed")
            if not route.keyed:
                status, body = route.handler(ctx)
                return status, dump(body)
            return self._keyed(route, ctx)

    def _keyed(self, route: Route, ctx: "Context") -> tuple[int, bytes]:
        state = self.state
        route.handler(ctx, check=True)                    # path ids (404)
        key = ctx.idempotency_key()                       # header (422)
        data = route.handler(ctx, parse=True)             # body (422)
        canon = canonical(data)
        known = state.idem.get((ctx.caller, key))
        if known is not None:
            path, stored_canon, status, response = known
            if path == ctx.req.path and stored_canon == canon:
                return status, dump(response)
            raise ApiError(409, "idempotency_key_reuse", "key used for another request")
        ops: list = []
        if "day" in data and data["day"] < state.highest_day:
            outcome = Outcome(409, error_body("stale_time", "day is before the highest day"), [])
        else:
            try:
                outcome = route.handler(ctx, run=data)
            except ApiError as exc:
                outcome = Outcome(exc.status, error_body(exc.code, exc.message), [])
        ops.extend(outcome.ops)
        if outcome.status < 300 and "day" in data:
            ops.append(["day", data["day"]])
        ops.append(["idem", ctx.caller, key, ctx.req.path, canon, outcome.status, outcome.body])
        self._commit(ops)
        return outcome.status, dump(outcome.body)

    def _commit(self, ops: list) -> None:
        try:
            self.store.append(ops)
        except OSError:
            raise ApiError(500, "storage_error", "could not persist the change") from None
        for op in ops:
            self.state.apply(op)

    # ---- unauthenticated endpoints -----------------------------------------------------

    @staticmethod
    def _health(_ctx) -> tuple[int, Any]:
        return 200, {"status": "ok"}

    def _reset(self, ctx: "Context") -> tuple[int, Any]:
        body = validate_reset(v.parse_json(ctx.req.body))
        new_state = State.from_reset(body)
        self.store.replace(new_state)
        self.state = new_state
        return 204, None

    def _export(self, _ctx) -> tuple[int, Any]:
        return 200, self.state.to_doc()

    def _import(self, ctx: "Context") -> tuple[int, Any]:
        doc = v.parse_json(ctx.req.body)
        try:
            new_state = State.from_doc(doc)
        except ValueError:
            raise v.Invalid("not an export of this service") from None
        self.store.replace(new_state)
        self.state = new_state
        return 204, None

    # ---- reads -------------------------------------------------------------------------

    def _get_advisory(self, ctx: "Context") -> tuple[int, Any]:
        adv = self.state.advisories.get(ctx.args[0])
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return 200, {"advisory": adv.to_json()}

    def _get_deployment(self, ctx: "Context") -> tuple[int, Any]:
        dep = self.state.deps.get(ctx.args[0])
        if dep is None or (ctx.kind == "team" and dep.team_id != ctx.team_id):
            raise ApiError(404, "not_found", "unknown deployment")
        day = self._as_of(ctx)
        if day is None:
            return 200, {"deployment": dep.to_json()}
        return 200, {"deployment": history.deployment_at(dep, day)}

    def _summary(self, ctx) -> tuple[int, Any]:
        day = self._as_of(ctx)
        if day is None:
            return 200, self.state.summary()
        return 200, history.PastView(self.state, day).summary()

    def _as_of(self, ctx: "Context", params: dict | None = None) -> int | None:
        """The validated `as_of` of the request, or None to read the present."""
        if params is None:
            params = {}
            for name, value in parse_qsl(ctx.req.query, keep_blank_values=True):
                params.setdefault(name, value)
        if "as_of" not in params:
            return None
        day = history.parse_as_of(params["as_of"], self.state)
        return None if day == self.state.highest_day else day

    def _exposures(self, ctx: "Context") -> tuple[int, Any]:
        params: dict[str, str] = {}
        for name, value in parse_qsl(ctx.req.query, keep_blank_values=True):
            params.setdefault(name, value)
        limit = 100
        if "limit" in params:
            text = params["limit"]
            if not re.fullmatch(r"[0-9]{1,9}", text) or not 1 <= int(text) <= 500:
                raise v.Invalid("limit must be an integer from 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not is_ident(parts[0]) or not is_ident(parts[1]):
                raise v.Invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        eco = None
        if "ecosystem" in params:
            eco = v.ecosystem_name(params["ecosystem"])
        past = self._as_of(ctx, params)
        only = params.get("deployment_id")
        state = self.state
        if only is not None:
            dep = state.deps.get(only)
            if dep is None or (ctx.kind == "team" and dep.team_id != ctx.team_id):
                raise ApiError(404, "not_found", "unknown deployment")
        team = ctx.team_id if ctx.kind == "team" else None
        if past is not None:
            rows = history.rows_at(state, team, only, eco, past)
            if after is not None:
                rows = rows[bisect.bisect_right(rows, after, key=lambda r: (r[0], r[1])):]
            view = history.PastView(state, past)
            return 200, {"exposures": [view.row(*r) for r in rows[:limit]],
                         "has_more": len(rows) > limit}
        keys = state.exposure_rows(team, only, eco)
        if after is not None:
            keys = keys[bisect.bisect_right(keys, after):]
        page = keys[:limit]
        return 200, {"exposures": [state.exposure_json(d, a) for d, a in page],
                     "has_more": len(keys) > limit}

    # ---- keyed writes (check -> parse -> run) ------------------------------------------

    def _tokens(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("day", "token"), ("role", "team_id"))
            v.day(data["day"])
            v.nonempty_string(data["token"], "token")
            if ("role" in data) == ("team_id" in data):
                raise v.Invalid("exactly one of role and team_id is required")
            if "role" in data and data["role"] not in ("feed", "scanner"):
                raise v.Invalid("role must be feed or scanner")
            if "team_id" in data:
                v.ident(data["team_id"], "team_id")
            return data
        state = self.state
        if "team_id" in run:
            if run["team_id"] not in state.team_set:
                raise ApiError(404, "not_found", "unknown team")
            caller, answer = "team:" + run["team_id"], {"team_id": run["team_id"]}
        else:
            caller, answer = run["role"], {"role": run["role"]}
        if run["token"] in state.held:
            raise ApiError(409, "token_taken", "token is or was in use")
        return Outcome(200, {"token": {**answer, "day": run["day"]}},
                       [["token", caller, run["token"]]])

    def _releases(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("package", "version", "day"),
                            ("ecosystem", "requires"))
            eco = v.ecosystem(data)
            v.package(data["package"])
            v.version(data["version"], eco)
            v.day(data["day"])
            if "requires" in data:
                v.requires(data["requires"], eco, data["package"])
            return data
        pk = (run.get("ecosystem", "plain"), run["package"])
        if self.state.has_release(pk, run["version"]):
            raise ApiError(409, "already_released", "release exists")
        wanted = [{"package": r["package"], "range": {"introduced": r["range"]["introduced"],
                                                       "fixed": r["range"]["fixed"]}}
                  for r in run.get("requires", [])]
        return Outcome(201, {"release": {"ecosystem": pk[0], "package": pk[1],
                                         "version": run["version"], "day": run["day"],
                                         "requires": wanted}},
                       [["release", pk[0], pk[1], run["version"], wanted]])

    def _advisories(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body),
                            ("advisory_id", "package", "ranges", "severity", "likelihood",
                             "day"), ("ecosystem",))
            eco = v.ecosystem(data)
            v.ident(data["advisory_id"], "advisory_id")
            v.package(data["package"])
            v.ranges(data["ranges"], eco)
            v.integer(data["severity"], "severity", 0, 100)
            v.integer(data["likelihood"], "likelihood", 0, 1000)
            v.day(data["day"])
            return data
        if run["advisory_id"] in self.state.advisories:
            raise ApiError(409, "already_exists", "advisory exists")
        adv = {"advisory_id": run["advisory_id"], "ecosystem": run.get("ecosystem", "plain"),
               "package": run["package"], "ranges": run["ranges"], "severity": run["severity"],
               "likelihood": run["likelihood"], "published_day": run["day"],
               "exploited_day": None}
        return Outcome(201, {"advisory": adv}, [["advisory", adv]])

    def _exploited(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            if ctx.args[0] not in self.state.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("day",))
            v.day(data["day"])
            return data
        adv = self.state.advisories[ctx.args[0]]
        if adv.exploited_day is not None:
            raise ApiError(409, "already_exploited", "advisory already flagged")
        body = adv.to_json()
        body["exploited_day"] = run["day"]
        return Outcome(200, {"advisory": body}, [["exploited", adv.advisory_id, run["day"]]])

    def _scans(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            if ctx.args[0] not in self.state.deps:
                raise ApiError(404, "not_found", "unknown deployment")
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("day", "packages"))
            v.day(data["day"])
            if not isinstance(data["packages"], list):
                raise v.Invalid("packages must be a list")
            seen = set()
            for item in data["packages"]:
                item = v.fields(item, ("package", "version"), ("ecosystem",))
                eco = v.ecosystem(item)
                v.package(item["package"])
                v.version(item["version"], eco)
                if (eco, item["package"]) in seen:
                    raise v.Invalid("package listed twice")
                seen.add((eco, item["package"]))
            return data
        state = self.state
        packages = sorted([i.get("ecosystem", "plain"), i["package"], i["version"]]
                          for i in run["packages"])
        for eco, package, version in packages:
            if not state.has_release((eco, package), version):
                raise ApiError(409, "unknown_release", "package or version not released")
        dep = state.deps[ctx.args[0]]
        shown = dep.to_json()
        shown["packages"] = [{"ecosystem": e, "package": p, "version": ver}
                             for e, p, ver in packages]
        shown["last_scan_day"] = run["day"]
        return Outcome(200, {"deployment": shown}, [["scan", dep.deployment_id, run["day"],
                                                     packages]])

    def _changes(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            if ctx.args[0] not in self.state.deps:
                raise ApiError(404, "not_found", "unknown deployment")
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("day",), ("criticality", "windows"))
            v.day(data["day"])
            if "criticality" not in data and "windows" not in data:
                raise v.Invalid("criticality or windows is required")
            if "criticality" in data:
                v.criticality(data["criticality"])
            if "windows" in data:
                v.windows(data["windows"])
            return data
        dep = self.state.deps[ctx.args[0]]
        shown = dep.to_json()
        shown["criticality"] = run.get("criticality", dep.criticality)
        shown["windows"] = list(run.get("windows", dep.windows))
        return Outcome(200, {"deployment": shown},
                       [["change", dep.deployment_id, run.get("criticality"),
                         run.get("windows"), run["day"]]])

    def _plans(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("day", "slots"))
            v.day(data["day"])
            v.integer(data["slots"], "slots", 0, 1000)
            return data
        if run["day"] in self.state.plans:
            raise ApiError(409, "already_planned", "a plan exists for that day")
        plan = {"day": run["day"], "slots": run["slots"],
                "upgrades": make_plan(self.state, run["day"], run["slots"])}
        return Outcome(201, {"plan": plan}, [["plan", run["day"], plan]])

    def _yanks(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("package", "version", "day"),
                            ("ecosystem",))
            eco = v.ecosystem(data)
            v.package(data["package"])
            v.version(data["version"], eco)
            v.day(data["day"])
            return data
        state = self.state
        pk = (run.get("ecosystem", "plain"), run["package"])
        text = state.release_text(pk, run["version"])
        if text is None:
            raise ApiError(409, "unknown_release", "no such release")
        if state.is_yanked(pk, sort_key(pk[0], text)):
            raise ApiError(409, "already_yanked", "release already yanked")
        return Outcome(200, {"yank": {"ecosystem": pk[0], "package": pk[1], "version": text,
                                      "day": run["day"]}},
                       [["yank", pk[0], pk[1], text]])

    def _freezes(self, ctx: "Context", check=False, parse=False, run=None):
        if check:
            return None
        if parse:
            data = v.fields(v.parse_json(ctx.req.body), ("deployment_id", "from", "until", "day"))
            v.ident(data["deployment_id"], "deployment_id")
            v.day(data["day"])
            v.integer(data["from"], "from", data["day"])
            v.integer(data["until"], "until", data["from"])
            return data
        dep = self.state.deps.get(run["deployment_id"])
        if dep is None or (ctx.kind == "team" and dep.team_id != ctx.team_id):
            raise ApiError(404, "not_found", "unknown deployment")
        return Outcome(201, {"freeze": {"deployment_id": dep.deployment_id, "from": run["from"],
                                        "until": run["until"], "day": run["day"]}},
                       [["freeze", dep.deployment_id, run["from"], run["until"]]])


class Context:
    """One request under the service lock."""

    def __init__(self, service: Service, req: Request, args: list[str]):
        self.service, self.req, self.args = service, req, args
        self.caller = ""
        self.kind = ""
        self.team_id: str | None = None

    def authenticate(self) -> None:
        header = self.req.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(401, "unauthenticated", "missing or invalid bearer token")
        owners = self.service.state.token_owner
        caller = owners.get(token)
        if caller is None:
            try:
                caller = owners.get(token.encode("latin-1").decode("utf-8"))
            except (UnicodeError, ValueError):
                caller = None
        if caller is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        self.caller = caller
        if caller.startswith("team:"):
            self.kind, self.team_id = "team", caller[5:]
        else:
            self.kind = caller

    def idempotency_key(self) -> str:
        key = self.req.headers.get("idempotency-key")
        if key is None:
            raise v.Invalid("Idempotency-Key header is required")
        key = key.strip()
        if not 1 <= len(key) <= 200 or any(ord(c) < 32 or ord(c) == 127 for c in key):
            raise v.Invalid("Idempotency-Key must be 1 to 200 printable characters")
        return key


def validate_reset(body: Any) -> dict:
    body = v.fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise v.Invalid("teams and deployments must be lists")
    tokens: set[str] = set()

    def token(value: Any) -> None:
        v.nonempty_string(value, "token")
        if value in tokens:
            raise v.Invalid("tokens must be unique")
        tokens.add(value)

    teams: set[str] = set()
    for team in body["teams"]:
        team = v.fields(team, ("team_id", "token"))
        v.ident(team["team_id"], "team_id")
        if team["team_id"] in teams:
            raise v.Invalid("team ids must be unique")
        teams.add(team["team_id"])
        token(team["token"])
    for name in ("feed_token", "scanner_token", "ops_token"):
        token(body[name])
    ids: set[str] = set()
    for dep in body["deployments"]:
        dep = v.fields(dep, ("deployment_id", "team_id", "criticality", "windows"))
        v.ident(dep["deployment_id"], "deployment_id")
        if dep["deployment_id"] in ids:
            raise v.Invalid("deployment ids must be unique")
        ids.add(dep["deployment_id"])
        v.ident(dep["team_id"], "team_id")
        if dep["team_id"] not in teams:
            raise v.Invalid("unknown team_id")
        v.criticality(dep["criticality"])
        v.windows(dep["windows"])
    return body

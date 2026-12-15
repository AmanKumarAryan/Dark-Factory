"""A small fleet for the checks that do not need a whole quarter."""
from __future__ import annotations

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
WINDOWS = ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
CRITICALITY = (3, 5, 1)


def team_token(team_id: str) -> str:
    """The bearer token of a team in `fleet`."""
    return f"team-token-{team_id}"


def fleet(deployments: int = 3, teams: int = 2) -> dict:
    """A reset body: `d1` patches on day 0 of each week, `d2` on days 0 and 3, `d3` every day;
    criticality 3, 5, 1 and then repeating. Team `t1` owns odd deployments, `t2` even ones."""
    team_ids = [f"t{i + 1}" for i in range(teams)]
    return {
        "teams": [{"team_id": t, "token": team_token(t)} for t in team_ids],
        "deployments": [{"deployment_id": f"d{i + 1}", "team_id": team_ids[i % teams],
                         "criticality": CRITICALITY[i % 3], "windows": list(WINDOWS[i % 3])}
                        for i in range(deployments)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


def named(got, want):
    """The parts of `got` that `want` names, at every depth: a response may carry more than
    a check reads. Lists are compared entry by entry."""
    if isinstance(want, dict) and isinstance(got, dict):
        return {name: named(got.get(name, "(missing)"), part) for name, part in want.items()}
    if isinstance(want, list) and isinstance(got, list) and len(got) == len(want):
        return [named(one, part) for one, part in zip(got, want)]
    return got


def quarter(days: dict, initial: dict, length: int, slots: int = 1, **changes) -> dict:
    """A quarter for the simulator: `days` maps a day to the events of that day (any of
    `releases`, `advisories`, `exploited`, `deploys`), `initial` is what each deployment runs
    on day 0. `changes` go to `fleet`."""
    return {"reset": fleet(**changes), "initial": initial, "days": [
        {"day": d, "releases": [], "advisories": [], "exploited": [], "deploys": [],
         "slots": slots, **days.get(d, {})} for d in range(length)]}

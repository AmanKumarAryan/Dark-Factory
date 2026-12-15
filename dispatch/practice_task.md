# Practice Dry-Run Task Specification (Pre-Kickoff Validation Only)

> **Purpose:** Self-contained 1-stage practice task used strictly for pre-kickoff dry-run verification
> of the 3-seat factory (`@architect` -> `@builder` -> `@verifier`), holdout sealing, AST checks,
> malformed-input fuzzing, and offline `docker run --network none` execution.
> This is **NOT** part of the official hackathon problem.

## Target Directory

- **Stage Directory:** `stage-1/`
- **Required Gate Command:**
  `python3 scripts/verifier_gate.py --stage-dir stage-1 --expected-manifest-hash <sha256> --health-path /health --container-port 8000`

## Service Overview: Offline In-Memory Key-Value / Bookmark REST Service

Build a self-contained HTTP REST service using Python (`fastapi` + `uvicorn` + `pydantic`) that stores key-value / bookmark entries purely in memory (thread-safe or single-process async-safe) with zero external database or network dependencies.

The containerized service must listen on `0.0.0.0:8000`.

## Required Endpoints & Behavior

1. **`GET /health`**
   - Returns HTTP `200` with JSON body `{"status": "ok"}`.

2. **`POST /items`**
   - Request JSON body:
     - `key` (`string`, required): 1–64 characters matching `^[A-Za-z0-9_-]+$`.
     - `value` (`string`, required): `1 <= len(value) <= 1024` AND `len(value.strip()) >= 1` (reject empty or whitespace-only strings; store and return `value` verbatim without implicit trimming).
     - `tags` (`list[string]`, optional, default `[]`): up to 10 unique strings; each tag must have `1 <= len(tag) <= 32` AND `len(tag.strip()) >= 1` (reject empty, whitespace-only, duplicate, or >32-char tags).
     - Unknown fields must be rejected (`extra="forbid"`).
   - Behavior:
     - If `key` already exists, return HTTP `409` with JSON `{"error": "conflict", "detail": "<message>"}`.
     - Otherwise store item and return HTTP `201` with JSON `{"key": ..., "value": ..., "tags": [...]}`.

3. **`GET /items`**
   - Optional query parameters:
     - `tag` (`string`, optional): filter to items containing exact tag.
     - `limit` (`integer`, optional, default `50`): must be `1 <= limit <= 100`.
     - `offset` (`integer`, optional, default `0`): must be `offset >= 0`.
   - Returns HTTP `200` with JSON `{"items": [...], "total": <int>}` where `items` is sliced after deterministic ascending `key` sorting and `total` is the total matching item count before pagination.

4. **`GET /items/{key}`**
   - `{key}` path parameter must match `^[A-Za-z0-9_-]{1,64}$`; invalid-format `{key}` returns HTTP `400` or `422` (never `500`).
   - Returns HTTP `200` with the stored item JSON `{"key": ..., "value": ..., "tags": [...]}`.
   - If a syntactically valid `key` does not exist, returns HTTP `404` with JSON `{"error": "not_found", "detail": "<message>"}`.

5. **`PUT /items/{key}`**
   - `{key}` path parameter must match `^[A-Za-z0-9_-]{1,64}$`; invalid-format `{key}` returns HTTP `400` or `422` (never `500`).
   - Request JSON body:
     - `value` (`string`, required): `1 <= len(value) <= 1024` AND `len(value.strip()) >= 1` (reject empty or whitespace-only strings; store and return `value` verbatim).
     - `tags` (`list[string]`, optional): if provided, replaces existing tags (validated identically to `POST /items`, rejecting empty/whitespace-only/duplicate tags); if omitted, preserves existing tags.
     - Unknown fields must be rejected (`extra="forbid"`).
   - If a syntactically valid `key` does not exist, returns HTTP `404` with JSON `{"error": "not_found", "detail": "<message>"}`.
   - Otherwise updates item and returns HTTP `200` with updated item JSON.

6. **`DELETE /items/{key}`**
   - `{key}` path parameter must match `^[A-Za-z0-9_-]{1,64}$`; invalid-format `{key}` returns HTTP `400` or `422` (never `500`).
   - If a syntactically valid `key` does not exist, returns HTTP `404` with JSON `{"error": "not_found", "detail": "<message>"}`.
   - Otherwise deletes item and returns HTTP `200` with JSON `{"deleted": "<key>"}`.

## Negative & Edge-Case Requirements

All malformed requests must return deterministic `400`, `404`, `409`, `415`, or `422` JSON responses and **never** raise an unhandled `500` error:
- Malformed JSON payload (e.g., syntax errors) or non-object JSON (`[]`, `null`, `"str"`, `123`)
- Unsupported `Content-Type` (e.g., `text/plain` sent to `POST /items` or `PUT /items/{key}`)
- Missing required fields, wrong field types, extra unexpected fields
- Empty/whitespace-only `key` or `value`, oversized `value` (> 1024 chars), > 10 tags
- Invalid `key` characters (including `..`, `/`, spaces, or null bytes)
- Invalid query parameters (`limit=0`, `limit=-1`, `limit=101`, `limit=abc`, `offset=-5`, `offset=xyz`)

## Container & Architecture Requirements

- Production code must live modularly under `stage-1/src/` (e.g., separate schema/model validation, repository/store, and HTTP route layer) with zero stubs (`pass`, `...`, `NotImplementedError`, or constant-return dummy functions).
- `stage-1/Dockerfile` must build cleanly with `stage-1/` as the Docker build context (`docker build -t <tag> stage-1/`, NOT repo root; therefore do NOT `COPY` root `requirements.txt` — either run `pip install --no-cache-dir fastapi uvicorn pydantic` directly inside `stage-1/Dockerfile` or have `@architect` explicitly authorize a stage-local `stage-1/requirements.txt` in `stage-1/CONTRACT.md`), expose port `8000`, and start `uvicorn` cleanly with zero outbound network calls under `docker run --network none`.
- Public tests (`stage-1/tests/`) and blind holdout tests (`stage-1/tests/holdout/`) must pass cleanly via `scripts/verifier_gate.py`.

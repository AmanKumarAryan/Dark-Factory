# Exposure service, stage 3: build and run

Python standard library only. The image needs network access at `docker build` time (to pull
`python:3.12-slim`) and none at run time. The dashboard assets ship inside `src/web/`.

Stage 3 adds `requires` on releases, `via` on exposures, plans that keep requirements holding
(bundles of upgrades), `as_of` reads of the past on `GET /exposures`, `GET /summary` and
`GET /deployments/{id}`, and export format 3 (import accepts versions 1, 2 and 3).

## Build

```bash
cd stage-3
docker build -t exposure-stage3 .
```

## Run

```bash
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage3
curl -s http://localhost:8080/health      # {"status":"ok"}
# dashboard: http://localhost:8080/dashboard  (paste the ops token, press Open)
```

Offline, with state kept in a named container (all state, including the history behind
`as_of`, survives `docker kill` and `docker start`):

```bash
docker run -d --name exposure --network none -e PORT=8080 exposure-stage3
docker kill exposure && docker start exposure
```

`PORT` (default 8080) is the listen port; `DATA_DIR` (default `/data`) holds the journal and
snapshots. To keep state across `docker run`, mount a volume: `-v exposure-data:/data`.

## Without Docker

```bash
cd stage-3
PORT=8080 DATA_DIR=/tmp/exposure-data python src/main.py
```

## Tests

```bash
cd stage-3
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests --ignore=tests/holdout -q
```

The suite starts the sibling `stage-1/` and `stage-2/` services for the takeover tests and
headless Chromium (Playwright) for the dashboard tests.

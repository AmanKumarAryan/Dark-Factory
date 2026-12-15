# Exposure service, stage 2: build and run

Python standard library only. The image needs network access at `docker build` time (to pull
`python:3.12-slim`) and none at run time. The dashboard assets ship inside `src/web/`.

## Build

```bash
cd stage-2
docker build -t exposure-stage2 .
```

## Run

```bash
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2
curl -s http://localhost:8080/health      # {"status":"ok"}
# dashboard: http://localhost:8080/dashboard  (paste the ops token, press Open)
```

Offline, with state kept in a named container (state and `/dashboard` survive `docker kill`
and `docker start`):

```bash
docker run -d --name exposure --network none -e PORT=8080 exposure-stage2
docker kill exposure && docker start exposure
```

`PORT` (default 8080) is the listen port; `DATA_DIR` (default `/data`) holds the journal and
snapshots. To keep state across `docker run`, mount a volume: `-v exposure-data:/data`.

## Without Docker

```bash
cd stage-2
PORT=8080 DATA_DIR=/tmp/exposure-data python src/main.py
```

## Tests

```bash
cd stage-2
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests --ignore=tests/holdout -q
```

The suite uses the sibling `stage-1/` as the previous service for the takeover tests and
headless Chromium (Playwright) for the dashboard tests.

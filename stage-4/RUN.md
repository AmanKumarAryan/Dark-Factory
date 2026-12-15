# Exposure service, stage 4: build and run

Python standard library only. The image needs network access at `docker build` time (to pull
`python:3.12-slim`) and none at run time. The dashboard assets ship inside `src/web/`
(unchanged by stage 4).

Stage 4 adds advisory amendments and withdrawals (`POST /advisories/{id}/amendments`,
`POST /advisories/{id}/withdrawal`), `since` on exploit flags, scans dated up to 14 days before the
highest day (late scans), accepted risk (`POST /acceptances`, `accepted_until` on every exposure
row), reads of what was known (`known` on `GET /exposures` and `GET /summary`), plans that leave
accepted exposures off rule R4, and export format 4 (import accepts versions 1 to 4).

## Build

```bash
cd stage-4
docker build -t exposure-stage4 .
```

## Run

```bash
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage4
curl -s http://localhost:8080/health      # {"status":"ok"}
# dashboard: http://localhost:8080/dashboard  (paste the ops token, press Open)
```

Offline, with state kept in a named container (all state, including the history behind `as_of`
and `known`, survives `docker kill` and `docker start`):

```bash
docker run -d --name exposure --network none -e PORT=9090 exposure-stage4
docker kill exposure && docker start exposure
```

`PORT` (default 8080) is the listen port; `DATA_DIR` (default `/data`) holds the journal and
snapshots. To keep state across `docker run`, mount a volume: `-v exposure-data:/data`.

## Without Docker

```bash
cd stage-4
PORT=8080 DATA_DIR=/tmp/exposure-data python src/main.py
```

## Tests

```bash
cd stage-4
env -u PYTHONHOME -u PYTHONPATH ../.venv/bin/python -m pytest tests --ignore=tests/holdout -q
```

The suite starts the sibling `stage-1/`, `stage-2/` and `stage-3/` services for the takeover
tests and headless Chromium (Playwright) for the dashboard tests. A full run takes 11 to 20
minutes.

## Design notes

* Every accepted request gets a `seq`; a read is "the exposures open at the end of day `d`, as
  the requests stamped below a `cut` tell them". `known` only chooses the cut (the first request
  dated after it). Per deployment, exposure intervals come from one sweep over the moments
  `(day, seq)` of the deployment's scans and the advisory's publication, amendments and
  withdrawal (`src/timeline.py`). Cut views reuse the live intervals and rework only the
  packages and advisories a later request touched.
* Export format 4 is the initial state document plus the ordered operation log; importing
  replays it, so every read, replay and plan effect is identical.

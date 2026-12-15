# Exposure service, stage 1: build and run

Python standard library only. The image needs network access at `docker build` time (to pull
`python:3.12-slim`) and none at run time.

## Build

```bash
cd stage-1
docker build -t exposure-stage1 .
```

## Run

```bash
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
curl -s http://localhost:8080/health      # {"status":"ok"}
```

Offline, with state kept in a named container (survives `docker kill` and `docker start`):

```bash
docker run -d --name exposure --network none -e PORT=8080 exposure-stage1
docker kill exposure && docker start exposure
```

`PORT` (default 8080) is the listen port; `DATA_DIR` (default `/data`) holds the journal and
snapshots. To keep state across `docker run`, mount a volume: `-v exposure-data:/data`.

## Without Docker

```bash
cd stage-1
PORT=8080 DATA_DIR=/tmp/exposure-data python src/main.py
```

## Tests

```bash
cd stage-1 && ../.venv/bin/python -m pytest tests -q
```

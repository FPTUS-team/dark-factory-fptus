# Exposure — Stage 4

## Build container image

From the repository root:

```sh
docker build -t exposure-s4 stage-4
```

## Run service

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-s4
```

Environment variables:
- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: persistent state directory (default `/data`).

## Run unit tests

From `stage-4/`:

```sh
python -m unittest discover -s tests -t .
```

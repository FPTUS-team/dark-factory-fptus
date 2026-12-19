# Exposure — Stage 1

## Build container image

From the repository root:

```sh
docker build -t exposure-s1 stage-1
```

## Run service

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-s1
```

Environment variables:
- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: persistent state directory (default `/data`).

## Run unit tests

From `stage-1/`:

```sh
python -m unittest discover -s tests -t .
```

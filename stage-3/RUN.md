# Exposure — Stage 3

## Build container image

From the repository root:

```sh
docker build -t exposure-s3 stage-3
```

## Run service

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-s3
```

Environment variables:
- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: persistent state directory (default `/data`).

## Run unit tests

From `stage-3/`:

```sh
python -m unittest discover -s tests -t .
```

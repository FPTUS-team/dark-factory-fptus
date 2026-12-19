FROM python:3.12-slim

WORKDIR /app

COPY app/ ./app/

ENV PORT=8080 DATA_DIR=/data PYTHONUNBUFFERED=1

RUN mkdir -p /data

CMD ["python", "-m", "app.server"]

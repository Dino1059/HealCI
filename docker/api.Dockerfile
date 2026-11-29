# syntax=docker/dockerfile:1
# HealCI backend: the Flask API served by gunicorn, and the `healci` CLI (same image, different entrypoint).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp

WORKDIR /app

# Dependencies first, against a stub package, so this layer is rebuilt only when pyproject.toml or the pins change.
COPY docker/constraints.txt /tmp/constraints.txt
COPY pyproject.toml ./
RUN mkdir -p code/healci && touch code/healci/__init__.py \
 && pip install -c /tmp/constraints.txt -e '.[serve]'

# Editable install: config.PROJECT_ROOT resolves to /app, where config/, targets/ and schemas/ live.
COPY code ./code
COPY config ./config
COPY schemas ./schemas
COPY targets ./targets

# data/ is a mount point. It must exist and be writable by whatever uid compose runs the container as.
RUN mkdir -p /app/data && chmod 777 /app/data

EXPOSE 9100
USER 10001:10001

# ONE worker: scan jobs and the KB cache are in process memory (see dashboard/wsgi.py).
CMD ["gunicorn", "--bind", "0.0.0.0:9100", "--workers", "1", "--threads", "8", "--timeout", "120", \
     "--access-logfile", "-", "healci.dashboard.wsgi:app"]

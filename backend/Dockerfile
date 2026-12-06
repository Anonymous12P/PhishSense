# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements/base.txt requirements/base.txt
RUN pip install --upgrade pip && pip install -r requirements/base.txt


FROM python:3.12-slim AS runtime

ARG PRECACHE_OPENCLIP=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
    HF_HOME=/opt/hf-cache \
    ENVIRONMENT=production \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    libatomic1 \
    libpq5 \
    tesseract-ocr \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 phishsense \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin phishsense \
    && mkdir -p /app/storage/screenshots /opt/pw-browsers /opt/hf-cache \
    && chown -R phishsense:phishsense /app /opt/pw-browsers /opt/hf-cache

COPY --from=builder /opt/venv /opt/venv

RUN playwright install-deps chromium \
    && rm -rf /var/lib/apt/lists/*

USER phishsense

RUN playwright install chromium

RUN if [ "$PRECACHE_OPENCLIP" = "true" ]; then \
      python -c "import open_clip; open_clip.create_model_and_transforms('ViT-B-32', pretrained='laion2b_s34b_b79k')"; \
    fi

COPY --chown=phishsense:phishsense app ./app
COPY --chown=phishsense:phishsense alembic ./alembic
COPY --chown=phishsense:phishsense alembic.ini ./alembic.ini
COPY --chown=phishsense:phishsense models ./models
COPY --chown=phishsense:phishsense reports ./reports

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --log-level info"]

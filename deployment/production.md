# Production Deployment Guide

## 1. Prerequisites

- Docker Engine and Docker Compose v2
- TLS certificates (`fullchain.pem`, `privkey.pem`) when terminating HTTPS directly in Nginx (see `deployment/nginx.conf`)
- Minimum 4 GB RAM recommended for Chromium + OpenCLIP (`ViT-B-32`) + XGBoost + TreeSHAP

## 2. Configure Secrets

1. Generate a cryptographic `SECRET_KEY` (at least 32 characters, no placeholder words):

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

2. Create a root `.env` file for `docker-compose.yml` (never commit `.env`):

   ```dotenv
   POSTGRES_USER=phishsense_user
   POSTGRES_PASSWORD=<strong-random-password>
   POSTGRES_DB=phishsense
   SECRET_KEY=<generated-secret-key>
   CORS_ORIGINS=https://phishsense.example.com
   FRONTEND_PORT=80
   ```

   Note: `Settings.validate_startup()` enforces non-placeholder `SECRET_KEY` (>= 32 chars) and `DATABASE_URL` when `ENVIRONMENT=production` and refuses to boot if either is missing.

## 3. Launch Stack

```bash
docker compose build
docker compose up -d
```

Startup sequence:
1. `postgres` initializes `pgdata` volume and passes `pg_isready`.
2. `backend` runs `alembic upgrade head`, warms `phishing_xgboost.json`, and listens on `:8000` inside `app_net`.
3. `frontend` serves static React assets on port 80 and proxies `/api/*` to `backend:8000`.

## 4. Verification

```bash
docker compose ps
curl -fsS http://localhost/api/v1/health
curl -fsS http://localhost/api/v1/health/ready
```

## 5. HTTPS & Hardening Notes

- Use `deployment/nginx.conf` behind port 443 with real TLS certificates for internet-facing deployments.
- `postgres` resides exclusively on `db_net` (`internal: true`), unreachable from the frontend or external network.
- `backend` runs as non-root user `phishsense` (`uid 10001`).
- Ensure `CORS_ORIGINS` is restricted to your exact deployed frontend origin(s).

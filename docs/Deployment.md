# PhishSense Deployment Guide

## Overview

PhishSense packages as a three-service Docker Compose stack (`postgres`, `backend`, `frontend`) with multi-stage builds, non-root backend execution, isolated internal database networking, health checks, and an Nginx reverse proxy.

## Design Decisions

1. **Multi-Stage Backend Image (`backend/Dockerfile`):** Compiles Python dependencies (`gcc`, `libpq-dev`) in a `builder` stage and copies only `/opt/venv` into the slim runtime image with Playwright Chromium and pre-cached OpenCLIP `ViT-B-32` weights (`PRECACHE_OPENCLIP=true`).
2. **Non-Root Container Runtime:** Runs FastAPI/Uvicorn under dedicated user `phishsense` (`uid 10001`).
3. **Static Frontend + Reverse Proxy (`frontend/Dockerfile`, `frontend/nginx.conf`, `deployment/nginx.conf`):** Serves the compiled Vite bundle with gzip, immutable `/assets/` cache headers, security headers, WebSocket upgrade support, and `/api/` proxying to `backend:8000`.
4. **Network Isolation (`docker-compose.yml`):** Places `postgres` solely on `db_net` (`internal: true`), preventing external or frontend-layer access to the database port.

## Diagrams

```mermaid
flowchart LR
    Internet["Client Browser (HTTPS :443 / :80)"] --> FE["frontend (Nginx)"]
    FE -->|"/api/*"| BE["backend (Uvicorn :8000)"]
    BE -->|"db_net (internal)"| PG[("postgres:16-alpine (:5432)")]
    BE -->|"app_net (outbound)"| WEB["Target Websites"]
```

> **[Diagram Placeholder]:** Insert infrastructure topology diagram (`deployment-topology.png`) for cloud hosting documentation.

## Configuration

Templates provided in:
- `backend/.env.example` (local dev)
- `deployment/backend.env.example` (production backend)
- `deployment/frontend.env.example` (production frontend)
- `deployment/nginx.conf` (TLS termination reference)
- `deployment/production.md` (step-by-step operations runbook)

## Limitations

- `docker-compose.yml` runs a single backend container; scaling replicas requires shared screenshot/model volumes or externalizing rate-limit state to Redis.
- TLS certificates in `deployment/nginx.conf` must be provisioned (e.g. Let's Encrypt or cloud load balancer) prior to exposing port 443.

## Future Improvements

- Add Kubernetes manifests / Helm chart or Terraform modules for managed cloud deployment.
- Add Prometheus metrics endpoint and structured JSON logging shipper.

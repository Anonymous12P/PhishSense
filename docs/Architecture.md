# PhishSense System Architecture

## Overview

PhishSense is a full-stack multimodal phishing website detection platform combining lexical URL analysis, HTML DOM structural inspection, OpenCLIP visual embeddings, XGBoost classification, TreeSHAP local/global explainability, PostgreSQL persistence, and a React TypeScript dashboard.

## Design Decisions

1. **Layered FastAPI Backend:** Separates HTTP transport (`app/api/routes`), dependency wiring (`app/api/dependencies`), domain business logic (`app/services`), persistence (`app/repositories`), ORM entities (`app/models`), and ML/explainability (`app/ml`, `app/explainability`).
2. **Single Canonical Feature Contract:** `FEATURE_ORDER` in `backend/app/ml/feature_fusion.py` defines an immutable 555-element vector (`20` URL + `23` DOM + `512` visual) shared across dataset generation, training, model validation, SHAP explanations, and `/api/v1/predict`.
3. **Singleton Runtime Caching:** `ModelLoader`, `ShapExplainer` (`TreeExplainer`), `VisualFeatureExtractor` (OpenCLIP `ViT-B-32`), and a persistent `WebsiteCaptureService` Chromium browser are cached per worker process and closed cleanly via FastAPI `lifespan`.
4. **Network Isolation in Deployment:** `docker-compose.yml` isolates PostgreSQL on an internal-only `db_net` while exposing only the Nginx reverse proxy (`frontend`) on `app_net`.

## Algorithms & Data Flow

1. Client submits `POST /api/v1/predict` with `{ "url": "..." }`.
2. `validate_public_target` rejects malformed URLs, credentials, non-HTTP(S) schemes, and non-global IPs.
3. `WebsiteCaptureService` renders the page in an isolated Chromium `BrowserContext` while intercepting navigation hops via `route.fetch(max_redirects=0)` to prevent HTTP 30x redirect SSRF.
4. `URLFeatureExtractor`, `DOMFeatureExtractor`, and `VisualFeatureExtractor` run in worker threads (`asyncio.to_thread`), fused by `FeatureFusion`.
5. `PhishingPredictor` invokes `ShapExplainer.explain_instance` to compute binary class probabilities and top-10 SHAP feature attributions.
6. `ScanService.persist_prediction` saves the scan record and SHAP summary to PostgreSQL.

## Diagrams

```mermaid
flowchart LR
    UI["React Dashboard (Vite / Nginx)"] -->|"HTTPS /api/v1"| API["FastAPI Backend"]
    API -->|"SQLAlchemy 2.0"| DB[("PostgreSQL (db_net)")]
    API -->|"Playwright Chromium"| CAP["Page + Screenshot Capture"]
    CAP --> URL["URL Features (20)"]
    CAP --> DOM["DOM Features (23)"]
    CAP --> VIS["OpenCLIP ViT-B-32 (512)"]
    URL --> FUS["FeatureFusion (555)"]
    DOM --> FUS
    VIS --> FUS
    FUS --> XGB["XGBoost + TreeSHAP"]
    XGB --> API
```

> **[Diagram Placeholder]:** Insert high-resolution sequence diagram export (`architecture-sequence.png`) for IEEE paper camera-ready layout if required.

## Configuration

Runtime behavior is governed by `backend/app/core/settings.py` (`Settings`), reading environment variables and `backend/.env`. Production mode (`ENVIRONMENT=production`) enforces non-placeholder `SECRET_KEY` (>= 32 chars) and `DATABASE_URL` at startup.

## Limitations

- Single-process in-memory sliding-window rate limiter and per-worker Chromium browser instance; horizontal scaling requires externalizing rate-limit state (e.g. Redis) and tuning worker memory.
- Synchronous `/predict` execution (~1.08s warm; ~25–32s cold first request) occupies a bounded concurrency slot (`PREDICT_MAX_CONCURRENCY=4`).

## Future Improvements

- Asynchronous job queue (e.g. Celery/Redis or Dramatiq) for bulk/batch URL scanning.
- Dedicated browser-extension client consuming `/api/v1/predict`.
- Distributed Redis-backed rate limiting and Prometheus/OpenTelemetry metrics export.

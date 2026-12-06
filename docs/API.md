# PhishSense API Reference

## Overview

The PhishSense API is built with FastAPI under `/api/v1` and exposes interactive OpenAPI documentation at `/docs` and `/redoc` (enabled outside `production` by default). All error responses follow a uniform JSON envelope:

```json
{
  "success": false,
  "error": {
    "code": "http_401",
    "message": "Invalid username or password"
  }
}
```

## Design Decisions

- **Consistent Versioning:** All domain routers (`health`, `auth`, `scans`, `prediction`, `analytics`) mount under `/api/v1` via `backend/app/api/v1/router.py`.
- **Stateless Bearer JWT Auth:** `POST /api/v1/auth/login` issues HS256 JWT tokens with mandatory `exp` claims; `/api/v1/predict` accepts optional auth (`get_optional_current_user`) while `/scans` and `/analytics` require authentication.
- **Request Tracing:** `RequestMiddleware` injects `X-Request-ID` and `X-Process-Time` on every HTTP response.

## Endpoints

| Method & Path | Auth | Rate Limit | Summary |
|---|---|---|---|
| `GET /` | None | — | Root application status |
| `GET /api/v1/health` | None | — | Fast liveness check |
| `GET /api/v1/health/ready` | None | — | Readiness across `configuration`, `database`, `model` (`200` / `503`) |
| `POST /api/v1/auth/register` | None | `30/min` | Register user (`201 Created`, `409` on duplicate) |
| `POST /api/v1/auth/login` | None | `30/min` | Issue Bearer JWT (`401` invalid creds, `403` inactive) |
| `GET /api/v1/auth/me` | Bearer | — | Return current active user profile |
| `POST /api/v1/predict` | Optional | `30/min` | Capture URL, extract 555 features, predict + SHAP, persist scan |
| `POST /api/v1/scans` | Bearer | — | Create scan record (`201`) |
| `GET /api/v1/scans` | Bearer | — | Paginated newest-first user scan history (`skip`, `limit<=100`) |
| `GET /api/v1/scans/{scan_id}` | Bearer | — | Fetch scan record (`403` if not owner, `404` if missing) |
| `DELETE /api/v1/scans/{scan_id}` | Bearer | — | Delete owned scan (`204 No Content`) |
| `GET /api/v1/analytics` | Bearer | — | Per-user totals, confidence stats, and 7-day UTC activity |

## Algorithms & Request Flow (`/api/v1/predict`)

1. Pydantic `HttpUrl` validates URL syntax; `validate_public_target` blocks private/local hosts.
2. `predict_semaphore` bounds concurrent capture/inference tasks (`PREDICT_MAX_CONCURRENCY=4`).
3. Chromium captures HTML and temporary PNG screenshot (unlinked in `finally:`), then `URLFeatureExtractor`, `DOMFeatureExtractor`, `VisualFeatureExtractor`, `FeatureFusion`, and `PhishingPredictor` run in `asyncio.to_thread`.
4. `ScanService.persist_prediction` saves probabilities, confidence, and top-10 SHAP contributions to `scans`.

## Diagrams

```mermaid
sequenceDiagram
    participant C as Client
    participant API as FastAPI /api/v1/predict
    participant CAP as WebsiteCaptureService
    participant ML as Extractors + XGBoost + SHAP
    participant DB as PostgreSQL

    C->>API: POST /api/v1/predict {url}
    API->>API: validate_public_target(url)
    API->>CAP: capture(url, navigation_validator)
    CAP-->>API: html, final_url, screenshot_path
    API->>ML: URL + DOM + Visual -> 555 vector -> predict()
    ML-->>API: label, probabilities, top_10_shap
    API->>DB: persist_prediction(...)
    DB-->>API: scan_id
    API-->>C: 200 PredictionResponse
```

> **[Diagram Placeholder]:** Export OpenAPI schema (`openapi.json`) or Postman collection into `docs/assets/` if sharing external API specs.

## Configuration

Key settings in `backend/app/core/settings.py`: `CORS_ORIGINS`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `RATE_LIMIT_ENABLED`, `PREDICT_RATE_LIMIT_PER_MINUTE`, `PREDICT_MAX_CONCURRENCY`, `AUTH_RATE_LIMIT_PER_MINUTE`.

## Limitations

- `GET /api/v1/scans` returns a bounded array (`limit<=100`) without a total-count pagination envelope.
- `POST /api/v1/scans` remains available for programmatic scan ingestion by authenticated users.

## Future Improvements

- Add cursor/total-count pagination metadata on `GET /api/v1/scans`.
- Add batch URL submission (`POST /api/v1/predict/batch`) backed by an async worker queue.

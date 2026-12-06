# PhishSense Testing & Verification

## Overview

PhishSense includes automated backend tests (`pytest`), dataset quality validation tests, ML/SHAP consistency tests, API/security integration tests, frontend TypeScript/Vite build verification, and a GitHub Actions CI pipeline (`.github/workflows/ci.yml`).

## Test Suites (`backend/tests/`)

1. **`test_dataset_quality.py` (3 tests):**
   - `assess_sample_quality` acceptance of complete multimodal rows vs. rejection of empty DOM / zero visual / both-zero rows.
   - `filter_usable_dataset` removal of failed/duplicate rows and `.quality.json` generation.
   - `DatasetRunner` exclusion of failed captures and blank-DOM pages.
2. **`test_ml_pipeline_hardening.py` (6 tests):**
   - `FeatureFusion` 555-feature contract and embedding validation.
   - `extract_domain_group` normalization and `build_feature_weights` debiasing weights.
   - `ModelLoader` caching and missing-artifact error handling.
   - `PhishingPredictor` + `ShapExplainer` probability sum/confidence/direction consistency and rejection of wrong length, `NaN`, and `inf`.
   - `validate_public_target` SSRF blocking (localhost, private IPs, credentials, FTP).
   - `/api/v1/predict` HTTP error handling across malformed URLs (`422`), SSRF (`422`), timeouts (`502`), capture errors (`502`), missing screenshots (`503`), corrupted images (`502`), empty DOM (`200`), and valid predictions (`200`).
3. **`test_api_and_security.py` (8 tests):**
   - `/`, `/api/v1/health`, `/api/v1/health/ready` (`200` & `503`).
   - Registration, duplicate `409`, validation `422`, login, wrong password `401`.
   - JWT expiry/tampering `401`, inactive user `403`, missing `SECRET_KEY` `500` envelope.
   - Scan CRUD, cross-user `403`, missing `404`, and `GET /api/v1/analytics` aggregation against isolated SQLite DB.
   - Authenticated `/api/v1/predict` end-to-end persistence into history and analytics.
   - Sliding-window rate limiting (`429` + `Retry-After`) on `/auth/login` and `/predict`.
   - Repository & service layer direct unit checks.

## Diagrams

```mermaid
flowchart LR
    PR["Push / Pull Request"] --> BE["Backend: ruff, black, compileall, pytest + coverage"]
    PR --> FE["Frontend: npm ci, tsc --noEmit, npm run build"]
    PR --> SEC["Security: pip-audit, npm audit"]
    BE --> DK["Docker: compose config, backend & frontend builds"]
    FE --> DK
```

> **[Diagram Placeholder]:** Insert CI/CD pipeline status/coverage badge or diagram (`ci-pipeline.png`).

## Running Verification Locally

```bash
# Backend tests (from backend/)
pytest -v

# With coverage (requires backend/requirements/dev.txt)
pytest -v --cov=app --cov-report=term

# Frontend checks (from frontend/)
npx tsc --noEmit
npm run build
```

## Limitations

- API/DB integration tests run against SQLAlchemy in-memory SQLite (`StaticPool`) unless pointed at a live PostgreSQL instance; PostgreSQL-specific `date_trunc` queries in `AnalyticsRepository` should additionally be exercised against PostgreSQL during staging checks.
- Automated headless-browser UI E2E tests (e.g. Playwright frontend tests) are not yet added.

## Future Improvements

- Add a PostgreSQL service container in CI to run `alembic upgrade head` and `AnalyticsRepository` tests directly against PostgreSQL 16.
- Add Vitest component tests and Playwright UI smoke tests for `frontend/`.

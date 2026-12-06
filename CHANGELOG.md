# Changelog

All notable changes to PhishSense are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-02

### Added
- **Multimodal Detection Engine:** Combined 20 URL lexical/entropy features, 23 HTML DOM features, and 512 OpenCLIP (`ViT-B-32`) visual embedding features into a fixed 555-feature vector classified by XGBoost (`backend/models/phishing_xgboost.json`).
- **SHAP Explainability:** Added `ShapExplainer` (`backend/app/explainability/shap_explainer.py`) for local per-prediction feature attributions and global plots/CSV (`shap_summary.png`, `shap_bar.png`, `shap_feature_importance.csv`).
- **FastAPI Backend & Persistence:** Implemented `/api/v1/health`, `/api/v1/health/ready`, `/api/v1/auth` (`register`, `login`, `me`), `/api/v1/predict`, `/api/v1/scans` (CRUD + history), and `/api/v1/analytics` (summary stats + 7-day UTC activity) backed by PostgreSQL, SQLAlchemy 2.0, and Alembic migrations.
- **React Dashboard:** Built TypeScript + Vite dashboard (`frontend/`) featuring registration/login, live URL scanning with SHAP visualization, filterable/expandable scan history with delete support, and analytics charts.
- **Production Deployment & CI/CD:** Added multi-stage `backend/Dockerfile` and `frontend/Dockerfile`, `docker-compose.yml` with isolated DB network, `deployment/nginx.conf` + `deployment/production.md`, and `.github/workflows/ci.yml`.
- **Automated Test Suite:** Added `pytest` suites covering dataset quality filtering, ML pipeline/SHAP consistency, SSRF/redirect blocking, authentication/JWT/inactive-user enforcement, rate limiting, scan history, and analytics (`17` passing tests).
- **Research Documentation & Release Governance:** Added `docs/` (`Architecture.md`, `Dataset.md`, `Model.md`, `API.md`, `Deployment.md`, `Security.md`, `Testing.md`), `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `SECURITY.md`.

### Changed
- **Dataset Quality Filtering (Sprint 2):** Removed 31,321 failed/incomplete rows from the raw 50,000-row dataset, regenerating `processed_dataset.csv` with 18,679 complete multimodal rows (`10,641` phishing, `8,038` legitimate) and adding `processed_dataset.quality.json`.
- **Debiased Domain-Grouped Training (Sprint 3):** Replaced random row splitting with 5-fold `StratifiedGroupKFold` (0 host overlap between train and test), added per-domain sample weighting, and downweighted Tranco `path_length`/query artifacts via `feature_weights` (reducing path-perturbed legitimate false positives from `100.0%` to `2.99%`, achieving `98.96%` accuracy and `99.73%` ROC AUC).
- **Runtime Optimization & Security (Sprints 1, 3, 4):** Added startup validation, CORS/request-tracing middleware, persistent shared Chromium browser + cached `TreeExplainer`, HTTP 30x redirect SSRF blocking, sliding-window rate limiting (`429`), concurrency caps, `User.is_active` enforcement, and fixed `ActivityChart` bar scaling in `frontend/src/App.tsx`.

### Removed
- Removed dead `ScanOrchestrator`, `UserService`, `UserUpdate`, legacy `phishsense_dataset.csv` duplicate, `backend/debug.log`, manual `test_capture.py`, empty scaffold directories, and 1,186 orphaned screenshots.

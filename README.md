# PhishSense

**Explainable Multimodal Phishing Website Detection Using URL, DOM, and Visual Signals**

| Project Metadata | Details |
|---|---|
| **Project** | PhishSense (`v1.0.0`) |
| **Authors** | Anonymous12P (`pavanjadhav1256@gmail.com`) and contributors |
| **University** | `[University Name]` |
| **Department** | `[Department Name]` |
| **Faculty Guide** | `[Guide Name]` |
| **License** | [Apache License 2.0](LICENSE) |

---

## 1. Introduction

### Problem Statement
Phishing attacks impersonate legitimate brands and login portals to steal credentials and sensitive user data. Modern phishing campaigns rotate short-lived URLs, abuse URL shorteners and cloud hosting (`qrco.de`, `docs.google.com`, `bit.ly`), and mimic the visual appearance of trusted websites, evading static blocklists and URL-only heuristics.

### Existing Issues
- **Single-modality blind spots:** URL-only models miss visually cloned pages hosted on legitimate infrastructure, while HTML-only classifiers struggle with heavily obfuscated or image-heavy pages.
- **Opaque predictions:** Security analysts and end users need actionable explanations rather than a raw binary verdict.
- **Dataset & split leakage pitfalls:** Naive training on uncleaned crawls mixes failed/empty page captures with live pages and leaks repeated phishing domains across train/test splits, inflating offline accuracy while failing on real legitimate paths.

### Motivation
Combining lexical URL signals, HTML DOM security indicators, and OpenCLIP visual screenshot embeddings in an explainable XGBoost + TreeSHAP pipeline provides strong detection accuracy alongside human-auditable local explanations, persistent scan history, and operational threat analytics.

### Objectives
1. Capture live webpages safely with Playwright Chromium while defending against SSRF and redirect pivoting.
2. Extract and fuse a fixed 555-dimensional multimodal vector (`20` URL + `23` DOM + `512` OpenCLIP visual features).
3. Train and evaluate an XGBoost classifier using domain-grouped splitting (`StratifiedGroupKFold`) and artifact-debiasing weights.
4. Provide real-time `/api/v1/predict` inference with local SHAP feature attributions, scan history persistence, and 7-day user analytics.
5. Deliver a full-stack React TypeScript dashboard and reproducible Docker + CI/CD deployment.

---

## 2. Architecture

### System Architecture

```mermaid
flowchart LR
    User["User Browser"] -->|"HTTP/HTTPS"| FE["Frontend (React 19 + Vite / Nginx)"]
    FE -->|"/api/v1/*"| API["FastAPI Backend (Uvicorn)"]
    API -->|"SQLAlchemy 2.0"| DB[("PostgreSQL 16 (db_net)")]
    API -->|"Playwright Chromium"| CAP["WebsiteCaptureService (SSRF-Guarded)"]
    CAP --> URL["URLFeatureExtractor (20)"]
    CAP --> DOM["DOMFeatureExtractor (23)"]
    CAP --> VIS["VisualFeatureExtractor / OpenCLIP (512)"]
    URL --> FUS["FeatureFusion (555)"]
    DOM --> FUS
    VIS --> FUS
    FUS --> PRED["PhishingPredictor + XGBoost + Cached TreeSHAP"]
    PRED --> API
```

### Layers & Responsibilities
- **Backend (`backend/app/`):** FastAPI (`v1`), Pydantic v2 settings & schemas, SQLAlchemy 2.0 ORM (`User`, `Scan`), Alembic migrations, `RequestMiddleware`, `CORSMiddleware`, sliding-window rate limiting, and `lifespan` startup/shutdown readiness management. See [docs/Architecture.md](docs/Architecture.md).
- **Frontend (`frontend/`):** React 19, TypeScript 5.9, and Vite 7 dashboard providing registration/login, live URL scanning with SHAP bars, searchable/expandable scan history with delete support, and 7-day analytics visualization.
- **Database (`PostgreSQL 16`):** Persists `users` and `scans` (including class probabilities and JSON `explanation_summary`) managed via Alembic (`861f6d9dbefc` -> `c92948f23074` -> `4f2c8a9d1e30`).
- **ML & Explainability (`backend/app/ml/`, `backend/app/explainability/`):** Dataset curation, multimodal feature fusion, domain-grouped XGBoost training, cached `ModelLoader`, and cached `ShapExplainer`.

### Live Prediction Flow
1. `POST /api/v1/predict` validates URL syntax and resolves DNS via `validate_public_target` (blocking non-global IPs and internal hostnames).
2. `predict_semaphore` bounds concurrent requests (`PREDICT_MAX_CONCURRENCY=4`).
3. Persistent Chromium renders the page while `route.fetch(max_redirects=0)` validates every HTTP 30x `Location` redirect target.
4. URL (`20`), DOM (`23`), and OpenCLIP (`512`) features are fused into a 555-float vector and passed to `PhishingPredictor` + cached `TreeExplainer`.
5. Temporary screenshots are unlinked in `finally:`, the scan is saved to PostgreSQL via `ScanService.persist_prediction`, and `PredictionResponse` is returned.

---

## 3. ML Model & Pipeline

| Component | Details |
|---|---|
| **URL Features (`20`)** | Lengths (`url`, `domain`, `path`, `query`, `fragment`), counts (dots, hyphens, underscores, slashes, digits, special chars), flags (`has_https`, `has_ip_address`, `has_port`, `has_query`, `has_fragment`), `num_subdomains`, `domain_entropy`, `url_entropy`, `suspicious_keywords`. |
| **DOM Features (`23`)** | Forms (`form_count`, `login_forms`, `password_fields`, `hidden_inputs`, `empty_action_forms`, `external_action_forms`), links (`total`, `external`, `internal`, `ip`, `suspicious_link_text`), scripts (`script_count`, `external`, `inline`, `obfuscated_js`), iframes (`iframe_count`, `hidden_iframes`), `meta_refresh`, `favicon_present`, images (`image_count`, `external_images`), `mixed_content`, `suspicious_js_events`. |
| **Visual Features (`512`)** | L2-normalized OpenCLIP `ViT-B-32` (`laion2b_s34b_b79k`) image embedding of the captured screenshot. |
| **Feature Fusion (`555`)** | Enforced canonical ordering (`FEATURE_ORDER`) across dataset generation, training, validation, SHAP, and inference. |
| **Dataset Quality** | 50,000 raw PhishTank + rank-stratified Tranco URLs filtered down to **18,679 complete multimodal rows** (`10,641` phishing, `8,038` legitimate) by dropping 31,321 failed/empty-DOM/zero-embedding captures. |
| **Training & Debiasing** | `XGBClassifier` (`500` trees, `max_depth=6`, `lr=0.05`, `colsample_bytree=0.70`, `colsample_bynode=0.70`), 5-fold `StratifiedGroupKFold` by normalized host (**0 overlapping domains**), per-domain sample weighting (`min(1.0, 25.0 / host_count)`), and constructor `feature_weights` downweighting Tranco root-path artifacts. |
| **Explainability** | `ShapExplainer` computes per-prediction `class 1` TreeSHAP attributions (top 10) and global `shap_summary.png`, `shap_bar.png`, and `shap_feature_importance.csv`. |

See [docs/Dataset.md](docs/Dataset.md) and [docs/Model.md](docs/Model.md) for deep technical details.

---

## 4. Installation

### Option A: Docker Compose (Recommended)

```bash
git clone https://github.com/Anonymous12P/PhishSense.git
cd PhishSense

# Create root .env with POSTGRES_PASSWORD and a >= 32-char SECRET_KEY
docker compose build
docker compose up -d
```

Open `http://localhost` (frontend + Nginx `/api/` proxy). See [deployment/production.md](deployment/production.md) and [docs/Deployment.md](docs/Deployment.md).

### Option B: Windows (PowerShell)

```powershell
git clone https://github.com/Anonymous12P/PhishSense.git
cd PhishSense

py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

cd backend
python -m pip install --upgrade pip
pip install -r requirements/dev.txt
python -m playwright install chromium
Copy-Item .env.example .env
# Edit backend/.env with your PostgreSQL DATABASE_URL and strong SECRET_KEY
alembic upgrade head
uvicorn app.main:app --reload
```

In a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

### Option C: Linux / macOS

```bash
git clone https://github.com/Anonymous12P/PhishSense.git
cd PhishSense

python3 -m venv .venv
source .venv/bin/activate

cd backend
python -m pip install --upgrade pip
pip install -r requirements/dev.txt
python -m playwright install chromium
cp .env.example .env
# Edit backend/.env with DATABASE_URL and a strong SECRET_KEY
alembic upgrade head
uvicorn app.main:app --reload
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

---

## 5. API Documentation

Interactive OpenAPI docs are available at `/docs` and `/redoc` (enabled by default outside `ENVIRONMENT=production`, or via `ENABLE_DOCS=true`).

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `/` | `GET` | None | Application status and version |
| `/api/v1/health` | `GET` | None | Fast liveness check |
| `/api/v1/health/ready` | `GET` | None | Readiness across configuration, PostgreSQL (`SELECT 1`), and XGBoost model (`200` / `503`) |
| `/api/v1/auth/register` | `POST` | None | Register new user (`201`, rate-limited) |
| `/api/v1/auth/login` | `POST` | None | Authenticate credentials and issue HS256 JWT (`200`, `401` bad creds, `403` inactive) |
| `/api/v1/auth/me` | `GET` | Bearer | Current active user profile |
| `/api/v1/predict` | `POST` | Optional | Multimodal URL analysis, SHAP explanation, and scan persistence (`200`) |
| `/api/v1/scans` | `POST` | Bearer | Persist a scan record (`201`) |
| `/api/v1/scans` | `GET` | Bearer | List authenticated user's scan history, newest first (`skip`, `limit<=100`) |
| `/api/v1/scans/{scan_id}` | `GET` | Bearer | Fetch single owned scan (`403` / `404`) |
| `/api/v1/scans/{scan_id}` | `DELETE` | Bearer | Delete owned scan (`204 No Content`) |
| `/api/v1/analytics` | `GET` | Bearer | Account scan counts, confidence min/avg/max, and 7-day UTC daily breakdown |

See [docs/API.md](docs/API.md) for request/response schemas and error contracts.

---

## 6. Screenshots & Explainability Visuals

### Global SHAP Explainability Artifacts (Generated)
- **SHAP Summary Plot:** [`backend/reports/shap_summary.png`](backend/reports/shap_summary.png)
- **SHAP Mean Impact Bar Plot:** [`backend/reports/shap_bar.png`](backend/reports/shap_bar.png)

### Dashboard UI Captures (Add Captures for Final Submission)
- `[Screenshot Placeholder: Login & Registration — docs/screenshots/login.png]`
- `[Screenshot Placeholder: New Scan & Verdict Dashboard — docs/screenshots/dashboard-predict.png]`
- `[Screenshot Placeholder: SHAP Feature Attribution Breakdown — docs/screenshots/shap-explanation.png]`
- `[Screenshot Placeholder: Scan History & Expanded Details — docs/screenshots/history.png]`
- `[Screenshot Placeholder: 7-Day Threat Analytics — docs/screenshots/analytics.png]`

---

## 7. Folder Structure

```text
PhishSense/
├── .github/workflows/
│   └── ci.yml                       # Ruff, Black, pytest/coverage, tsc/build, audits, Docker CI
├── backend/
│   ├── alembic/                     # Schema migrations (users, scans, probability/SHAP columns)
│   ├── app/
│   │   ├── api/
│   │   │   ├── dependencies/        # Auth, SSRF validator, cached ML/browser singletons
│   │   │   ├── routes/              # auth, prediction, scan, analytics
│   │   │   └── v1/                  # v1 router + health/readiness endpoints
│   │   ├── core/                    # settings, logger, lifespan, security, exceptions, rate_limit
│   │   ├── dataset/                 # PhishTank/OpenPhish/Tranco download, clean, validate, merge
│   │   ├── db/                      # SQLAlchemy 2.0 Base, SessionLocal, get_db
│   │   ├── explainability/          # Cached TreeSHAP explainer and report generator
│   │   ├── feature_extraction/      # URL (20), DOM (23), OpenCLIP visual (512) extractors
│   │   ├── middleware/              # RequestMiddleware (X-Request-ID, X-Process-Time)
│   │   ├── ml/                      # FeatureFusion, DatasetBuilder/Runner, Trainer, Predictor
│   │   ├── models/                  # TimestampModel, User, Scan
│   │   ├── repositories/            # UserRepository, ScanRepository, AnalyticsRepository
│   │   ├── schemas/                 # Pydantic request/response contracts
│   │   └── services/                # Auth, Scan, Analytics, WebsiteCaptureService
│   ├── datasets/                    # Raw/processed manifests & quality reports (gitignored)
│   ├── models/                      # phishing_xgboost.json, feature_importance.json
│   ├── reports/                     # metrics.json, classification_report.txt, shap_*.png/csv
│   ├── requirements/                # base.txt, dev.txt
│   ├── tests/                       # Dataset quality, ML pipeline hardening, API & security tests
│   ├── .dockerignore
│   ├── .env.example
│   ├── Dockerfile
│   ├── pyproject.toml
│   └── train_model.py
├── deployment/                      # nginx.conf, production env templates, production.md
├── docs/                            # Architecture, Dataset, Model, API, Deployment, Security, Testing
├── frontend/
│   ├── src/                         # App.tsx, api.ts, styles.css, main.tsx
│   ├── .dockerignore
│   ├── .env.example
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── package.json
│   └── vite.config.ts
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
└── docker-compose.yml
```

---

## 8. Testing

```bash
# Backend tests (from backend/)
pytest -v

# Backend tests with coverage & lint checks (requires requirements/dev.txt)
pytest -v --cov=app --cov-report=term
ruff check app tests
black --check app tests
python -m compileall -q app tests train_model.py

# Frontend typecheck & production bundle (from frontend/)
npx tsc --noEmit
npm run build
```

Current automated backend suite: **17 tests** across `test_api_and_security.py`, `test_dataset_quality.py`, and `test_ml_pipeline_hardening.py`. See [docs/Testing.md](docs/Testing.md).

---

## 9. Performance & Benchmarks

### Classification Metrics (`backend/reports/metrics.json`)
Evaluated on the **domain-grouped** `StratifiedGroupKFold` test fold (`3,736` samples, `0` overlapping hosts):

| Metric | Score |
|---|---:|
| **Accuracy** | **98.96%** |
| **Precision** | **99.11%** |
| **Recall** | **99.06%** |
| **F1 Score** | **99.08%** |
| **ROC AUC** | **99.73%** |
| **Confusion Matrix** | `[[1589, 19], [20, 2108]]` |
| **Path-Perturbed Legit FP Rate** | **2.99%** (reduced from `100.00%` baseline) |

### Runtime Latency Benchmarks (Local Chromium + CPU OpenCLIP + XGBoost + TreeSHAP)

| Stage | Cold Start | Warm / Cached |
|---|---:|---:|
| Model load (`ModelLoader`) | 147.38 ms | **1.73 ms** |
| Webpage capture + screenshot (`WebsiteCaptureService`) | 1,890.19 ms | **587.6–990.82 ms** |
| URL + DOM + Fusion | — | **~12.37 ms** |
| OpenCLIP embedding (`VisualFeatureExtractor`) | 32,204.97 ms | **408.8–493.70 ms** |
| XGBoost + TreeSHAP (`PhishingPredictor`) | 2,920.32–4,260.60 ms | **20.99–71.80 ms** |
| **Full `POST /api/v1/predict` (HTTP roundtrip)** | ~25.59–31.39 s | **~1.08–1.52 s** |

---

## 10. Security

- **JWT & Active Account Checks:** Bcrypt password hashing, HS256 JWTs with mandatory `exp`, and `403` blocking of deactivated accounts (`is_active=false`) across login and token verification.
- **SSRF & Redirect Blocking:** Rejects private/loopback/link-local IPs, embedded credentials, and non-HTTP(S) schemes both pre-navigation and on HTTP 30x `Location` redirect hops (`route.fetch(max_redirects=0)`).
- **Rate Limiting & Concurrency Bounds:** Sliding-window per-client throttling (`429` + `Retry-After`) on `/api/v1/auth/*` and `/api/v1/predict`, plus `asyncio.Semaphore` concurrency cap.
- **Safe Error Responses & Headers:** Standardized JSON error envelopes without stack-trace leaks, plus Nginx security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`). See [docs/Security.md](docs/Security.md).

---

## 11. Future Work

- Crawl internal same-origin links on legitimate domains to enrich non-root URL path/query diversity.
- Aggregate visual embedding SHAP attributions into higher-level visual concepts.
- Add a browser extension client consuming `/api/v1/predict`.
- Move rate limiting to Redis and add async batch scan queues for multi-worker horizontal scaling.
- Add PostgreSQL service container tests in CI and Playwright E2E UI tests for `frontend/`.

---

## 12. Citation

### IEEE Reference
> Anonymous12P, "PhishSense: Explainable Multimodal Phishing Website Detection Using URL, DOM, and Visual Signals," Version 1.0.0, 2026. [Online]. Available: https://github.com/Anonymous12P/PhishSense

### BibTeX
```bibtex
@software{phishsense_2026,
  author       = {Anonymous12P},
  title        = {PhishSense: Explainable Multimodal Phishing Website Detection Using URL, DOM, and Visual Signals},
  version      = {1.0.0},
  year         = {2026},
  url          = {https://github.com/Anonymous12P/PhishSense},
  license      = {Apache-2.0}
}
```

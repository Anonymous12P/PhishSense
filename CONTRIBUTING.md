# Contributing to PhishSense

Thank you for your interest in contributing to PhishSense.

## Development Setup

1. **Backend:**
   ```bash
   python -m venv .venv
   # Activate .venv, then:
   cd backend
   pip install -r requirements/dev.txt
   python -m playwright install chromium
   cp .env.example .env
   ```
2. **Frontend:**
   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

## Quality Standards

- Keep Python changes formatted with `black` (line length 100) and lint-clean with `ruff`.
- Add or update `pytest` tests under `backend/tests/` for backend changes, and verify `npx tsc --noEmit` + `npm run build` for frontend changes.
- Preserve the 555-feature ordering in `backend/app/ml/feature_fusion.py` unless intentionally bumping model artifacts and updating tests.
- Never commit `.env` files, credentials, raw datasets, or large temporary screenshots.

## Pull Request Process

1. Create a focused feature or fix branch from `main`.
2. Ensure all CI checks pass (`ruff`, `black --check`, `pytest`, `tsc --noEmit`, `npm run build`).
3. Summarize the motivation, changes made, and verification steps in your pull request description.

# PhishSense Dataset Pipeline

## Overview

PhishSense constructs a multimodal tabular dataset (`backend/datasets/processed/processed_dataset.csv`) combining phishing URLs from PhishTank and legitimate domains from Tranco, enriched with live Playwright HTML/screenshot captures and 555-dimensional multimodal feature vectors.

## Design Decisions

1. **Stratified Legitimate Sampling:** `TrainingDatasetPipeline` (`backend/app/ml/build_training_dataset.py`) applies rank-stratified reservoir sampling across four Tranco tiers (`1–1,000`, `1,001–10,000`, `10,001–100,000`, `100,001–1,000,000`) totaling 25,000 domains, paired with 25,000 PhishTank URLs (`urls.csv`) deduplicated via a temporary SQLite store.
2. **Strict Usability Filtering (Sprint 2):** Live web crawling encounters dead DNS records, HTTP 403/404 responses, timeouts, and blank pages. `DatasetRunner` (`drop_unusable=True`) and `filter_usable_dataset` (`backend/app/ml/dataset_builder.py`) enforce complete multimodal samples—rejecting failed captures, empty DOM vectors, and zero/non-finite CLIP embeddings.
3. **Checkpoint & Quality Reporting:** `DatasetRunner` persists atomic JSON checkpoints (`.checkpoint.json`) every 500 rows and emits `.quality.json` summarizing completeness and drop reasons.

## Algorithms & Pipeline Stages

1. **Download (`DatasetDownloader`):** Atomic `.part` fetch of PhishTank CSV and Tranco top-1M ZIP archive.
2. **Clean & Validate (`DatasetCleaner`, `DatasetValidator`):** IDNA hostname normalization, scheme/port canonicalization, IP/hostname syntax validation, and URL deduplication.
3. **Sample & Merge (`TrainingDatasetPipeline.merge_datasets`):** Reproducible seeded reservoir sampling (`PHISHSENSE_DATASET_SEED=42`).
4. **Capture & Extract (`DatasetRunner`):** Async worker pool (`PHISHSENSE_DATASET_WORKERS=20`) capturing HTML and screenshots via Playwright, extracting 20 URL + 23 DOM + 512 CLIP features, deleting temporary screenshots immediately, and enforcing `assess_sample_quality()`.

### Dataset Quality Audit Results (`processed_dataset.quality.json`)

| Metric | Value |
|---|---:|
| Raw balanced URL manifest (`urls.csv`) | 50,000 (25,000 PhishTank / 25,000 Tranco) |
| Dropped failed/unusable rows | 31,321 (`30,091` zero DOM+visual, `1,229` empty DOM, `1` invalid visual) |
| **Final complete multimodal dataset** | **18,679** (`10,641` phishing / `8,038` legitimate) |
| Unique hosts | `3,602` phishing / `8,038` legitimate |

## Diagrams

```mermaid
flowchart TD
    PT["PhishTank CSV"] --> CL["Clean & Validate"]
    TR["Tranco Top-1M ZIP"] --> ST["Stratified Sampling (25k)"]
    CL --> RS["Reservoir Sampling (25k)"]
    ST --> MN["urls.csv (50,000)"]
    RS --> MN
    MN --> DR["DatasetRunner (Playwright + Extractors)"]
    DR --> QF{"assess_sample_quality"}
    QF -->|"Complete Multimodal"| CSV["processed_dataset.csv (18,679)"]
    QF -->|"Failed / Blank DOM / Zero Visual"| DROP["Excluded + Logged in .quality.json"]
```

> **[Diagram Placeholder]:** Insert class/stratum distribution chart (`dataset-distribution.png`) for publication figures.

## Configuration

- `PHISHSENSE_DATASET_WORKERS` (default `20`): async capture concurrency.
- `PHISHSENSE_DATASET_SEED` (default `42`): reproducible sampling seed.
- CLI flags: `python -m app.ml.build_training_dataset --clean-existing` or `--max-rows N`.

## Limitations

- Tranco supplies bare apex domains normalized to `https://<domain>/` (`path_length == 1` for 100% of legitimate training rows), whereas PhishTank supplies full URLs with paths and queries.
- Five phishing shortener/cloud hosts (`qrco.de`, `q-r.to`, `l.ead.me`, `docs.google.com`, `bit.ly`) represent 49.6% of captured phishing URLs, requiring domain-grouped splitting and per-domain sample weighting in training.
- OpenPhish helpers exist in `app/dataset/` (`downloader.py`, `cleaner.py`, `merger.py`) but are not included in the default `TrainingDatasetPipeline` quotas.

## Future Improvements

- Crawl internal same-origin subpages on Tranco domains to diversify legitimate `path_length` and `query_length` distributions.
- Add periodic time-windowed dataset refreshes to evaluate temporal concept drift.

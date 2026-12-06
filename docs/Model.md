# PhishSense Machine Learning Model & Explainability

## Overview

PhishSense classifies websites as `legitimate` (`0`) or `phishing` (`1`) using an XGBoost binary classifier trained on 555 fused multimodal features, paired with TreeSHAP for global interpretability and per-prediction local explanations.

## Design Decisions

1. **Multimodal Feature Fusion (`FeatureFusion`):**
   - **URL features (`20`):** Lengths (`url`, `domain`, `path`, `query`, `fragment`), character counts (dots, hyphens, underscores, slashes, digits, special chars), flags (`has_https`, `has_ip_address`, `has_port`, `has_query`, `has_fragment`), `num_subdomains`, Shannon entropy (`domain_entropy`, `url_entropy`), and `suspicious_keywords`.
   - **DOM features (`23`):** Forms (`form_count`, `login_forms`, `password_fields`, `hidden_inputs`, `empty_action_forms`, `external_action_forms`), links (`total_links`, `external_links`, `internal_links`, `ip_links`, `suspicious_link_text`), scripts (`script_count`, `external_scripts`, `inline_scripts`, `obfuscated_js`), iframes (`iframe_count`, `hidden_iframes`), `meta_refresh`, `favicon_present`, images (`image_count`, `external_images`), `mixed_content`, and `suspicious_js_events`.
   - **Visual features (`512`):** L2-normalized OpenCLIP `ViT-B-32` (`laion2b_s34b_b79k`) image embedding of the captured screenshot.
2. **Domain-Grouped Evaluation (`StratifiedGroupKFold`):** Groups samples by normalized hostname (`extract_domain_group`) across 5 folds (`14,943` train / `3,736` test) with an explicit zero-overlap assertion to eliminate domain leakage.
3. **Debiasing & Domain Weighting:**
   - Applies per-domain sample weights `min(1.0, 25.0 / host_count)` during training to prevent high-volume shortener hosts from dominating optimization.
   - Applies constructor `feature_weights` (`path_length=0.02`, `query_length=0.05`, `has_query=0.05`, `fragment_length=0.05`, `has_fragment=0.05`, `num_slashes=0.05`, `url_length=0.20`) with `colsample_bytree=0.70` and `colsample_bynode=0.70`, reducing path-perturbed legitimate false positives from **100.00%** to **2.99%**.

## Algorithms & Hyperparameters

- **Classifier:** `XGBClassifier` (`n_estimators=500`, `max_depth=6`, `learning_rate=0.05`, `subsample=0.85`, `colsample_bytree=0.70`, `colsample_bynode=0.70`, `min_child_weight=5`, `gamma=0.20`, `reg_alpha=0.20`, `reg_lambda=2.0`, `objective="binary:logistic"`, `tree_method="hist"`).
- **Explainability:** `shap.TreeExplainer` computes exact tree SHAP values (`class 1` log-odds contributions) cached once per model artifact path (`_load_cached_tree_explainer`).

### Evaluation Metrics (`backend/reports/metrics.json`)

| Metric | Value (Domain-Grouped Test Split, n = 3,736) |
|---|---:|
| Accuracy | **98.96%** |
| Precision | **99.11%** |
| Recall | **99.06%** |
| F1 Score | **99.08%** |
| ROC AUC | **99.73%** |
| Confusion Matrix | `[[1589, 19], [20, 2108]]` |

Top global SHAP features (`backend/reports/shap_feature_importance.csv`): `url_entropy` (`1.360`), `num_special_chars` (`1.217`), `domain_entropy` (`1.057`), `num_dots` (`1.008`), `url_length` (`0.698`), `total_links` (`0.563`), `domain_length` (`0.482`), `image_count` (`0.372`), `internal_links` (`0.334`).

## Diagrams

```mermaid
flowchart LR
    X["555-D Fused Vector"] --> XGB["XGBoost (500 Trees, depth=6)"]
    X --> SHAP["Cached TreeExplainer"]
    XGB --> PROB["Class Probabilities & Confidence"]
    SHAP --> TOP["Top-10 Feature Attributions"]
    PROB --> RES["PredictionResult"]
    TOP --> RES
```

> **[Diagram Placeholder]:** Embed `backend/reports/shap_summary.png` and `backend/reports/shap_bar.png` alongside ROC/PR curves (`roc-curve.png`) in paper documentation.

## Configuration

- Model artifact: `backend/models/phishing_xgboost.json` (overridable via `MODEL_PATH`).
- Reports directory: `backend/reports/` (`metrics.json`, `classification_report.txt`, `shap_summary.png`, `shap_bar.png`, `shap_feature_importance.csv`).

## Limitations

- Visual embedding SHAP attributions identify individual dimensions (`embedding_0`..`embedding_511`), which lack direct semantic labels compared to URL and DOM features.
- Training data remains a single cross-sectional snapshot (`18,679` samples).

## Future Improvements

- Aggregate visual embedding SHAP mass into a single modality-level attribution or pair with CLIP text-concept probing for semantic visual explanations.
- Add probability calibration curves (reliability diagrams) and temporal out-of-time evaluation.

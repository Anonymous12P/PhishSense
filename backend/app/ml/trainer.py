"""
Train and evaluate the PhishSense XGBoost phishing classifier.
"""

from collections import Counter
import csv
import json
import logging
from dataclasses import dataclass
from pathlib import Path
import random
from typing import Any
from urllib.parse import urlsplit

import numpy as np
from numpy.typing import NDArray

from app.core.logger import LOGGER_NAME
from app.feature_extraction.url_features import URLFeatureExtractor
from app.ml.dataset_builder import assess_fused_row_quality
from app.ml.evaluator import ModelEvaluator
from app.ml.feature_fusion import FEATURE_ORDER, URL_FEATURE_ORDER
from app.ml.metrics import EvaluationMetrics, MetricsWriter

logger = logging.getLogger(LOGGER_NAME)

BACKEND_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DATASET_PATH = (
    BACKEND_ROOT
    / "datasets"
    / "processed"
    / "processed_dataset.csv"
)

DEFAULT_MODEL_PATH = (
    BACKEND_ROOT
    / "models"
    / "phishing_xgboost.json"
)

# Downweight URL lexical formatting features that reflect Tranco apex-domain
# normalization (path_length == 1, no query, minimal dots/slashes/special_chars)
# rather than genuine phishing structure, while preserving the 555-feature schema.
_ARTIFACT_FEATURE_WEIGHTS: dict[str, float] = {
    "path_length": 0.05,
    "query_length": 0.10,
    "has_query": 0.10,
    "fragment_length": 0.05,
    "has_fragment": 0.05,
    "num_slashes": 0.08,
    "url_length": 0.25,
    "num_dots": 0.30,
    "num_special_chars": 0.20,
    "url_entropy": 0.35,
}
_DOMAIN_WEIGHT_CAP = 25.0
_BENIGN_PATH_VARIATIONS = (
    "/login",
    "/signin",
    "/en-us/docs/overview",
    "/products/details.html",
    "/questions/123456/how-to-configure",
    "/gp/homepage.html?ref=nav_top",
    "/3/library/index.html",
    "/r/technology/comments/abc123",
    "/watch?v=xYz123AbC",
    "/tutorial/security/oauth2/",
)


def extract_domain_group(url: str) -> str:
    """Return a normalized host identifier for domain-grouped splitting."""
    try:
        hostname = (urlsplit(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        hostname = ""
    if hostname.startswith("www."):
        hostname = hostname[4:]
    return hostname or url.strip().lower()


def build_feature_weights() -> NDArray[np.float32]:
    """Return per-feature split selection weights aligned with FEATURE_ORDER."""
    weights = np.ones(len(FEATURE_ORDER), dtype=np.float32)
    index_by_name = {name: index for index, name in enumerate(FEATURE_ORDER)}
    for feature_name, weight in _ARTIFACT_FEATURE_WEIGHTS.items():
        weights[index_by_name[feature_name]] = weight
    return weights


@dataclass(slots=True)
class TrainingResult:
    model: Any
    metrics: EvaluationMetrics
    model_path: Path
    metrics_path: Path
    classification_report_path: Path
    x_test: NDArray[np.float64]
    y_test: NDArray[np.int64]


class XGBoostTrainer:

    def __init__(
        self,
        dataset_path: Path = DEFAULT_DATASET_PATH,
        model_path: Path = DEFAULT_MODEL_PATH,
        evaluator: ModelEvaluator | None = None,
        metrics_writer: MetricsWriter | None = None,
    ):
        self.dataset_path = Path(dataset_path)
        self.model_path = Path(model_path)
        self.evaluator = evaluator or ModelEvaluator()
        self.metrics_writer = metrics_writer or MetricsWriter()

    #######################################################################
    # LOAD DATASET
    #######################################################################

    def load_dataset(
        self,
        *,
        drop_incomplete: bool = True,
        return_groups: bool = False,
        return_urls: bool = False,
    ):

        if not self.dataset_path.exists():
            raise FileNotFoundError(self.dataset_path)

        features = []
        labels = []
        groups = []
        urls = []
        total_rows = 0
        skipped_incomplete = 0

        with self.dataset_path.open(
            "r",
            encoding="utf-8-sig",
            newline="",
        ) as file:

            reader = csv.DictReader(file)

            if reader.fieldnames is None:
                raise ValueError("Dataset header missing.")

            missing = [
                f
                for f in FEATURE_ORDER
                if f not in reader.fieldnames
            ]

            if missing:
                raise ValueError(
                    f"Missing feature columns: {missing}"
                )

            for row in reader:
                total_rows += 1
                if drop_incomplete and not assess_fused_row_quality(row).usable:
                    skipped_incomplete += 1
                    continue

                label = int(row["label"])

                sample = []

                for feature in FEATURE_ORDER:

                    value = row.get(feature, "").strip()

                    if value == "":
                        sample.append(np.nan)

                    else:
                        sample.append(float(value))

                labels.append(label)
                features.append(sample)
                raw_url = row.get("url", "")
                urls.append(raw_url)
                groups.append(extract_domain_group(raw_url))

        if not labels:
            raise ValueError("Dataset contains no usable samples after quality checks.")

        X = np.asarray(features, dtype=np.float64)
        y = np.asarray(labels, dtype=np.int64)
        group_array = np.asarray(groups, dtype=object)
        if len(np.unique(y)) < 2:
            raise ValueError("Dataset must contain both legitimate (0) and phishing (1) samples.")

        if skipped_incomplete:
            logger.warning(
                "Skipped %d incomplete/unusable rows out of %d total rows",
                skipped_incomplete,
                total_rows,
            )

        logger.info("Dataset Loaded")
        logger.info("Samples : %d", len(y))
        logger.info("Features: %d", len(FEATURE_ORDER))
        logger.info("Domains : %d unique hosts", len(set(groups)))
        logger.info(
            "Benign : %d",
            int(np.sum(y == 0))
        )
        logger.info(
            "Phishing : %d",
            int(np.sum(y == 1))
        )

        if return_urls:
            return X, y, group_array, urls
        if return_groups:
            return X, y, group_array
        return X, y

    #######################################################################
    # TRAIN
    #######################################################################

    def train(self):

        from sklearn.model_selection import StratifiedGroupKFold
        from xgboost import XGBClassifier

        X, y, groups, urls = self.load_dataset(return_groups=True, return_urls=True)

        splitter = StratifiedGroupKFold(
            n_splits=5,
            shuffle=True,
            random_state=42,
        )
        train_idx, test_idx = next(splitter.split(X, y, groups))
        train_domains = set(groups[train_idx].tolist())
        test_domains = set(groups[test_idx].tolist())
        domain_overlap = train_domains & test_domains
        if domain_overlap:
            raise RuntimeError(
                f"Domain leakage detected across train/test split: {len(domain_overlap)} hosts"
            )

        x_train, x_test = X[train_idx], X[test_idx]
        y_train, y_test = y[train_idx], y[test_idx]

        # Augment legitimate training rows ONLY (never test!) with realistic subpaths/www
        # so the model does not equate non-root paths or extra dots/queries with phishing.
        url_extractor = URLFeatureExtractor()
        rng = random.Random(42)
        aug_features = []
        aug_labels = []
        aug_groups = []
        for idx_pos, raw_idx in enumerate(train_idx):
            if y_train[idx_pos] != 0:
                continue
            base_url = str(urls[raw_idx]).rstrip("/")
            if "://www." not in base_url and rng.random() < 0.5:
                base_url = base_url.replace("://", "://www.", 1)
            candidate_url = f"{base_url}{rng.choice(_BENIGN_PATH_VARIATIONS)}"
            uf = url_extractor.extract(candidate_url)
            row_vec = x_train[idx_pos].copy()
            for feat_idx, feat_name in enumerate(URL_FEATURE_ORDER):
                val = uf[feat_name]
                row_vec[feat_idx] = float(int(val) if isinstance(val, bool) else val)
            aug_features.append(row_vec)
            aug_labels.append(0)
            aug_groups.append(groups[raw_idx])

        if aug_features:
            x_train = np.vstack([x_train, np.asarray(aug_features, dtype=np.float64)])
            y_train = np.concatenate([y_train, np.asarray(aug_labels, dtype=np.int64)])
            train_groups_all = list(groups[train_idx].tolist()) + aug_groups
        else:
            train_groups_all = groups[train_idx].tolist()

        domain_counts = Counter(train_groups_all)
        sample_weights = np.asarray(
            [min(1.0, _DOMAIN_WEIGHT_CAP / domain_counts[g]) for g in train_groups_all],
            dtype=np.float32,
        )
        feature_weights = build_feature_weights()

        logger.info(
            "Domain-grouped split: train=%d (%d hosts) test=%d (%d hosts)",
            len(y_train),
            len(train_domains),
            len(y_test),
            len(test_domains),
        )

        model = XGBClassifier(
            n_estimators=500,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.85,
            colsample_bytree=0.70,
            colsample_bynode=0.70,
            min_child_weight=5,
            gamma=0.20,
            reg_alpha=0.20,
            reg_lambda=2.0,
            feature_weights=feature_weights,
            objective="binary:logistic",
            eval_metric=["logloss", "auc"],
            tree_method="hist",
            missing=np.nan,
            random_state=42,
            n_jobs=-1,
            verbosity=1,
        )

        logger.info("Training debiased XGBoost model...")

        model.fit(
            x_train,
            y_train,
            sample_weight=sample_weights,
            eval_set=[(x_test, y_test)],
            verbose=False,
        )

        ##########################################################

        self.model_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        model.save_model(str(self.model_path))

        logger.info(
            "Model saved -> %s",
            self.model_path,
        )

        ##########################################################

        metrics = self.evaluator.evaluate(
            model,
            x_test,
            y_test,
        )

        metrics_path, report_path = (
            self.metrics_writer.write(metrics)
        )

        ##########################################################
        # Save Feature Importance
        ##########################################################

        importance = {}

        for feature, score in zip(
            FEATURE_ORDER,
            model.feature_importances_,
        ):
            importance[feature] = float(score)

        importance_path = (
            self.model_path.parent
            / "feature_importance.json"
        )

        with importance_path.open(
            "w",
            encoding="utf-8",
        ) as fp:
            json.dump(
                importance,
                fp,
                indent=4,
            )

        logger.info(
            "Feature importance saved."
        )

        ##########################################################

        return TrainingResult(
            model=model,
            metrics=metrics,
            model_path=self.model_path,
            metrics_path=metrics_path,
            classification_report_path=report_path,
            x_test=x_test,
            y_test=y_test,
        )
"""Generate phishing predictions from fused feature vectors."""

import logging
from collections.abc import Sequence
from math import isfinite
from numbers import Real
from time import perf_counter

import numpy as np
from numpy.typing import NDArray

from app.core.logger import LOGGER_NAME
from app.explainability.shap_explainer import ShapExplainer
from app.ml.feature_fusion import FEATURE_ORDER
from app.ml.model_loader import ModelLoader
from app.ml.prediction_result import FeatureContribution, PredictionResult


logger = logging.getLogger(LOGGER_NAME)
_EXPECTED_FEATURE_COUNT = len(FEATURE_ORDER)


class PhishingPredictor:
    """Predict phishing risk and explain it using the trained XGBoost model."""

    def __init__(
        self,
        model_loader: ModelLoader | None = None,
        shap_explainer: ShapExplainer | None = None,
    ) -> None:
        self.model_loader = model_loader or ModelLoader()
        self.shap_explainer = (
            shap_explainer
            if shap_explainer is not None
            else ShapExplainer(model_path=self.model_loader.model_path)
        )

    def predict(
        self,
        fused_features: Sequence[Real] | NDArray[np.float64],
        *,
        top_n: int = 10,
    ) -> PredictionResult:
        """Validate and classify one fused vector, with its top SHAP contributions."""
        if top_n < 1:
            raise ValueError("top_n must be a positive integer")
        started_at = perf_counter()
        features = self._validate_features(fused_features)

        try:
            explanation = self.shap_explainer.explain_instance(
                features,
                top_n=top_n,
                allow_nan=False,
            )
        except Exception:
            logger.exception("Could not generate the phishing prediction explanation")
            raise

        label = explanation["predicted_label"]
        if label not in {"legitimate", "phishing"}:
            raise ValueError(
                f"Explainer returned an invalid predicted label: {label!r}"
            )

        class_probabilities = explanation["class_probabilities"]
        legitimate_probability = class_probabilities["legitimate"]
        phishing_probability = class_probabilities["phishing"]
        if not (
            isfinite(legitimate_probability)
            and isfinite(phishing_probability)
            and 0.0 <= legitimate_probability <= 1.0
            and 0.0 <= phishing_probability <= 1.0
            and np.isclose(legitimate_probability + phishing_probability, 1.0)
        ):
            raise ValueError("Explainer returned invalid class probabilities")

        prediction = 1 if label == "phishing" else 0
        contributions: tuple[FeatureContribution, ...] = tuple(
            explanation["top_feature_contributions"]
        )

        result = PredictionResult(
            prediction=prediction,
            label=label,
            confidence=max(phishing_probability, legitimate_probability),
            phishing_probability=phishing_probability,
            legitimate_probability=legitimate_probability,
            top_feature_contributions=contributions,
        )
        logger.info(
            "Generated %s prediction with confidence %.4f in %.2fms",
            result.label,
            result.confidence,
            (perf_counter() - started_at) * 1000.0,
        )
        return result

    @staticmethod
    def _validate_features(
        fused_features: Sequence[Real] | NDArray[np.float64],
    ) -> NDArray[np.float64]:
        """Return a finite model-ready (1, N) vector, rejecting NaN and infinity."""
        if isinstance(fused_features, np.ndarray):
            array = np.asarray(fused_features, dtype=np.float64)
            if array.ndim == 1:
                array = array.reshape(1, -1)
            if array.shape != (1, _EXPECTED_FEATURE_COUNT):
                raise ValueError(
                    f"Expected {_EXPECTED_FEATURE_COUNT} fused features; "
                    f"got shape {array.shape}"
                )
            if not np.isfinite(array).all():
                raise ValueError("Fused features must all be finite")
            return array

        if len(fused_features) != _EXPECTED_FEATURE_COUNT:
            raise ValueError(
                f"Expected {_EXPECTED_FEATURE_COUNT} fused features; "
                f"got {len(fused_features)}"
            )

        values: list[float] = []
        for index, value in enumerate(fused_features):
            if isinstance(value, bool) or not isinstance(value, Real):
                raise ValueError(f"Feature at index {index} must be numeric")
            numeric_value = float(value)
            if not isfinite(numeric_value):
                raise ValueError(f"Feature at index {index} must be finite")
            values.append(numeric_value)

        return np.asarray(values, dtype=np.float64).reshape(1, -1)
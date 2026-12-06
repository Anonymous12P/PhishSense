"""Generate SHAP explanations and reports for the PhishSense classifier."""

import csv
from functools import lru_cache
import logging
import math
import random
from time import perf_counter
from collections.abc import Sequence
from numbers import Real
from pathlib import Path
from typing import Any, TypedDict

import numpy as np
from numpy.typing import NDArray
from xgboost import XGBClassifier

from app.core.logger import LOGGER_NAME
from app.ml.feature_fusion import FEATURE_ORDER
from app.ml.model_loader import ModelLoader


BACKEND_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_PATH = BACKEND_ROOT / "models" / "phishing_xgboost.json"
DEFAULT_DATASET_PATH = (
    BACKEND_ROOT / "datasets" / "processed" / "processed_dataset.csv"
)
DEFAULT_OUTPUT_DIR = BACKEND_ROOT / "reports"
LOGGER = logging.getLogger(LOGGER_NAME)
_FEATURE_NAMES = list(FEATURE_ORDER)
_EXPECTED_FEATURE_COUNT = len(FEATURE_ORDER)


@lru_cache(maxsize=4)
def _load_cached_tree_explainer(model_path: str) -> Any:
    """Build and cache one SHAP TreeExplainer per resolved model artifact path."""
    try:
        import shap
    except ImportError as exc:
        LOGGER.exception("SHAP is not installed")
        raise RuntimeError(
            "Install the SHAP dependency to calculate feature contributions"
        ) from exc

    model = ModelLoader(Path(model_path)).load()
    started_at = perf_counter()
    explainer = shap.TreeExplainer(model)
    LOGGER.info(
        "Initialized SHAP TreeExplainer for %s in %.2fms",
        model_path,
        (perf_counter() - started_at) * 1000.0,
    )
    return explainer


class FeatureContribution(TypedDict):
    """One feature's contribution to the phishing-class score."""

    feature: str
    value: float
    shap_value: float
    direction: str


class InstanceExplanation(TypedDict):
    """Prediction and local feature contributions for one input vector."""

    predicted_label: str
    confidence: float
    class_probabilities: dict[str, float]
    top_feature_contributions: list[FeatureContribution]


class ShapExplainer:
    """Create global SHAP artifacts and local explanations for XGBoost."""

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        dataset_path: Path = DEFAULT_DATASET_PATH,
        output_dir: Path = DEFAULT_OUTPUT_DIR,
        sample_size: int = 1_000,
        random_seed: int = 42,
    ) -> None:
        if sample_size < 1:
            raise ValueError("sample_size must be a positive integer")

        self.model_path = Path(model_path)
        self.dataset_path = Path(dataset_path)
        self.output_dir = Path(output_dir)
        self.sample_size = sample_size
        self.random_seed = random_seed
        self._model: XGBClassifier | None = None
        self._explainer: Any | None = None

    def load_model(self) -> XGBClassifier:
        """Load the saved classifier and verify its feature dimension."""
        if self._model is None:
            model = ModelLoader(self.model_path).load()
            feature_count = model.get_booster().num_features()
            if feature_count != len(FEATURE_ORDER):
                raise ValueError(
                    f"Model expects {feature_count} features, but "
                    f"FEATURE_ORDER defines {len(FEATURE_ORDER)}"
                )
            classes = np.asarray(model.classes_)
            if classes.shape != (2,) or set(classes.tolist()) != {0, 1}:
                raise ValueError(
                    "The saved model must contain binary classes 0 and 1"
                )
            self._model = model
        return self._model

    def load_sample(
        self,
        sample_size: int | None = None,
    ) -> NDArray[np.float64]:
        """Read a reproducible reservoir sample in the model's feature order."""
        requested_size = self.sample_size if sample_size is None else sample_size
        if requested_size < 1:
            raise ValueError("sample_size must be a positive integer")
        if not self.dataset_path.is_file():
            raise FileNotFoundError(f"Dataset not found: {self.dataset_path}")

        rng = random.Random(self.random_seed)
        rows: list[list[float]] = []
        try:
            with self.dataset_path.open(
                "r",
                encoding="utf-8-sig",
                newline="",
            ) as dataset_file:
                reader = csv.DictReader(dataset_file)
                if reader.fieldnames is None:
                    raise ValueError("Dataset header is missing")

                missing_features = [
                    name for name in FEATURE_ORDER if name not in reader.fieldnames
                ]
                if missing_features:
                    raise ValueError(
                        "Dataset is missing required feature columns: "
                        + ", ".join(missing_features)
                    )

                row_count = 0
                for row_count, row in enumerate(reader, start=1):
                    sample = self._read_feature_row(row, row_count)
                    if len(rows) < requested_size:
                        rows.append(sample)
                    else:
                        replacement_index = rng.randrange(row_count)
                        if replacement_index < requested_size:
                            rows[replacement_index] = sample
        except OSError:
            LOGGER.exception("Could not read dataset at %s", self.dataset_path)
            raise

        if not rows:
            raise ValueError(f"Dataset contains no feature rows: {self.dataset_path}")

        LOGGER.info(
            "Loaded %d of %d dataset rows for SHAP analysis",
            len(rows),
            row_count,
        )
        return np.asarray(rows, dtype=np.float64)

    @staticmethod
    def _read_feature_row(
        row: dict[str, str | None],
        row_number: int,
    ) -> list[float]:
        """Parse a CSV record using the shared feature order."""
        values: list[float] = []
        for feature in FEATURE_ORDER:
            raw_value = row.get(feature)
            if raw_value is None or not raw_value.strip():
                values.append(float("nan"))
                continue
            try:
                value = float(raw_value)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid value for feature {feature!r} on dataset "
                    f"row {row_number}"
                ) from exc
            if math.isinf(value):
                raise ValueError(
                    f"Infinite value for feature {feature!r} on dataset "
                    f"row {row_number}"
                )
            values.append(value)
        return values

    def generate_artifacts(
        self,
        sample_size: int | None = None,
    ) -> dict[str, Path]:
        """Write SHAP summary/bar plots and a ranked feature-importance CSV."""
        self.load_model()
        samples = self.load_sample(sample_size)
        shap_values = self._positive_class_shap_values(samples)

        try:
            import matplotlib

            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
            import shap
        except ImportError as exc:
            LOGGER.exception("SHAP plotting dependencies are unavailable")
            raise RuntimeError(
                "Install the SHAP and matplotlib dependencies to generate "
                "explainability artifacts"
            ) from exc

        self.output_dir.mkdir(parents=True, exist_ok=True)
        summary_path = self.output_dir / "shap_summary.png"
        bar_path = self.output_dir / "shap_bar.png"
        importance_path = self.output_dir / "shap_feature_importance.csv"
        mean_absolute_values = np.mean(np.abs(shap_values), axis=0)
        mean_values = np.mean(shap_values, axis=0)

        try:
            shap.summary_plot(
                shap_values,
                samples,
                feature_names=_FEATURE_NAMES,
                max_display=20,
                show=False,
            )
            plt.gcf().savefig(summary_path, bbox_inches="tight", dpi=180)
            plt.close("all")

            shap.summary_plot(
                shap_values,
                samples,
                feature_names=_FEATURE_NAMES,
                plot_type="bar",
                max_display=20,
                show=False,
            )
            plt.gcf().savefig(bar_path, bbox_inches="tight", dpi=180)
            plt.close("all")

            ranked_indices = np.argsort(mean_absolute_values)[::-1]
            with importance_path.open(
                "w",
                encoding="utf-8",
                newline="",
            ) as output_file:
                writer = csv.writer(output_file)
                writer.writerow(("feature", "mean_abs_shap", "mean_shap"))
                for index in ranked_indices:
                    writer.writerow(
                        (
                            FEATURE_ORDER[int(index)],
                            f"{mean_absolute_values[index]:.12g}",
                            f"{mean_values[index]:.12g}",
                        )
                    )
        except Exception:
            plt.close("all")
            LOGGER.exception("Failed to generate SHAP artifacts")
            raise

        LOGGER.info(
            "Wrote SHAP artifacts to %s for %d samples",
            self.output_dir,
            len(samples),
        )
        return {
            "summary_plot": summary_path,
            "bar_plot": bar_path,
            "feature_importance_csv": importance_path,
        }

    def explain_instance(
        self,
        feature_vector: Sequence[Real] | NDArray[np.float64],
        top_n: int = 10,
        *,
        allow_nan: bool = False,
    ) -> InstanceExplanation:
        """Return a binary prediction and the strongest local SHAP contributions."""
        if top_n < 1:
            raise ValueError("top_n must be a positive integer")
        started_at = perf_counter()
        features = self._validate_feature_vector(feature_vector, allow_nan=allow_nan)
        model = self.load_model()

        probabilities = np.asarray(
            model.predict_proba(features),
            dtype=np.float64,
        )
        if probabilities.shape != (1, 2):
            raise ValueError(
                "The saved model must return probabilities for two classes; "
                f"received shape {probabilities.shape}"
            )

        classes = np.asarray(model.classes_)
        legitimate_probability = float(probabilities[0, np.flatnonzero(classes == 0)[0]])
        phishing_probability = float(probabilities[0, np.flatnonzero(classes == 1)[0]])
        prediction = int(np.asarray(model.predict(features)).reshape(-1)[0])
        if prediction not in (0, 1):
            raise ValueError(f"Model returned an invalid class: {prediction}")

        shap_values = self._positive_class_shap_values(features)[0]
        top_indices = np.argsort(np.abs(shap_values))[::-1][:top_n]
        contributions: list[FeatureContribution] = [
            {
                "feature": FEATURE_ORDER[int(index)],
                "value": float(features[0, index]),
                "shap_value": float(shap_values[index]),
                "direction": (
                    "toward_phishing"
                    if shap_values[index] >= 0
                    else "toward_legitimate"
                ),
            }
            for index in top_indices
        ]
        label = "phishing" if prediction == 1 else "legitimate"
        result: InstanceExplanation = {
            "predicted_label": label,
            "confidence": max(legitimate_probability, phishing_probability),
            "class_probabilities": {
                "legitimate": legitimate_probability,
                "phishing": phishing_probability,
            },
            "top_feature_contributions": contributions,
        }
        LOGGER.info(
            "Explained %s prediction with confidence %.4f in %.2fms",
            label,
            result["confidence"],
            (perf_counter() - started_at) * 1000.0,
        )
        return result

    @staticmethod
    def _validate_feature_vector(
        feature_vector: Sequence[Real] | NDArray[np.float64],
        *,
        allow_nan: bool = False,
    ) -> NDArray[np.float64]:
        """Validate one feature vector and return a contiguous (1, N) array."""
        if isinstance(feature_vector, np.ndarray):
            array = np.asarray(feature_vector, dtype=np.float64)
            if array.ndim == 1:
                array = array.reshape(1, -1)
            if array.shape != (1, _EXPECTED_FEATURE_COUNT):
                raise ValueError(
                    f"Expected {_EXPECTED_FEATURE_COUNT} features; "
                    f"received shape {array.shape}"
                )
            if np.isinf(array).any() or (not allow_nan and np.isnan(array).any()):
                raise ValueError("Feature vector contains non-finite values")
            return array

        if len(feature_vector) != _EXPECTED_FEATURE_COUNT:
            raise ValueError(
                f"Expected {_EXPECTED_FEATURE_COUNT} features; "
                f"received {len(feature_vector)}"
            )
        values: list[float] = []
        for index, value in enumerate(feature_vector):
            if isinstance(value, bool) or not isinstance(value, Real):
                raise ValueError(f"Feature at index {index} must be numeric")
            numeric_value = float(value)
            if math.isinf(numeric_value) or (not allow_nan and math.isnan(numeric_value)):
                raise ValueError(f"Feature at index {index} must be finite")
            values.append(numeric_value)
        return np.asarray(values, dtype=np.float64).reshape(1, -1)

    def _positive_class_shap_values(
        self,
        features: NDArray[np.float64],
    ) -> NDArray[np.float64]:
        """Return SHAP values for class 1 across supported SHAP result shapes."""
        if self._explainer is None:
            if self._model is not None:
                try:
                    import shap
                except ImportError as exc:
                    LOGGER.exception("SHAP is not installed")
                    raise RuntimeError(
                        "Install the SHAP dependency to calculate feature contributions"
                    ) from exc
                self._explainer = shap.TreeExplainer(self._model)
            else:
                self._explainer = _load_cached_tree_explainer(
                    str(self.model_path.resolve())
                )
        raw_values = self._explainer.shap_values(features)
        if isinstance(raw_values, list):
            if len(raw_values) != 2:
                raise ValueError(
                    "Expected SHAP values for exactly two model classes"
                )
            values = np.asarray(raw_values[1], dtype=np.float64)
        else:
            values = np.asarray(raw_values, dtype=np.float64)
            if values.ndim == 3:
                if values.shape[2] != 2:
                    raise ValueError(
                        "Expected SHAP values for exactly two model classes"
                    )
                values = values[:, :, 1]

        expected_shape = (features.shape[0], _EXPECTED_FEATURE_COUNT)
        if values.shape != expected_shape:
            raise ValueError(
                f"Expected SHAP values with shape {expected_shape}; "
                f"received {values.shape}"
            )
        return values

    @classmethod
    def clear_cache(cls) -> None:
        """Clear cached TreeExplainer instances for controlled reloads and tests."""
        _load_cached_tree_explainer.cache_clear()


def main() -> None:
    """Generate global SHAP artifacts using the default model and dataset."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    explainer = ShapExplainer()
    artifacts = explainer.generate_artifacts()
    for artifact_name, artifact_path in artifacts.items():
        LOGGER.info("%s: %s", artifact_name, artifact_path)


if __name__ == "__main__":
    main()

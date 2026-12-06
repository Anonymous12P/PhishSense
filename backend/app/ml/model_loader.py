"""Load and cache the trained phishing classifier."""

import logging
from functools import lru_cache
from pathlib import Path

from xgboost import XGBClassifier

from app.core.logger import LOGGER_NAME
from app.core.settings import get_settings
from app.ml.feature_fusion import FEATURE_ORDER


BACKEND_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_PATH = BACKEND_ROOT / "models" / "phishing_xgboost.json"
logger = logging.getLogger(LOGGER_NAME)


def _resolve_default_model_path() -> Path:
    """Return the configured model artifact path or the default artifact path."""
    configured_path = get_settings().model_path
    if configured_path:
        candidate = Path(configured_path)
        return candidate if candidate.is_absolute() else BACKEND_ROOT / candidate
    return DEFAULT_MODEL_PATH


class ModelLoader:
    """Load the XGBoost model once per artifact path."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = (
            Path(model_path) if model_path is not None else _resolve_default_model_path()
        )

    def load(self) -> XGBClassifier:
        """Return the cached model, loading and validating the artifact as needed."""
        return self._load_cached(str(self.model_path.resolve()))

    def check_readiness(self) -> tuple[bool, str | None]:
        """Verify that the configured model artifact loads cleanly."""
        try:
            self.load()
        except (FileNotFoundError, ValueError, OSError) as exc:
            logger.warning("Model readiness check failed: %s", exc)
            return False, str(exc)
        return True, None

    @staticmethod
    @lru_cache(maxsize=4)
    def _load_cached(model_path: str) -> XGBClassifier:
        path = Path(model_path)
        if not path.is_file():
            message = f"Phishing model not found: {path}"
            logger.error(message)
            raise FileNotFoundError(message)

        model = XGBClassifier()
        try:
            model.load_model(str(path))
        except Exception as exc:
            message = f"Unable to load phishing model at {path}: {exc}"
            logger.exception(message)
            raise ValueError(message) from exc

        feature_count = model.get_booster().num_features()
        if feature_count != len(FEATURE_ORDER):
            message = (
                f"Phishing model at {path} expects {feature_count} features; "
                f"the current feature order defines {len(FEATURE_ORDER)}"
            )
            logger.error(message)
            raise ValueError(message)

        classes = model.classes_.tolist()
        if len(classes) != 2 or set(classes) != {0, 1}:
            message = (
                f"Phishing model at {path} must contain binary classes 0 and 1; "
                f"found {classes}"
            )
            logger.error(message)
            raise ValueError(message)

        logger.info("Loaded phishing model from %s", path)
        return model

    @classmethod
    def clear_cache(cls) -> None:
        """Clear cached models, primarily for controlled reloads and tests."""
        cls._load_cached.cache_clear()
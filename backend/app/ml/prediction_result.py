"""Structured output from a phishing prediction."""

from dataclasses import dataclass
from typing import TypedDict


class FeatureContribution(TypedDict):
    """Local SHAP contribution for one model input feature."""

    feature: str
    value: float
    shap_value: float
    direction: str


@dataclass(frozen=True, slots=True)
class PredictionResult:
    """Binary prediction, class probabilities, and local SHAP contributions."""

    prediction: int
    label: str
    confidence: float
    phishing_probability: float
    legitimate_probability: float
    top_feature_contributions: tuple[FeatureContribution, ...] = ()

    @property
    def predicted_label(self) -> str:
        """Return the human-readable predicted class."""
        return self.label

    @property
    def class_probabilities(self) -> dict[str, float]:
        """Return probabilities keyed by human-readable class name."""
        return {
            "legitimate": self.legitimate_probability,
            "phishing": self.phishing_probability,
        }

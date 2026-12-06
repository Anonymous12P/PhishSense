"""Request and response schemas for phishing predictions."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class PredictionRequest(BaseModel):
    """URL submitted for multimodal phishing analysis."""

    url: HttpUrl


class ClassProbabilities(BaseModel):
    """Classifier probabilities for the supported binary labels."""

    legitimate: float = Field(ge=0.0, le=1.0)
    phishing: float = Field(ge=0.0, le=1.0)


class FeatureContribution(BaseModel):
    """One feature's local SHAP contribution to the phishing score."""

    model_config = ConfigDict(extra="forbid")

    feature: str
    value: float
    shap_value: float
    direction: Literal["toward_phishing", "toward_legitimate"]


class PredictionResponse(BaseModel):
    """Prediction label, confidence, class probabilities, and explanation."""

    scan_id: int
    label: Literal["legitimate", "phishing"]
    confidence: float = Field(ge=0.0, le=1.0)
    class_probabilities: ClassProbabilities
    top_feature_contributions: list[FeatureContribution]

"""Pydantic schemas for URL scan requests."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.base import SchemaBase
from app.schemas.prediction import ClassProbabilities, FeatureContribution


class ScanCreate(SchemaBase):
    """Fields required to persist a scan result for the current user."""

    url: str = Field(min_length=1, max_length=2048)
    prediction: str = Field(min_length=1, max_length=32)
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: float
    phishing_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    legitimate_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    explanation_summary: list[dict[str, Any]] = Field(default_factory=list)


class ScanRead(SchemaBase):
    """Public representation of a persisted scan result."""

    id: int
    url: str
    prediction: str
    confidence: float
    risk_score: float
    phishing_probability: float | None
    legitimate_probability: float | None
    explanation_summary: list[dict[str, Any]]
    user_id: int | None
    created_at: datetime
    updated_at: datetime


class ScanHistoryRead(BaseModel):
    """Concise history entry returned by the authenticated scan listing."""

    scan_id: int
    url: str
    prediction: str
    confidence: float = Field(ge=0.0, le=1.0)
    class_probabilities: ClassProbabilities | None
    explanation_summary: list[FeatureContribution]
    timestamp: datetime

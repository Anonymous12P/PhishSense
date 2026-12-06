"""Response schemas for scan analytics."""

from datetime import date

from pydantic import Field

from app.schemas.base import SchemaBase


class ConfidenceStatistics(SchemaBase):
    """Confidence distribution for the user's saved scans."""

    average: float | None = Field(ge=0.0, le=1.0)
    minimum: float | None = Field(ge=0.0, le=1.0)
    maximum: float | None = Field(ge=0.0, le=1.0)


class DailyScanActivity(SchemaBase):
    """Scan totals for one UTC calendar day."""

    date: date
    total_scans: int = Field(ge=0)
    phishing_scans: int = Field(ge=0)
    legitimate_scans: int = Field(ge=0)


class ScanAnalyticsRead(SchemaBase):
    """Aggregated scan analytics for the authenticated user."""

    total_scans: int = Field(ge=0)
    phishing_scans: int = Field(ge=0)
    legitimate_scans: int = Field(ge=0)
    confidence: ConfidenceStatistics
    recent_activity: list[DailyScanActivity]

"""Request and response schemas for real-time multi-modal monitoring and timelines."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl

from app.schemas.prediction import ClassProbabilities, FeatureContribution


class ScoreBreakdown(BaseModel):
    """Per-modality normalized risk scores (0.0 to 1.0)."""

    url: float = Field(default=0.0, ge=0.0, le=1.0)
    dom: float = Field(default=0.0, ge=0.0, le=1.0)
    visual: float = Field(default=0.0, ge=0.0, le=1.0)
    brand: float = Field(default=0.0, ge=0.0, le=1.0)
    behavior: float = Field(default=0.0, ge=0.0, le=1.0)
    credential: float = Field(default=0.0, ge=0.0, le=1.0)


class DomTelemetry(BaseModel):
    """Dynamic client-side DOM, script, behavior, and credential observations."""

    trigger_reason: str | None = Field(default=None, max_length=128)
    severity: Literal["low", "medium", "high", "critical"] = "low"
    priority: Literal["normal", "immediate"] = "normal"
    alerts: list[str] = Field(default_factory=list, max_length=32)
    behavior_flags: list[str] = Field(default_factory=list, max_length=32)
    password_fields: int = Field(default=0, ge=0)
    credential_inputs: int = Field(default=0, ge=0)
    payment_inputs: int = Field(default=0, ge=0)
    iframes_count: int = Field(default=0, ge=0)
    hidden_iframes: int = Field(default=0, ge=0)
    dynamic_scripts_count: int = Field(default=0, ge=0)
    suspicious_scripts_count: int = Field(default=0, ge=0)
    revealed_hidden_count: int = Field(default=0, ge=0)


class RealtimeScanRequest(BaseModel):
    """Live page DOM and screenshot payload submitted by the browser extension."""

    url: HttpUrl
    html: str = Field(max_length=5_000_000)
    title: str = Field(default="", max_length=1024)
    timestamp: str | datetime | None = None
    screenshot: str = Field(min_length=1, max_length=15_000_000)
    hostname: str | None = Field(default=None, max_length=255)
    meta_tags: list[dict[str, Any]] | None = None
    forms: int | None = Field(default=None, ge=0)
    links: int | None = Field(default=None, ge=0)
    images_count: int | None = Field(default=None, ge=0)
    scripts_count: int | None = Field(default=None, ge=0)
    favicon: str | None = Field(default=None, max_length=2048)
    tab_id: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=64)
    trigger_reason: str | None = Field(default=None, max_length=128)
    force_rescan: bool = False
    dom_telemetry: DomTelemetry | None = None


class RealtimeScanResponse(BaseModel):
    """Real-time multi-modal phishing threat assessment returned to extension and dashboard."""

    url: str
    title: str
    prediction: Literal["safe", "suspicious", "phishing"]
    raw_label: Literal["legitimate", "phishing"]
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: float = Field(ge=0.0, le=1.0)
    class_probabilities: ClassProbabilities
    top_feature_contributions: list[FeatureContribution]
    scanned_at: datetime
    cache_hit: bool = False
    dom_hash: str = ""
    screenshot_hash: str = ""
    trigger_reason: str | None = None
    alerts: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    scan_number: int = Field(default=1, ge=1)
    detected_brand: str | None = None
    visual_similarity_score: float = Field(default=0.0, ge=0.0, le=1.0)
    brand_impersonation: bool = False
    ocr_text_excerpt: str = ""
    ocr_keywords: list[str] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)
    threat_level: Literal["low", "medium", "high", "critical"] = "low"
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)


class TimelineEventCreate(BaseModel):
    """Client-submitted monitoring event such as DOM change or user override."""

    tab_id: str = Field(min_length=1, max_length=64)
    session_id: str | None = Field(default=None, max_length=64)
    url: str = Field(min_length=1, max_length=2048)
    title: str = Field(default="", max_length=512)
    event_type: str = Field(min_length=1, max_length=64)
    prediction: str = Field(default="monitoring", max_length=32)
    trigger_reason: str | None = Field(default=None, max_length=128)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    metadata_summary: dict[str, Any] = Field(default_factory=dict)


class TimelineEventRead(BaseModel):
    """Serialized scan or monitoring event in a tab's live timeline."""

    id: int | None = None
    tab_id: str
    session_id: str | None = None
    url: str
    title: str = ""
    event_type: str
    prediction: str
    raw_label: str | None = None
    confidence: float | None = None
    risk_score: float | None = None
    trigger_reason: str | None = None
    dom_hash: str | None = None
    screenshot_hash: str | None = None
    cache_hit: bool = False
    reasons: list[str] = Field(default_factory=list)
    metadata_summary: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime


class TabTimelineResponse(BaseModel):
    """Chronological monitoring timeline and live AI snapshot for a browser tab."""

    tab_id: str
    url: str = ""
    title: str = ""
    scan_count: int = Field(ge=0)
    latest_prediction: str | None = None
    latest_risk_score: float | None = None
    latest_confidence: float | None = None
    latest_threat_level: str | None = None
    detected_brand: str | None = None
    visual_similarity_score: float = 0.0
    brand_impersonation: bool = False
    ocr_text_excerpt: str = ""
    ocr_keywords: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    score_breakdown: ScoreBreakdown | None = None
    reasons: list[str] = Field(default_factory=list)
    top_feature_contributions: list[FeatureContribution] = Field(default_factory=list)
    screenshot_preview: str | None = None
    last_scan_at: datetime | None = None
    events: list[TimelineEventRead]


class RealtimeStatsResponse(BaseModel):
    """Cache, throttling, and active monitoring summary for real-time scans."""

    visual_hits: int
    visual_misses: int
    dom_hits: int
    dom_misses: int
    response_hits: int
    response_misses: int
    throttled_requests: int
    tracked_tabs: int
    total_scans: int

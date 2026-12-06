"""SQLAlchemy model for real-time browser extension monitoring and scan timelines."""

from typing import Any

from sqlalchemy import JSON, Boolean, Float, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base_model import TimestampModel


class ScanHistory(TimestampModel):
    """Persist per-tab real-time scan verdicts and dynamic DOM change events."""

    __tablename__ = "scan_history"

    tab_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    session_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
    )
    url: Mapped[str] = mapped_column(
        String(2048),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(
        String(512),
        nullable=False,
        default="",
    )
    event_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="scan",
    )
    prediction: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="safe",
    )
    raw_label: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )
    confidence: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )
    risk_score: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )
    trigger_reason: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )
    dom_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    screenshot_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )
    cache_hit: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )
    reasons: Mapped[list[Any]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    metadata_summary: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

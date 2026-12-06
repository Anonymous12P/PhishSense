"""Per-tab scan timeline tracking, live snapshots, and ScanHistory persistence."""

import base64
import logging
import threading
from collections import defaultdict, deque
from datetime import UTC, datetime
from io import BytesIO
from typing import Any

from PIL import Image, UnidentifiedImageError
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.logger import LOGGER_NAME
from app.models.scan_history import ScanHistory
from app.schemas.prediction import FeatureContribution
from app.schemas.realtime import (
    ScoreBreakdown,
    TabTimelineResponse,
    TimelineEventCreate,
    TimelineEventRead,
)

LOGGER = logging.getLogger(LOGGER_NAME)


def _ensure_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def build_screenshot_preview(image_bytes: bytes) -> str | None:
    """Create a compact base64 JPEG data URI thumbnail for the live dashboard."""
    if not image_bytes:
        return None
    try:
        with Image.open(BytesIO(image_bytes)) as img:
            thumb = img.convert("RGB")
            thumb.thumbnail((520, 320), Image.Resampling.BILINEAR)
            buf = BytesIO()
            thumb.save(buf, format="JPEG", quality=68, optimize=True)
            encoded = base64.b64encode(buf.getvalue()).decode("ascii")
            return f"data:image/jpeg;base64,{encoded}"
    except (UnidentifiedImageError, OSError):
        return None


class RealtimeMonitorService:
    """Track per-tab scan timelines, live AI snapshots, counts, and dynamic monitoring events."""

    def __init__(self, max_events_per_tab: int = 100) -> None:
        self._max_events_per_tab = max(10, max_events_per_tab)
        self._events_by_tab: dict[str, deque[TimelineEventRead]] = defaultdict(
            lambda: deque(maxlen=self._max_events_per_tab)
        )
        self._scan_counts_by_tab: dict[str, int] = defaultdict(int)
        self._tab_snapshots: dict[str, dict[str, Any]] = {}
        self._total_scans = 0
        self._lock = threading.Lock()

    def record_scan(
        self,
        *,
        tab_id: str | None,
        session_id: str | None,
        url: str,
        title: str,
        prediction: str,
        raw_label: str,
        confidence: float,
        risk_score: float,
        trigger_reason: str | None,
        dom_hash: str,
        screenshot_hash: str,
        cache_hit: bool,
        reasons: list[str],
        metadata_summary: dict[str, Any] | None = None,
        scanned_at: datetime | None = None,
        detected_brand: str | None = None,
        visual_similarity_score: float = 0.0,
        brand_impersonation: bool = False,
        ocr_text_excerpt: str = "",
        ocr_keywords: list[str] | None = None,
        latency_ms: float = 0.0,
        threat_level: str = "low",
        score_breakdown: ScoreBreakdown | None = None,
        top_feature_contributions: list[FeatureContribution] | None = None,
        screenshot_preview: str | None = None,
        has_credential_form: bool = False,
        has_obfuscated_js: bool = False,
        db: Session | None = None,
    ) -> int:
        """Record a completed multi-modal scan and granular security timeline milestones."""
        effective_tab = (tab_id or "default").strip() or "default"
        event_timestamp = _ensure_utc(scanned_at)
        summary = dict(metadata_summary or {})
        keywords = list(ocr_keywords or [])
        contributions = list(top_feature_contributions or [])

        def _append_milestone(label: str, pred_state: str = "monitoring") -> None:
            self._events_by_tab[effective_tab].append(
                TimelineEventRead(
                    tab_id=effective_tab,
                    session_id=session_id,
                    url=url,
                    title=title[:512],
                    event_type=label,
                    prediction=pred_state,
                    trigger_reason=trigger_reason,
                    reasons=[],
                    metadata_summary=summary,
                    timestamp=event_timestamp,
                )
            )

        with self._lock:
            prev_snapshot = self._tab_snapshots.get(effective_tab)
            prev_risk = float(prev_snapshot["latest_risk_score"]) if prev_snapshot else None
            self._scan_counts_by_tab[effective_tab] += 1
            self._total_scans += 1
            scan_number = self._scan_counts_by_tab[effective_tab]

            if scan_number == 1 or (prev_snapshot and prev_snapshot.get("url") != url):
                _append_milestone("Website Opened")

            if (
                trigger_reason
                and scan_number > 1
                and trigger_reason not in {"initial_load", "manual"}
            ):
                _append_milestone(trigger_reason.replace("_", " ").title())

            if has_credential_form and trigger_reason != "login_form_injected":
                _append_milestone("Password Form Detected")
            if detected_brand:
                _append_milestone(f"Brand = {detected_brand}")
            if brand_impersonation:
                _append_milestone("Unknown Domain", "suspicious")
            if has_obfuscated_js:
                _append_milestone("JavaScript Obfuscation", "suspicious")
            if prev_risk is not None and (risk_score - prev_risk) >= 0.10:
                _append_milestone("Risk Increased", prediction)
            if prediction in {"suspicious", "phishing"}:
                _append_milestone("Warning Displayed", prediction)

            event = TimelineEventRead(
                tab_id=effective_tab,
                session_id=session_id,
                url=url,
                title=title[:512],
                event_type="scan",
                prediction=prediction,
                raw_label=raw_label,
                confidence=confidence,
                risk_score=risk_score,
                trigger_reason=trigger_reason,
                dom_hash=dom_hash,
                screenshot_hash=screenshot_hash,
                cache_hit=cache_hit,
                reasons=list(reasons),
                metadata_summary=summary,
                timestamp=event_timestamp,
            )
            self._events_by_tab[effective_tab].append(event)

            self._tab_snapshots[effective_tab] = {
                "url": url,
                "title": title[:512],
                "latest_prediction": prediction,
                "latest_risk_score": risk_score,
                "latest_confidence": confidence,
                "latest_threat_level": threat_level,
                "detected_brand": detected_brand,
                "visual_similarity_score": visual_similarity_score,
                "brand_impersonation": brand_impersonation,
                "ocr_text_excerpt": ocr_text_excerpt,
                "ocr_keywords": keywords,
                "latency_ms": latency_ms,
                "score_breakdown": score_breakdown,
                "reasons": list(reasons),
                "top_feature_contributions": contributions,
                "screenshot_preview": screenshot_preview
                or (prev_snapshot.get("screenshot_preview") if prev_snapshot else None),
                "last_scan_at": event_timestamp,
            }

        LOGGER.info(
            "Timeline recorded tab_id=%s scan_number=%d verdict=%s brand=%s threat=%s url=%s trigger=%s cache_hit=%s",
            effective_tab,
            scan_number,
            prediction,
            detected_brand,
            threat_level,
            url,
            trigger_reason or "initial_load",
            cache_hit,
        )

        if db is not None:
            self._persist_history_row(
                db=db,
                tab_id=effective_tab,
                session_id=session_id,
                url=url,
                title=title[:512],
                event_type="scan",
                prediction=prediction,
                raw_label=raw_label,
                confidence=confidence,
                risk_score=risk_score,
                trigger_reason=trigger_reason,
                dom_hash=dom_hash,
                screenshot_hash=screenshot_hash,
                cache_hit=cache_hit,
                reasons=list(reasons),
                metadata_summary=summary,
            )

        return scan_number

    def record_event(
        self,
        payload: TimelineEventCreate,
        db: Session | None = None,
    ) -> TimelineEventRead:
        """Record a non-scan monitoring event (DOM mutation, override, offline notice)."""
        now = datetime.now(UTC)
        event = TimelineEventRead(
            tab_id=payload.tab_id,
            session_id=payload.session_id,
            url=payload.url,
            title=payload.title[:512],
            event_type=payload.event_type,
            prediction=payload.prediction,
            confidence=payload.confidence,
            risk_score=payload.risk_score,
            trigger_reason=payload.trigger_reason,
            reasons=list(payload.reasons),
            metadata_summary=dict(payload.metadata_summary),
            timestamp=now,
        )
        with self._lock:
            self._events_by_tab[payload.tab_id].append(event)

        if db is not None:
            persisted_id = self._persist_history_row(
                db=db,
                tab_id=payload.tab_id,
                session_id=payload.session_id,
                url=payload.url,
                title=payload.title[:512],
                event_type=payload.event_type,
                prediction=payload.prediction,
                raw_label=None,
                confidence=payload.confidence,
                risk_score=payload.risk_score,
                trigger_reason=payload.trigger_reason,
                dom_hash=None,
                screenshot_hash=None,
                cache_hit=False,
                reasons=list(payload.reasons),
                metadata_summary=dict(payload.metadata_summary),
            )
            if persisted_id is not None:
                event = event.model_copy(update={"id": persisted_id})

        return event

    def get_tab_timeline(
        self,
        tab_id: str,
        limit: int = 50,
        db: Session | None = None,
    ) -> TabTimelineResponse:
        """Return chronological timeline events and latest AI snapshot for a tab."""
        bounded_limit = max(1, min(limit, 200))
        events: list[TimelineEventRead] = []

        with self._lock:
            mem_events = list(self._events_by_tab.get(tab_id, ()))
            scan_count = self._scan_counts_by_tab.get(tab_id, 0)
            snapshot = dict(self._tab_snapshots.get(tab_id, {}))

        if mem_events:
            events = mem_events[-bounded_limit:]
        elif db is not None:
            try:
                rows = list(
                    db.scalars(
                        select(ScanHistory)
                        .where(ScanHistory.tab_id == tab_id)
                        .order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
                        .limit(bounded_limit)
                    ).all()
                )
                rows.reverse()
                events = [
                    TimelineEventRead(
                        id=row.id,
                        tab_id=row.tab_id,
                        session_id=row.session_id,
                        url=row.url,
                        title=row.title,
                        event_type=row.event_type,
                        prediction=row.prediction,
                        raw_label=row.raw_label,
                        confidence=row.confidence,
                        risk_score=row.risk_score,
                        trigger_reason=row.trigger_reason,
                        dom_hash=row.dom_hash,
                        screenshot_hash=row.screenshot_hash,
                        cache_hit=row.cache_hit,
                        reasons=[str(item) for item in (row.reasons or [])],
                        metadata_summary=dict(row.metadata_summary or {}),
                        timestamp=_ensure_utc(row.created_at),
                    )
                    for row in rows
                ]
                scan_count = sum(1 for item in events if item.event_type == "scan")
            except SQLAlchemyError as exc:
                LOGGER.debug("Skipping DB timeline lookup for tab %s: %s", tab_id, exc)

        latest_scan = next(
            (item for item in reversed(events) if item.event_type == "scan"),
            None,
        )
        return TabTimelineResponse(
            tab_id=tab_id,
            url=snapshot.get("url") or (latest_scan.url if latest_scan else ""),
            title=snapshot.get("title") or (latest_scan.title if latest_scan else ""),
            scan_count=scan_count,
            latest_prediction=snapshot.get("latest_prediction")
            or (latest_scan.prediction if latest_scan else None),
            latest_risk_score=(
                snapshot.get("latest_risk_score")
                if snapshot.get("latest_risk_score") is not None
                else (latest_scan.risk_score if latest_scan else None)
            ),
            latest_confidence=(
                snapshot.get("latest_confidence")
                if snapshot.get("latest_confidence") is not None
                else (latest_scan.confidence if latest_scan else None)
            ),
            latest_threat_level=snapshot.get("latest_threat_level"),
            detected_brand=snapshot.get("detected_brand"),
            visual_similarity_score=float(snapshot.get("visual_similarity_score", 0.0)),
            brand_impersonation=bool(snapshot.get("brand_impersonation", False)),
            ocr_text_excerpt=str(snapshot.get("ocr_text_excerpt", "")),
            ocr_keywords=list(snapshot.get("ocr_keywords", [])),
            latency_ms=float(snapshot.get("latency_ms", 0.0)),
            score_breakdown=snapshot.get("score_breakdown"),
            reasons=list(snapshot.get("reasons", []))
            or (list(latest_scan.reasons) if latest_scan else []),
            top_feature_contributions=list(snapshot.get("top_feature_contributions", [])),
            screenshot_preview=snapshot.get("screenshot_preview"),
            last_scan_at=snapshot.get("last_scan_at")
            or (latest_scan.timestamp if latest_scan else None),
            events=events,
        )

    def list_tab_summaries(self, db: Session | None = None) -> list[TabTimelineResponse]:
        """Return live monitoring summaries ordered by most recent scan activity."""
        with self._lock:
            tab_ids = list(self._events_by_tab.keys())
        summaries = [self.get_tab_timeline(tab_id, limit=30, db=db) for tab_id in tab_ids]
        summaries.sort(
            key=lambda item: item.last_scan_at or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        )
        return summaries

    def clear_tab(self, tab_id: str, db: Session | None = None) -> None:
        """Delete timeline history and snapshot for a closed or cleared tab."""
        with self._lock:
            self._events_by_tab.pop(tab_id, None)
            self._scan_counts_by_tab.pop(tab_id, None)
            self._tab_snapshots.pop(tab_id, None)

        if db is not None:
            try:
                db.execute(delete(ScanHistory).where(ScanHistory.tab_id == tab_id))
                db.commit()
            except SQLAlchemyError as exc:
                db.rollback()
                LOGGER.debug("Could not clear DB timeline for tab %s: %s", tab_id, exc)

    def summary_counts(self) -> tuple[int, int]:
        """Return ``(tracked_tabs, total_scans)``."""
        with self._lock:
            return len(self._events_by_tab), self._total_scans

    def reset(self) -> None:
        """Clear in-memory timelines and snapshots (intended for tests)."""
        with self._lock:
            self._events_by_tab.clear()
            self._scan_counts_by_tab.clear()
            self._tab_snapshots.clear()
            self._total_scans = 0

    @staticmethod
    def _persist_history_row(
        *,
        db: Session,
        tab_id: str,
        session_id: str | None,
        url: str,
        title: str,
        event_type: str,
        prediction: str,
        raw_label: str | None,
        confidence: float | None,
        risk_score: float | None,
        trigger_reason: str | None,
        dom_hash: str | None,
        screenshot_hash: str | None,
        cache_hit: bool,
        reasons: list[str],
        metadata_summary: dict[str, Any],
    ) -> int | None:
        try:
            row = ScanHistory(
                tab_id=tab_id,
                session_id=session_id,
                url=url[:2048],
                title=title[:512],
                event_type=event_type[:64],
                prediction=prediction[:32],
                raw_label=raw_label[:32] if raw_label else None,
                confidence=confidence,
                risk_score=risk_score,
                trigger_reason=trigger_reason[:128] if trigger_reason else None,
                dom_hash=dom_hash,
                screenshot_hash=screenshot_hash,
                cache_hit=cache_hit,
                reasons=reasons,
                metadata_summary=metadata_summary,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.id
        except SQLAlchemyError as exc:
            db.rollback()
            LOGGER.debug("ScanHistory DB persistence skipped: %s", exc)
            return None

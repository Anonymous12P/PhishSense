"""Tests for Sprint 2 real-time monitoring, caching, throttling, and timelines."""

import base64
import json
from collections.abc import Generator
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.dependencies.prediction import (
    get_realtime_monitor_service,
    get_scan_result_cache,
)
from app.api.routes.realtime import get_realtime_scan_service
from app.core.rate_limit import rate_limiter
from app.core.settings import get_settings
from app.db.base import Base
from app.db.dependencies import get_db
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.main import app
from app.ml.feature_fusion import EMBEDDING_SIZE, FeatureFusion
from app.ml.prediction_result import PredictionResult
from app.models.scan_history import ScanHistory
from app.services.realtime_monitor import RealtimeMonitorService
from app.services.realtime_service import RealtimeScanService, RealtimeThrottledError
from app.services.scan_cache import ScanResultCache


def _png_bytes(color: tuple[int, int, int] = (30, 80, 180)) -> bytes:
    img = Image.new("RGB", (32, 32), color=color)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_scan_cache_hits_dedup_and_throttling() -> None:
    cache = ScanResultCache(max_entries=16, ttl_seconds=60.0, throttle_seconds=2.0)

    class _CountingVisual:
        def __init__(self) -> None:
            self.calls = 0

        def extract_from_bytes(self, _image_bytes: bytes) -> dict[str, Any]:
            self.calls += 1
            return {
                "embedding": [0.02] * EMBEDDING_SIZE,
                "embedding_size": EMBEDDING_SIZE,
                "model": "ViT-B-32",
                "image_loaded": True,
            }

    class _MockPredictor:
        def predict(self, fused: Any) -> PredictionResult:
            assert len(fused) == 555
            return PredictionResult(
                prediction=0,
                label="legitimate",
                confidence=0.91,
                phishing_probability=0.09,
                legitimate_probability=0.91,
                top_feature_contributions=(
                    {
                        "feature": "url_entropy",
                        "value": 2.9,
                        "shap_value": -0.6,
                        "direction": "toward_legitimate",
                    },
                ),
            )

    visual = _CountingVisual()
    monitor = RealtimeMonitorService()
    service = RealtimeScanService(
        url_extractor=URLFeatureExtractor(),
        dom_extractor=DOMFeatureExtractor(),
        visual_extractor=visual,  # type: ignore[arg-type]
        feature_fusion=FeatureFusion(),
        predictor=_MockPredictor(),  # type: ignore[arg-type]
        scan_cache=cache,
        monitor_service=monitor,
    )

    from app.schemas.realtime import DomTelemetry, RealtimeScanRequest

    b64 = base64.b64encode(_png_bytes()).decode("ascii")
    req1 = RealtimeScanRequest(
        url="https://mail.example.com/inbox",  # type: ignore[arg-type]
        html="<html><body><h1>Inbox</h1></body></html>",
        title="Inbox",
        screenshot=b64,
        tab_id="tab-42",
        trigger_reason="initial_load",
    )
    res1 = service.analyze(req1, client_key="127.0.0.1")
    assert res1.cache_hit is False
    assert res1.scan_number == 1
    assert visual.calls == 1

    # Identical URL + DOM + screenshot returns response cache hit immediately.
    res2 = service.analyze(req1, client_key="127.0.0.1")
    assert res2.cache_hit is True
    assert res2.scan_number == 2
    assert visual.calls == 1

    # Different DOM with same screenshot hits visual cache without re-running CLIP,
    # while unprioritized rapid repeat triggers throttle unless priority='immediate'.
    req_throttled = RealtimeScanRequest(
        url="https://mail.example.com/inbox",  # type: ignore[arg-type]
        html="<html><body><h1>Inbox Updated</h1></body></html>",
        title="Inbox",
        screenshot=b64,
        tab_id="tab-42",
        trigger_reason="dom_changed",
    )
    with pytest.raises(RealtimeThrottledError):
        service.analyze(req_throttled, client_key="127.0.0.1")

    req_immediate = RealtimeScanRequest(
        url="https://mail.example.com/inbox",  # type: ignore[arg-type]
        html="<html><body><form><input type='password'/></form></body></html>",
        title="Inbox",
        screenshot=b64,
        tab_id="tab-42",
        trigger_reason="login_form_injected",
        dom_telemetry=DomTelemetry(
            trigger_reason="login_form_injected",
            severity="critical",
            priority="immediate",
            alerts=["Dynamic credential/payment form injected (password)"],
            password_fields=1,
            credential_inputs=1,
        ),
    )
    res3 = service.analyze(req_immediate, client_key="127.0.0.1")
    assert res3.cache_hit is False
    assert res3.prediction == "suspicious"
    assert res3.scan_number == 3
    assert visual.calls == 1  # Reused visual embedding from screenshot hash cache!
    assert "Dynamic credential/payment form injected (password)" in res3.alerts


def test_realtime_timeline_persistence_and_api_routes(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    get_settings.cache_clear()
    rate_limiter.reset()

    cache = ScanResultCache(max_entries=32, ttl_seconds=60.0, throttle_seconds=0.0)
    monitor = RealtimeMonitorService()

    class _MockVisual:
        def extract_from_bytes(self, _image_bytes: bytes) -> dict[str, Any]:
            return {
                "embedding": [0.01] * EMBEDDING_SIZE,
                "embedding_size": EMBEDDING_SIZE,
                "model": "ViT-B-32",
                "image_loaded": True,
            }

    class _MockPredictor:
        def predict(self, fused: Any) -> PredictionResult:
            assert len(fused) == 555
            return PredictionResult(
                prediction=0,
                label="legitimate",
                confidence=0.88,
                phishing_probability=0.12,
                legitimate_probability=0.88,
                top_feature_contributions=(
                    {
                        "feature": "url_entropy",
                        "value": 3.1,
                        "shap_value": -0.4,
                        "direction": "toward_legitimate",
                    },
                ),
            )

    service = RealtimeScanService(
        url_extractor=URLFeatureExtractor(),
        dom_extractor=DOMFeatureExtractor(),
        visual_extractor=_MockVisual(),  # type: ignore[arg-type]
        feature_fusion=FeatureFusion(),
        predictor=_MockPredictor(),  # type: ignore[arg-type]
        scan_cache=cache,
        monitor_service=monitor,
    )

    def _override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_scan_result_cache] = lambda: cache
    app.dependency_overrides[get_realtime_monitor_service] = lambda: monitor
    app.dependency_overrides[get_realtime_scan_service] = lambda: service

    valid_b64 = base64.b64encode(_png_bytes()).decode("ascii")
    try:
        with TestClient(app) as client:
            first = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/",
                    "html": "<html><body><p>Welcome</p></body></html>",
                    "title": "Example",
                    "screenshot": valid_b64,
                    "tab_id": "99",
                    "trigger_reason": "initial_load",
                },
            )
            assert first.status_code == 200
            assert first.json()["prediction"] == "safe"

            second = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/",
                    "html": "<html><body><form><input type='password'/></form></body></html>",
                    "title": "Example",
                    "screenshot": valid_b64,
                    "tab_id": "99",
                    "trigger_reason": "login_form_injected",
                    "dom_telemetry": {
                        "trigger_reason": "login_form_injected",
                        "severity": "critical",
                        "priority": "immediate",
                        "alerts": ["Dynamic credential/payment form injected (password)"],
                        "password_fields": 1,
                        "credential_inputs": 1,
                    },
                },
            )
            assert second.status_code == 200
            second_body = second.json()
            assert second_body["prediction"] == "suspicious"
            assert second_body["scan_number"] == 2

            event_resp = client.post(
                "/api/v1/timeline/event",
                json={
                    "tab_id": "99",
                    "url": "https://example.com/",
                    "title": "Example",
                    "event_type": "Proceed Anyway",
                    "prediction": "monitoring",
                },
            )
            assert event_resp.status_code == 201

            timeline_resp = client.get("/api/v1/timeline/99")
            assert timeline_resp.status_code == 200
            tl = timeline_resp.json()
            assert tl["scan_count"] == 2
            assert tl["latest_prediction"] == "suspicious"
            event_types = [item["event_type"] for item in tl["events"]]
            assert "Login Form Injected" in event_types
            assert "Proceed Anyway" in event_types

            stats_resp = client.get("/api/v1/realtime/stats")
            assert stats_resp.status_code == 200
            stats_body = stats_resp.json()
            assert stats_body["visual_hits"] >= 1
            assert stats_body["total_scans"] == 2

            db_rows = list(
                db_session.scalars(select(ScanHistory).where(ScanHistory.tab_id == "99")).all()
            )
            assert len(db_rows) == 3

            del_resp = client.delete("/api/v1/timeline/99")
            assert del_resp.status_code == 204
            assert client.get("/api/v1/timeline/99").json()["events"] == []

            openapi_paths = set(client.get("/openapi.json").json()["paths"].keys())
            assert {
                "/api/v1/realtime/scan",
                "/api/v1/realtime/stats",
                "/api/v1/timeline",
                "/api/v1/timeline/{tab_id}",
                "/api/v1/timeline/event",
            }.issubset(openapi_paths)
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_sprint2_extension_files_and_manifest_wiring() -> None:
    ext_dir = Path(__file__).resolve().parents[2] / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "<all_urls>" in manifest["host_permissions"]
    content_scripts = manifest["content_scripts"][0]["js"]
    assert content_scripts == ["dom_monitor.js", "warning_overlay.js", "content.js"]
    for name in (
        "dom_monitor.js",
        "warning_overlay.js",
        "timeline.js",
        "background.js",
        "content.js",
        "popup.js",
    ):
        assert (ext_dir / name).is_file()

    popup_html = (ext_dir / "popup.html").read_text(encoding="utf-8")
    assert "timeline.js" in popup_html
    assert "timeline-list" in popup_html
    assert "scan-count-value" in popup_html
    assert "api-url-input" not in popup_html

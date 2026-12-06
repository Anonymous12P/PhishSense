"""Tests for Sprint 1 Browser Extension Foundation and /api/v1/realtime/scan."""

import base64
import json
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.api.routes.realtime import get_realtime_scan_service
from app.core.rate_limit import rate_limiter
from app.core.settings import get_settings
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import (
    CorruptedScreenshotError,
    VisualFeatureExtractor,
)
from app.main import app
from app.ml.feature_fusion import EMBEDDING_SIZE, FeatureFusion
from app.ml.prediction_result import PredictionResult
from app.services.realtime_service import RealtimeScanService


def _png_bytes() -> bytes:
    img = Image.new("RGB", (32, 32), color=(40, 90, 200))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_realtime_service_decode_and_risk_band() -> None:
    raw = _png_bytes()
    b64 = base64.b64encode(raw).decode("ascii")
    assert RealtimeScanService.decode_screenshot(b64) == raw
    assert RealtimeScanService.decode_screenshot(f"data:image/png;base64,{b64}") == raw

    with pytest.raises(ValueError, match="base64"):
        RealtimeScanService.decode_screenshot("!!!not-base64!!!")
    with pytest.raises(ValueError, match="data URI"):
        RealtimeScanService.decode_screenshot("data:image/png,hello")

    assert RealtimeScanService.classify_risk_band(0.15) == "safe"
    assert RealtimeScanService.classify_risk_band(0.40) == "suspicious"
    assert RealtimeScanService.classify_risk_band(0.69) == "suspicious"
    assert RealtimeScanService.classify_risk_band(0.70) == "phishing"


def test_visual_extractor_bytes_validation_and_corrupt_rejection() -> None:
    extractor = VisualFeatureExtractor()
    with pytest.raises(CorruptedScreenshotError):
        extractor.extract_from_bytes(b"")
    with pytest.raises(CorruptedScreenshotError):
        extractor.extract_from_bytes(b"not-a-valid-png")


def test_realtime_scan_endpoint_happy_path_errors_and_cors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    get_settings.cache_clear()
    rate_limiter.reset()

    class _MockVisual:
        def extract_from_bytes(self, image_bytes: bytes) -> dict[str, Any]:
            if image_bytes == b"corrupt":
                raise CorruptedScreenshotError("corrupt image bytes")
            return {
                "embedding": [0.03] * EMBEDDING_SIZE,
                "embedding_size": EMBEDDING_SIZE,
                "model": "ViT-B-32",
                "image_loaded": True,
            }

    class _MockPredictor:
        def __init__(self, prob: float = 0.85) -> None:
            self.prob = prob

        def predict(self, fused: Any) -> PredictionResult:
            assert len(fused) == 555
            label = "phishing" if self.prob >= 0.5 else "legitimate"
            return PredictionResult(
                prediction=1 if label == "phishing" else 0,
                label=label,
                confidence=max(self.prob, 1.0 - self.prob),
                phishing_probability=self.prob,
                legitimate_probability=1.0 - self.prob,
                top_feature_contributions=(
                    {
                        "feature": "url_entropy",
                        "value": 3.4,
                        "shap_value": 0.9,
                        "direction": "toward_phishing",
                    },
                ),
            )

    mock_predictor = _MockPredictor(0.85)
    app.dependency_overrides[get_realtime_scan_service] = lambda: RealtimeScanService(
        url_extractor=URLFeatureExtractor(),
        dom_extractor=DOMFeatureExtractor(),
        visual_extractor=_MockVisual(),  # type: ignore[arg-type]
        feature_fusion=FeatureFusion(),
        predictor=mock_predictor,  # type: ignore[arg-type]
    )

    valid_b64 = base64.b64encode(_png_bytes()).decode("ascii")
    try:
        with TestClient(app) as client:
            # Extension CORS preflight (Chrome & Edge)
            cors = client.options(
                "/api/v1/realtime/scan",
                headers={
                    "Origin": "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert cors.status_code == 200
            assert (
                cors.headers.get("access-control-allow-origin")
                == "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )

            # Valid phishing verdict
            resp = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/login",
                    "html": "<html><body><form action='/auth'><input type='password'/></form></body></html>",
                    "title": "Sign In",
                    "timestamp": "2026-12-02T17:00:00Z",
                    "screenshot": f"data:image/png;base64,{valid_b64}",
                    "hostname": "example.com",
                    "forms": 1,
                    "links": 0,
                    "images_count": 0,
                    "scripts_count": 0,
                },
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["prediction"] == "phishing"
            assert body["raw_label"] == "phishing"
            assert body["risk_score"] == pytest.approx(0.85)
            assert body["top_feature_contributions"][0]["feature"] == "url_entropy"

            # Suspicious risk band
            mock_predictor.prob = 0.55
            resp_warn = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/verify",
                    "html": "<html><body><a href='/'>Home</a></body></html>",
                    "title": "Verify",
                    "screenshot": valid_b64,
                },
            )
            assert resp_warn.status_code == 200
            assert resp_warn.json()["prediction"] == "suspicious"

            # Safe risk band
            mock_predictor.prob = 0.12
            resp_safe = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/",
                    "html": "<html><body><a href='/'>Home</a></body></html>",
                    "title": "Home",
                    "screenshot": valid_b64,
                },
            )
            assert resp_safe.status_code == 200
            assert resp_safe.json()["prediction"] == "safe"

            # Bad base64 -> 422
            bad_b64 = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/",
                    "html": "<html></html>",
                    "screenshot": "not_base64!!!",
                },
            )
            assert bad_b64.status_code == 422

            # Corrupt image bytes -> 422
            corrupt_b64 = base64.b64encode(b"corrupt").decode("ascii")
            bad_img = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "https://example.com/",
                    "html": "<html></html>",
                    "screenshot": corrupt_b64,
                },
            )
            assert bad_img.status_code == 422

            # Non-HTTP scheme -> 422
            bad_url = client.post(
                "/api/v1/realtime/scan",
                json={
                    "url": "chrome://settings",
                    "html": "<html></html>",
                    "screenshot": valid_b64,
                },
            )
            assert bad_url.status_code == 422

            # Existing OpenAPI endpoints remain intact alongside /realtime/scan
            openapi_paths = set(client.get("/openapi.json").json()["paths"].keys())
            assert {
                "/api/v1/predict",
                "/api/v1/scans",
                "/api/v1/analytics",
                "/api/v1/realtime/scan",
                "/api/v1/health",
            }.issubset(openapi_paths)
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_extension_manifest_and_assets_are_valid() -> None:
    ext_dir = Path(__file__).resolve().parents[2] / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "tabs" in manifest["permissions"]
    assert "storage" in manifest["permissions"]
    assert (ext_dir / manifest["background"]["service_worker"]).is_file()
    assert (ext_dir / manifest["action"]["default_popup"]).is_file()
    for script in manifest["content_scripts"][0]["js"]:
        assert (ext_dir / script).is_file()
    for icon_path in manifest["icons"].values():
        assert (ext_dir / icon_path).is_file()

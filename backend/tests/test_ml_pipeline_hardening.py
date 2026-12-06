"""Sprint 3 tests for ML pipeline hardening, explainability, and API robustness."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.api.dependencies.auth import get_optional_current_user
from app.api.dependencies.prediction import (
    get_dom_feature_extractor,
    get_feature_fusion,
    get_phishing_predictor,
    get_scan_service,
    get_url_feature_extractor,
    get_visual_feature_extractor,
    get_website_capture_service,
    validate_public_target,
)
from app.explainability.shap_explainer import ShapExplainer
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import (
    CorruptedScreenshotError,
    MissingScreenshotError,
)
from app.main import app
from app.ml.feature_fusion import EMBEDDING_SIZE, FEATURE_ORDER, FeatureFusion
from app.ml.model_loader import ModelLoader
from app.ml.predictor import PhishingPredictor
from app.ml.trainer import build_feature_weights, extract_domain_group
from app.services.website_capture import WebsiteCaptureError


def _sample_feature_vector() -> list[float]:
    url_features = URLFeatureExtractor().extract("https://example.com/login")
    dom_features = DOMFeatureExtractor().extract(
        "<html><body><form action='/auth'><input type='password'/></form><a href='/help'>Help</a></body></html>",
        "https://example.com/login",
    )
    visual_features = {
        "embedding": [0.05] * EMBEDDING_SIZE,
        "embedding_size": EMBEDDING_SIZE,
        "model": "ViT-B-32",
        "image_loaded": True,
    }
    return FeatureFusion().fuse(url_features, dom_features, visual_features)


def test_feature_fusion_order_and_validation() -> None:
    fused = _sample_feature_vector()
    assert len(fused) == 555
    assert len(FEATURE_ORDER) == 555

    with pytest.raises(ValueError, match="CLIP embedding must contain 512 values"):
        FeatureFusion().fuse({}, {}, {"embedding": [0.0] * 10})


def test_domain_group_normalization_and_feature_weights() -> None:
    assert extract_domain_group("https://www.Example.COM/login?x=1") == "example.com"
    assert extract_domain_group("https://docs.google.com/forms/1") == "docs.google.com"
    weights = build_feature_weights()
    assert weights.shape == (555,)
    assert weights[FEATURE_ORDER.index("path_length")] < 0.1


def test_model_loader_caches_and_rejects_missing(tmp_path: Path) -> None:
    ModelLoader.clear_cache()
    m1 = ModelLoader().load()
    m2 = ModelLoader().load()
    assert m1 is m2
    assert m1.get_booster().num_features() == 555

    missing = ModelLoader(tmp_path / "missing.json")
    with pytest.raises(FileNotFoundError):
        missing.load()
    ready, err = missing.check_readiness()
    assert ready is False and err is not None


def test_predictor_and_shap_consistency_and_validation() -> None:
    ModelLoader.clear_cache()
    ShapExplainer.clear_cache()
    predictor = PhishingPredictor()
    vec = _sample_feature_vector()

    res = predictor.predict(vec, top_n=10)
    assert res.label in {"legitimate", "phishing"}
    assert np.isclose(res.phishing_probability + res.legitimate_probability, 1.0)
    assert np.isclose(res.confidence, max(res.phishing_probability, res.legitimate_probability))
    assert len(res.top_feature_contributions) == 10
    for item in res.top_feature_contributions:
        assert item["feature"] in FEATURE_ORDER
        expected_dir = "toward_phishing" if item["shap_value"] >= 0 else "toward_legitimate"
        assert item["direction"] == expected_dir

    # Reject wrong length, NaN, and Inf
    with pytest.raises(ValueError, match="Expected 555"):
        predictor.predict([0.0] * 10)
    nan_vec = list(vec)
    nan_vec[0] = float("nan")
    with pytest.raises(ValueError, match="finite"):
        predictor.predict(nan_vec)
    inf_vec = list(vec)
    inf_vec[0] = float("inf")
    with pytest.raises(ValueError, match="finite"):
        predictor.predict(inf_vec)


def test_validate_public_target_blocks_non_public_inputs() -> None:
    for bad in (
        "ftp://example.com/a",
        "http://localhost:8000/health",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data",
        "https://user:pass@example.com/",
    ):
        with pytest.raises(ValueError):
            validate_public_target(bad)


def test_predict_endpoint_robustness_and_happy_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "app.api.routes.prediction.validate_public_target",
        lambda url: (
            validate_public_target(url) if "localhost" in url or "127.0.0.1" in url else None
        ),
    )

    class _MockCapture:
        mode = "ok"

        async def capture(self, url: str, *, navigation_validator: Any = None) -> dict[str, Any]:
            if self.mode == "timeout":
                raise TimeoutError("Navigation timed out")
            if self.mode == "capture_err":
                raise WebsiteCaptureError("HTTP error 502")
            shot = tmp_path / "shot.png"
            if self.mode != "missing_shot":
                shot.write_bytes(b"png")
            return {
                "final_url": url,
                "title": "Test",
                "html": (
                    "<html><body></body></html>"
                    if self.mode == "empty_dom"
                    else "<html><body><a href='/a'>a</a></body></html>"
                ),
                "status_code": 200,
                "response_headers": {},
                "favicon_url": None,
                "page_load_time": 0.05,
                "screenshot_path": str(shot),
            }

    class _MockVisual:
        corrupt = False

        def extract(self, screenshot_path: str) -> dict[str, Any]:
            if not Path(screenshot_path).is_file():
                raise MissingScreenshotError("missing")
            if self.corrupt:
                raise CorruptedScreenshotError("bad image")
            return {
                "embedding": [0.05] * EMBEDDING_SIZE,
                "embedding_size": EMBEDDING_SIZE,
                "model": "ViT-B-32",
                "image_loaded": True,
            }

    mock_capture = _MockCapture()
    mock_visual = _MockVisual()
    mock_scan_service = MagicMock()
    mock_scan_service.persist_prediction.return_value = SimpleNamespace(id=42)

    app.dependency_overrides[get_website_capture_service] = lambda: mock_capture
    app.dependency_overrides[get_url_feature_extractor] = lambda: URLFeatureExtractor()
    app.dependency_overrides[get_dom_feature_extractor] = lambda: DOMFeatureExtractor()
    app.dependency_overrides[get_visual_feature_extractor] = lambda: mock_visual
    app.dependency_overrides[get_feature_fusion] = lambda: FeatureFusion()
    app.dependency_overrides[get_phishing_predictor] = lambda: PhishingPredictor()
    app.dependency_overrides[get_scan_service] = lambda: mock_scan_service
    app.dependency_overrides[get_optional_current_user] = lambda: None

    try:
        with TestClient(app) as client:
            # Malformed / unsupported scheme / localhost SSRF
            assert client.post("/api/v1/predict", json={"url": "not-a-url"}).status_code == 422
            assert (
                client.post("/api/v1/predict", json={"url": "ftp://example.com"}).status_code == 422
            )
            assert (
                client.post("/api/v1/predict", json={"url": "http://127.0.0.1:8000/"}).status_code
                == 422
            )

            # Timeout -> 502
            mock_capture.mode = "timeout"
            assert (
                client.post("/api/v1/predict", json={"url": "https://example.com"}).status_code
                == 502
            )

            # Capture error -> 502
            mock_capture.mode = "capture_err"
            assert (
                client.post("/api/v1/predict", json={"url": "https://example.com"}).status_code
                == 502
            )

            # Missing screenshot -> 503
            mock_capture.mode = "missing_shot"
            assert (
                client.post("/api/v1/predict", json={"url": "https://example.com"}).status_code
                == 503
            )

            # Corrupted image -> 502
            mock_capture.mode = "ok"
            mock_visual.corrupt = True
            assert (
                client.post("/api/v1/predict", json={"url": "https://example.com"}).status_code
                == 502
            )

            # Empty DOM still produces valid response without crash
            mock_visual.corrupt = False
            mock_capture.mode = "empty_dom"
            resp_empty = client.post("/api/v1/predict", json={"url": "https://example.com"})
            assert resp_empty.status_code == 200

            # Full happy path
            mock_capture.mode = "ok"
            resp = client.post("/api/v1/predict", json={"url": "https://example.com"})
            assert resp.status_code == 200
            body = resp.json()
            assert body["scan_id"] == 42
            assert body["label"] in {"legitimate", "phishing"}
            assert len(body["top_feature_contributions"]) == 10
    finally:
        app.dependency_overrides.clear()

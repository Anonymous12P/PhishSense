"""Comprehensive Sprint 4 tests for auth, security, persistence, analytics, and error handling."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.dependencies.prediction import (
    get_dom_feature_extractor,
    get_feature_fusion,
    get_phishing_predictor,
    get_url_feature_extractor,
    get_visual_feature_extractor,
    get_website_capture_service,
)
from app.core.rate_limit import rate_limiter
from app.core.settings import get_settings
from app.db.base import Base
from app.db.dependencies import get_db
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.main import app
from app.ml.feature_fusion import EMBEDDING_SIZE, FeatureFusion
from app.ml.prediction_result import PredictionResult
from app.models.scan import Scan
from app.models.user import User
from app.repositories.analytics_repository import AnalyticsRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.user_repository import UserRepository
from app.schemas.scan import ScanCreate
from app.services.analytics_service import AnalyticsService
from app.services.auth_service import AuthenticationService
from app.services.scan_service import ScanService

TEST_SECRET_KEY = "test-secret-key-at-least-32-characters-long"


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated in-memory SQLite database session per test."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test DB and test secret."""
    monkeypatch.setenv("SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "30")
    monkeypatch.setenv("PREDICT_RATE_LIMIT_PER_MINUTE", "30")
    get_settings.cache_clear()
    rate_limiter.reset()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app, raise_server_exceptions=False) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        rate_limiter.reset()
        get_settings.cache_clear()


def _register_and_login(
    client: TestClient,
    username: str = "alice",
    email: str = "alice@example.com",
    password: str = "StrongPass123!",
) -> str:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "email": email,
            "full_name": f"{username.title()} User",
            "password": password,
        },
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


def test_health_and_readiness_endpoints(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["status"] == "running"

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    assert "x-request-id" in health.headers
    assert "x-process-time" in health.headers

    monkeypatch.setattr(
        "app.api.v1.health.check_database_readiness",
        lambda *_args, **_kwargs: (True, None),
    )
    ready = client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    assert ready.json()["checks"] == {
        "configuration": {"ok": True},
        "database": {"ok": True},
        "model": {"ok": True},
    }

    monkeypatch.setattr(
        "app.api.v1.health.check_database_readiness",
        lambda *_args, **_kwargs: (False, "Database connection failed."),
    )
    not_ready = client.get("/api/v1/health/ready")
    assert not_ready.status_code == 503
    assert not_ready.json()["status"] == "not_ready"


def test_registration_login_me_and_validation_errors(client: TestClient) -> None:
    token = _register_and_login(client)
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["username"] == "alice"
    assert "password_hash" not in me.json()

    # Duplicate username or email -> 409
    dup_user = client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice",
            "email": "other@example.com",
            "full_name": "Alice Two",
            "password": "StrongPass123!",
        },
    )
    assert dup_user.status_code == 409
    assert dup_user.json()["success"] is False
    assert dup_user.json()["error"]["code"] == "http_409"

    dup_email = client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice2",
            "email": "alice@example.com",
            "full_name": "Alice Two",
            "password": "StrongPass123!",
        },
    )
    assert dup_email.status_code == 409

    # Short password -> 422 structured envelope
    weak = client.post(
        "/api/v1/auth/register",
        json={
            "username": "bob",
            "email": "bob@example.com",
            "full_name": "Bob",
            "password": "123",
        },
    )
    assert weak.status_code == 422
    assert weak.json()["success"] is False
    assert weak.json()["error"]["code"] == "validation_error"
    assert "password" in weak.json()["error"]["message"]

    # Wrong password -> 401
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"username": "alice", "password": "WrongPassword"},
    )
    assert bad_login.status_code == 401
    assert bad_login.json()["error"]["code"] == "http_401"


def test_jwt_validation_and_inactive_user_blocked(
    client: TestClient,
    db_session: Session,
) -> None:
    token = _register_and_login(client)

    # Missing token -> 401
    assert client.get("/api/v1/auth/me").status_code == 401

    # Tampered token -> 401
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        ).status_code
        == 401
    )

    # Expired token -> 401
    expired = jwt.encode(
        {"sub": "alice", "exp": datetime.now(UTC) - timedelta(minutes=5)},
        TEST_SECRET_KEY,
        algorithm="HS256",
    )
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {expired}"},
        ).status_code
        == 401
    )

    # Deactivate user -> both existing token and new login are rejected with 403
    user = UserRepository(db_session).get_by_username("alice")
    assert user is not None
    user.is_active = False
    db_session.commit()

    me_inactive = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_inactive.status_code == 403
    assert me_inactive.json()["error"]["code"] == "http_403"

    login_inactive = client.post(
        "/api/v1/auth/login",
        json={"username": "alice", "password": "StrongPass123!"},
    )
    assert login_inactive.status_code == 403


def test_missing_secret_key_returns_500_without_leaking_details(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _register_and_login(client)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setattr(
        "app.core.settings.Settings.model_config", {**get_settings().model_config, "env_file": ()}
    )
    get_settings.cache_clear()

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "alice", "password": "StrongPass123!"},
    )
    assert resp.status_code == 500
    assert resp.json() == {
        "success": False,
        "error": {
            "code": "internal_server_error",
            "message": "An unexpected error occurred.",
        },
    }


def test_scan_history_ownership_crud_and_analytics(client: TestClient) -> None:
    alice_token = _register_and_login(client, "alice", "alice@example.com")
    bob_token = _register_and_login(client, "bob", "bob@example.com")

    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    # Empty analytics initially
    empty_analytics = client.get("/api/v1/analytics", headers=alice_headers)
    assert empty_analytics.status_code == 200
    assert empty_analytics.json()["total_scans"] == 0
    assert len(empty_analytics.json()["recent_activity"]) == 7

    # Create two scans for Alice, one for Bob
    s1 = client.post(
        "/api/v1/scans",
        headers=alice_headers,
        json={
            "url": "https://phish.example/login",
            "prediction": "phishing",
            "confidence": 0.96,
            "risk_score": 0.96,
            "phishing_probability": 0.96,
            "legitimate_probability": 0.04,
            "explanation_summary": [
                {
                    "feature": "url_entropy",
                    "value": 4.2,
                    "shap_value": 1.1,
                    "direction": "toward_phishing",
                }
            ],
        },
    )
    assert s1.status_code == 201
    s1_id = s1.json()["id"]

    s2 = client.post(
        "/api/v1/scans",
        headers=alice_headers,
        json={
            "url": "https://safe.example/",
            "prediction": "legitimate",
            "confidence": 0.88,
            "risk_score": 0.12,
            "phishing_probability": 0.12,
            "legitimate_probability": 0.88,
            "explanation_summary": [],
        },
    )
    assert s2.status_code == 201
    s2_id = s2.json()["id"]

    sb = client.post(
        "/api/v1/scans",
        headers=bob_headers,
        json={
            "url": "https://bob.example/",
            "prediction": "legitimate",
            "confidence": 0.91,
            "risk_score": 0.09,
        },
    )
    assert sb.status_code == 201

    # Alice history is newest-first and isolated from Bob
    alice_hist = client.get("/api/v1/scans", headers=alice_headers)
    assert alice_hist.status_code == 200
    items = alice_hist.json()
    assert [item["scan_id"] for item in items] == [s2_id, s1_id]
    assert items[1]["explanation_summary"][0]["feature"] == "url_entropy"

    # Cross-user access -> 403; missing scan -> 404
    assert client.get(f"/api/v1/scans/{s1_id}", headers=bob_headers).status_code == 403
    assert client.delete(f"/api/v1/scans/{s1_id}", headers=bob_headers).status_code == 403
    assert client.get("/api/v1/scans/999999", headers=alice_headers).status_code == 404

    # Analytics aggregates match Alice's scans only
    analytics = client.get("/api/v1/analytics", headers=alice_headers)
    assert analytics.status_code == 200
    data = analytics.json()
    assert data["total_scans"] == 2
    assert data["phishing_scans"] == 1
    assert data["legitimate_scans"] == 1
    assert data["confidence"]["minimum"] == pytest.approx(0.88)
    assert data["confidence"]["maximum"] == pytest.approx(0.96)
    assert data["confidence"]["average"] == pytest.approx(0.92)
    assert sum(day["total_scans"] for day in data["recent_activity"]) == 2

    # Delete scan -> 204 and analytics updates
    assert client.delete(f"/api/v1/scans/{s1_id}", headers=alice_headers).status_code == 204
    assert client.get(f"/api/v1/scans/{s1_id}", headers=alice_headers).status_code == 404
    assert client.get("/api/v1/analytics", headers=alice_headers).json()["total_scans"] == 1


def test_authenticated_predict_persists_to_history_and_analytics(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}
    monkeypatch.setattr("app.api.routes.prediction.validate_public_target", lambda _u: None)

    class _MockCapture:
        async def capture(self, url: str, *, navigation_validator: Any = None) -> dict[str, Any]:
            shot = tmp_path / "shot.png"
            shot.write_bytes(b"png")
            return {
                "final_url": url,
                "title": "Demo",
                "html": "<html><body><a href='/home'>Home</a></body></html>",
                "status_code": 200,
                "response_headers": {},
                "favicon_url": None,
                "page_load_time": 0.05,
                "screenshot_path": str(shot),
            }

    class _MockVisual:
        def extract(self, _path: str) -> dict[str, Any]:
            return {
                "embedding": [0.02] * EMBEDDING_SIZE,
                "embedding_size": EMBEDDING_SIZE,
                "model": "ViT-B-32",
                "image_loaded": True,
            }

    class _MockPredictor:
        def predict(self, _fused: Any) -> PredictionResult:
            return PredictionResult(
                prediction=1,
                label="phishing",
                confidence=0.94,
                phishing_probability=0.94,
                legitimate_probability=0.06,
                top_feature_contributions=(
                    {
                        "feature": "url_entropy",
                        "value": 3.5,
                        "shap_value": 0.85,
                        "direction": "toward_phishing",
                    },
                ),
            )

    app.dependency_overrides[get_website_capture_service] = lambda: _MockCapture()
    app.dependency_overrides[get_url_feature_extractor] = lambda: URLFeatureExtractor()
    app.dependency_overrides[get_dom_feature_extractor] = lambda: DOMFeatureExtractor()
    app.dependency_overrides[get_visual_feature_extractor] = lambda: _MockVisual()
    app.dependency_overrides[get_feature_fusion] = lambda: FeatureFusion()
    app.dependency_overrides[get_phishing_predictor] = lambda: _MockPredictor()

    resp = client.post(
        "/api/v1/predict",
        headers=headers,
        json={"url": "https://suspicious.example/login"},
    )
    assert resp.status_code == 200, resp.text
    scan_id = resp.json()["scan_id"]

    history = client.get("/api/v1/scans", headers=headers).json()
    assert len(history) == 1
    assert history[0]["scan_id"] == scan_id
    assert history[0]["prediction"] == "phishing"

    analytics = client.get("/api/v1/analytics", headers=headers).json()
    assert analytics["total_scans"] == 1
    assert analytics["phishing_scans"] == 1


def test_rate_limiting_blocks_excessive_auth_and_predict_requests(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("PREDICT_RATE_LIMIT_PER_MINUTE", "2")
    get_settings.cache_clear()
    rate_limiter.reset()

    for _ in range(2):
        r = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})
        assert r.status_code == 401
    r3 = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers

    for _ in range(2):
        r = client.post("/api/v1/predict", json={"url": "http://127.0.0.1/blocked"})
        assert r.status_code == 422
    p3 = client.post("/api/v1/predict", json={"url": "http://127.0.0.1/blocked"})
    assert p3.status_code == 429


def test_repository_and_service_layer_operations(db_session: Session) -> None:
    user_repo = UserRepository(db_session)
    auth_svc = AuthenticationService(user_repo)
    scan_svc = ScanService(ScanRepository(db_session))
    analytics_svc = AnalyticsService(AnalyticsRepository(db_session))

    user = User(
        username="repo_user",
        email="repo@example.com",
        password_hash="hashed",
        full_name="Repo User",
        is_active=True,
    )
    created = user_repo.create(user)
    assert created.id is not None
    assert auth_svc.get_current_user("repo_user") is not None

    scan = scan_svc.create_scan(
        created,
        ScanCreate(
            url="https://example.org/",
            prediction="legitimate",
            confidence=0.9,
            risk_score=0.1,
            phishing_probability=0.1,
            legitimate_probability=0.9,
        ),
    )
    assert isinstance(scan, Scan)
    stats = analytics_svc.get_user_analytics(created.id)
    assert stats.total_scans == 1
    assert stats.legitimate_scans == 1

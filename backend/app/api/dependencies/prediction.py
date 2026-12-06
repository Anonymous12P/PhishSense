"""Dependencies for the URL prediction endpoint."""

import asyncio
from collections.abc import Generator
from functools import lru_cache
import ipaddress
import socket
import time
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.lifespan import check_database_readiness
from app.core.settings import get_settings
from app.db.dependencies import get_db
from app.db.session import SessionLocal
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import VisualFeatureExtractor
from app.ml.decision_fusion import DecisionFusionEngine
from app.ml.feature_fusion import FeatureFusion
from app.ml.predictor import PhishingPredictor
from app.repositories.scan_repository import ScanRepository
from app.services.behavior_analyzer import BehaviorAndCredentialAnalyzer
from app.services.brand_detector import BrandImpersonationDetector
from app.services.ocr_service import OcrService
from app.services.realtime_monitor import RealtimeMonitorService
from app.services.scan_cache import ScanResultCache
from app.services.scan_service import ScanService
from app.services.website_capture import WebsiteCaptureService


@lru_cache(maxsize=1)
def get_website_capture_service() -> WebsiteCaptureService:
    """Provide a shared browser capture service across prediction requests."""
    return WebsiteCaptureService(keep_browser_alive=True)


async def close_shared_capture_service() -> None:
    """Close the cached browser capture service during application shutdown."""
    if get_website_capture_service.cache_info().currsize > 0:
        await get_website_capture_service().close()
        get_website_capture_service.cache_clear()


@lru_cache(maxsize=1)
def get_url_feature_extractor() -> URLFeatureExtractor:
    """Provide the cached URL feature extractor."""
    return URLFeatureExtractor()


@lru_cache(maxsize=1)
def get_dom_feature_extractor() -> DOMFeatureExtractor:
    """Provide the cached DOM feature extractor."""
    return DOMFeatureExtractor()


@lru_cache(maxsize=1)
def get_visual_feature_extractor() -> VisualFeatureExtractor:
    """Provide the cached screenshot embedding extractor."""
    return VisualFeatureExtractor()


@lru_cache(maxsize=1)
def get_feature_fusion() -> FeatureFusion:
    """Provide the cached multimodal feature fusion component."""
    return FeatureFusion()


@lru_cache(maxsize=1)
def get_phishing_predictor() -> PhishingPredictor:
    """Provide the cached phishing predictor and underlying SHAP explainer."""
    return PhishingPredictor()


@lru_cache(maxsize=1)
def get_predict_semaphore() -> asyncio.Semaphore:
    """Limit concurrent heavyweight multimodal prediction pipelines."""
    return asyncio.Semaphore(get_settings().predict_max_concurrency)


@lru_cache(maxsize=1)
def get_scan_result_cache() -> ScanResultCache:
    """Provide the shared feature, hash, and response cache for realtime scans."""
    settings = get_settings()
    return ScanResultCache(
        max_entries=settings.realtime_cache_max_entries,
        ttl_seconds=settings.realtime_cache_ttl_seconds,
        throttle_seconds=settings.realtime_throttle_seconds,
    )


@lru_cache(maxsize=1)
def get_realtime_monitor_service() -> RealtimeMonitorService:
    """Provide the shared real-time tab timeline and monitoring service."""
    return RealtimeMonitorService()


@lru_cache(maxsize=1)
def get_ocr_service() -> OcrService:
    """Provide the shared OCR and visible-text extractor."""
    return OcrService()


@lru_cache(maxsize=1)
def get_brand_detector() -> BrandImpersonationDetector:
    """Provide the shared CLIP + OCR brand impersonation detector."""
    return BrandImpersonationDetector(visual_extractor=get_visual_feature_extractor())


@lru_cache(maxsize=1)
def get_behavior_analyzer() -> BehaviorAndCredentialAnalyzer:
    """Provide the shared JS behavior and credential theft analyzer."""
    return BehaviorAndCredentialAnalyzer()


@lru_cache(maxsize=1)
def get_decision_fusion_engine() -> DecisionFusionEngine:
    """Provide the shared multi-modal decision fusion engine."""
    return DecisionFusionEngine()


_DB_PROBE_CACHE: dict[str, tuple[float, bool]] = {}


def get_optional_realtime_db(request: Request) -> Generator[Session | None, None, None]:
    """Yield a DB session when overridden or reachable, else None so monitoring stays up."""
    override = request.app.dependency_overrides.get(get_db)
    if override is not None:
        yield from override()
        return

    database_url = get_settings().database_url
    if not database_url:
        yield None
        return

    now = time.monotonic()
    cached = _DB_PROBE_CACHE.get(database_url)
    if cached is not None and (now - cached[0]) < 15.0:
        ready = cached[1]
    else:
        ready, _ = check_database_readiness(database_url, timeout_seconds=1)
        _DB_PROBE_CACHE[database_url] = (now, ready)

    if not ready:
        yield None
        return

    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_scan_service(
    db: Annotated[Session, Depends(get_db)],
) -> ScanService:
    """Provide scan-history operations using the request-scoped database session."""
    return ScanService(ScanRepository(db))


def validate_public_target(url: str) -> None:
    """Reject URL hosts that resolve to non-public IP addresses."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise ValueError("A valid HTTP or HTTPS URL is required") from exc

    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError("A valid HTTP or HTTPS URL is required")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not allowed")

    normalized_hostname = hostname.rstrip(".").lower()
    if (
        normalized_hostname == "localhost"
        or normalized_hostname.endswith((".localhost", ".local", ".internal"))
    ):
        raise ValueError("URLs targeting local or internal hosts are not allowed")

    try:
        address_results = socket.getaddrinfo(
            normalized_hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except (OSError, ValueError) as exc:
        raise ValueError("The URL host could not be resolved") from exc

    addresses = {
        ipaddress.ip_address(
            address.split("%", maxsplit=1)[0]
            if isinstance(address, str)
            else address
        )
        for _, _, _, _, sockaddr in address_results
        for address in (sockaddr[0],)
    }
    if not addresses:
        raise ValueError("The URL host did not resolve to an IP address")
    if any(not address.is_global for address in addresses):
        raise ValueError("URLs resolving to non-public IP addresses are not allowed")

"""Real-time browser extension scan endpoint."""

import asyncio
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies.prediction import (
    get_behavior_analyzer,
    get_brand_detector,
    get_decision_fusion_engine,
    get_dom_feature_extractor,
    get_feature_fusion,
    get_ocr_service,
    get_optional_realtime_db,
    get_phishing_predictor,
    get_predict_semaphore,
    get_realtime_monitor_service,
    get_scan_result_cache,
    get_url_feature_extractor,
    get_visual_feature_extractor,
)
from app.core.logger import LOGGER_NAME
from app.core.rate_limit import rate_limit_realtime
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import VisualFeatureExtractor
from app.ml.decision_fusion import DecisionFusionEngine
from app.ml.feature_fusion import FeatureFusion
from app.ml.predictor import PhishingPredictor
from app.schemas.realtime import (
    RealtimeScanRequest,
    RealtimeScanResponse,
    RealtimeStatsResponse,
)
from app.services.behavior_analyzer import BehaviorAndCredentialAnalyzer
from app.services.brand_detector import BrandImpersonationDetector
from app.services.ocr_service import OcrService
from app.services.realtime_monitor import RealtimeMonitorService
from app.services.realtime_service import RealtimeScanService, RealtimeThrottledError
from app.services.scan_cache import ScanResultCache


LOGGER = logging.getLogger(LOGGER_NAME)
router = APIRouter(prefix="/realtime", tags=["Realtime"])


def get_realtime_scan_service(
    url_extractor: Annotated[URLFeatureExtractor, Depends(get_url_feature_extractor)],
    dom_extractor: Annotated[DOMFeatureExtractor, Depends(get_dom_feature_extractor)],
    visual_extractor: Annotated[
        VisualFeatureExtractor,
        Depends(get_visual_feature_extractor),
    ],
    feature_fusion: Annotated[FeatureFusion, Depends(get_feature_fusion)],
    predictor: Annotated[PhishingPredictor, Depends(get_phishing_predictor)],
    scan_cache: Annotated[ScanResultCache, Depends(get_scan_result_cache)],
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
    ocr_service: Annotated[OcrService, Depends(get_ocr_service)],
    brand_detector: Annotated[BrandImpersonationDetector, Depends(get_brand_detector)],
    behavior_analyzer: Annotated[
        BehaviorAndCredentialAnalyzer,
        Depends(get_behavior_analyzer),
    ],
    decision_fusion: Annotated[
        DecisionFusionEngine,
        Depends(get_decision_fusion_engine),
    ],
) -> RealtimeScanService:
    """Provide the real-time multi-modal scan service backed by cached AI analyzers."""
    return RealtimeScanService(
        url_extractor=url_extractor,
        dom_extractor=dom_extractor,
        visual_extractor=visual_extractor,
        feature_fusion=feature_fusion,
        predictor=predictor,
        scan_cache=scan_cache,
        monitor_service=monitor_service,
        ocr_service=ocr_service,
        brand_detector=brand_detector,
        behavior_analyzer=behavior_analyzer,
        decision_fusion=decision_fusion,
    )


@router.post(
    "/scan",
    response_model=RealtimeScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze a live browser page",
    description=(
        "Extract URL, DOM, and screenshot features from a browser extension "
        "payload, leverage hash/feature caching, record scan timeline history, "
        "and return a real-time phishing risk assessment."
    ),
    dependencies=[Depends(rate_limit_realtime)],
)
async def realtime_scan(
    http_request: Request,
    request: RealtimeScanRequest,
    service: Annotated[RealtimeScanService, Depends(get_realtime_scan_service)],
    predict_semaphore: Annotated[asyncio.Semaphore, Depends(get_predict_semaphore)],
    db: Annotated[Session | None, Depends(get_optional_realtime_db)],
) -> RealtimeScanResponse:
    """Analyze the active webpage submitted by the browser extension."""
    client_key = http_request.client.host if http_request.client else "unknown"
    LOGGER.info(
        "Incoming realtime scan request url=%s tab_id=%s trigger=%s html_len=%d client=%s",
        request.url,
        request.tab_id,
        request.trigger_reason or "initial_load",
        len(request.html),
        client_key,
    )
    async with predict_semaphore:
        try:
            return await asyncio.to_thread(
                service.analyze,
                request,
                db=db,
                client_key=client_key,
            )
        except RealtimeThrottledError as exc:
            retry_after = max(1, int(exc.retry_after_seconds) + 1)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=str(exc),
                headers={"Retry-After": str(retry_after)},
            ) from exc
        except ValueError as exc:
            LOGGER.warning("Rejected invalid realtime scan payload: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        except FileNotFoundError as exc:
            LOGGER.exception("Prediction model is unavailable for realtime scan")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="The prediction model is unavailable.",
            ) from exc
        except RuntimeError as exc:
            LOGGER.exception("Realtime scan analysis failed for URL %s", request.url)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="The website payload could not be analyzed.",
            ) from exc


@router.get(
    "/stats",
    response_model=RealtimeStatsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get real-time cache and monitor statistics",
    description="Return cache hit/miss counts, throttled request counts, and active tab totals.",
)
def get_realtime_stats(
    scan_cache: Annotated[ScanResultCache, Depends(get_scan_result_cache)],
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
) -> RealtimeStatsResponse:
    """Inspect real-time scan optimization and active monitoring metrics."""
    cache_stats = scan_cache.stats()
    tracked_tabs, total_scans = monitor_service.summary_counts()
    return RealtimeStatsResponse(
        visual_hits=cache_stats.visual_hits,
        visual_misses=cache_stats.visual_misses,
        dom_hits=cache_stats.dom_hits,
        dom_misses=cache_stats.dom_misses,
        response_hits=cache_stats.response_hits,
        response_misses=cache_stats.response_misses,
        throttled_requests=cache_stats.throttled_requests,
        tracked_tabs=tracked_tabs,
        total_scans=total_scans,
    )

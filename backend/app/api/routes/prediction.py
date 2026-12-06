"""Multimodal URL prediction endpoint."""

import asyncio
import logging
from numbers import Real
from pathlib import Path
from time import perf_counter
from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import SQLAlchemyError

from app.api.dependencies.auth import get_optional_current_user
from app.api.dependencies.prediction import (
    get_dom_feature_extractor,
    get_feature_fusion,
    get_phishing_predictor,
    get_predict_semaphore,
    get_scan_service,
    get_url_feature_extractor,
    get_visual_feature_extractor,
    get_website_capture_service,
    validate_public_target,
)
from app.core.rate_limit import rate_limit_predict
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import VisualFeatureExtractor
from app.ml.feature_fusion import FeatureFusion
from app.ml.predictor import PhishingPredictor
from app.models.scan import Scan
from app.models.user import User
from app.schemas.prediction import (
    ClassProbabilities,
    FeatureContribution,
    PredictionRequest,
    PredictionResponse,
)
from app.services.website_capture import (
    WebsiteCaptureError,
    WebsiteCaptureService,
)
from app.services.scan_service import ScanService


LOGGER = logging.getLogger("phishsense")
router = APIRouter(tags=["Prediction"])


@router.post(
    "/predict",
    response_model=PredictionResponse,
    status_code=status.HTTP_200_OK,
    summary="Predict whether a URL is phishing",
    description=(
        "Capture a publicly reachable webpage, extract URL, DOM, and visual "
        "features, and return a model prediction with SHAP contributions."
    ),
    dependencies=[Depends(rate_limit_predict)],
)
async def predict_url(
    request: PredictionRequest,
    capture_service: Annotated[
        WebsiteCaptureService,
        Depends(get_website_capture_service),
    ],
    url_extractor: Annotated[
        URLFeatureExtractor,
        Depends(get_url_feature_extractor),
    ],
    dom_extractor: Annotated[
        DOMFeatureExtractor,
        Depends(get_dom_feature_extractor),
    ],
    visual_extractor: Annotated[
        VisualFeatureExtractor,
        Depends(get_visual_feature_extractor),
    ],
    feature_fusion: Annotated[
        FeatureFusion,
        Depends(get_feature_fusion),
    ],
    predictor: Annotated[
        PhishingPredictor,
        Depends(get_phishing_predictor),
    ],
    scan_service: Annotated[
        ScanService,
        Depends(get_scan_service),
    ],
    current_user: Annotated[
        User | None,
        Depends(get_optional_current_user),
    ],
    predict_semaphore: Annotated[
        asyncio.Semaphore,
        Depends(get_predict_semaphore),
    ],
) -> PredictionResponse:
    """Analyze one URL and return its classification and local explanation."""
    request_started_at = perf_counter()
    url = str(request.url)
    try:
        await asyncio.to_thread(validate_public_target, url)
    except ValueError as exc:
        LOGGER.warning("Rejected invalid or non-public URL %s: %s", url, exc)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    async with predict_semaphore:
        capture_started_at = perf_counter()
        try:
            capture = await capture_service.capture(
                url,
                navigation_validator=validate_public_target,
            )
        except (WebsiteCaptureError, TimeoutError, ValueError) as exc:
            LOGGER.warning("Could not capture submitted URL %s: %s", url, exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="The submitted website could not be captured.",
            ) from exc
        capture_ms = (perf_counter() - capture_started_at) * 1000.0

        screenshot_path = Path(capture["screenshot_path"])
        try:
            extract_started_at = perf_counter()
            url_features = await asyncio.to_thread(url_extractor.extract, url)
            dom_features = await asyncio.to_thread(
                dom_extractor.extract,
                capture["html"],
                capture["final_url"],
            )
            visual_features = await asyncio.to_thread(
                visual_extractor.extract,
                str(screenshot_path),
            )
            fused_features = cast(
                list[Real],
                feature_fusion.fuse(
                    url_features,
                    dom_features,
                    visual_features,
                ),
            )
            extract_ms = (perf_counter() - extract_started_at) * 1000.0

            predict_started_at = perf_counter()
            prediction = await asyncio.to_thread(predictor.predict, fused_features)
            predict_ms = (perf_counter() - predict_started_at) * 1000.0
        except FileNotFoundError as exc:
            LOGGER.exception("Prediction model or captured artifact is unavailable")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="The prediction model or required analysis artifact is unavailable.",
            ) from exc
        except (RuntimeError, ValueError) as exc:
            LOGGER.exception("Prediction analysis failed for URL %s", url)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="The website could not be analyzed.",
            ) from exc
        finally:
            try:
                screenshot_path.unlink(missing_ok=True)
            except OSError:
                LOGGER.warning("Could not remove temporary screenshot: %s", screenshot_path)

    try:
        scan: Scan = scan_service.persist_prediction(url, prediction, current_user)
    except SQLAlchemyError as exc:
        LOGGER.exception("Prediction completed but scan history could not be saved")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Prediction could not be saved to scan history.",
        ) from exc

    if prediction.label == "phishing":
        label: Literal["legitimate", "phishing"] = "phishing"
    elif prediction.label == "legitimate":
        label = "legitimate"
    else:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The prediction model returned an invalid label.",
        )

    total_ms = (perf_counter() - request_started_at) * 1000.0
    LOGGER.info(
        "Prediction completed scan_id=%s label=%s confidence=%.4f "
        "(capture=%.1fms extract=%.1fms predict_shap=%.1fms total=%.1fms)",
        scan.id,
        label,
        prediction.confidence,
        capture_ms,
        extract_ms,
        predict_ms,
        total_ms,
    )

    return PredictionResponse(
        scan_id=scan.id,
        label=label,
        confidence=prediction.confidence,
        class_probabilities=ClassProbabilities(
            legitimate=prediction.legitimate_probability,
            phishing=prediction.phishing_probability,
        ),
        top_feature_contributions=[
            FeatureContribution.model_validate(contribution)
            for contribution in prediction.top_feature_contributions
        ],
    )

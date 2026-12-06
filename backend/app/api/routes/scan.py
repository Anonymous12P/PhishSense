"""Authenticated endpoints for managing URL scans."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.api.dependencies.auth import get_current_user
from app.api.dependencies.prediction import get_scan_service
from app.models.scan import Scan
from app.models.user import User
from app.schemas.prediction import ClassProbabilities, FeatureContribution
from app.schemas.scan import ScanCreate, ScanHistoryRead, ScanRead
from app.services.scan_service import ScanService

router = APIRouter(prefix="/scans", tags=["Scans"])
LOGGER = logging.getLogger("phishsense")


@router.post(
    "",
    response_model=ScanRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a scan",
    description="Create and store a website scan for the authenticated user.",
)
def create_scan(
    scan_data: ScanCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanRead:
    """Create a scan owned by the authenticated user."""
    scan = service.create_scan(current_user, scan_data)
    return ScanRead.model_validate(scan)


@router.get(
    "",
    response_model=list[ScanHistoryRead],
    status_code=status.HTTP_200_OK,
    summary="List scans",
    description=(
        "Return the authenticated user's scans, newest first. Use skip and limit "
        "to page through scan history."
    ),
)
def list_scans(
    current_user: Annotated[User, Depends(get_current_user)],
    service: Annotated[ScanService, Depends(get_scan_service)],
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> list[ScanHistoryRead]:
    """Return the authenticated user's paginated scan history."""
    scans = service.list_scans(current_user, skip=skip, limit=limit)
    LOGGER.info(
        "Listed %d scans for user_id=%s (skip=%d, limit=%d)",
        len(scans),
        current_user.id,
        skip,
        limit,
    )
    return [_serialize_history_entry(scan) for scan in scans]


def _serialize_history_entry(scan: Scan) -> ScanHistoryRead:
    """Map a persisted scan to the stable scan-history response contract."""
    probabilities = None
    if scan.phishing_probability is not None and scan.legitimate_probability is not None:
        probabilities = {
            "phishing": scan.phishing_probability,
            "legitimate": scan.legitimate_probability,
        }

    explanation_summary = [
        FeatureContribution.model_validate(contribution)
        for contribution in scan.explanation_summary
    ]
    return ScanHistoryRead(
        scan_id=scan.id,
        url=scan.url,
        prediction=scan.prediction,
        confidence=scan.confidence,
        class_probabilities=(
            ClassProbabilities.model_validate(probabilities) if probabilities is not None else None
        ),
        explanation_summary=explanation_summary,
        timestamp=scan.created_at,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanRead,
    status_code=status.HTTP_200_OK,
    summary="Get a scan",
    description="Return a scan owned by the authenticated user.",
)
def get_scan(
    scan_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> ScanRead:
    """Return a scan after the service verifies ownership."""
    try:
        scan: Scan = service.get_scan(current_user, scan_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return ScanRead.model_validate(scan)


@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Delete a scan",
    description="Delete a scan owned by the authenticated user.",
)
def delete_scan(
    scan_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    service: Annotated[ScanService, Depends(get_scan_service)],
) -> Response:
    """Delete a scan after the service verifies ownership."""
    try:
        service.delete_scan(current_user, scan_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)

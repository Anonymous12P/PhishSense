"""Authenticated scan analytics endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.db.dependencies import get_db
from app.models.user import User
from app.repositories.analytics_repository import AnalyticsRepository
from app.schemas.analytics import ScanAnalyticsRead
from app.services.analytics_service import AnalyticsService

router = APIRouter(prefix="/analytics", tags=["Analytics"])


def get_analytics_service(
    db: Annotated[Session, Depends(get_db)],
) -> AnalyticsService:
    """Build the analytics service using the request-scoped database session."""
    return AnalyticsService(AnalyticsRepository(db))


@router.get(
    "",
    response_model=ScanAnalyticsRead,
    summary="Get scan analytics",
    description=(
        "Return aggregate statistics and seven days of activity for the "
        "authenticated user's scans."
    ),
)
def get_scan_analytics(
    current_user: Annotated[User, Depends(get_current_user)],
    service: Annotated[AnalyticsService, Depends(get_analytics_service)],
) -> ScanAnalyticsRead:
    """Return scan counts, confidence statistics, and recent daily activity."""
    return service.get_user_analytics(current_user.id)

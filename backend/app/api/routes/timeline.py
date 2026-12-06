"""Endpoints for per-tab real-time monitoring timelines and dynamic events."""

from typing import Annotated
import logging

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies.prediction import (
    get_optional_realtime_db,
    get_realtime_monitor_service,
)
from app.core.logger import LOGGER_NAME
from app.schemas.realtime import (
    TabTimelineResponse,
    TimelineEventCreate,
    TimelineEventRead,
)
from app.services.realtime_monitor import RealtimeMonitorService


LOGGER = logging.getLogger(LOGGER_NAME)
router = APIRouter(prefix="/timeline", tags=["Timeline"])


@router.get(
    "",
    response_model=list[TabTimelineResponse],
    status_code=status.HTTP_200_OK,
    summary="List monitored tab timelines",
    description="Return recent chronological scan timelines across tracked browser tabs.",
)
def list_timelines(
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
    db: Annotated[Session | None, Depends(get_optional_realtime_db)],
) -> list[TabTimelineResponse]:
    """List timelines for currently monitored tabs."""
    return monitor_service.list_tab_summaries(db=db)


@router.get(
    "/{tab_id}",
    response_model=TabTimelineResponse,
    status_code=status.HTTP_200_OK,
    summary="Get scan timeline for a browser tab",
    description="Return chronological scan and DOM-change events for the given tab ID.",
)
def get_tab_timeline(
    tab_id: str,
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
    db: Annotated[Session | None, Depends(get_optional_realtime_db)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> TabTimelineResponse:
    """Return scan timeline entries for a specific browser tab."""
    return monitor_service.get_tab_timeline(tab_id=tab_id, limit=limit, db=db)


@router.post(
    "/event",
    response_model=TimelineEventRead,
    status_code=status.HTTP_201_CREATED,
    summary="Record a dynamic monitoring timeline event",
    description="Record non-scan monitoring milestones such as DOM mutations or user overrides.",
)
def record_timeline_event(
    payload: TimelineEventCreate,
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
    db: Annotated[Session | None, Depends(get_optional_realtime_db)],
) -> TimelineEventRead:
    """Append a real-time monitoring event to a tab's timeline."""
    LOGGER.info(
        "Recording timeline event tab_id=%s event_type=%s url=%s",
        payload.tab_id,
        payload.event_type,
        payload.url,
    )
    return monitor_service.record_event(payload=payload, db=db)


@router.delete(
    "/{tab_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Clear scan timeline for a tab",
    description="Delete recorded monitoring timeline entries for a closed or reset tab.",
)
def clear_tab_timeline(
    tab_id: str,
    monitor_service: Annotated[
        RealtimeMonitorService,
        Depends(get_realtime_monitor_service),
    ],
    db: Annotated[Session | None, Depends(get_optional_realtime_db)],
) -> Response:
    """Clear stored timeline entries for a tab."""
    monitor_service.clear_tab(tab_id=tab_id, db=db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)

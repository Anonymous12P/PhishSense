"""Business logic for assembling user scan analytics."""

import logging
from datetime import date, datetime, time, timedelta, timezone

from app.repositories.analytics_repository import AnalyticsRepository
from app.schemas.analytics import (
    ConfidenceStatistics,
    DailyScanActivity,
    ScanAnalyticsRead,
)


LOGGER = logging.getLogger("phishsense")


class AnalyticsService:
    """Build analytics responses from persisted scan aggregates."""

    def __init__(self, repository: AnalyticsRepository) -> None:
        self.repository = repository

    def get_user_analytics(
        self,
        user_id: int,
        today: date | None = None,
    ) -> ScanAnalyticsRead:
        """Return summary statistics and the last seven UTC calendar days."""
        current_date = today or datetime.now(timezone.utc).date()
        first_day = current_date - timedelta(days=6)
        start_at = datetime.combine(first_day, time.min, tzinfo=timezone.utc)

        summary = self.repository.get_user_summary(user_id)
        daily_rows = self.repository.get_daily_activity(user_id, start_at)
        daily_by_date = {
            activity_day.date(): (total, phishing, legitimate)
            for activity_day, total, phishing, legitimate in daily_rows
        }
        recent_activity: list[DailyScanActivity] = []
        for offset in range(7):
            activity_date = first_day + timedelta(days=offset)
            total, phishing, legitimate = daily_by_date.get(
                activity_date,
                (0, 0, 0),
            )
            recent_activity.append(
                DailyScanActivity(
                    date=activity_date,
                    total_scans=total,
                    phishing_scans=phishing,
                    legitimate_scans=legitimate,
                )
            )
        result = ScanAnalyticsRead(
            total_scans=summary["total_scans"],
            phishing_scans=summary["phishing_scans"],
            legitimate_scans=summary["legitimate_scans"],
            confidence=ConfidenceStatistics(
                average=summary["average_confidence"],
                minimum=summary["minimum_confidence"],
                maximum=summary["maximum_confidence"],
            ),
            recent_activity=recent_activity,
        )
        LOGGER.info(
            "Calculated scan analytics for user_id=%s (total_scans=%d)",
            user_id,
            result.total_scans,
        )
        return result

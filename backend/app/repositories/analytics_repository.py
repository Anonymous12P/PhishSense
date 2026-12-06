"""Database aggregation operations for scan analytics."""

import logging
from datetime import date, datetime, time, timezone
from typing import TypedDict

from sqlalchemy import case, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.scan import Scan


LOGGER = logging.getLogger("phishsense")


class ScanAggregate(TypedDict):
    """Aggregate values calculated from a user's scans."""

    total_scans: int
    phishing_scans: int
    legitimate_scans: int
    average_confidence: float | None
    minimum_confidence: float | None
    maximum_confidence: float | None


class AnalyticsRepository:
    """Run database-side aggregations over persisted scan history."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_user_summary(self, user_id: int) -> ScanAggregate:
        """Return aggregate scan counts and confidence statistics."""
        statement = (
            select(
                func.count(Scan.id).label("total_scans"),
                func.coalesce(
                    func.sum(case((Scan.prediction == "phishing", 1), else_=0)),
                    0,
                ).label("phishing_scans"),
                func.coalesce(
                    func.sum(case((Scan.prediction == "legitimate", 1), else_=0)),
                    0,
                ).label("legitimate_scans"),
                func.avg(Scan.confidence).label("average_confidence"),
                func.min(Scan.confidence).label("minimum_confidence"),
                func.max(Scan.confidence).label("maximum_confidence"),
            )
            .where(Scan.user_id == user_id)
        )
        try:
            row = self.db.execute(statement).one()
        except SQLAlchemyError:
            LOGGER.exception("Could not calculate scan analytics for user_id=%s", user_id)
            raise

        return {
            "total_scans": int(row.total_scans),
            "phishing_scans": int(row.phishing_scans),
            "legitimate_scans": int(row.legitimate_scans),
            "average_confidence": (
                float(row.average_confidence)
                if row.average_confidence is not None
                else None
            ),
            "minimum_confidence": (
                float(row.minimum_confidence)
                if row.minimum_confidence is not None
                else None
            ),
            "maximum_confidence": (
                float(row.maximum_confidence)
                if row.maximum_confidence is not None
                else None
            ),
        }

    def get_daily_activity(
        self,
        user_id: int,
        start_at: datetime,
    ) -> list[tuple[datetime, int, int, int]]:
        """Return grouped UTC daily counts from ``start_at`` onward."""
        dialect_name = (
            self.db.bind.dialect.name
            if self.db.bind is not None
            else "postgresql"
        )
        if dialect_name == "sqlite":
            activity_day = func.date(Scan.created_at).label("activity_day")
        else:
            activity_day = func.date_trunc(
                "day",
                func.timezone("UTC", Scan.created_at),
            ).label("activity_day")

        statement = (
            select(
                activity_day,
                func.count(Scan.id).label("total_scans"),
                func.coalesce(
                    func.sum(case((Scan.prediction == "phishing", 1), else_=0)),
                    0,
                ).label("phishing_scans"),
                func.coalesce(
                    func.sum(case((Scan.prediction == "legitimate", 1), else_=0)),
                    0,
                ).label("legitimate_scans"),
            )
            .where(Scan.user_id == user_id, Scan.created_at >= start_at)
            .group_by(activity_day)
            .order_by(activity_day)
        )
        try:
            rows = self.db.execute(statement).all()
        except SQLAlchemyError:
            LOGGER.exception("Could not calculate daily scan activity for user_id=%s", user_id)
            raise

        results: list[tuple[datetime, int, int, int]] = []
        for row in rows:
            raw_day = row.activity_day
            if isinstance(raw_day, datetime):
                day_dt = raw_day
            elif isinstance(raw_day, date):
                day_dt = datetime.combine(raw_day, time.min, tzinfo=timezone.utc)
            else:
                parsed_date = date.fromisoformat(str(raw_day))
                day_dt = datetime.combine(parsed_date, time.min, tzinfo=timezone.utc)
            results.append(
                (
                    day_dt,
                    int(row.total_scans),
                    int(row.phishing_scans),
                    int(row.legitimate_scans),
                )
            )
        return results

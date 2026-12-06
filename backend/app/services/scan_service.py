"""Business operations for creating and managing user scans."""

import logging

from app.models.scan import Scan
from app.models.user import User
from app.ml.prediction_result import PredictionResult
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import ScanCreate


logger = logging.getLogger("phishsense")


class ScanService:
    """Apply ownership rules and coordinate Scan persistence operations."""

    def __init__(self, repository: ScanRepository) -> None:
        self.repository = repository

    def create_scan(self, current_user: User | None, scan_data: ScanCreate) -> Scan:
        """Create and persist a scan, optionally associated with a user."""
        scan = Scan(
            url=scan_data.url,
            prediction=scan_data.prediction,
            confidence=scan_data.confidence,
            risk_score=scan_data.risk_score,
            phishing_probability=scan_data.phishing_probability,
            legitimate_probability=scan_data.legitimate_probability,
            explanation_summary=scan_data.explanation_summary,
            user_id=current_user.id if current_user is not None else None,
        )
        return self.repository.create(scan)

    def persist_prediction(
        self,
        url: str,
        prediction: PredictionResult,
        current_user: User | None = None,
    ) -> Scan:
        """Store a prediction and its explanation as a scan-history record."""
        scan_data = ScanCreate(
            url=url,
            prediction=prediction.label,
            confidence=prediction.confidence,
            risk_score=prediction.phishing_probability,
            phishing_probability=prediction.phishing_probability,
            legitimate_probability=prediction.legitimate_probability,
            explanation_summary=[
                dict(contribution)
                for contribution in prediction.top_feature_contributions
            ],
        )
        scan = self.create_scan(current_user, scan_data)
        logger.info("Persisted scan_id=%s for prediction URL", scan.id)
        return scan

    def get_scan(self, current_user: User, scan_id: int) -> Scan:
        """Return an existing scan after verifying that the user owns it."""
        scan = self.repository.get_by_id(scan_id)
        if scan is None:
            raise ValueError("Scan not found")
        if scan.user_id != current_user.id:
            raise PermissionError("User does not own this scan")
        return scan

    def list_scans(
        self,
        current_user: User,
        skip: int = 0,
        limit: int = 100,
    ) -> list[Scan]:
        """Return a paginated history containing only the user's scans."""
        return self.repository.list_by_user(
            user_id=current_user.id,
            skip=skip,
            limit=limit,
        )

    def delete_scan(self, current_user: User, scan_id: int) -> None:
        """Delete an existing scan after verifying that the user owns it."""
        scan = self.get_scan(current_user, scan_id)
        self.repository.delete(scan)
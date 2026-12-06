"""SQLAlchemy models used by the PhishSense application."""

from app.models.scan import Scan
from app.models.scan_history import ScanHistory
from app.models.user import User

__all__ = ["Scan", "ScanHistory", "User"]

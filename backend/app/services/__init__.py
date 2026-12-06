"""Application service implementations."""

from app.services.analytics_service import AnalyticsService
from app.services.auth_service import AuthenticationService
from app.services.behavior_analyzer import BehaviorAndCredentialAnalyzer
from app.services.brand_detector import BrandImpersonationDetector
from app.services.ocr_service import OcrService
from app.services.realtime_monitor import RealtimeMonitorService
from app.services.realtime_service import RealtimeScanService
from app.services.scan_cache import ScanResultCache
from app.services.scan_service import ScanService
from app.services.website_capture import WebsiteCaptureService

__all__ = [
    "AnalyticsService",
    "AuthenticationService",
    "BehaviorAndCredentialAnalyzer",
    "BrandImpersonationDetector",
    "OcrService",
    "RealtimeMonitorService",
    "RealtimeScanService",
    "ScanResultCache",
    "ScanService",
    "WebsiteCaptureService",
]

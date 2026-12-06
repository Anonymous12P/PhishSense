"""Business logic for multi-modal real-time browser monitoring, fusion, and explainability."""

import base64
import binascii
from datetime import datetime, timezone
import logging
from numbers import Real
from time import perf_counter
from typing import Any, Literal, cast

from sqlalchemy.orm import Session

from app.core.logger import LOGGER_NAME
from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.feature_extraction.visual_features import VisualFeatureExtractor
from app.ml.decision_fusion import DecisionFusionEngine
from app.ml.feature_fusion import FeatureFusion
from app.ml.predictor import PhishingPredictor
from app.schemas.prediction import ClassProbabilities, FeatureContribution
from app.schemas.realtime import (
    RealtimeScanRequest,
    RealtimeScanResponse,
    ScoreBreakdown,
)
from app.services.behavior_analyzer import BehaviorAndCredentialAnalyzer
from app.services.brand_detector import BrandImpersonationDetector
from app.services.ocr_service import OcrService
from app.services.realtime_monitor import (
    RealtimeMonitorService,
    build_screenshot_preview,
)
from app.services.scan_cache import ScanResultCache


LOGGER = logging.getLogger(LOGGER_NAME)
_MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024


class RealtimeThrottledError(Exception):
    """Raised when a rapid duplicate or unprioritized scan is throttled."""

    def __init__(self, retry_after_seconds: float) -> None:
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Realtime scan throttled; retry after {retry_after_seconds:.2f}s"
        )


class RealtimeScanService:
    """Coordinate URL, DOM, Visual/CLIP, OCR, Brand, Behavior, and XGBoost+SHAP fusion."""

    def __init__(
        self,
        url_extractor: URLFeatureExtractor,
        dom_extractor: DOMFeatureExtractor,
        visual_extractor: VisualFeatureExtractor,
        feature_fusion: FeatureFusion,
        predictor: PhishingPredictor,
        scan_cache: ScanResultCache | None = None,
        monitor_service: RealtimeMonitorService | None = None,
        ocr_service: OcrService | None = None,
        brand_detector: BrandImpersonationDetector | None = None,
        behavior_analyzer: BehaviorAndCredentialAnalyzer | None = None,
        decision_fusion: DecisionFusionEngine | None = None,
    ) -> None:
        self.url_extractor = url_extractor
        self.dom_extractor = dom_extractor
        self.visual_extractor = visual_extractor
        self.feature_fusion = feature_fusion
        self.predictor = predictor
        self.scan_cache = scan_cache or ScanResultCache()
        self.monitor_service = monitor_service or RealtimeMonitorService()
        self.ocr_service = ocr_service or OcrService()
        self.brand_detector = brand_detector or BrandImpersonationDetector(
            visual_extractor=visual_extractor
        )
        self.behavior_analyzer = behavior_analyzer or BehaviorAndCredentialAnalyzer()
        self.decision_fusion = decision_fusion or DecisionFusionEngine()

    @staticmethod
    def decode_screenshot(raw_screenshot: str) -> bytes:
        """Decode a base64 or data-URI PNG/JPEG screenshot into raw bytes."""
        payload = raw_screenshot.strip()
        if payload.startswith("data:"):
            header, separator, encoded = payload.partition(",")
            if not separator or ";base64" not in header.lower():
                raise ValueError("Screenshot data URI must use base64 encoding")
            payload = encoded.strip()

        if not payload:
            raise ValueError("Screenshot payload cannot be empty")

        try:
            image_bytes = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Screenshot must be valid base64 image data") from exc

        if not image_bytes:
            raise ValueError("Decoded screenshot cannot be empty")
        if len(image_bytes) > _MAX_SCREENSHOT_BYTES:
            raise ValueError("Decoded screenshot exceeds maximum allowed size")
        return image_bytes

    @staticmethod
    def classify_risk_band(
        phishing_probability: float,
    ) -> Literal["safe", "suspicious", "phishing"]:
        """Map phishing risk score to Safe / Suspicious / Phishing."""
        if phishing_probability >= 0.70:
            return "phishing"
        if phishing_probability >= 0.40:
            return "suspicious"
        return "safe"

    def analyze(
        self,
        request: RealtimeScanRequest,
        *,
        db: Session | None = None,
        client_key: str = "default",
    ) -> RealtimeScanResponse:
        """Run multi-modal extraction, CLIP brand/OCR threat intel, XGBoost+SHAP, and fusion."""
        started_at = perf_counter()
        url = str(request.url)
        telemetry = request.dom_telemetry
        telemetry_dict = telemetry.model_dump() if telemetry else {}
        telemetry_alerts = list(telemetry.alerts) if telemetry else []
        telemetry_severity = telemetry.severity if telemetry else "low"
        effective_trigger = (
            request.trigger_reason
            or (telemetry.trigger_reason if telemetry else None)
            or "initial_load"
        )
        metadata_summary: dict[str, Any] = {
            "forms": request.forms,
            "links": request.links,
            "images_count": request.images_count,
            "scripts_count": request.scripts_count,
            "alerts": telemetry_alerts,
            "behavior_flags": telemetry_dict.get("behavior_flags", []),
            "severity": telemetry_severity,
        }

        image_bytes = self.decode_screenshot(request.screenshot)
        screenshot_hash = self.scan_cache.hash_bytes(image_bytes)
        dom_hash = self.scan_cache.hash_dom(url, request.html)
        response_key = self.scan_cache.build_response_key(url, dom_hash, screenshot_hash)
        preview = build_screenshot_preview(image_bytes)

        cached = None if request.force_rescan else self.scan_cache.get_response(response_key)
        if isinstance(cached, RealtimeScanResponse):
            verdict = cached.prediction
            if (
                verdict == "safe"
                and telemetry_severity in {"high", "critical"}
                and telemetry_alerts
            ):
                verdict = "suspicious"

            merged_alerts = list(dict.fromkeys([*cached.alerts, *telemetry_alerts]))
            merged_reasons = list(dict.fromkeys([*telemetry_alerts, *cached.reasons]))[:8]
            elapsed_ms = round((perf_counter() - started_at) * 1000.0, 2)
            now = datetime.now(timezone.utc)
            scan_number = self.monitor_service.record_scan(
                tab_id=request.tab_id,
                session_id=request.session_id,
                url=url,
                title=request.title or cached.title,
                prediction=verdict,
                raw_label=cached.raw_label,
                confidence=cached.confidence,
                risk_score=cached.risk_score,
                trigger_reason=effective_trigger,
                dom_hash=dom_hash,
                screenshot_hash=screenshot_hash,
                cache_hit=True,
                reasons=merged_reasons,
                metadata_summary=metadata_summary,
                scanned_at=now,
                detected_brand=cached.detected_brand,
                visual_similarity_score=cached.visual_similarity_score,
                brand_impersonation=cached.brand_impersonation,
                ocr_text_excerpt=cached.ocr_text_excerpt,
                ocr_keywords=cached.ocr_keywords,
                latency_ms=elapsed_ms,
                threat_level=cached.threat_level,
                score_breakdown=cached.score_breakdown,
                top_feature_contributions=cached.top_feature_contributions,
                screenshot_preview=preview,
                db=db,
            )
            LOGGER.info(
                "Realtime scan cache hit url=%s verdict=%s brand=%s tab=%s in %.1fms",
                url,
                verdict,
                cached.detected_brand,
                request.tab_id,
                elapsed_ms,
            )
            return cached.model_copy(
                update={
                    "title": request.title or cached.title,
                    "prediction": verdict,
                    "scanned_at": now,
                    "cache_hit": True,
                    "dom_hash": dom_hash,
                    "screenshot_hash": screenshot_hash,
                    "trigger_reason": effective_trigger,
                    "alerts": merged_alerts,
                    "reasons": merged_reasons,
                    "scan_number": scan_number,
                    "latency_ms": elapsed_ms,
                }
            )

        bypass_throttle = request.force_rescan or (
            telemetry is not None and telemetry.priority == "immediate"
        )
        throttle_scope = f"{client_key}:{request.tab_id or url}"
        allowed, retry_after = self.scan_cache.check_throttle(
            throttle_scope,
            bypass=bypass_throttle,
        )
        if not allowed:
            raise RealtimeThrottledError(retry_after)

        # 1. Core URL, DOM, and Visual OpenCLIP feature extraction (cached by hashes)
        url_features = self.url_extractor.extract(url)

        dom_features = self.scan_cache.get_dom_features(dom_hash)
        if dom_features is None:
            dom_features = self.dom_extractor.extract(request.html, url)
            self.scan_cache.set_dom_features(dom_hash, dom_features)

        visual_features = self.scan_cache.get_visual_features(screenshot_hash)
        if visual_features is None:
            visual_features = self.visual_extractor.extract_from_bytes(image_bytes)
            self.scan_cache.set_visual_features(screenshot_hash, visual_features)

        # 2. XGBoost + SHAP base prediction
        fused_features = cast(
            list[Real],
            self.feature_fusion.fuse(url_features, dom_features, visual_features),
        )
        prediction = self.predictor.predict(fused_features)
        if prediction.label == "phishing":
            raw_label: Literal["legitimate", "phishing"] = "phishing"
        elif prediction.label == "legitimate":
            raw_label = "legitimate"
        else:
            raise RuntimeError(f"Unexpected model label: {prediction.label!r}")

        contributions = [
            FeatureContribution.model_validate(contribution)
            for contribution in prediction.top_feature_contributions
        ]

        # 3. Sprint 3 Analyzers: OCR + JS Behavior & Credential Theft + CLIP Brand Impersonation
        ocr_result = self.ocr_service.extract_text(image_bytes, request.html)
        behavior_result = self.behavior_analyzer.analyze(
            html=request.html,
            url=url,
            dom_features=dom_features,
            telemetry_dict=telemetry_dict,
        )
        raw_embedding = visual_features.get("embedding")
        embedding_list = (
            [float(v) for v in raw_embedding]
            if isinstance(raw_embedding, list)
            else None
        )
        brand_result = self.brand_detector.analyze(
            url=url,
            title=request.title,
            ocr_text=ocr_result.extracted_text,
            html=request.html,
            visual_embedding=embedding_list,
            has_credential_form=behavior_result.has_credential_form,
        )

        # 4. Multi-Modal Decision Fusion Engine
        fused_decision = self.decision_fusion.fuse(
            xgb_phishing_probability=prediction.phishing_probability,
            xgb_confidence=prediction.confidence,
            url_features=url_features,
            dom_features=dom_features,
            contributions=contributions,
            brand_result=brand_result,
            behavior_result=behavior_result,
            ocr_result=ocr_result,
            telemetry_severity=telemetry_severity,
            telemetry_alerts=telemetry_alerts,
        )

        breakdown = ScoreBreakdown(
            url=fused_decision.scores.url,
            dom=fused_decision.scores.dom,
            visual=fused_decision.scores.visual,
            brand=fused_decision.scores.brand,
            behavior=fused_decision.scores.behavior,
            credential=fused_decision.scores.credential,
        )
        all_alerts = list(
            dict.fromkeys(
                [
                    *telemetry_alerts,
                    *(brand_result.evidence if brand_result.impersonation_detected else ()),
                    *behavior_result.findings[:4],
                ]
            )
        )
        reasons = list(fused_decision.explainable_reasons)
        elapsed_ms = round((perf_counter() - started_at) * 1000.0, 2)
        now = datetime.now(timezone.utc)

        scan_number = self.monitor_service.record_scan(
            tab_id=request.tab_id,
            session_id=request.session_id,
            url=url,
            title=request.title,
            prediction=fused_decision.verdict,
            raw_label=raw_label,
            confidence=fused_decision.ai_confidence,
            risk_score=fused_decision.final_risk_score,
            trigger_reason=effective_trigger,
            dom_hash=dom_hash,
            screenshot_hash=screenshot_hash,
            cache_hit=False,
            reasons=reasons,
            metadata_summary={
                **metadata_summary,
                "brand": brand_result.detected_brand,
                "impersonation": brand_result.impersonation_detected,
                "ocr_method": ocr_result.method,
            },
            scanned_at=now,
            detected_brand=brand_result.detected_brand,
            visual_similarity_score=brand_result.visual_similarity_score,
            brand_impersonation=brand_result.impersonation_detected,
            ocr_text_excerpt=ocr_result.excerpt,
            ocr_keywords=list(ocr_result.detected_keywords),
            latency_ms=elapsed_ms,
            threat_level=fused_decision.threat_level,
            score_breakdown=breakdown,
            top_feature_contributions=contributions,
            screenshot_preview=preview,
            has_credential_form=behavior_result.has_credential_form,
            has_obfuscated_js=behavior_result.has_obfuscated_js,
            db=db,
        )

        response = RealtimeScanResponse(
            url=url,
            title=request.title,
            prediction=fused_decision.verdict,
            raw_label=raw_label,
            confidence=fused_decision.ai_confidence,
            risk_score=fused_decision.final_risk_score,
            class_probabilities=ClassProbabilities(
                legitimate=prediction.legitimate_probability,
                phishing=prediction.phishing_probability,
            ),
            top_feature_contributions=contributions,
            scanned_at=now,
            cache_hit=False,
            dom_hash=dom_hash,
            screenshot_hash=screenshot_hash,
            trigger_reason=effective_trigger,
            alerts=all_alerts,
            reasons=reasons,
            scan_number=scan_number,
            detected_brand=brand_result.detected_brand,
            visual_similarity_score=brand_result.visual_similarity_score,
            brand_impersonation=brand_result.impersonation_detected,
            ocr_text_excerpt=ocr_result.excerpt,
            ocr_keywords=list(ocr_result.detected_keywords),
            latency_ms=elapsed_ms,
            threat_level=fused_decision.threat_level,
            score_breakdown=breakdown,
        )
        self.scan_cache.set_response(response_key, response)

        LOGGER.info(
            "Realtime scan completed url=%s verdict=%s raw_label=%s risk=%.4f brand=%s impersonation=%s trigger=%s in %.1fms",
            url,
            fused_decision.verdict,
            raw_label,
            fused_decision.final_risk_score,
            brand_result.detected_brand,
            brand_result.impersonation_detected,
            effective_trigger,
            elapsed_ms,
        )
        return response

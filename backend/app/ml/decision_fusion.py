"""Multi-modal Decision Fusion Engine combining URL, DOM, Visual, Brand, Behavior, and Credential signals."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from app.schemas.prediction import FeatureContribution

if TYPE_CHECKING:
    from app.services.behavior_analyzer import BehaviorAnalysisResult
    from app.services.brand_detector import BrandDetectionResult
    from app.services.ocr_service import OcrResult


@dataclass(frozen=True)
class ModalityScores:
    """Normalized 0..1 risk breakdown across all six threat modalities."""

    url: float
    dom: float
    visual: float
    brand: float
    behavior: float
    credential: float


@dataclass(frozen=True)
class FusedDecision:
    """Final multi-modal verdict, confidence, threat level, and human-readable reasons."""

    final_risk_score: float
    ai_confidence: float
    verdict: Literal["safe", "suspicious", "phishing"]
    threat_level: Literal["low", "medium", "high", "critical"]
    scores: ModalityScores
    explainable_reasons: tuple[str, ...]


def _classify_verdict(score: float) -> Literal["safe", "suspicious", "phishing"]:
    if score >= 0.70:
        return "phishing"
    if score >= 0.40:
        return "suspicious"
    return "safe"


def _classify_threat_level(
    score: float,
    impersonation: bool,
) -> Literal["low", "medium", "high", "critical"]:
    if score >= 0.85 or (score >= 0.70 and impersonation):
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


class DecisionFusionEngine:
    """Fuse XGBoost + SHAP with OpenCLIP brand similarity, OCR, JS behavior, and credential theft."""

    _WEIGHTS = {
        "url": 0.22,
        "dom": 0.14,
        "visual": 0.18,
        "brand": 0.20,
        "behavior": 0.12,
        "credential": 0.14,
    }

    def fuse(
        self,
        *,
        xgb_phishing_probability: float,
        xgb_confidence: float,
        url_features: dict[str, int | float | bool],
        dom_features: dict[str, int | bool] | None = None,
        contributions: list[FeatureContribution],
        brand_result: BrandDetectionResult,
        behavior_result: BehaviorAnalysisResult,
        ocr_result: OcrResult,
        telemetry_severity: str = "low",
        telemetry_alerts: list[str] | None = None,
    ) -> FusedDecision:
        """Compute modality scores and fuse them without letting one biased signal overwhelm."""
        alerts = list(telemetry_alerts or [])
        dom_map = dom_features or {}
        total_links = int(dom_map.get("total_links", 0))
        image_count = int(dom_map.get("image_count", 0))

        # 1. URL structural hazard heuristics (independent of Tranco path-length artifact)
        url_hazard = 0.0
        if bool(url_features.get("has_ip_address")):
            url_hazard += 0.45
        if not bool(url_features.get("has_https")):
            url_hazard += 0.20
        if int(url_features.get("num_subdomains", 0)) >= 3:
            url_hazard += 0.22
        if int(url_features.get("suspicious_keywords", 0)) > 0:
            url_hazard += min(0.28, 0.12 * int(url_features.get("suspicious_keywords", 0)))
        if float(url_features.get("domain_entropy", 0.0)) >= 4.0:
            url_hazard += 0.15

        # Calibrate URL score: if official domain is verified and clean, dampen Tranco path bias.
        if (
            brand_result.domain_matches_brand
            and behavior_result.behavior_score < 0.25
            and not behavior_result.has_external_form_action
        ):
            url_score = round(min(0.20, xgb_phishing_probability * 0.25), 4)
        else:
            url_score = round(min(1.0, max(xgb_phishing_probability, url_hazard)), 4)

        # 2. Visual modality score
        if brand_result.impersonation_detected:
            visual_score = round(min(1.0, max(0.55, brand_result.visual_similarity_score)), 4)
        elif brand_result.domain_matches_brand:
            visual_score = 0.05
        else:
            clip_shap_boost = sum(
                max(0.0, item.shap_value)
                for item in contributions
                if item.feature.startswith("embedding_")
            )
            visual_score = round(min(1.0, clip_shap_boost * 0.25), 4)

        # 3. Credential theft calibration
        credential_score = behavior_result.credential_score
        has_sensitive_injection_alert = any(
            any(
                tok in str(alert).lower()
                for tok in ("credential", "password", "payment", "form action", "login")
            )
            for alert in alerts
        )
        if behavior_result.has_credential_form and brand_result.impersonation_detected:
            credential_score = max(credential_score, 0.90)
        elif (
            behavior_result.has_credential_form
            and telemetry_severity in {"high", "critical"}
            and has_sensitive_injection_alert
            and not brand_result.domain_matches_brand
        ):
            credential_score = max(credential_score, 0.72)
        elif (
            behavior_result.has_credential_form
            and ocr_result.ocr_risk_score >= 0.28
            and (behavior_result.has_external_form_action or total_links <= 3)
            and not brand_result.domain_matches_brand
        ):
            credential_score = max(credential_score, 0.60)
        credential_score = round(min(1.0, credential_score), 4)

        if (
            brand_result.domain_matches_brand
            and not behavior_result.has_obfuscated_js
            and not behavior_result.has_hidden_iframe
            and not behavior_result.has_external_form_action
        ):
            credential_score = round(min(credential_score, 0.12), 4)

        scores = ModalityScores(
            url=url_score,
            dom=round(behavior_result.dom_score, 4),
            visual=visual_score,
            brand=round(brand_result.brand_score, 4),
            behavior=round(behavior_result.behavior_score, 4),
            credential=credential_score,
        )

        weighted_score = (
            self._WEIGHTS["url"] * scores.url
            + self._WEIGHTS["dom"] * scores.dom
            + self._WEIGHTS["visual"] * scores.visual
            + self._WEIGHTS["brand"] * scores.brand
            + self._WEIGHTS["behavior"] * scores.behavior
            + self._WEIGHTS["credential"] * scores.credential
        )

        # Multi-modal threat escalation when multiple independent phishing cues converge
        if brand_result.impersonation_detected and behavior_result.has_credential_form:
            weighted_score = max(weighted_score, 0.88)
        elif brand_result.impersonation_detected and (
            behavior_result.behavior_score >= 0.25 or ocr_result.ocr_risk_score >= 0.25
        ):
            weighted_score = max(weighted_score, 0.80)
        elif brand_result.impersonation_detected:
            weighted_score = max(weighted_score, 0.72)
        elif behavior_result.behavior_score >= 0.40 and behavior_result.has_credential_form:
            weighted_score = max(weighted_score, 0.76)
        elif behavior_result.credential_score >= 0.60 and (
            not bool(url_features.get("has_https"))
            or behavior_result.has_external_form_action
            or bool(url_features.get("has_ip_address"))
        ):
            weighted_score = max(weighted_score, 0.74)
        elif (
            telemetry_severity in {"high", "critical"}
            and alerts
            and (
                not brand_result.domain_matches_brand
                or has_sensitive_injection_alert
                or behavior_result.has_external_form_action
            )
        ):
            weighted_score = max(weighted_score, 0.56)

        # Corroborate sparse/untrusted XGBoost detections (e.g. PhishTank sparse captures / URL shorteners)
        # while suppressing raw URL-path false positives on well-structured HTTPS legitimate pages.
        is_sparse_capture = total_links <= 3 and image_count == 0
        has_non_url_risk = (
            brand_result.impersonation_detected
            or scores.behavior >= 0.22
            or scores.credential >= 0.45
            or scores.dom >= 0.22
            or ocr_result.ocr_risk_score >= 0.25
            or url_hazard >= 0.30
            or is_sparse_capture
        )

        if (
            brand_result.domain_matches_brand
            and scores.behavior < 0.25
            and not behavior_result.has_external_form_action
        ):
            final_risk = min(weighted_score, 0.20)
        elif has_non_url_risk:
            final_risk = max(xgb_phishing_probability, weighted_score)
        else:
            # No corroborating DOM/Brand/Behavior/Credential/OCR/URL-hazard signal:
            # use balanced multi-modal fusion so URL length/dots never dominate alone.
            final_risk = weighted_score

        final_risk = round(min(1.0, max(0.0, final_risk)), 4)
        verdict = _classify_verdict(final_risk)
        if (
            verdict == "safe"
            and telemetry_severity in {"high", "critical"}
            and alerts
            and (not brand_result.domain_matches_brand or has_sensitive_injection_alert)
        ):
            verdict = "suspicious"

        threat_level = _classify_threat_level(final_risk, brand_result.impersonation_detected)
        xgb_agrees_with_verdict = (verdict != "safe" and xgb_phishing_probability >= 0.50) or (
            verdict == "safe" and xgb_phishing_probability < 0.50
        )
        base_verdict_conf = final_risk if verdict != "safe" else (1.0 - final_risk)
        ai_confidence = round(
            max(
                base_verdict_conf,
                (
                    xgb_confidence
                    if (has_non_url_risk and xgb_agrees_with_verdict)
                    else base_verdict_conf
                ),
            ),
            4,
        )

        # Build concise multi-modal explanations (never list "Verified official ..." as a threat signal)
        reasons: list[str] = []
        brand_reasons = (
            brand_result.evidence
            if (brand_result.impersonation_detected or verdict == "safe")
            else ()
        )
        for item in (*brand_reasons, *alerts):
            text = str(item).strip()
            if text and text not in reasons:
                reasons.append(text)
            if len(reasons) >= 4:
                break

        for finding in behavior_result.findings:
            if len(reasons) >= 6:
                break
            # Only surface "Password form detected" in warning reasons if overall verdict is not safe.
            if finding == "Password form detected" and verdict == "safe":
                continue
            if finding not in reasons:
                reasons.append(finding)

        for phrase in ocr_result.urgency_keywords:
            if len(reasons) >= 6:
                break
            entry = f"OCR detected '{phrase}'"
            if entry not in reasons:
                reasons.append(entry)

        for contrib in contributions:
            if len(reasons) >= 8:
                break
            expected_dir = "toward_phishing" if verdict != "safe" else "toward_legitimate"
            if contrib.direction != expected_dir:
                continue
            label = contrib.feature.replace("_", " ")
            if contrib.feature.startswith("embedding_"):
                label = f"visual signal #{contrib.feature.removeprefix('embedding_')}"
            entry = f"{label} ({contrib.shap_value:+.2f})"
            if entry not in reasons:
                reasons.append(entry)

        if not reasons:
            for contrib in contributions[:2]:
                label = contrib.feature.replace("_", " ")
                if contrib.feature.startswith("embedding_"):
                    label = f"visual signal #{contrib.feature.removeprefix('embedding_')}"
                reasons.append(f"{label} ({contrib.shap_value:+.2f})")

        return FusedDecision(
            final_risk_score=final_risk,
            ai_confidence=ai_confidence,
            verdict=verdict,
            threat_level=threat_level,
            scores=scores,
            explainable_reasons=tuple(reasons),
        )

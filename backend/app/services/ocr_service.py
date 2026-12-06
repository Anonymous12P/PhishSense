"""Screenshot OCR and visible text extraction for phishing brand/intent matching."""

import logging
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from bs4 import BeautifulSoup
from PIL import Image, ImageOps, UnidentifiedImageError

from app.core.logger import LOGGER_NAME

LOGGER = logging.getLogger(LOGGER_NAME)

_URGENCY_PHRASES: tuple[tuple[str, str], ...] = (
    (r"\bverify\s+your\s+account\b", "Verify your account"),
    (r"\baccount\s+(?:suspended|locked|limited|compromised)\b", "Account suspended/locked"),
    (r"\burgent\s+action\s+required\b", "Urgent action required"),
    (r"\bsecurity\s+alert\b", "Security alert"),
    (
        r"\b(?:credit\s+card|card\s+number|cvv|billing\s+update)\b",
        "Payment / billing credential prompt",
    ),
)

_AUTH_PHRASES: tuple[tuple[str, str], ...] = (
    (r"\benter\s+(?:your\s+)?password\b", "Enter password prompt"),
    (r"\b(?:sign\s*in|log\s*in)\b", "Sign in / Login prompt"),
    (r"\b(?:one[- ]?time\s+code|verification\s+code|otp|2fa)\b", "OTP / verification code"),
)

_COMPILED_URGENCY: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), label) for pattern, label in _URGENCY_PHRASES
)
_COMPILED_AUTH: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), label) for pattern, label in _AUTH_PHRASES
)


@dataclass(frozen=True)
class OcrResult:
    """Extracted screenshot/visible text and phishing cue summary."""

    extracted_text: str
    excerpt: str
    detected_keywords: tuple[str, ...]
    urgency_keywords: tuple[str, ...]
    auth_keywords: tuple[str, ...]
    ocr_risk_score: float
    method: str


class OcrService:
    """Extract visible text from captured webpage screenshots using Tesseract with HTML fallback."""

    def __init__(self, timeout_seconds: float = 4.0) -> None:
        self._timeout_seconds = timeout_seconds

    def extract_text(self, image_bytes: bytes, html: str = "") -> OcrResult:
        """Run screenshot OCR when Tesseract is available, enriched with visible HTML text."""
        ocr_text = self._run_tesseract(image_bytes)
        html_visible_text = self._extract_visible_html_text(html)

        if ocr_text:
            method = "tesseract"
            combined = f"{ocr_text}\n{html_visible_text}".strip()
        else:
            method = "dom_visible_text"
            combined = html_visible_text

        normalized = re.sub(r"\s+", " ", combined).strip()
        excerpt_source = re.sub(r"\s+", " ", ocr_text or html_visible_text).strip()
        excerpt = excerpt_source[:240]

        urgency_keywords: list[str] = []
        for pattern, label in _COMPILED_URGENCY:
            if pattern.search(normalized) and label not in urgency_keywords:
                urgency_keywords.append(label)

        auth_keywords: list[str] = []
        for pattern, label in _COMPILED_AUTH:
            if pattern.search(normalized) and label not in auth_keywords:
                auth_keywords.append(label)

        # Generic login/password/OTP labels alone never indicate phishing (score = 0.0).
        # Only explicit urgency/suspension/card-lure phrases contribute mild OCR signal.
        ocr_risk_score = min(0.65, 0.28 * len(urgency_keywords))
        detected_keywords = tuple(dict.fromkeys([*urgency_keywords, *auth_keywords]))

        return OcrResult(
            extracted_text=normalized[:6000],
            excerpt=excerpt,
            detected_keywords=detected_keywords,
            urgency_keywords=tuple(urgency_keywords),
            auth_keywords=tuple(auth_keywords),
            ocr_risk_score=round(ocr_risk_score, 4),
            method=method,
        )

    def _run_tesseract(self, image_bytes: bytes) -> str:
        tesseract_bin = shutil.which("tesseract")
        if not tesseract_bin or not image_bytes:
            return ""

        try:
            with Image.open(BytesIO(image_bytes)) as img:
                grayscale = ImageOps.grayscale(img.convert("RGB"))
                # Upscale compact screenshots slightly so small UI labels remain legible to OCR.
                if grayscale.width < 900:
                    scale = 2
                    grayscale = grayscale.resize(
                        (grayscale.width * scale, grayscale.height * scale),
                        Image.Resampling.BILINEAR,
                    )
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    grayscale.save(tmp_path, format="PNG")
                    proc = subprocess.run(
                        [tesseract_bin, str(tmp_path), "stdout", "--psm", "6"],
                        capture_output=True,
                        text=True,
                        timeout=self._timeout_seconds,
                        check=False,
                    )
                    if proc.returncode == 0 and proc.stdout:
                        return proc.stdout.strip()
                finally:
                    tmp_path.unlink(missing_ok=True)
        except (UnidentifiedImageError, OSError, subprocess.SubprocessError) as exc:
            LOGGER.debug("Tesseract OCR skipped/failed cleanly: %s", exc)
        return ""

    @staticmethod
    def _extract_visible_html_text(html: str) -> str:
        if not html:
            return ""
        try:
            soup = BeautifulSoup(html, "lxml")
            for tag in soup(["script", "style", "noscript", "svg"]):
                tag.decompose()
            parts: list[str] = []
            if soup.title and soup.title.string:
                parts.append(soup.title.string.strip())
            text = soup.get_text(" ", strip=True)
            if text:
                parts.append(text[:2500])
            for el in soup.find_all(["input", "button"]):
                placeholder = el.get("placeholder") or ""
                aria = el.get("aria-label") or ""
                val = el.get("value") or ""
                for candidate in (placeholder, aria, val):
                    if isinstance(candidate, str) and candidate.strip():
                        parts.append(candidate.strip())
            return " ".join(parts)
        except Exception:
            return ""

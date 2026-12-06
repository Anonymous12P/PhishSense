"""Brand impersonation detection combining OpenCLIP visual matching, site identity text, and domain checks."""

import logging
import math
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from app.core.logger import LOGGER_NAME
from app.feature_extraction.visual_features import VisualFeatureExtractor

LOGGER = logging.getLogger(LOGGER_NAME)


@dataclass(frozen=True)
class BrandProfile:
    """Reference brand metadata, legitimate domains, and CLIP visual/OCR cues."""

    name: str
    official_domains: tuple[str, ...]
    host_tokens: tuple[str, ...]
    text_aliases: tuple[str, ...]
    clip_prompt: str


BRAND_PROFILES: tuple[BrandProfile, ...] = (
    BrandProfile(
        name="Google",
        official_domains=(
            "google.com",
            "google.co.in",
            "google.co.uk",
            "google.de",
            "google.ca",
            "google.fr",
            "google.co.jp",
            "accounts.google.com",
            "gmail.com",
            "youtube.com",
        ),
        host_tokens=("google", "g00gle", "gmail"),
        text_aliases=("google", "gmail", "google account", "google workspace", "sign in - google"),
        clip_prompt="a Google login webpage displaying the Google logo and account sign in box",
    ),
    BrandProfile(
        name="Microsoft",
        official_domains=(
            "microsoft.com",
            "microsoft365.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "microsoftonline.com",
            "azure.com",
            "xbox.com",
            "bing.com",
            "msn.com",
            "sharepoint.com",
            "onedrive.com",
            "visualstudio.com",
            "windows.net",
        ),
        host_tokens=(
            "microsoft",
            "micros0ft",
            "office365",
            "outlook",
            "ms-security",
            "ms-login",
            "onedrive",
        ),
        text_aliases=(
            "microsoft",
            "microsoft 365",
            "outlook",
            "office 365",
            "microsoft security",
            "microsoft account",
        ),
        clip_prompt="a Microsoft login webpage displaying the four-square Microsoft logo and sign in form",
    ),
    BrandProfile(
        name="PayPal",
        official_domains=("paypal.com", "paypalobjects.com", "venmo.com"),
        host_tokens=("paypal", "paypa1", "paypai"),
        text_aliases=("paypal", "paypal account", "paypal security"),
        clip_prompt="a PayPal login webpage displaying the blue PayPal logo and payment sign in form",
    ),
    BrandProfile(
        name="Amazon",
        official_domains=(
            "amazon.com",
            "amazon.in",
            "amazon.co.uk",
            "amazon.de",
            "amazon.ca",
            "amazon.fr",
            "amazon.co.jp",
            "aws.amazon.com",
            "primevideo.com",
        ),
        host_tokens=("amazon", "arnazon"),
        text_aliases=("amazon", "amazon prime", "aws console"),
        clip_prompt="an Amazon sign in webpage displaying the Amazon smile logo and account login",
    ),
    BrandProfile(
        name="Facebook",
        official_domains=("facebook.com", "fb.com", "messenger.com", "meta.com", "whatsapp.com"),
        host_tokens=("facebook", "faceb00k"),
        text_aliases=("facebook", "facebook login", "meta business"),
        clip_prompt="a Facebook login webpage displaying the blue Facebook logo and password box",
    ),
    BrandProfile(
        name="Instagram",
        official_domains=("instagram.com",),
        host_tokens=("instagram", "lnstagram"),
        text_aliases=("instagram", "instagram login"),
        clip_prompt="an Instagram login webpage displaying the Instagram logo and username password form",
    ),
    BrandProfile(
        name="GitHub",
        official_domains=("github.com", "github.dev", "githubassets.com"),
        host_tokens=("github",),
        text_aliases=("github", "sign in to github"),
        clip_prompt="a GitHub sign in webpage displaying the GitHub octocat logo and login form",
    ),
    BrandProfile(
        name="Apple",
        official_domains=("apple.com", "icloud.com", "apple.co"),
        host_tokens=("appleid", "icloud", "apple-support", "apple-id"),
        text_aliases=("apple id", "icloud", "apple support", "sign in with apple"),
        clip_prompt="an Apple ID or iCloud login webpage displaying the Apple logo",
    ),
    BrandProfile(
        name="Dropbox",
        official_domains=("dropbox.com", "dropboxstatic.com"),
        host_tokens=("dropbox",),
        text_aliases=("dropbox", "dropbox sign in"),
        clip_prompt="a Dropbox sign in webpage displaying the blue Dropbox logo",
    ),
    BrandProfile(
        name="Banking Portal",
        official_domains=(
            "chase.com",
            "bankofamerica.com",
            "wellsfargo.com",
            "citibank.com",
            "hdfcbank.com",
            "icicibank.com",
            "sbi.co.in",
            "hsbc.com",
            "barclays.co.uk",
        ),
        host_tokens=("hdfc", "icici", "chase", "bofa", "wellsfargo", "citibank", "netbanking"),
        text_aliases=(
            "online banking",
            "netbanking",
            "internet banking",
            "chase bank",
            "bank of america",
            "wells fargo",
            "hdfc bank",
            "icici bank",
            "state bank of india",
        ),
        clip_prompt="an online banking account login portal with bank logo and customer credentials",
    ),
)

_NEUTRAL_PROMPT = (
    "a generic informational website article or plain page without any company login branding"
)
_ALL_PROMPTS: tuple[str, ...] = tuple(profile.clip_prompt for profile in BRAND_PROFILES) + (
    _NEUTRAL_PROMPT,
)

# Phrases where mentioning another company is normal OAuth federation or editorial attribution.
_OAUTH_ATTRIBUTION_RE = re.compile(
    r"\b(?:sign\s+in|log\s*in|continue|connect|authenticate|link)\s+with\s+"
    r"(?:google|microsoft|github|apple|facebook|meta|dropbox|paypal|amazon)\b",
    re.IGNORECASE,
)
_EDITORIAL_TITLE_RE = re.compile(
    r"(?:\s[-–|]\s*(?:wikipedia|stack\s*overflow|reddit|bbc|techcrunch|ars\s*technica|mdn|medium|new\s+york\s+times))",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class BrandDetectionResult:
    """Result of combining CLIP visual brand matching, site identity text, and domain validation."""

    detected_brand: str | None
    visual_similarity_score: float
    brand_confidence: float
    domain_matches_brand: bool
    impersonation_detected: bool
    brand_score: float
    matched_source: str | None
    evidence: tuple[str, ...]


_USER_HOSTED_SUBDOMAINS = (
    "docs.google.com",
    "sites.google.com",
    "drive.google.com",
)


def _domain_matches(hostname: str, official_domains: tuple[str, ...]) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    # Exclude multi-tenant user-content subdomains commonly abused to host phishing forms/slides.
    if host in _USER_HOSTED_SUBDOMAINS:
        return False
    for allowed in official_domains:
        if host == allowed or host.endswith(f".{allowed}"):
            return True
    return False


def _extract_primary_identity_text(title: str, html: str, ocr_text: str) -> str:
    """Extract headline/title/form identity cues without editorial body prose or OAuth buttons."""
    cleaned_title = _OAUTH_ATTRIBUTION_RE.sub(" ", title or "")
    if _EDITORIAL_TITLE_RE.search(cleaned_title):
        # Encyclopedia/news article title like "Microsoft - Wikipedia": drop editorial subject.
        cleaned_title = ""

    parts: list[str] = [cleaned_title]
    if html:
        try:
            soup = BeautifulSoup(html, "lxml")
            for el in soup.find_all(["h1", "h2"]):
                txt = el.get_text(" ", strip=True)
                if txt and not _EDITORIAL_TITLE_RE.search(txt):
                    parts.append(_OAUTH_ATTRIBUTION_RE.sub(" ", txt[:160]))
            for img in soup.find_all("img", alt=True):
                alt_txt = str(img.get("alt", "")).strip()
                if alt_txt and len(alt_txt) <= 60:
                    parts.append(_OAUTH_ATTRIBUTION_RE.sub(" ", alt_txt))
        except Exception:
            pass
    elif ocr_text:
        parts.append(_OAUTH_ATTRIBUTION_RE.sub(" ", ocr_text[:300]))

    return " ".join(parts).lower()


class BrandImpersonationDetector:
    """Detect brand impersonation via OpenCLIP visual prompts, identity text, and domain checks."""

    def __init__(self, visual_extractor: VisualFeatureExtractor | None = None) -> None:
        self.visual_extractor = visual_extractor

    def analyze(
        self,
        *,
        url: str,
        title: str,
        ocr_text: str,
        html: str = "",
        visual_embedding: list[float] | None = None,
        has_credential_form: bool = False,
    ) -> BrandDetectionResult:
        """Analyze visual similarity + identity brand mentions vs the active URL hostname."""
        hostname = (urlsplit(url).hostname or "").lower()
        identity_text = _extract_primary_identity_text(title, html, ocr_text)
        sanitized_ocr = _OAUTH_ATTRIBUTION_RE.sub(" ", ocr_text or "").lower()

        # 1. Hostname & primary identity text brand scoring
        host_scores: dict[str, float] = {}
        identity_scores: dict[str, float] = {}
        for profile in BRAND_PROFILES:
            if any(tok in hostname for tok in profile.host_tokens) and not _domain_matches(
                hostname, profile.official_domains
            ):
                host_scores[profile.name] = 0.85

            # Check primary identity (title, h1, h2, logo alt) rather than raw body paragraphs.
            id_hits = sum(
                1
                for alias in profile.text_aliases
                if re.search(rf"\b{re.escape(alias)}\b", identity_text)
            )
            if id_hits > 0:
                identity_scores[profile.name] = min(1.0, 0.56 + 0.16 * (id_hits - 1))
            elif _domain_matches(hostname, profile.official_domains):
                identity_scores[profile.name] = 0.70

            # If credential form exists and brand appears inside sanitized OCR header/text (non-OAuth),
            # count as a weak corroborating signal only when paired with title/host/CLIP.
            if profile.name not in identity_scores and has_credential_form:
                ocr_hits = sum(
                    1
                    for alias in profile.text_aliases
                    if re.search(rf"\b{re.escape(alias)}\b", sanitized_ocr[:350])
                )
                if ocr_hits >= 2:
                    identity_scores[profile.name] = 0.52

        # 2. OpenCLIP visual brand similarity scoring
        clip_probs: dict[str, float] = {}
        clip_margins: dict[str, float] = {}
        clip_raw_sims: dict[str, float] = {}
        best_clip_prob = 0.0

        if (
            visual_embedding
            and self.visual_extractor is not None
            and hasattr(self.visual_extractor, "compute_prompt_similarities")
        ):
            try:
                sims = self.visual_extractor.compute_prompt_similarities(
                    visual_embedding,
                    _ALL_PROMPTS,
                )
                if len(sims) == len(_ALL_PROMPTS):
                    neutral_sim = sims[-1]
                    logits = [s * 24.0 for s in sims]
                    max_logit = max(logits)
                    exp_vals = [math.exp(val - max_logit) for val in logits]
                    total_exp = sum(exp_vals) or 1.0
                    probs = [val / total_exp for val in exp_vals]

                    for idx, profile in enumerate(BRAND_PROFILES):
                        p = probs[idx]
                        raw_s = sims[idx]
                        clip_probs[profile.name] = p
                        clip_raw_sims[profile.name] = raw_s
                        clip_margins[profile.name] = raw_s - neutral_sim
                        if p > best_clip_prob:
                            best_clip_prob = p
            except Exception as exc:
                LOGGER.debug("CLIP brand prompt matching skipped: %s", exc)

        # 3. Fuse visual, identity, and hostname cues per brand
        best_brand: BrandProfile | None = None
        best_score = 0.0
        best_visual = 0.0
        matched_source: str | None = None

        for profile in BRAND_PROFILES:
            h_score = host_scores.get(profile.name, 0.0)
            id_score = identity_scores.get(profile.name, 0.0)
            v_prob = clip_probs.get(profile.name, 0.0)
            v_raw = clip_raw_sims.get(profile.name, 0.0)
            v_margin = clip_margins.get(profile.name, 0.0)
            domain_ok = _domain_matches(hostname, profile.official_domains)

            # Visual CLIP match counts independently only when both raw cosine similarity and
            # margin over generic neutral pages are strong.
            strong_visual = v_prob >= 0.48 and v_raw >= 0.24 and v_margin >= 0.04

            if domain_ok:
                combined = max(id_score, v_prob, 0.70)
                if combined > best_score:
                    best_score = combined
                    best_brand = profile
                    best_visual = max(v_prob, 0.0)
                    matched_source = "official_domain"
                continue

            # Require either hostname lookalike, strong visual match, OR brand identity + credential/host cue.
            if h_score > 0 or strong_visual or (id_score >= 0.56 and has_credential_form):
                combined = min(
                    1.0,
                    max(h_score, id_score, v_prob if strong_visual else 0.0)
                    + (0.16 if (h_score > 0 and id_score > 0) else 0.0)
                    + (0.16 if (id_score > 0 and v_prob >= 0.25) else 0.0),
                )
                if combined > best_score:
                    best_score = combined
                    best_brand = profile
                    best_visual = max(
                        v_prob,
                        0.72 if (id_score >= 0.56 and has_credential_form) else 0.0,
                    )
                    if (id_score > 0 or h_score > 0) and v_prob >= 0.25:
                        matched_source = "visual+identity"
                    elif strong_visual:
                        matched_source = "visual"
                    elif h_score > 0:
                        matched_source = "hostname"
                    else:
                        matched_source = "identity"

        if best_brand is None:
            return BrandDetectionResult(
                detected_brand=None,
                visual_similarity_score=round(best_clip_prob, 4),
                brand_confidence=0.0,
                domain_matches_brand=False,
                impersonation_detected=False,
                brand_score=0.0,
                matched_source=None,
                evidence=(),
            )

        domain_matches = _domain_matches(hostname, best_brand.official_domains)
        impersonation = not domain_matches and best_score >= 0.52
        evidence: list[str] = []

        if impersonation:
            evidence.append(
                f"Fake {best_brand.name} branding detected ({int(round(best_score * 100))}% confidence)"
            )
            evidence.append(
                f"Domain '{hostname}' does not match official {best_brand.name} domains"
            )
            if has_credential_form:
                evidence.append(f"Credential input combined with {best_brand.name} impersonation")
            brand_risk = min(
                1.0,
                0.62 + 0.25 * best_score + (0.15 if has_credential_form else 0.0),
            )
        elif domain_matches:
            evidence.append(f"Verified official {best_brand.name} domain ({hostname})")
            brand_risk = 0.0
        else:
            brand_risk = 0.0

        return BrandDetectionResult(
            detected_brand=best_brand.name,
            visual_similarity_score=round(min(1.0, max(best_visual, best_clip_prob)), 4),
            brand_confidence=round(best_score, 4),
            domain_matches_brand=domain_matches,
            impersonation_detected=impersonation,
            brand_score=round(brand_risk, 4),
            matched_source=matched_source,
            evidence=tuple(evidence),
        )

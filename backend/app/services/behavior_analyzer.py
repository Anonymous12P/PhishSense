"""JavaScript behavior and credential theft analyzer for multi-modal phishing detection."""

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag


@dataclass(frozen=True)
class BehaviorAnalysisResult:
    """Behavior and credential-theft risk scores plus human-readable findings."""

    behavior_score: float
    credential_score: float
    dom_score: float
    has_credential_form: bool
    has_hidden_iframe: bool
    has_obfuscated_js: bool
    has_redirects: bool
    has_external_form_action: bool
    findings: tuple[str, ...]
    signals: dict[str, int]


_JS_RULES: tuple[tuple[str, re.Pattern[str], float, str], ...] = (
    ("eval_calls", re.compile(r"\beval\s*\(", re.IGNORECASE), 0.26, "Dynamic eval() execution"),
    (
        "function_ctor",
        re.compile(r"\b(?:new\s+)?Function\s*\(", re.IGNORECASE),
        0.24,
        "Dynamic Function() constructor",
    ),
    (
        "document_write",
        re.compile(r"\bdocument\.write(?:ln)?\s*\(", re.IGNORECASE),
        0.14,
        "document.write() DOM injection",
    ),
    ("atob_decode", re.compile(r"\batob\s*\(", re.IGNORECASE), 0.14, "Base64 decoding via atob()"),
    (
        "settimeout_redirect",
        re.compile(r"\bsetTimeout\s*\([^)]*(?:location|replace|assign)", re.IGNORECASE),
        0.22,
        "Delayed setTimeout() redirect",
    ),
    (
        "external_location_redirect",
        re.compile(
            r"\b(?:window\.)?location(?:\.href)?\s*=\s*['\"]https?://|\blocation\.(?:replace|assign)\s*\(\s*['\"]https?://",
            re.IGNORECASE,
        ),
        0.18,
        "External window.location redirect",
    ),
    (
        "popup_abuse",
        re.compile(r"\bwindow\.open\s*\(\s*['\"]https?://", re.IGNORECASE),
        0.14,
        "Scripted popup trigger via window.open()",
    ),
    (
        "clipboard_stealing",
        re.compile(
            r"\bnavigator\.clipboard\b|addEventListener\s*\(\s*['\"](?:copy|cut|paste)['\"]",
            re.IGNORECASE,
        ),
        0.20,
        "Clipboard access or copy/paste listener",
    ),
    (
        "keypress_listeners",
        re.compile(
            r"addEventListener\s*\(\s*['\"]key(?:down|press|up)['\"]|\bonkey(?:down|press|up)\s*=",
            re.IGNORECASE,
        ),
        0.18,
        "Keyboard keystroke listener",
    ),
    (
        "password_listeners",
        re.compile(
            r"(?:type\s*===?\s*['\"]password['\"]|password[^;\n]{0,60}addEventListener)",
            re.IGNORECASE,
        ),
        0.28,
        "Credential/password input listener",
    ),
    (
        "obfuscated_encoding",
        re.compile(
            r"(?:\\x[0-9a-f]{2}){6,}|(?:\\u[0-9a-f]{4}){6,}|\b_0x[a-f0-9]{4,}\b", re.IGNORECASE
        ),
        0.28,
        "Obfuscated JavaScript payload",
    ),
)

# Contextual JS rules that frequently appear legitimately in large web applications
# (e.g. search bar keydown shortcuts, template polyfills, Share/Help popups) and
# should only weigh heavily when paired with credential theft or sparse/obfuscated pages.
_CONTEXTUAL_JS_KEYS = frozenset(
    {
        "function_ctor",
        "document_write",
        "atob_decode",
        "popup_abuse",
        "clipboard_stealing",
        "keypress_listeners",
    }
)

# Labels emitted by dom_monitor.js collectBehaviorFlags() that map cleanly onto _JS_RULES
# or dedicated telemetry fields and should not be double-counted.
_IGNORED_RUNTIME_FLAGS = frozenset(
    {
        "window.location redirect",
        "history.replacestate() call",
        "eval() call",
        "function() constructor",
        "document.write()",
        "atob() base64 decode",
        "settimeout() redirect",
        "window.open() popup",
        "clipboard listener",
        "keypress listener",
        "password listener",
    }
)

# Normal SPA patterns (pushState/replaceState, fetch, same-origin navigation) are only suspicious
# when paired with obfuscation or credential listeners.
_REPLACE_STATE_RE = re.compile(r"\bhistory\.replaceState\s*\(", re.IGNORECASE)

_CREDENTIAL_FIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    "otp_fields": re.compile(
        r"\b(otp|2fa|mfa|totp|one[-_ ]?time|verification[-_ ]?code|auth[-_ ]?code)\b", re.IGNORECASE
    ),
    "card_fields": re.compile(
        r"\b(card[-_ ]?(?:num|number)|credit[-_ ]?card|cc[-_ ]?num|pan|iban)\b", re.IGNORECASE
    ),
    "cvv_fields": re.compile(r"\b(cvv|cvc|csc|cc[-_ ]?csc|security[-_ ]?code)\b", re.IGNORECASE),
    "bank_fields": re.compile(
        r"\b(routing|account[-_ ]?number|netbanking|sort[-_ ]?code|pin)\b", re.IGNORECASE
    ),
}


def _registrable_domain(host: str) -> str:
    """Return a normalized parent domain for same-organization form/frame checks."""
    cleaned = host.lower().strip(".")
    parts = [part for part in cleaned.split(".") if part]
    if len(parts) <= 2:
        return cleaned
    if (
        len(parts[-1]) == 2
        and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}
        and len(parts) >= 3
    ):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_external_action_host(action: str, page_url: str) -> bool:
    """Return whether a form action posts to an unrelated external domain."""
    target = action.strip()
    if not target or target.startswith(("#", "javascript:", "mailto:")):
        return False
    page_host = (urlsplit(page_url).hostname or "").lower()
    target_parsed = urlsplit(urljoin(page_url, target))
    if target_parsed.scheme.lower() not in {"http", "https"} or not target_parsed.hostname:
        return False
    target_host = target_parsed.hostname.lower()
    if not page_host or target_host == page_host:
        return False
    return _registrable_domain(target_host) != _registrable_domain(page_host)


def _form_has_credential_inputs(form: Tag) -> bool:
    """Return whether a form contains password, payment, OTP, or explicit login inputs."""
    if form.find("input", attrs={"type": re.compile(r"^password$", re.IGNORECASE)}) is not None:
        return True
    for inp in form.find_all(["input", "textarea"]):
        descriptor = " ".join(
            str(inp.get(attr, ""))
            for attr in ("type", "name", "id", "placeholder", "autocomplete", "aria-label")
        )
        if any(pat.search(descriptor) for pat in _CREDENTIAL_FIELD_PATTERNS.values()):
            return True
    return False


def _is_hidden_style(style_text: str, hidden_attr: bool) -> bool:
    if hidden_attr:
        return True
    compact = re.sub(r"\s+", "", style_text.lower())
    return (
        "display:none" in compact
        or "visibility:hidden" in compact
        or "opacity:0" in compact
        or "width:0" in compact
        or "height:0" in compact
    )


class BehaviorAndCredentialAnalyzer:
    """Analyze JS runtime/script behavior, credential harvesting forms, and DOM threats."""

    def analyze(
        self,
        *,
        html: str,
        url: str,
        dom_features: dict[str, int | bool],
        telemetry_dict: dict | None = None,
    ) -> BehaviorAnalysisResult:
        """Evaluate JS behavior + credential theft + DOM structure into normalized scores."""
        soup = BeautifulSoup(html or "", "lxml")
        telemetry = telemetry_dict or {}
        signals: dict[str, int] = {key: 0 for key, _, _, _ in _JS_RULES}
        signals["history_replace_abuse"] = 0
        signals["meta_refresh"] = 0
        findings: list[str] = []
        behavior_risk = 0.0

        has_https = urlsplit(url).scheme.lower() == "https"
        total_links = int(dom_features.get("total_links", 0))
        is_rich_https_site = has_https and total_links >= 20

        # 1. Inspect executable <script> bodies & inline event handlers (ignore JSON/template blocks)
        js_bodies: list[str] = []
        for script in soup.find_all("script"):
            if script.get("src"):
                continue
            script_type = str(script.get("type", "")).strip().lower()
            if (
                script_type
                and "javascript" not in script_type
                and "ecmascript" not in script_type
                and script_type != "module"
            ):
                continue
            js_bodies.append((script.get_text() or "")[:25000])
        scripts_blob = "\n".join(js_bodies)
        inline_attr_blob = " ".join(
            f"{attr}={val}"
            for tag in soup.find_all(True)
            for attr, val in tag.attrs.items()
            if str(attr).lower().startswith("on") and isinstance(val, str)
        )
        combined_js = f"{scripts_blob}\n{inline_attr_blob}"

        for key, pattern, weight, description in _JS_RULES:
            matches = pattern.findall(combined_js)
            if matches:
                signals[key] = len(matches)
                # On rich HTTPS applications (e.g. e-commerce / SaaS), contextual UI/polyfill
                # patterns like keydown shortcuts, document.write, or atob() alone should not push
                # behavior risk into suspicious territory unless high-risk JS signals co-occur.
                effective_weight = (
                    weight * 0.20 if (is_rich_https_site and key in _CONTEXTUAL_JS_KEYS) else weight
                )
                behavior_risk += effective_weight
                if effective_weight >= 0.12 and description not in findings:
                    findings.append(description)

        # Only flag history.replaceState if repeated aggressively or combined with suspicious JS.
        replace_calls = len(_REPLACE_STATE_RE.findall(combined_js))
        if replace_calls >= 3 or (replace_calls > 0 and behavior_risk >= 0.20):
            signals["history_replace_abuse"] = replace_calls
            behavior_risk += 0.14
            findings.append("Suspicious history.replaceState() manipulation")

        # Merge client-observed runtime/DOM behavior telemetry (ignoring benign SPA hooks & dupes)
        runtime_flags = telemetry.get("behavior_flags") or []
        for flag in runtime_flags:
            label = str(flag).strip()
            lowered = label.lower()
            if lowered in _IGNORED_RUNTIME_FLAGS or lowered.startswith("hidden iframe"):
                continue
            if label and label not in findings:
                findings.append(label)
                behavior_risk += 0.18

        # Distinguish hidden utility frames (e.g. about:blank / single analytics pixel on rich HTTPS)
        # from hidden credential/exfiltration iframes.
        parsed_hidden_iframes = 0
        for iframe in soup.find_all("iframe"):
            style_val = str(iframe.get("style", ""))
            dim_hidden = any(
                str(iframe.get(dim, "")).strip().lower() in {"0", "0px"}
                for dim in ("width", "height")
            )
            if _is_hidden_style(style_val, iframe.has_attr("hidden")) or dim_hidden:
                src_val = str(iframe.get("src", "")).strip().lower()
                if is_rich_https_site and (not src_val or src_val == "about:blank"):
                    continue
                parsed_hidden_iframes += 1

        telemetry_hidden = int(telemetry.get("hidden_iframes", 0))
        hidden_iframes = max(parsed_hidden_iframes, telemetry_hidden)
        if hidden_iframes > 0:
            signals["hidden_iframes"] = hidden_iframes
            iframe_weight = 0.12 if (is_rich_https_site and hidden_iframes == 1) else 0.30
            behavior_risk += iframe_weight
            if iframe_weight >= 0.25:
                findings.append(f"Hidden iframe detected ({hidden_iframes})")

        suspicious_scripts = int(telemetry.get("suspicious_scripts_count", 0))
        if suspicious_scripts > 0:
            signals["dynamic_suspicious_scripts"] = suspicious_scripts
            behavior_risk += 0.26
            if "Obfuscated JavaScript" not in " ".join(findings):
                findings.append("Suspicious dynamic script injection")

        if bool(dom_features.get("meta_refresh")):
            signals["meta_refresh"] = 1
            behavior_risk += 0.18
            findings.append("Meta refresh redirect detected")

        # 2. Credential theft detection (requires contextual risk rather than normal HTTPS forms)
        password_fields = max(
            int(dom_features.get("password_fields", 0)),
            int(telemetry.get("password_fields", 0)),
        )
        forms = soup.find_all("form")
        hidden_forms = 0
        cred_external_forms = 0
        cred_login_forms = 0
        for form in forms:
            has_creds_in_form = _form_has_credential_inputs(form)
            if has_creds_in_form:
                cred_login_forms += 1
            style_val = str(form.get("style", ""))
            if _is_hidden_style(style_val, form.has_attr("hidden")) and (
                has_creds_in_form or not is_rich_https_site
            ):
                hidden_forms += 1
            if has_creds_in_form and _is_external_action_host(str(form.get("action", "")), url):
                cred_external_forms += 1

        cred_hits: dict[str, int] = {k: 0 for k in _CREDENTIAL_FIELD_PATTERNS}
        for inp in soup.find_all(["input", "textarea", "select"]):
            descriptor = " ".join(
                str(inp.get(attr, ""))
                for attr in ("type", "name", "id", "placeholder", "autocomplete", "aria-label")
            )
            for key, pat in _CREDENTIAL_FIELD_PATTERNS.items():
                if pat.search(descriptor):
                    cred_hits[key] += 1

        payment_inputs = max(
            cred_hits["card_fields"] + cred_hits["cvv_fields"],
            int(telemetry.get("payment_inputs", 0)),
        )
        otp_inputs = cred_hits["otp_fields"]
        bank_inputs = cred_hits["bank_fields"]
        login_forms = max(cred_login_forms, 1 if password_fields > 0 else 0)
        has_cred_form = bool(
            password_fields > 0 or login_forms > 0 or payment_inputs > 0 or otp_inputs > 0
        )

        # Standard HTTPS login forms start at a benign informational baseline (0.12)
        # and only escalate when contextual phishing indicators co-occur.
        credential_risk = 0.12 if has_cred_form else 0.0
        if password_fields > 0:
            findings.append("Password form detected")
        if otp_inputs > 0:
            credential_risk += 0.12
            findings.append("OTP / verification code input detected")
        if payment_inputs > 0:
            credential_risk += 0.36
            findings.append("Credit card / CVV payment fields detected")
        if bank_inputs > 0:
            credential_risk += 0.24
            findings.append("Banking credential inputs detected")
        if hidden_forms > 0:
            credential_risk += 0.38
            findings.append("Hidden HTML form detected")
        if cred_external_forms > 0 and has_cred_form:
            credential_risk += 0.42
            findings.append("Credential form submits to external domain")
        if not has_https and has_cred_form:
            credential_risk += 0.40
            findings.append("Insecure HTTP credential form")

        for alert in telemetry.get("alerts") or []:
            text = str(alert).strip()
            lowered_alert = text.lower()
            if text and text not in findings:
                findings.insert(0, text)
            if "form injected" in lowered_alert and (
                "credential" in lowered_alert
                or "payment" in lowered_alert
                or "password" in lowered_alert
            ):
                credential_risk = max(credential_risk, 0.65)

        # 3. Structural DOM risk score (avoid penalizing legitimate rich websites like e-commerce portals)
        ext_links_ratio = int(dom_features.get("external_links", 0)) / max(1, total_links)
        suspicious_links_count = int(dom_features.get("suspicious_link_text", 0))
        suspicious_link_ratio = suspicious_links_count / max(1, total_links)
        hidden_inputs_count = int(dom_features.get("hidden_inputs", 0))

        dom_risk = 0.0
        if is_rich_https_site:
            # Multi-form e-commerce sites legitimately carry CSRF/localization hidden fields and
            # navbar links like "Account & Lists" or "Sign in".
            dom_risk += min(0.08, 0.01 * max(0, hidden_inputs_count - 4))
            if suspicious_link_ratio >= 0.25:
                dom_risk += 0.14
        else:
            dom_risk += min(0.16, 0.04 * hidden_inputs_count)
            dom_risk += 0.20 if suspicious_links_count > 0 else 0.0

        dom_risk += 0.22 if int(dom_features.get("ip_links", 0)) > 0 else 0.0
        dom_risk += 0.16 if bool(dom_features.get("mixed_content")) else 0.0
        dom_risk += 0.14 if ext_links_ratio > 0.70 and total_links >= 4 else 0.0
        if cred_external_forms > 0 and has_cred_form:
            dom_risk += 0.25
        if hidden_forms > 0:
            dom_risk += 0.25
        if not bool(dom_features.get("favicon_present")) and has_cred_form and total_links <= 4:
            dom_risk += 0.12

        has_obfuscated = (
            signals["obfuscated_encoding"] > 0
            or signals["eval_calls"] > 0
            or (signals["function_ctor"] > 0 and not is_rich_https_site)
            or suspicious_scripts > 0
        )
        has_redirects = (
            signals["settimeout_redirect"] > 0
            or signals["external_location_redirect"] > 0
            or signals["history_replace_abuse"] > 0
            or signals["meta_refresh"] > 0
        )

        return BehaviorAnalysisResult(
            behavior_score=round(min(1.0, behavior_risk), 4),
            credential_score=round(min(1.0, credential_risk), 4),
            dom_score=round(min(1.0, dom_risk), 4),
            has_credential_form=has_cred_form,
            has_hidden_iframe=hidden_iframes > 0
            and (not is_rich_https_site or hidden_iframes >= 2),
            has_obfuscated_js=has_obfuscated,
            has_redirects=has_redirects,
            has_external_form_action=cred_external_forms > 0,
            findings=tuple(dict.fromkeys(findings)),
            signals=signals,
        )

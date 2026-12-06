"""Regression tests ensuring legitimate sites do not false-positive while phishing stays caught."""

from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.ml.decision_fusion import DecisionFusionEngine
from app.ml.feature_fusion import EMBEDDING_SIZE, FeatureFusion
from app.ml.predictor import PhishingPredictor
from app.services.behavior_analyzer import BehaviorAndCredentialAnalyzer
from app.services.brand_detector import BrandImpersonationDetector
from app.services.ocr_service import OcrService


def _run_pipeline(
    *,
    url: str,
    title: str,
    html: str,
    xgb_prob: float = 0.05,
):
    uf = URLFeatureExtractor().extract(url)
    df = DOMFeatureExtractor().extract(html, url)
    ocr = OcrService().extract_text(b"", html)
    beh = BehaviorAndCredentialAnalyzer().analyze(
        html=html,
        url=url,
        dom_features=df,
        telemetry_dict={},
    )
    brand = BrandImpersonationDetector().analyze(
        url=url,
        title=title,
        ocr_text=ocr.extracted_text,
        html=html,
        visual_embedding=None,
        has_credential_form=beh.has_credential_form,
    )
    decision = DecisionFusionEngine().fuse(
        xgb_phishing_probability=xgb_prob,
        xgb_confidence=max(xgb_prob, 1.0 - xgb_prob),
        url_features=uf,
        dom_features=df,
        contributions=[],
        brand_result=brand,
        behavior_result=beh,
        ocr_result=ocr,
    )
    return brand, beh, ocr, decision


def test_official_brand_logins_and_deep_urls_classify_safe() -> None:
    login_html = (
        "<html><head><title>Sign in</title><link rel='icon' href='/favicon.ico'></head>"
        "<body><nav>"
        + "".join(f"<a href='/help/{i}'>Help</a>" for i in range(12))
        + "</nav><form action='/auth' method='post'>"
        "<input type='email' name='email'/><input type='password' name='password'/></form>"
        "<img src='/logo.png'/></body></html>"
    )
    for url, title in (
        ("https://github.com/login", "Sign in to GitHub"),
        (
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "Sign in to your account",
        ),
        (
            "https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
            "Sign in - Google Accounts",
        ),
        ("https://www.paypal.com/signin", "Log in to your PayPal account"),
    ):
        brand, beh, _ocr, decision = _run_pipeline(
            url=url,
            title=title,
            html=login_html,
            xgb_prob=0.10,
        )
        assert brand.domain_matches_brand is True
        assert brand.impersonation_detected is False
        assert beh.credential_score < 0.30
        assert decision.verdict == "safe"


def test_articles_oauth_buttons_and_spa_js_do_not_false_positive() -> None:
    wiki_html = (
        "<html><head><title>Microsoft - Wikipedia</title><link rel='icon' href='/favicon.ico'></head>"
        "<body><h1>Microsoft</h1><p>Microsoft Corporation develops Windows, Office, and Azure.</p>"
        + "".join(f"<a href='/wiki/{i}'>Link</a>" for i in range(20))
        + "<img src='/logo.png'/></body></html>"
    )
    brand, _beh, _ocr, decision = _run_pipeline(
        url="https://en.wikipedia.org/wiki/Microsoft",
        title="Microsoft - Wikipedia",
        html=wiki_html,
    )
    assert brand.impersonation_detected is False
    assert decision.verdict == "safe"

    saas_html = (
        "<html><head><title>Login – Vercel</title><link rel='icon' href='/favicon.ico'></head>"
        "<body><h1>Log in to Vercel</h1>"
        "<form action='/api/login'><input type='email'/><input type='password'/></form>"
        "<button>Continue with GitHub</button><button>Sign in with Google</button>"
        "<script>history.pushState({}, '', '/login');fetch('/api/me');if(false){window.location='/';}</script>"
        + "".join(f"<a href='/docs/{i}'>Docs</a>" for i in range(12))
        + "<img src='/v.png'/></body></html>"
    )
    brand_saas, beh_saas, ocr_saas, decision_saas = _run_pipeline(
        url="https://vercel.com/login",
        title="Login – Vercel",
        html=saas_html,
    )
    assert brand_saas.impersonation_detected is False
    assert beh_saas.behavior_score == 0.0
    assert beh_saas.credential_score < 0.25
    assert ocr_saas.ocr_risk_score == 0.0
    assert decision_saas.verdict == "safe"


def test_real_impersonation_and_user_hosted_phishing_remain_caught() -> None:
    phish_html = (
        "<html><head><title>Microsoft Security — Verify your account</title></head>"
        "<body><h1>Microsoft Security</h1><p>Urgent action required: enter password</p>"
        "<form action='https://collect.invalid/steal'>"
        "<input type='email'/><input type='password'/></form>"
        "<script>eval(atob('YWxlcnQoMSk='));</script></body></html>"
    )
    brand, beh, ocr, decision = _run_pipeline(
        url="https://login-ms-security.xyz/auth/verify",
        title="Microsoft Security — Verify your account",
        html=phish_html,
        xgb_prob=0.65,
    )
    assert brand.detected_brand == "Microsoft"
    assert brand.impersonation_detected is True
    assert beh.behavior_score >= 0.40
    assert ocr.ocr_risk_score > 0.0
    assert decision.verdict == "phishing"

    # Firebase / Google Docs user-hosted phishing must NOT receive official-domain trust bypass.
    fb_brand, _fb_beh, _fb_ocr, fb_decision = _run_pipeline(
        url="https://fbsuppport100203482348234.firebaseapp.com/",
        title="Verify Account Sign In",
        html="<html><body><form action=''><input type='password'/></form></body></html>",
        xgb_prob=0.98,
    )
    assert fb_brand.domain_matches_brand is False
    assert fb_decision.verdict == "phishing"


def test_trained_xgboost_model_classifies_major_legit_urls_cleanly() -> None:
    url_ext = URLFeatureExtractor()
    dom_ext = DOMFeatureExtractor()
    fusion = FeatureFusion()
    predictor = PhishingPredictor()

    rich_html = (
        "<html><head><title>Portal</title><link rel='icon' href='/favicon.ico'></head><body>"
        + "".join(f"<a href='/p/{i}'>Nav</a>" for i in range(25))
        + "".join(f"<img src='/i{i}.png'/>" for i in range(6))
        + "<script src='/app.js'></script></body></html>"
    )
    neutral_visual = {
        "embedding": [0.02] * EMBEDDING_SIZE,
        "embedding_size": EMBEDDING_SIZE,
        "image_loaded": True,
    }
    for url in (
        "https://github.com/fastapi/fastapi/issues/1234",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    ):
        fused = fusion.fuse(url_ext.extract(url), dom_ext.extract(rich_html, url), neutral_visual)
        res = predictor.predict(fused)
        assert res.label == "legitimate", f"Unexpected FP on {url}: {res.phishing_probability}"


def test_amazon_ecommerce_dynamic_scripts_iframes_and_forms_classify_safe() -> None:
    """Reproduce real-world e-commerce DOM with CDN links, JSON scripts, keydown UI, and 1 hidden frame."""
    amazon_html = (
        "<html><head><title>Amazon.com. Spend less. Smile more.</title>"
        "<link rel='icon' href='https://www.amazon.com/favicon.ico'></head><body>"
        "<form id='nav-search-bar-form' action='/s' class='nav-searchbar'>"
        "<input type='hidden' name='ref' value='nb_sb_noss'/>"
        "<input type='hidden' name='crid' value='123'/>"
        "<input type='hidden' name='sprefix' value=''/>"
        "<input type='hidden' name='k' value=''/>"
        "<input type='text' id='twotabsearchtextbox' name='field-keywords'/></form>"
        "<form class='nav-signin-tooltip' style='display:none' action='https://fls-na.amazon.com/1/batch'>"
        "<input type='hidden' name='token' value='abc'/></form>"
        "<a href='/ap/signin'>Sign in</a><a href='/gp/css/homepage.html'>Account &amp; Lists</a>"
        + "".join(f"<a href='/dp/B0000{i}'>Product {i}</a>" for i in range(40))
        + "".join(f"<img src='https://m.media-amazon.com/images/I/{i}.jpg'/>" for i in range(10))
        + "<iframe src='https://aax-us-iad.amazon.com/x' width='0' height='0' style='display:none'></iframe>"
        + "<script type='application/json'>"
        + ("A" * 160)
        + "</script>"
        + "<script src='https://images-na.ssl-images-amazon.com/images/I/ui.js'></script>"
        + "<script>document.addEventListener('keydown',()=>{});const x=atob('aGk=');</script>"
        "</body></html>"
    )
    uf = URLFeatureExtractor().extract("https://www.amazon.com/")
    df = DOMFeatureExtractor().extract(amazon_html, "https://www.amazon.com/")
    ocr = OcrService().extract_text(b"", amazon_html)
    beh = BehaviorAndCredentialAnalyzer().analyze(
        html=amazon_html,
        url="https://www.amazon.com/",
        dom_features=df,
        telemetry_dict={
            "severity": "low",
            "alerts": ["Dynamic webpage DOM change detected"],
            "behavior_flags": [],
            "hidden_iframes": 1,
            "suspicious_scripts_count": 0,
        },
    )
    brand = BrandImpersonationDetector().analyze(
        url="https://www.amazon.com/",
        title="Amazon.com. Spend less. Smile more.",
        ocr_text=ocr.extracted_text,
        html=amazon_html,
        visual_embedding=None,
        has_credential_form=beh.has_credential_form,
    )
    decision = DecisionFusionEngine().fuse(
        xgb_phishing_probability=0.01,
        xgb_confidence=0.99,
        url_features=uf,
        dom_features=df,
        contributions=[],
        brand_result=brand,
        behavior_result=beh,
        ocr_result=ocr,
        telemetry_severity="low",
        telemetry_alerts=["Dynamic webpage DOM change detected"],
    )
    assert brand.detected_brand == "Amazon"
    assert brand.domain_matches_brand is True
    assert brand.impersonation_detected is False
    assert beh.behavior_score < 0.25
    assert beh.dom_score < 0.25
    assert beh.credential_score < 0.25
    assert decision.verdict == "safe"
    assert decision.final_risk_score < 0.25
    assert decision.ai_confidence >= 0.75

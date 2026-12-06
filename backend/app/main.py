from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import router as v1_router
from app.core.exceptions import register_exception_handlers
from app.core.lifespan import lifespan
from app.core.settings import get_settings
from app.middleware.request_middleware import RequestMiddleware


# Load configuration once so application metadata and runtime behavior use the
# same validated settings throughout the process.
settings = get_settings()


# Configure the application shell. The documentation URLs remain enabled for
# now and can be made environment-dependent when deployment settings mature.
app = FastAPI(
    title=settings.app_name,
    summary="Phishing threat detection and analysis API",
    version=settings.app_version,
    debug=settings.debug,
    lifespan=lifespan,
    docs_url="/docs" if settings.docs_enabled else None,
    redoc_url="/redoc" if settings.docs_enabled else None,
    description=(
        "PhishSense provides APIs for detecting, analyzing, and monitoring "
        "phishing threats."
    ),
    contact={
        "name": "PhishSense Team",
        "email": "support@phishsense.example",
    },
    license_info={
        "name": "Apache 2.0",
        "identifier": "Apache-2.0",
        "url": "https://www.apache.org/licenses/LICENSE-2.0.html",
    },
    openapi_tags=[
        {
            "name": "Health",
            "description": "Service health, readiness, and availability checks.",
        },
        {
            "name": "Authentication",
            "description": "Authentication and access control operations.",
        },
        {
            "name": "Scans",
            "description": "Authenticated scan history operations.",
        },
        {
            "name": "Prediction",
            "description": "Phishing threat prediction operations.",
        },
        {
            "name": "Realtime",
            "description": "Real-time browser extension page scanning operations.",
        },
        {
            "name": "Timeline",
            "description": "Continuous tab monitoring events and scan timelines.",
        },
        {
            "name": "Analytics",
            "description": "Threat metrics, trends, and analytical insights.",
        },
    ],
)


# Register request tracing before CORS so CORS headers wrap outer responses.
app.add_middleware(RequestMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=settings.cors_origin_regex,
    allow_credentials=settings.cors_allow_credentials,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "X-Request-ID"],
)


# Register one consistent JSON error contract for all application failures.
register_exception_handlers(app)


# Register versioned API routes separately from application-level endpoints.
app.include_router(v1_router)


# Provide a lightweight endpoint for confirming that the API is running.
@app.get(
    "/",
    summary="Get API status",
    description="Return the application name, runtime status, and API version.",
    tags=["Health"],
)
def root():
    return {
        "application": settings.app_name,
        "status": "running",
        "version": settings.app_version,
    }

from typing import Any

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.core.lifespan import check_database_readiness
from app.core.settings import get_settings
from app.ml.model_loader import ModelLoader


router = APIRouter()


@router.get(
    "/health",
    summary="Check API health",
    description="Return a healthy status when the PhishSense API is available.",
    tags=["Health"],
)
def health() -> dict[str, str]:
    """Return the current liveness status for the PhishSense API."""
    settings = get_settings()
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
    }


@router.get(
    "/health/ready",
    summary="Check API readiness",
    description="Verify database connectivity, authentication key configuration, and model availability.",
    tags=["Health"],
)
def readiness() -> JSONResponse:
    """Return service readiness across configuration, database, and model."""
    settings = get_settings()
    secret_configured = bool(settings.secret_key)
    database_ok, database_detail = check_database_readiness(settings.database_url)
    model_ok, model_detail = ModelLoader().check_readiness()

    checks: dict[str, dict[str, Any]] = {
        "configuration": {
            "ok": secret_configured,
            **({} if secret_configured else {"detail": "SECRET_KEY is not configured."}),
        },
        "database": {
            "ok": database_ok,
            **({} if database_ok else {"detail": database_detail}),
        },
        "model": {
            "ok": model_ok,
            **({} if model_ok else {"detail": model_detail}),
        },
    }
    all_ready = secret_configured and database_ok and model_ok
    return JSONResponse(
        status_code=(
            status.HTTP_200_OK
            if all_ready
            else status.HTTP_503_SERVICE_UNAVAILABLE
        ),
        content={
            "status": "ready" if all_ready else "not_ready",
            "service": settings.app_name,
            "version": settings.app_version,
            "checks": checks,
        },
    )
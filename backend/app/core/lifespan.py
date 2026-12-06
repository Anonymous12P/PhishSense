from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
import logging

from sqlalchemy import create_engine, pool, text
from sqlalchemy.exc import SQLAlchemyError

from app.core.logger import LOGGER_NAME, setup_logging
from app.core.settings import get_settings
from app.db.session import engine
from app.ml.model_loader import ModelLoader


def check_database_readiness(
    database_url: str | None,
    timeout_seconds: int = 2,
) -> tuple[bool, str | None]:
    """Verify database connectivity quickly without blocking startup or probes."""
    if not database_url:
        return False, "DATABASE_URL is not configured."

    connect_args = (
        {"connect_timeout": timeout_seconds}
        if database_url.startswith("postgresql")
        else {}
    )
    probe_engine = create_engine(
        database_url,
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )
    try:
        with probe_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True, None
    except SQLAlchemyError as exc:
        logging.getLogger(LOGGER_NAME).warning("Database readiness check failed: %s", exc)
        return False, "Database connection failed."
    finally:
        probe_engine.dispose()


@asynccontextmanager
async def lifespan(_: object) -> AsyncIterator[None]:
    """Manage application startup checks and shutdown cleanup for FastAPI."""
    settings = get_settings()
    logger = setup_logging(settings.log_level)
    logger.info(
        "Starting %s v%s (environment=%s)...",
        settings.app_name,
        settings.app_version,
        settings.environment,
    )

    for warning in settings.validate_startup():
        logger.warning("Startup configuration warning: %s", warning)

    db_ready, db_error = check_database_readiness(settings.database_url)
    if db_ready:
        logger.info("Database readiness check passed.")
    else:
        logger.warning("Database readiness check failed during startup: %s", db_error)

    model_ready, model_error = ModelLoader().check_readiness()
    if model_ready:
        logger.info("Model readiness check passed.")
    else:
        logger.warning(
            "Model readiness check failed during startup (%s). "
            "Prediction requests will return 503 until the model is available.",
            model_error,
        )

    try:
        yield
    finally:
        from app.api.dependencies.prediction import close_shared_capture_service

        await close_shared_capture_service()
        engine.dispose()
        logger.info("Stopping %s...", settings.app_name)
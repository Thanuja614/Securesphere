"""FastAPI application factory for SecureSphere."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import SecurityContextMiddleware
from app.core.rate_limiter import RateLimitMiddleware

logger = get_logger("securesphere.app")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize structured logging and emit lifecycle telemetry."""
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    logger.info(
        "application_startup",
        extra={
            "event_type": "system_lifecycle",
            "metadata": {"environment": settings.app_env, "version": __version__},
        },
    )
    yield
    logger.info(
        "application_shutdown",
        extra={"event_type": "system_lifecycle"},
    )


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure a SecureSphere FastAPI instance."""
    settings = settings_override or get_settings()
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=__version__,
        description=(
            "Enterprise Cybersecurity Management, Threat Detection, "
            "and Security Intelligence Platform"
        ),
        docs_url=f"{settings.api_v1_prefix}/docs",
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings
    if settings_override is not None:
        app.dependency_overrides[get_settings] = lambda: settings_override

    app.add_middleware(RateLimitMiddleware, use_memory_fallback=(settings.app_env == "test"))
    app.add_middleware(SecurityContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Organization-ID"],
    )

    register_exception_handlers(app)
    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()

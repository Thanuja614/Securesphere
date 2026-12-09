"""Health, liveness, and readiness endpoints for container orchestration and SOC monitoring."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import __version__
from app.core.config import Settings, get_settings
from app.db.session import check_database_connection, get_db

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("", summary="Platform health summary")
async def health_check(settings: Settings = Depends(get_settings)) -> dict:
    """Return service metadata and defensive runtime status."""
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": __version__,
        "environment": settings.app_env,
        "timestamp": datetime.now(UTC).isoformat(),
    }


@router.get("/live", summary="Liveness probe")
async def liveness_probe() -> dict[str, str]:
    """Lightweight liveness indicator."""
    return {"status": "alive"}


@router.get("/ready", summary="Readiness probe")
async def readiness_probe(
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> dict:
    """Report subsystem configuration and database connectivity readiness."""
    db_ok = check_database_connection(db)
    return {
        "status": "ready" if db_ok else "degraded",
        "database": "connected" if db_ok else "unreachable",
        "environment": settings.app_env,
        "api_prefix": settings.api_v1_prefix,
        "timestamp": datetime.now(UTC).isoformat(),
    }

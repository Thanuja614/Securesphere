"""Security Log Ingestion, Search, Retention, and Analytics API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.logs import (
    LogIngestRequest,
    LogIngestResponse,
    LogSourceCreate,
    LogSourceResponse,
    LogStatsResponse,
    SecurityEventResponse,
)
from app.services import log_service

router = APIRouter(prefix="/logs", tags=["Security Log Management"])


@router.get("/sources", response_model=list[LogSourceResponse])
def list_sources(
    principal: CurrentPrincipal = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
) -> list[LogSourceResponse]:
    return log_service.list_log_sources(db, principal.organization_id)


@router.post("/sources", response_model=LogSourceResponse, status_code=status.HTTP_201_CREATED)
def create_source(
    payload: LogSourceCreate,
    principal: CurrentPrincipal = Depends(require_permission("logs:ingest")),
    db: Session = Depends(get_db),
) -> LogSourceResponse:
    return log_service.create_log_source(db, principal.organization_id, payload, actor=principal.user)


@router.post("/ingest", response_model=LogIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_logs(
    payload: LogIngestRequest,
    principal: CurrentPrincipal = Depends(require_permission("logs:ingest")),
    db: Session = Depends(get_db),
) -> LogIngestResponse:
    return log_service.ingest_logs(db, principal.organization_id, payload)


@router.get("/events", response_model=PaginatedResponse[SecurityEventResponse])
def search_events(
    query: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    source_ip: str | None = None,
    actor_username: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[SecurityEventResponse]:
    items, total, total_pages = log_service.search_security_events(
        db,
        principal.organization_id,
        query=query,
        category=category,
        severity=severity,
        source_ip=source_ip,
        actor_username=actor_username,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/stats", response_model=LogStatsResponse)
def log_stats(
    principal: CurrentPrincipal = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
) -> LogStatsResponse:
    return log_service.get_log_stats(db, principal.organization_id)


@router.post("/retention/enforce")
def run_retention(
    principal: CurrentPrincipal = Depends(require_permission("logs:ingest")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    purged = log_service.enforce_retention_policies(db, principal.organization_id)
    return {"purged_events": purged}

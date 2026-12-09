"""Passive Network Security Monitoring and PCAP Metadata API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.core.exceptions import ValidationError
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.network import (
    NetworkFlowBatchRequest,
    NetworkFlowResponse,
    NetworkSummaryResponse,
)
from app.services import network_service

router = APIRouter(prefix="/network", tags=["Network Security Monitoring"])


@router.get("/summary", response_model=NetworkSummaryResponse)
def network_summary(
    principal: CurrentPrincipal = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
) -> NetworkSummaryResponse:
    return network_service.get_network_summary(db, principal.organization_id)


@router.get("/flows", response_model=PaginatedResponse[NetworkFlowResponse])
def list_flows(
    protocol: str | None = None,
    anomalous_only: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("logs:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[NetworkFlowResponse]:
    items, total, total_pages = network_service.list_network_flows(
        db,
        principal.organization_id,
        protocol=protocol,
        anomalous_only=anomalous_only,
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


@router.post("/ingest-flows", status_code=status.HTTP_201_CREATED)
def ingest_flows(
    payload: NetworkFlowBatchRequest,
    principal: CurrentPrincipal = Depends(require_permission("logs:ingest")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return network_service.ingest_network_flows(db, principal.organization_id, payload)


@router.post("/analyze-pcap", status_code=status.HTTP_201_CREATED)
async def analyze_pcap(
    file: UploadFile = File(...),
    principal: CurrentPrincipal = Depends(require_permission("logs:ingest")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    raw = await file.read()
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise ValidationError("PCAP file must be non-empty and under 25 MB.")
    return network_service.ingest_pcap_capture(db, principal.organization_id, raw)

"""SOC Operations Overview Dashboard API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, get_current_principal
from app.db.session import get_db
from app.schemas.dashboard import DashboardOverviewResponse
from app.services.dashboard_service import get_soc_dashboard_overview

router = APIRouter(prefix="/dashboard", tags=["SOC Operations Dashboard"])


@router.get("/overview", response_model=DashboardOverviewResponse)
def soc_overview(
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> DashboardOverviewResponse:
    return get_soc_dashboard_overview(db, principal.organization_id)

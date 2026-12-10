"""Enterprise Expansion API routes: CSPM/Container, DLP/Secrets, Forensics, TPRM, API Security."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.expansion import (
    ApiInventoryCreate,
    ApiInventoryResponse,
    CloudPostureCreate,
    CloudPostureResponse,
    CustodyEventCreate,
    CustodyEventResponse,
    DlpEventResponse,
    DlpScanRequest,
    ForensicCaseCreate,
    ForensicCaseResponse,
    VendorRiskCreate,
    VendorRiskResponse,
)
from app.services import expansion_service

router = APIRouter(prefix="/expansion", tags=["Enterprise Security Expansion"])


@router.get("/cloud-posture", response_model=list[CloudPostureResponse])
def list_cloud_posture(
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[CloudPostureResponse]:
    return expansion_service.list_cloud_postures(db, principal.organization_id)


@router.post("/cloud-posture", response_model=CloudPostureResponse, status_code=status.HTTP_201_CREATED)
def evaluate_cloud_posture(
    payload: CloudPostureCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> CloudPostureResponse:
    return expansion_service.check_cloud_posture(db, principal.organization_id, payload)


@router.get("/dlp/events", response_model=list[DlpEventResponse])
def list_dlp_findings(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[DlpEventResponse]:
    return expansion_service.list_dlp_events(db, principal.organization_id)


@router.post("/dlp/scan", response_model=list[DlpEventResponse], status_code=status.HTTP_201_CREATED)
def scan_dlp_secrets(
    payload: DlpScanRequest,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> list[DlpEventResponse]:
    return expansion_service.run_dlp_secret_scan(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("/forensics/cases", response_model=list[ForensicCaseResponse])
def list_forensic_cases(
    principal: CurrentPrincipal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> list[ForensicCaseResponse]:
    return expansion_service.list_forensic_cases(db, principal.organization_id)


@router.post("/forensics/cases", response_model=ForensicCaseResponse, status_code=status.HTTP_201_CREATED)
def create_forensic_case(
    payload: ForensicCaseCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> ForensicCaseResponse:
    return expansion_service.create_forensic_case(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post(
    "/forensics/cases/{case_id}/custody",
    response_model=CustodyEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_custody_event(
    case_id: uuid.UUID,
    payload: CustodyEventCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> CustodyEventResponse:
    return expansion_service.add_chain_of_custody(
        db,
        principal.organization_id,
        case_id,
        payload,
        actor=principal.user,
    )


@router.get("/tprm/vendors", response_model=list[VendorRiskResponse])
def list_vendors(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[VendorRiskResponse]:
    return expansion_service.list_vendor_risks(db, principal.organization_id)


@router.post("/tprm/vendors", response_model=VendorRiskResponse, status_code=status.HTTP_201_CREATED)
def register_vendor(
    payload: VendorRiskCreate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> VendorRiskResponse:
    return expansion_service.register_vendor_risk(db, principal.organization_id, payload)


@router.get("/api-inventory", response_model=list[ApiInventoryResponse])
def list_api_endpoints(
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[ApiInventoryResponse]:
    return expansion_service.list_api_inventory(db, principal.organization_id)


@router.post("/api-inventory", response_model=ApiInventoryResponse, status_code=status.HTTP_201_CREATED)
def register_api_endpoint(
    payload: ApiInventoryCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> ApiInventoryResponse:
    return expansion_service.register_api_inventory(db, principal.organization_id, payload)

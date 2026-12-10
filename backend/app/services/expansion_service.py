"""Enterprise Expansion services: CSPM, Container, DLP/Secrets, Forensics, TPRM, API Security."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.engines.dlp_secrets_scanner import (
    evaluate_cloud_container_posture,
    scan_text_for_dlp_and_secrets,
)
from app.models.expansion import (
    ApiEndpointInventory,
    ChainOfCustodyEvent,
    CloudResourcePosture,
    DlpPolicyEvent,
    ForensicCase,
    VendorRiskRecord,
)
from app.models.iam import User
from app.repositories.base import TenantRepository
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
from app.services.audit_service import record_audit_event

_case_repo = TenantRepository(ForensicCase, "ForensicCase")


def check_cloud_posture(
    db: Session,
    organization_id: uuid.UUID,
    payload: CloudPostureCreate,
) -> CloudPostureResponse:
    status, findings = evaluate_cloud_container_posture(
        is_public=payload.is_public,
        encryption_enabled=payload.encryption_enabled,
        privileged_container=payload.privileged_container,
    )
    row = CloudResourcePosture(
        organization_id=organization_id,
        provider=payload.provider,
        resource_type=payload.resource_type,
        resource_identifier=payload.resource_identifier,
        region=payload.region,
        is_public=payload.is_public,
        encryption_enabled=payload.encryption_enabled,
        privileged_container=payload.privileged_container,
        posture_status=status,
        findings=findings,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return CloudPostureResponse.model_validate(row, from_attributes=True)


def list_cloud_postures(db: Session, organization_id: uuid.UUID) -> list[CloudPostureResponse]:
    rows = db.scalars(
        select(CloudResourcePosture)
        .where(CloudResourcePosture.organization_id == organization_id)
        .order_by(CloudResourcePosture.created_at.desc())
    ).all()
    return [CloudPostureResponse.model_validate(r, from_attributes=True) for r in rows]


def run_dlp_secret_scan(
    db: Session,
    organization_id: uuid.UUID,
    payload: DlpScanRequest,
    *,
    actor: User,
) -> list[DlpEventResponse]:
    findings = scan_text_for_dlp_and_secrets(payload.content_sample)
    created: list[DlpPolicyEvent] = []
    for f in findings:
        row = DlpPolicyEvent(
            organization_id=organization_id,
            source_location=payload.source_location,
            channel=payload.channel,
            finding_type=f.finding_type,
            severity=f.severity,
            redacted_excerpt=f.redacted_excerpt,
        )
        db.add(row)
        created.append(row)
    if created:
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            action="dlp.secrets.detected",
            resource_type="dlp_event",
            details={"source": payload.source_location, "findings": len(created)},
        )
    db.commit()
    for row in created:
        db.refresh(row)
    return [DlpEventResponse.model_validate(r, from_attributes=True) for r in created]


def create_forensic_case(
    db: Session,
    organization_id: uuid.UUID,
    payload: ForensicCaseCreate,
    *,
    actor: User,
) -> ForensicCaseResponse:
    count = int(
        db.scalar(
            select(func.count(ForensicCase.id)).where(ForensicCase.organization_id == organization_id)
        )
        or 0
    )
    case = ForensicCase(
        organization_id=organization_id,
        case_number=f"FOR-{count + 1:04d}",
        title=payload.title,
        lead_examiner_email=actor.email,
        summary=payload.summary,
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    return ForensicCaseResponse(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        lead_examiner_email=case.lead_examiner_email,
        status=case.status,
        summary=case.summary,
        custody_events=[],
        created_at=case.created_at,
    )


def add_chain_of_custody(
    db: Session,
    organization_id: uuid.UUID,
    case_id: uuid.UUID,
    payload: CustodyEventCreate,
    *,
    actor: User,
) -> CustodyEventResponse:
    case = _case_repo.get_or_404(db, organization_id, case_id)
    ev = ChainOfCustodyEvent(
        organization_id=organization_id,
        case_id=case.id,
        artifact_label=payload.artifact_label,
        artifact_sha256=payload.artifact_sha256.lower(),
        action=payload.action,
        custodian_email=actor.email,
        notes=payload.notes,
        occurred_at=datetime.now(UTC),
    )
    db.add(ev)
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="forensics.custody.recorded",
        resource_type="forensic_case",
        resource_id=str(case.id),
        details={"action": payload.action, "sha256": ev.artifact_sha256},
    )
    db.commit()
    db.refresh(ev)
    return CustodyEventResponse.model_validate(ev, from_attributes=True)


def register_vendor_risk(
    db: Session,
    organization_id: uuid.UUID,
    payload: VendorRiskCreate,
) -> VendorRiskResponse:
    tier_score = {"restricted": 85.0, "confidential": 65.0, "internal": 35.0, "public": 15.0}.get(
        payload.data_access_tier, 40.0
    )
    risk = max(10.0, tier_score - (18.0 if payload.soc2_verified else 0.0))
    status = "approved" if payload.soc2_verified and risk < 60.0 else "review_required"
    row = VendorRiskRecord(
        organization_id=organization_id,
        vendor_name=payload.vendor_name,
        service_category=payload.service_category,
        data_access_tier=payload.data_access_tier,
        inherent_risk_score=risk,
        assessment_status=status,
        soc2_verified=payload.soc2_verified,
        notes=payload.notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return VendorRiskResponse.model_validate(row, from_attributes=True)


def register_api_inventory(
    db: Session,
    organization_id: uuid.UUID,
    payload: ApiInventoryCreate,
) -> ApiInventoryResponse:
    findings: list[str] = []
    if not payload.tls_enforced:
        findings.append("TLS transport encryption is not enforced")
    if payload.auth_scheme.lower() in {"none", "anonymous"}:
        findings.append("API endpoint lacks authentication enforcement")
    if payload.rate_limit_rpm == 0:
        findings.append("No API rate limiting configured")
    row = ApiEndpointInventory(
        organization_id=organization_id,
        service_name=payload.service_name,
        base_url=payload.base_url,
        auth_scheme=payload.auth_scheme,
        tls_enforced=payload.tls_enforced,
        rate_limit_rpm=payload.rate_limit_rpm,
        risk_findings=findings,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return ApiInventoryResponse.model_validate(row, from_attributes=True)


def list_dlp_events(db: Session, organization_id: uuid.UUID) -> list[DlpEventResponse]:
    rows = db.scalars(
        select(DlpPolicyEvent)
        .where(DlpPolicyEvent.organization_id == organization_id)
        .order_by(DlpPolicyEvent.created_at.desc())
    ).all()
    return [DlpEventResponse.model_validate(r, from_attributes=True) for r in rows]


def list_forensic_cases(db: Session, organization_id: uuid.UUID) -> list[ForensicCaseResponse]:
    cases = db.scalars(
        select(ForensicCase)
        .where(ForensicCase.organization_id == organization_id)
        .order_by(ForensicCase.created_at.desc())
    ).all()
    results: list[ForensicCaseResponse] = []
    for case in cases:
        events = db.scalars(
            select(ChainOfCustodyEvent)
            .where(ChainOfCustodyEvent.case_id == case.id)
            .order_by(ChainOfCustodyEvent.occurred_at.asc())
        ).all()
        results.append(
            ForensicCaseResponse(
                id=case.id,
                case_number=case.case_number,
                title=case.title,
                lead_examiner_email=case.lead_examiner_email,
                status=case.status,
                summary=case.summary,
                custody_events=[
                    CustodyEventResponse.model_validate(e, from_attributes=True) for e in events
                ],
                created_at=case.created_at,
            )
        )
    return results


def list_vendor_risks(db: Session, organization_id: uuid.UUID) -> list[VendorRiskResponse]:
    rows = db.scalars(
        select(VendorRiskRecord)
        .where(VendorRiskRecord.organization_id == organization_id)
        .order_by(VendorRiskRecord.inherent_risk_score.desc())
    ).all()
    return [VendorRiskResponse.model_validate(r, from_attributes=True) for r in rows]


def list_api_inventory(db: Session, organization_id: uuid.UUID) -> list[ApiInventoryResponse]:
    rows = db.scalars(
        select(ApiEndpointInventory)
        .where(ApiEndpointInventory.organization_id == organization_id)
        .order_by(ApiEndpointInventory.created_at.desc())
    ).all()
    return [ApiInventoryResponse.model_validate(r, from_attributes=True) for r in rows]

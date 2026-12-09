"""Services for Attack Surface Management, Security Configuration Drift, and Consent Endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import ScopeViolationError, ValidationError
from app.models.enterprise_ops import (
    EndpointAgentRecord,
    ExternalExposureRecord,
    SecurityConfigBaseline,
)
from app.models.iam import User
from app.models.organization import Organization
from app.schemas.enterprise_ops import (
    ConfigBaselineCreate,
    ConfigBaselineResponse,
    EndpointAgentRegisterRequest,
    EndpointAgentResponse,
    ExternalExposureCreate,
    ExternalExposureResponse,
)
from app.services.audit_service import record_audit_event


def register_external_exposure(
    db: Session,
    organization_id: uuid.UUID,
    payload: ExternalExposureCreate,
    *,
    actor: User,
) -> ExternalExposureResponse:
    org = db.get(Organization, organization_id)
    allowed_csv = org.authorized_domains_csv if org else ""
    allowed = [d.strip().lower() for d in allowed_csv.split(",") if d.strip()]
    dom = payload.domain.strip().lower()
    if allowed and dom not in allowed and not any(dom.endswith(f".{a}") for a in allowed):
        raise ScopeViolationError(
            "Domain is not listed in organization authorized_domains_csv.",
            details={"domain": dom},
        )

    risk = "low"
    alert_active = False
    now = datetime.now(UTC)
    if payload.port in {21, 22, 23, 3389, 5432, 6379, 27017}:
        risk = "high"
        alert_active = True
    if payload.tls_cert_expires_at is not None:
        exp = (
            payload.tls_cert_expires_at
            if payload.tls_cert_expires_at.tzinfo
            else payload.tls_cert_expires_at.replace(tzinfo=UTC)
        )
        if (exp - now).days <= 14:
            risk = "high"
            alert_active = True

    row = ExternalExposureRecord(
        organization_id=organization_id,
        domain=dom,
        subdomain=payload.subdomain.strip().lower(),
        exposed_service=payload.exposed_service,
        port=payload.port,
        tls_cert_expires_at=payload.tls_cert_expires_at,
        exposure_risk=risk,
        change_alert_active=alert_active,
        notes=payload.notes,
    )
    db.add(row)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="asm.exposure.recorded",
        resource_type="external_exposure",
        resource_id=str(row.id),
    )
    db.commit()
    db.refresh(row)
    return ExternalExposureResponse.model_validate(row, from_attributes=True)


def list_external_exposures(
    db: Session,
    organization_id: uuid.UUID,
) -> list[ExternalExposureResponse]:
    rows = db.scalars(
        select(ExternalExposureRecord)
        .where(ExternalExposureRecord.organization_id == organization_id)
        .order_by(ExternalExposureRecord.created_at.desc())
    ).all()
    return [ExternalExposureResponse.model_validate(r, from_attributes=True) for r in rows]


def record_config_baseline_check(
    db: Session,
    organization_id: uuid.UUID,
    payload: ConfigBaselineCreate,
) -> ConfigBaselineResponse:
    drift = payload.expected_value.strip() != payload.actual_value.strip()
    row = SecurityConfigBaseline(
        organization_id=organization_id,
        asset_id=payload.asset_id,
        baseline_name=payload.baseline_name,
        control_key=payload.control_key,
        expected_value=payload.expected_value,
        actual_value=payload.actual_value,
        drift_detected=drift,
        compliance_status="non_compliant" if drift else "compliant",
        remediation_step=payload.remediation_step
        or (f"Align {payload.control_key} to '{payload.expected_value}'." if drift else ""),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return ConfigBaselineResponse.model_validate(row, from_attributes=True)


def list_config_baselines(
    db: Session,
    organization_id: uuid.UUID,
    *,
    drift_only: bool = False,
) -> list[ConfigBaselineResponse]:
    stmt = select(SecurityConfigBaseline).where(
        SecurityConfigBaseline.organization_id == organization_id
    )
    if drift_only:
        stmt = stmt.where(SecurityConfigBaseline.drift_detected.is_(True))
    rows = db.scalars(stmt.order_by(SecurityConfigBaseline.created_at.desc())).all()
    return [ConfigBaselineResponse.model_validate(r, from_attributes=True) for r in rows]


def register_endpoint_agent(
    db: Session,
    organization_id: uuid.UUID,
    payload: EndpointAgentRegisterRequest,
    *,
    actor: User,
) -> EndpointAgentResponse:
    if not payload.consent_verified:
        raise ValidationError(
            "Explicit user/organizational consent verification is required for endpoint monitoring.",
        )

    patch_risk = 45.0 if payload.os_patch_level.lower() in {"outdated", "critical_missing"} else 12.0
    health = "degraded" if patch_risk > 30.0 else "healthy"

    row = EndpointAgentRecord(
        organization_id=organization_id,
        asset_id=payload.asset_id,
        hostname=payload.hostname.lower(),
        agent_version=payload.agent_version,
        consent_verified=True,
        telemetry_scope=payload.telemetry_scope,
        health_status=health,
        os_patch_level=payload.os_patch_level,
        risk_score=patch_risk,
        last_heartbeat_at=datetime.now(UTC),
    )
    db.add(row)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="endpoint.agent.registered",
        resource_type="endpoint_agent",
        resource_id=str(row.id),
        details={"hostname": row.hostname, "scope": row.telemetry_scope},
    )
    db.commit()
    db.refresh(row)
    return EndpointAgentResponse.model_validate(row, from_attributes=True)


def list_endpoint_agents(db: Session, organization_id: uuid.UUID) -> list[EndpointAgentResponse]:
    rows = db.scalars(
        select(EndpointAgentRecord)
        .where(EndpointAgentRecord.organization_id == organization_id)
        .order_by(EndpointAgentRecord.last_heartbeat_at.desc())
    ).all()
    return [EndpointAgentResponse.model_validate(r, from_attributes=True) for r in rows]

"""Attack Surface Management, Configuration Baselines, and Consent-Based Endpoint models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class ExternalExposureRecord(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Authorized external domain/subdomain exposure and TLS certificate tracking."""

    __tablename__ = "external_exposure_records"

    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    subdomain: Mapped[str] = mapped_column(String(255), nullable=False)
    exposed_service: Mapped[str] = mapped_column(String(64), nullable=False, default="https")
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    tls_cert_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    exposure_risk: Mapped[str] = mapped_column(String(16), nullable=False, default="low", index=True)
    change_alert_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class SecurityConfigBaseline(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security configuration baseline check and drift detection record."""

    __tablename__ = "security_config_baselines"

    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    baseline_name: Mapped[str] = mapped_column(String(120), nullable=False)
    control_key: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    expected_value: Mapped[str] = mapped_column(String(255), nullable=False)
    actual_value: Mapped[str] = mapped_column(String(255), nullable=False)
    drift_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    compliance_status: Mapped[str] = mapped_column(String(24), nullable=False, default="compliant")
    remediation_step: Mapped[str] = mapped_column(Text, nullable=False, default="")


class EndpointAgentRecord(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Transparent, consent-based endpoint security agent inventory and health record."""

    __tablename__ = "endpoint_agent_records"

    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    consent_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    telemetry_scope: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
        default="inventory,patches,health",
    )
    health_status: Mapped[str] = mapped_column(String(24), nullable=False, default="healthy", index=True)
    os_patch_level: Mapped[str] = mapped_column(String(64), nullable=False, default="current")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=15.0)
    last_heartbeat_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

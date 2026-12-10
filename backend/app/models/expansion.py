"""Enterprise Expansion models: CSPM/Container, DLP/Secrets, Digital Forensics, TPRM, API Security."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class CloudResourcePosture(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Cloud Security Posture Management (CSPM) & Container Security check record."""

    __tablename__ = "cloud_resource_postures"

    provider: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_identifier: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    region: Mapped[str] = mapped_column(String(48), nullable=False, default="us-east-1")
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    encryption_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    privileged_container: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    posture_status: Mapped[str] = mapped_column(String(24), nullable=False, default="compliant", index=True)
    findings: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class DlpPolicyEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Data Loss Prevention (DLP) & Authorized Repository Secret Exposure finding."""

    __tablename__ = "dlp_policy_events"

    source_location: Mapped[str] = mapped_column(String(255), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="repository", index=True)
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high", index=True)
    redacted_excerpt: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)


class ForensicCase(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Digital Forensics investigation case with immutable chain-of-custody ledger."""

    __tablename__ = "forensic_cases"

    case_number: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    lead_examiner_email: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")

    custody_events: Mapped[list[ChainOfCustodyEvent]] = relationship(
        back_populates="forensic_case",
        cascade="all, delete-orphan",
        order_by="ChainOfCustodyEvent.occurred_at",
    )


class ChainOfCustodyEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Evidence chain-of-custody transfer and SHA-256 integrity verification entry."""

    __tablename__ = "chain_of_custody_events"

    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("forensic_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    artifact_label: Mapped[str] = mapped_column(String(160), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    custodian_email: Mapped[str] = mapped_column(String(255), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    forensic_case: Mapped[ForensicCase] = relationship(back_populates="custody_events")


class VendorRiskRecord(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Third-Party Risk Management (TPRM) & Vendor Security Assessment record."""

    __tablename__ = "vendor_risk_records"

    vendor_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    service_category: Mapped[str] = mapped_column(String(80), nullable=False)
    data_access_tier: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    inherent_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=40.0)
    assessment_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    soc2_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class ApiEndpointInventory(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Authorized API Security Inventory and Authentication/TLS Posture tracker."""

    __tablename__ = "api_endpoint_inventory"

    service_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    base_url: Mapped[str] = mapped_column(String(255), nullable=False)
    auth_scheme: Mapped[str] = mapped_column(String(48), nullable=False, default="oauth2_jwt")
    tls_enforced: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rate_limit_rpm: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    risk_findings: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

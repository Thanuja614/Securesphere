"""Vulnerability Inventory and Asset-CVE Mapping relational models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class Vulnerability(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """CVE record imported from offline feeds or registered by vulnerability analysts."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("organization_id", "cve_id", name="uq_vulns_org_cve"),)

    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cvss_v3_score: Mapped[float] = mapped_column(Float, nullable=False, default=5.0, index=True)
    cvss_vector: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", index=True)
    affected_product: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    affected_version_prefix: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    fixed_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    exploit_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    asset_findings: Mapped[list[AssetVulnerability]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
    )


class AssetVulnerability(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Maps a vulnerability to an affected asset and tracks patch verification & aging."""

    __tablename__ = "asset_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("asset_id", "vulnerability_id", name="uq_asset_vuln_pair"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    software_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("software_inventory.id", ondelete="SET NULL"),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0, index=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    remediated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    patch_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="asset_findings")

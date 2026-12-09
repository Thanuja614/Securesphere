"""Authorized Asset Discovery, Inventory, Software, and Dependency Relationship models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, SoftDeleteMixin, TenantMixin, TimestampMixin, UUIDMixin


class AuthorizationScope(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Explicit organizational CIDR/domain authorization boundaries for defensive discovery."""

    __tablename__ = "authorization_scopes"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_auth_scopes_org_name"),)

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    cidr_ranges: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    allowed_domains: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    max_rate_per_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    approved_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class Asset(Base, UUIDMixin, TimestampMixin, TenantMixin, SoftDeleteMixin):
    """Authorized server, endpoint, cloud node, network appliance, or service asset."""

    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("organization_id", "hostname", name="uq_assets_org_hostname"),)

    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    mac_address: Mapped[str | None] = mapped_column(String(32), nullable=True)
    device_class: Mapped[str] = mapped_column(String(48), nullable=False, default="server", index=True)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="production")
    os_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Linux")
    os_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    owner_email: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    business_unit: Mapped[str] = mapped_column(String(120), nullable=False, default="Core Infrastructure")
    criticality_score: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=20.0)
    lifecycle_state: Mapped[str] = mapped_column(String(32), nullable=False, default="active", index=True)
    exposure: Mapped[str] = mapped_column(String(32), nullable=False, default="internal")
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    software_items: Mapped[list[SoftwareInventory]] = relationship(
        back_populates="asset",
        cascade="all, delete-orphan",
    )


class SoftwareInventory(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Installed software package record mapped with optional CPE URI for CVE correlation."""

    __tablename__ = "software_inventory"

    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vendor: Mapped[str] = mapped_column(String(120), nullable=False)
    product: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(80), nullable=False)
    cpe_uri: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    install_path: Mapped[str | None] = mapped_column(String(255), nullable=True)

    asset: Mapped[Asset] = relationship(back_populates="software_items")


class AssetRelationship(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Directed dependency or connectivity relationship between two authorized assets."""

    __tablename__ = "asset_relationships"
    __table_args__ = (
        UniqueConstraint(
            "source_asset_id",
            "target_asset_id",
            "relationship_type",
            name="uq_asset_rel_edge",
        ),
    )

    source_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False, default="depends_on")
    protocol_port: Mapped[str | None] = mapped_column(String(32), nullable=True)

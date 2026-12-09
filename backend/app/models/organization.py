"""Organization and password policy relational models."""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDMixin


class Organization(Base, UUIDMixin, TimestampMixin):
    """Tenant organization boundary for multi-organization security isolation."""

    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False, unique=True, index=True)
    industry: Mapped[str | None] = mapped_column(String(80), nullable=True)
    tier: Mapped[str] = mapped_column(String(32), nullable=False, default="enterprise")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    authorized_domains_csv: Mapped[str] = mapped_column(Text, nullable=False, default="")

    password_policy: Mapped[PasswordPolicy | None] = relationship(
        back_populates="organization",
        uselist=False,
        cascade="all, delete-orphan",
    )


class PasswordPolicy(Base, UUIDMixin, TimestampMixin):
    """Per-organization password complexity and session security policy."""

    __tablename__ = "password_policies"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    min_length: Mapped[int] = mapped_column(Integer, nullable=False, default=12)
    require_uppercase: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    require_lowercase: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    require_digit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    require_symbol: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_age_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    history_count: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    mfa_required_for_admins: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    organization: Mapped[Organization] = relationship(back_populates="password_policy")

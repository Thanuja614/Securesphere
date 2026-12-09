"""Passive Network Flow Metadata and DNS Telemetry models."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class NetworkFlowEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Authorized passive network flow or lab PCAP metadata record."""

    __tablename__ = "network_flow_events"

    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_port: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default="TCP", index=True)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    bytes_received: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    dns_query: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    anomaly_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    capture_source: Mapped[str] = mapped_column(String(80), nullable=False, default="flow_telemetry")

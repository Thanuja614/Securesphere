"""Network Security Monitoring ingestion, passive PCAP parsing, and summary analytics service."""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.network_analyzer import analyze_pcap_bytes, score_flow_anomaly
from app.models.network import NetworkFlowEvent
from app.repositories.base import TenantRepository
from app.schemas.network import (
    NetworkFlowBatchRequest,
    NetworkFlowResponse,
    NetworkSummaryResponse,
)

_flow_repo = TenantRepository(NetworkFlowEvent, "NetworkFlowEvent")


def ingest_network_flows(
    db: Session,
    organization_id: uuid.UUID,
    payload: NetworkFlowBatchRequest,
) -> dict[str, int]:
    now = datetime.now(UTC)
    anomalous_count = 0

    for item in payload.flows:
        score, anomalous, reason = score_flow_anomaly(
            destination_port=item.destination_port,
            bytes_sent=item.bytes_sent,
            dns_query=item.dns_query,
        )
        if anomalous:
            anomalous_count += 1
        db.add(
            NetworkFlowEvent(
                organization_id=organization_id,
                observed_at=item.observed_at or now,
                source_ip=item.source_ip,
                destination_ip=item.destination_ip,
                destination_port=item.destination_port,
                protocol=item.protocol.upper(),
                bytes_sent=item.bytes_sent,
                bytes_received=item.bytes_received,
                packet_count=item.packet_count,
                dns_query=item.dns_query,
                anomaly_score=score,
                is_anomalous=anomalous,
                anomaly_reason=reason,
                capture_source=item.capture_source,
            )
        )

    db.commit()
    return {"ingested_flows": len(payload.flows), "anomalous_flows": anomalous_count}


def ingest_pcap_capture(
    db: Session,
    organization_id: uuid.UUID,
    pcap_bytes: bytes,
    *,
    capture_source: str = "authorized_pcap",
) -> dict[str, int]:
    records = analyze_pcap_bytes(pcap_bytes)
    anomalous_count = 0
    for rec in records:
        if rec.is_anomalous:
            anomalous_count += 1
        db.add(
            NetworkFlowEvent(
                organization_id=organization_id,
                observed_at=rec.observed_at,
                source_ip=rec.source_ip,
                destination_ip=rec.destination_ip,
                destination_port=rec.destination_port,
                protocol=rec.protocol,
                bytes_sent=rec.bytes_sent,
                bytes_received=rec.bytes_received,
                packet_count=rec.packet_count,
                dns_query=rec.dns_query,
                anomaly_score=rec.anomaly_score,
                is_anomalous=rec.is_anomalous,
                anomaly_reason=rec.anomaly_reason,
                capture_source=capture_source,
            )
        )
    db.commit()
    return {"extracted_flows": len(records), "anomalous_flows": anomalous_count}


def list_network_flows(
    db: Session,
    organization_id: uuid.UUID,
    *,
    protocol: str | None = None,
    anomalous_only: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[NetworkFlowResponse], int, int]:
    filters = []
    if protocol:
        filters.append(NetworkFlowEvent.protocol == protocol.upper())
    if anomalous_only:
        filters.append(NetworkFlowEvent.is_anomalous.is_(True))

    rows, total, total_pages = _flow_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=NetworkFlowEvent.observed_at.desc(),
    )
    return [NetworkFlowResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def get_network_summary(db: Session, organization_id: uuid.UUID) -> NetworkSummaryResponse:
    rows = list(
        db.scalars(
            select(NetworkFlowEvent).where(NetworkFlowEvent.organization_id == organization_id)
        ).all()
    )
    proto_counts: Counter[str] = Counter()
    talker_bytes: Counter[str] = Counter()
    sent_total = 0
    recv_total = 0
    anomalous_total = 0

    for row in rows:
        proto_counts[row.protocol] += 1
        talker_bytes[row.source_ip] += row.bytes_sent
        sent_total += row.bytes_sent
        recv_total += row.bytes_received
        if row.is_anomalous:
            anomalous_total += 1

    top_talkers = [
        {"source_ip": ip, "bytes_sent": b} for ip, b in talker_bytes.most_common(5)
    ]
    return NetworkSummaryResponse(
        total_flows=len(rows),
        anomalous_flows=anomalous_total,
        total_bytes_sent=sent_total,
        total_bytes_received=recv_total,
        protocol_distribution=dict(proto_counts),
        top_talkers=top_talkers,
    )

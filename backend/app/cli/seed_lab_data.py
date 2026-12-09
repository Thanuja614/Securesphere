"""Deterministic safe synthetic lab data seeder for SecureSphere demonstrations and E2E verification."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.session import build_engine, build_session_factory
from app.models.organization import Organization
from app.schemas.assets import AssetCreateRequest, AuthorizationScopeCreate, SoftwareItemCreate
from app.schemas.auth import BootstrapOrganizationRequest
from app.schemas.incidents import IncidentCreateRequest
from app.schemas.logs import LogIngestRequest, LogSourceCreate
from app.schemas.network import NetworkFlowBatchRequest, NetworkFlowIngestItem
from app.schemas.threat_intel import ThreatIndicatorCreate
from app.schemas.vulnerabilities import VulnerabilityCreate, VulnerabilityFeedImportRequest
from app.services import (
    asset_service,
    auth_service,
    detection_service,
    incident_service,
    log_service,
    network_service,
    threat_intel_service,
    vulnerability_service,
)


def seed_demo_organization(
    db: Session,
    *,
    slug: str = "securesphere-lab",
    admin_password: str | None = None,
) -> dict[str, str]:
    """Populate a deterministic, safe lab organization with realistic SOC telemetry."""
    existing = db.scalar(select(Organization).where(Organization.slug == slug))
    if existing is not None:
        return {"organization_id": str(existing.id), "slug": slug, "status": "already_seeded"}

    password = admin_password or os.environ.get("SECURESPHERE_SEED_PASSWORD", "LabSec!Admin#2026")
    org, admin = auth_service.bootstrap_organization_and_admin(
        db,
        BootstrapOrganizationRequest(
            organization_name="SecureSphere Lab Enterprise",
            organization_slug=slug,
            admin_email=f"ciso@{slug}.example.com",
            admin_full_name="Lab CISO Operator",
            password=password,
        ),
    )

    asset_service.create_authorization_scope(
        db,
        org.id,
        AuthorizationScopeCreate(
            name="Authorized Lab Subnet",
            cidr_ranges=["10.50.0.0/16"],
            allowed_domains=[f"{slug}.internal"],
            max_rate_per_sec=20,
        ),
        actor=admin,
    )

    asset = asset_service.register_asset(
        db,
        org.id,
        AssetCreateRequest(
            hostname=f"api-gw.{slug}.internal",
            ip_address="10.50.1.10",
            device_class="server",
            os_name="Ubuntu Linux",
            os_version="24.04 LTS",
            criticality_score=90,
            exposure="dmz",
        ),
        actor=admin,
    )
    asset_service.add_software_item(
        db,
        org.id,
        asset.id,
        SoftwareItemCreate(vendor="OpenSSL", product="openssl", version="3.0.7"),
    )

    vulnerability_service.import_vulnerability_feed(
        db,
        org.id,
        VulnerabilityFeedImportRequest(
            items=[
                VulnerabilityCreate(
                    cve_id="CVE-2024-9001",
                    title="OpenSSL 3.0.x TLS Extension Overread",
                    cvss_v3_score=9.1,
                    affected_product="openssl",
                    affected_version_prefix="3.0.",
                    fixed_version="3.0.15",
                    exploit_available=True,
                )
            ]
        ),
        actor=admin,
    )
    vulnerability_service.correlate_asset_vulnerabilities(db, org.id)

    src = log_service.create_log_source(
        db,
        org.id,
        LogSourceCreate(name="Lab Gateway Syslog", source_type="linux_auth", ingestion_format="json"),
        actor=admin,
    )
    auth_batch = [
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "action": "user_login",
            "outcome": "failure",
            "user": "svc_deploy",
            "src_ip": "198.51.100.77",
            "message": "Failed password for svc_deploy from 198.51.100.77",
        }
        for _ in range(5)
    ]
    log_service.ingest_logs(
        db,
        org.id,
        LogIngestRequest(log_source_id=src.id, log_format="json", raw_payload=json.dumps(auth_batch)),
    )
    detection_service.evaluate_detection_rules(db, org.id)

    threat_intel_service.create_indicator(
        db,
        org.id,
        ThreatIndicatorCreate(
            indicator_type="ipv4",
            value="198.51.100.77",
            threat_type="brute_force_scanner",
            confidence_score=88,
            expires_at=datetime.now(UTC) + timedelta(days=30),
        ),
        actor=admin,
    )

    network_service.ingest_network_flows(
        db,
        org.id,
        NetworkFlowBatchRequest(
            flows=[
                NetworkFlowIngestItem(
                    source_ip="10.50.1.10",
                    destination_ip="198.51.100.77",
                    destination_port=4444,
                    protocol="TCP",
                    bytes_sent=20480,
                )
            ]
        ),
    )

    incident_service.create_incident(
        db,
        org.id,
        IncidentCreateRequest(
            title="Investigate Repeated Auth Failures & Suspicious Egress",
            summary="Synthetic lab scenario linking brute-force auth attempts and unusual outbound port.",
            classification="credential_attack",
            severity="high",
            affected_asset_ids=[str(asset.id)],
        ),
        actor=admin,
    )
    return {"organization_id": str(org.id), "slug": slug, "status": "seeded"}


def main() -> None:
    """CLI entrypoint to initialize schema and seed deterministic lab data."""
    engine = build_engine()
    Base.metadata.create_all(bind=engine)
    factory = build_session_factory(engine)
    with factory() as db:
        result = seed_demo_organization(db)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

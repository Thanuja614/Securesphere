"""Versioned API v1 router registry."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    assets,
    auth,
    dashboard,
    detection,
    enterprise_ops,
    expansion,
    governance,
    health,
    iam,
    incidents,
    intelligence,
    logs,
    malware,
    ml_analytics,
    network,
    operations_suite,
    threat_intel,
    vulnerabilities,
)

api_v1_router = APIRouter()
api_v1_router.include_router(health.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(iam.router)
api_v1_router.include_router(assets.router)
api_v1_router.include_router(logs.router)
api_v1_router.include_router(detection.router)
api_v1_router.include_router(incidents.router)
api_v1_router.include_router(vulnerabilities.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(threat_intel.router)
api_v1_router.include_router(network.router)
api_v1_router.include_router(malware.router)
api_v1_router.include_router(ml_analytics.router)
api_v1_router.include_router(intelligence.router)
api_v1_router.include_router(enterprise_ops.router)
api_v1_router.include_router(governance.router)
api_v1_router.include_router(expansion.router)
api_v1_router.include_router(operations_suite.router)

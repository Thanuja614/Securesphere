"""Tests for core configuration, structured logging, exceptions, security headers, and health endpoints."""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.exceptions import ScopeViolationError
from app.core.logging import JsonLogFormatter, request_id_ctx
from app.main import create_app


def test_settings_parses_comma_separated_cors() -> None:
    settings = Settings(
        secret_key="a" * 32,
        cors_origins="https://soc.example.com, https://admin.example.com",
    )
    assert settings.cors_origins == ["https://soc.example.com", "https://admin.example.com"]


def test_health_endpoints_return_expected_payload_and_security_headers(client: TestClient) -> None:
    resp = client.get("/api/v1/health", headers={"X-Request-ID": "req-health-001"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["service"] == "SecureSphere"
    assert body["environment"] == "test"
    assert resp.headers["X-Request-ID"] == "req-health-001"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"

    live = client.get("/api/v1/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "alive"}

    ready = client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"


def test_domain_exception_handler_formats_error_envelope(test_settings: Settings) -> None:
    app = create_app(settings_override=test_settings)
    probe_router = APIRouter()

    @probe_router.get("/api/v1/_test-scope-violation")
    def trigger_scope_error() -> None:
        raise ScopeViolationError(
            "Target asset is outside authorized scan scope.",
            details={"asset": "10.9.9.9"},
        )

    app.include_router(probe_router)

    with TestClient(app) as client:
        resp = client.get("/api/v1/_test-scope-violation", headers={"X-Request-ID": "req-err-99"})
    assert resp.status_code == 403
    payload = resp.json()["error"]
    assert payload["code"] == "AUTHORIZED_SCOPE_VIOLATION"
    assert payload["message"] == "Target asset is outside authorized scan scope."
    assert payload["details"] == {"asset": "10.9.9.9"}
    assert payload["request_id"] == "req-err-99"


def test_json_log_formatter_includes_request_id_and_metadata() -> None:
    formatter = JsonLogFormatter()
    token = request_id_ctx.set("req-log-42")
    try:
        record = logging.LogRecord(
            name="securesphere.test",
            level=logging.WARNING,
            pathname=__file__,
            lineno=1,
            msg="suspicious_login_detected",
            args=(),
            exc_info=None,
        )
        record.event_type = "threat_alert"
        record.actor = "analyst@securesphere.local"
        record.metadata = {"ip": "192.0.2.10"}
        parsed = json.loads(formatter.format(record))
    finally:
        request_id_ctx.reset(token)

    assert parsed["level"] == "WARNING"
    assert parsed["message"] == "suspicious_login_detected"
    assert parsed["request_id"] == "req-log-42"
    assert parsed["event_type"] == "threat_alert"
    assert parsed["actor"] == "analyst@securesphere.local"
    assert parsed["metadata"] == {"ip": "192.0.2.10"}

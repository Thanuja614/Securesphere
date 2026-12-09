"""Tests for IsolationForest auth/network anomaly detection, XGBoost evaluation, and FP tracking."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "MLOps",
            "organization_slug": "mlops",
            "admin_email": "ml@mlops.example.com",
            "admin_full_name": "ML SecOps",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "mlops",
            "email": "ml@mlops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_ml_anomaly_detection_and_xgboost_model_evaluation(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Normal baseline auth users + 1 anomalous burst user across multiple IPs & off-hours
    events = []
    for i in range(1, 6):
        events.append(
            {
                "timestamp": "2026-12-09T14:00:00Z",
                "action": "user_login",
                "outcome": "success",
                "user": f"normal_user_{i}",
                "src_ip": f"10.10.1.{i}",
                "message": "Successful SSO login",
            }
        )
    for k in range(18):
        events.append(
            {
                "timestamp": "2026-12-09T02:15:00Z",
                "action": "user_login",
                "outcome": "failure",
                "user": "compromised_svc",
                "src_ip": f"198.51.100.{(k % 6) + 1}",
                "message": "Failed password for compromised_svc",
            }
        )

    ingest = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={"log_format": "json", "raw_payload": json.dumps(events)},
    )
    assert ingest.status_code == 201

    # Ingest network flows including one anomalous talker
    flow_resp = client.post(
        "/api/v1/network/ingest-flows",
        headers=headers,
        json={
            "flows": [
                {
                    "source_ip": f"10.10.1.{i}",
                    "destination_ip": "10.20.0.10",
                    "destination_port": 443,
                    "bytes_sent": 2048,
                }
                for i in range(1, 6)
            ]
            + [
                {
                    "source_ip": "10.10.9.99",
                    "destination_ip": "198.51.100.77",
                    "destination_port": 4444,
                    "bytes_sent": 85_000_000,
                }
            ]
        },
    )
    assert flow_resp.status_code == 201

    run = client.post("/api/v1/ml/detect-anomalies", headers=headers)
    assert run.status_code == 201
    summary = run.json()
    assert summary["auth_entities_scored"] == 6
    assert summary["network_entities_scored"] == 6
    assert summary["anomalies_detected"] >= 1

    # Mark top anomaly as false positive and verify tracking
    top_id = summary["results"][0]["id"]
    fp = client.post(f"/api/v1/ml/results/{top_id}/false-positive", headers=headers)
    assert fp.status_code == 200
    assert fp.json()["false_positive_marked"] is True

    # Run and verify XGBoost model evaluation benchmark
    eval_resp = client.post("/api/v1/ml/evaluate-models", headers=headers)
    assert eval_resp.status_code == 201
    metrics = eval_resp.json()
    assert metrics["algorithm"] == "XGBClassifier"
    assert metrics["roc_auc"] >= 0.90
    assert metrics["f1_score"] >= 0.85
    assert "auth_failure_ratio" in metrics["metadata_json"]["feature_importances"]

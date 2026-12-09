"""Pydantic schemas for ML Anomaly Detection and Model Evaluation."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class AnomalyDetectionResponse(BaseModel):
    id: uuid.UUID
    model_name: str
    domain: str
    entity_key: str
    anomaly_score: float
    is_anomaly: bool
    risk_level: str
    feature_contributions: dict[str, float]
    explanation_summary: str
    false_positive_marked: bool
    evaluated_at: datetime


class AnomalyRunSummary(BaseModel):
    auth_entities_scored: int
    network_entities_scored: int
    anomalies_detected: int
    results: list[AnomalyDetectionResponse]


class MLModelEvaluationResponse(BaseModel):
    id: uuid.UUID
    model_name: str
    algorithm: str
    sample_count: int
    precision_score: float
    recall_score: float
    f1_score: float
    roc_auc: float
    false_positive_rate: float
    evaluated_at: datetime
    metadata_json: dict[str, Any]

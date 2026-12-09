"""ML Anomaly Detection Result and Model Evaluation Telemetry models."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class AnomalyDetectionResult(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Explainable ML anomaly score for authentication, network, or access behavior."""

    __tablename__ = "anomaly_detection_results"

    model_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    entity_key: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    feature_contributions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    explanation_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    false_positive_marked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class MLModelEvaluation(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Recorded offline/validation evaluation metrics for deployed ML security models."""

    __tablename__ = "ml_model_evaluations"

    model_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    precision_score: Mapped[float] = mapped_column(Float, nullable=False)
    recall_score: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    roc_auc: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

"""Machine learning anomaly detection (IsolationForest) and risk evaluation (XGBoost)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier


@dataclass(slots=True)
class EntityAnomalyOutput:
    entity_key: str
    domain: str
    anomaly_score: float
    is_anomaly: bool
    risk_level: str
    feature_contributions: dict[str, float]
    explanation_summary: str


@dataclass(slots=True)
class ModelBenchmarkMetrics:
    model_name: str
    algorithm: str
    sample_count: int
    precision_score: float
    recall_score: float
    f1_score: float
    roc_auc: float
    false_positive_rate: float
    feature_importances: dict[str, float]


def _score_to_risk_level(score: float) -> str:
    if score >= 85.0:
        return "critical"
    if score >= 68.0:
        return "high"
    if score >= 45.0:
        return "medium"
    return "low"


def _run_isolation_forest_with_attribution(
    df: pd.DataFrame,
    feature_cols: list[str],
    domain: str,
) -> list[EntityAnomalyOutput]:
    """Fit IsolationForest over standardized feature matrix and compute z-score attributions."""
    if df.empty:
        return []

    matrix = df[feature_cols].astype(float).to_numpy()
    means = np.mean(matrix, axis=0)
    stds = np.where(np.std(matrix, axis=0) > 1e-6, np.std(matrix, axis=0), 1.0)
    z_matrix = np.abs((matrix - means) / stds)

    if len(df) >= 5:
        scaler = StandardScaler()
        scaled = scaler.fit_transform(matrix)
        iso = IsolationForest(n_estimators=100, contamination=0.15, random_state=42)
        iso.fit(scaled)
        raw_dec = -iso.decision_function(scaled)
        # Map decision function smoothly to [0, 100]
        min_d, max_d = float(np.min(raw_dec)), float(np.max(raw_dec))
        span = max(max_d - min_d, 1e-6)
        norm_scores = ((raw_dec - min_d) / span) * 70.0 + np.clip(np.max(z_matrix, axis=1) * 7.5, 0, 30)
        preds = iso.predict(scaled)
    else:
        norm_scores = np.clip(np.max(z_matrix, axis=1) * 25.0, 0, 100)
        preds = np.where(norm_scores >= 60.0, -1, 1)

    outputs: list[EntityAnomalyOutput] = []
    for idx, entity_key in enumerate(df["entity_key"].tolist()):
        score = round(float(np.clip(norm_scores[idx], 0.0, 100.0)), 2)
        is_anom = bool(preds[idx] == -1 or score >= 65.0)
        contribs = {
            col: round(float(z_matrix[idx, col_i]), 3)
            for col_i, col in enumerate(feature_cols)
        }
        top_feat = max(contribs, key=contribs.get)
        summary = (
            f"ML {domain} score {score}/100; primary deviating feature '{top_feat}' "
            f"(z={contribs[top_feat]:.2f})."
        )
        outputs.append(
            EntityAnomalyOutput(
                entity_key=str(entity_key),
                domain=domain,
                anomaly_score=score,
                is_anomaly=is_anom,
                risk_level=_score_to_risk_level(score),
                feature_contributions=contribs,
                explanation_summary=summary,
            )
        )
    return outputs


def detect_authentication_anomalies(auth_events: list[dict[str, Any]]) -> list[EntityAnomalyOutput]:
    """Aggregate authentication events per actor/IP and score behavioral anomalies."""
    if not auth_events:
        return []

    frame = pd.DataFrame(auth_events)
    frame["entity_key"] = frame["actor_username"].fillna(frame["source_ip"]).fillna("unknown_actor")
    frame["is_failure"] = (frame["outcome"] == "failure").astype(float)
    frame["hour"] = pd.to_datetime(frame["event_timestamp"], utc=True, errors="coerce").dt.hour.fillna(12)
    frame["is_off_hours"] = ((frame["hour"] < 6) | (frame["hour"] > 21)).astype(float)

    grouped = (
        frame.groupby("entity_key", as_index=False)
        .agg(
            total_events=("entity_key", "count"),
            failure_count=("is_failure", "sum"),
            distinct_ips=("source_ip", lambda s: s.dropna().nunique()),
            off_hours_ratio=("is_off_hours", "mean"),
        )
    )
    grouped["failure_ratio"] = grouped["failure_count"] / grouped["total_events"].clip(lower=1)

    feature_cols = ["total_events", "failure_ratio", "distinct_ips", "off_hours_ratio"]
    return _run_isolation_forest_with_attribution(grouped, feature_cols, domain="authentication")


def detect_network_anomalies_ml(flow_rows: list[dict[str, Any]]) -> list[EntityAnomalyOutput]:
    """Aggregate network flow telemetry per source IP and score volumetric/port anomalies."""
    if not flow_rows:
        return []

    frame = pd.DataFrame(flow_rows)
    frame["entity_key"] = frame["source_ip"].fillna("unknown_ip")
    frame["log_bytes"] = np.log1p(frame["bytes_sent"].astype(float).clip(lower=0))
    frame["high_port"] = (frame["destination_port"].astype(int) >= 1024).astype(float)

    grouped = (
        frame.groupby("entity_key", as_index=False)
        .agg(
            flow_count=("entity_key", "count"),
            distinct_dst_ips=("destination_ip", "nunique"),
            distinct_dst_ports=("destination_port", "nunique"),
            mean_log_bytes=("log_bytes", "mean"),
            high_port_ratio=("high_port", "mean"),
        )
    )
    feature_cols = [
        "flow_count",
        "distinct_dst_ips",
        "distinct_dst_ports",
        "mean_log_bytes",
        "high_port_ratio",
    ]
    return _run_isolation_forest_with_attribution(grouped, feature_cols, domain="network")


def evaluate_xgboost_threat_classifier(seed: int = 42) -> ModelBenchmarkMetrics:
    """Train and evaluate an XGBClassifier on deterministic synthetic SOC feature telemetry."""
    rng = np.random.default_rng(seed)
    n_benign = 240
    n_malicious = 80

    benign = np.column_stack(
        [
            rng.poisson(4.0, n_benign),
            rng.uniform(0.0, 0.15, n_benign),
            rng.integers(1, 3, n_benign),
            rng.uniform(0.0, 0.2, n_benign),
            rng.normal(7.5, 1.2, n_benign),
        ]
    )
    malicious = np.column_stack(
        [
            rng.poisson(24.0, n_malicious),
            rng.uniform(0.55, 1.0, n_malicious),
            rng.integers(3, 12, n_malicious),
            rng.uniform(0.4, 1.0, n_malicious),
            rng.normal(13.5, 1.8, n_malicious),
        ]
    )
    x_data = np.vstack([benign, malicious])
    y_data = np.hstack([np.zeros(n_benign, dtype=int), np.ones(n_malicious, dtype=int)])

    x_train, x_test, y_train, y_test = train_test_split(
        x_data,
        y_data,
        test_size=0.3,
        random_state=seed,
        stratify=y_data,
    )
    model = XGBClassifier(
        n_estimators=60,
        max_depth=3,
        learning_rate=0.1,
        eval_metric="logloss",
        random_state=seed,
    )
    model.fit(x_train, y_train)
    probs = model.predict_proba(x_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    tn, fp, _, _ = confusion_matrix(y_test, preds).ravel()
    fpr = float(fp / max(fp + tn, 1))
    feature_names = [
        "event_burst_count",
        "auth_failure_ratio",
        "distinct_destination_count",
        "off_hours_ratio",
        "log_bytes_transferred",
    ]
    importances = {
        name: round(float(val), 4)
        for name, val in zip(feature_names, model.feature_importances_, strict=True)
    }

    return ModelBenchmarkMetrics(
        model_name="securesphere_threat_xgb_v1",
        algorithm="XGBClassifier",
        sample_count=len(y_data),
        precision_score=round(float(precision_score(y_test, preds)), 4),
        recall_score=round(float(recall_score(y_test, preds)), 4),
        f1_score=round(float(f1_score(y_test, preds)), 4),
        roc_auc=round(float(roc_auc_score(y_test, probs)), 4),
        false_positive_rate=round(fpr, 4),
        feature_importances=importances,
    )

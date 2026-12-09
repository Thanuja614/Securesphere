import { apiFetch } from "./client";
import type { PaginatedResponse, SeverityLevel } from "../types/api";

export interface AnomalyDetectionResult {
  id: string;
  model_name: string;
  domain: string;
  entity_key: string;
  anomaly_score: number;
  is_anomaly: boolean;
  risk_level: SeverityLevel;
  feature_contributions: Record<string, number>;
  explanation_summary: string;
  false_positive_marked: boolean;
  evaluated_at: string;
}

export interface MLModelEvaluation {
  id: string;
  model_name: string;
  algorithm: string;
  sample_count: number;
  precision_score: number;
  recall_score: number;
  f1_score: number;
  roc_auc: number;
  false_positive_rate: number;
  evaluated_at: string;
}

export interface ThreatInvestigation {
  id: string;
  investigation_key: string;
  title: string;
  severity: SeverityLevel;
  confidence_score: number;
  status: string;
  kill_chain_stages: string[];
  correlated_event_count: number;
  timeline: Array<{
    signal_type: string;
    timestamp: string;
    stage: string;
    severity: string;
    summary: string;
  }>;
  analyst_notes: string;
}

export interface SecurityRecommendation {
  id: string;
  category: string;
  priority: SeverityLevel;
  title: string;
  rationale: string;
  proposed_action: string;
  expected_risk_reduction: number;
  status: "proposed" | "approved" | "rejected" | "executed";
}

export interface RiskForecast {
  current_posture_score: number;
  projected_30d_unmitigated: number;
  projected_30d_with_remediation: number;
  net_posture_gain: number;
  pending_recommendations: number;
}

export interface ComplianceSummary {
  framework: string;
  total_controls: number;
  implemented: number;
  partial: number;
  gaps: number;
  readiness_percent: number;
  disclaimer: string;
}

export interface ComplianceControl {
  id: string;
  framework: string;
  control_code: string;
  title: string;
  category: string;
  implementation_status: "implemented" | "partial" | "gap";
  evidence_summary: string;
}

export interface AutomationPlaybook {
  id: string;
  name: string;
  description: string;
  trigger_type: string;
  requires_approval: boolean;
  is_enabled: boolean;
  actions: Array<{ type: string; target: string }>;
  execution_count: number;
}

export interface PlaybookExecution {
  id: string;
  playbook_id: string;
  status: string;
  triggered_by_email: string;
  approved_by_email?: string | null;
  audit_steps: Array<Record<string, unknown>>;
}

export const mlApi = {
  runDetection: () => apiFetch("/ml/detect-anomalies", { method: "POST" }),
  listResults: () =>
    apiFetch<PaginatedResponse<AnomalyDetectionResult>>("/ml/results?page=1&page_size=50"),
  markFalsePositive: (id: string) =>
    apiFetch<AnomalyDetectionResult>(`/ml/results/${id}/false-positive`, { method: "POST" }),
  evaluateModels: () => apiFetch<MLModelEvaluation>("/ml/evaluate-models", { method: "POST" }),
  listEvaluations: () => apiFetch<MLModelEvaluation[]>("/ml/evaluations"),
};

export const intelligenceApi = {
  correlate: () => apiFetch<ThreatInvestigation[]>("/intelligence/correlate", { method: "POST" }),
  listInvestigations: () => apiFetch<ThreatInvestigation[]>("/intelligence/investigations"),
  generateRecommendations: () =>
    apiFetch<SecurityRecommendation[]>("/intelligence/recommendations/generate", { method: "POST" }),
  decideRecommendation: (id: string, decision: "approved" | "rejected" | "executed") =>
    apiFetch<SecurityRecommendation>(`/intelligence/recommendations/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),
  getRiskForecast: () => apiFetch<RiskForecast>("/intelligence/risk-forecast"),
};

export const governanceApi = {
  listComplianceSummary: () => apiFetch<ComplianceSummary[]>("/governance/compliance/summary"),
  listControls: () => apiFetch<ComplianceControl[]>("/governance/compliance/controls"),
  listPlaybooks: () => apiFetch<AutomationPlaybook[]>("/governance/playbooks"),
  createPlaybook: (payload: {
    name: string;
    description: string;
    trigger_type: string;
    requires_approval: boolean;
    actions: Array<{ type: string; target: string }>;
  }) =>
    apiFetch<AutomationPlaybook>("/governance/playbooks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  triggerPlaybook: (id: string) =>
    apiFetch<PlaybookExecution>(`/governance/playbooks/${id}/trigger`, { method: "POST" }),
  approveExecution: (executionId: string) =>
    apiFetch<PlaybookExecution>(`/governance/playbooks/executions/${executionId}/approve`, {
      method: "POST",
    }),
};

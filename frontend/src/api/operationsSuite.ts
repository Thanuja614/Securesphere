import { apiFetch } from "./client";

export interface AwarenessCampaign {
  id: string;
  title: string;
  campaign_type: string;
  target_department: string;
  authorized_by: string;
  assigned_count: number;
  completed_count: number;
  reported_count: number;
  clicked_count: number;
  completion_rate_percent: number;
  status: string;
}

export interface SecurityPolicy {
  id: string;
  policy_code: string;
  title: string;
  category: string;
  version: string;
  owner_email: string;
  approval_status: string;
  review_cadence_days: number;
  retention_days: number;
}

export interface DisasterRecoveryPlan {
  id: string;
  plan_name: string;
  tier: string;
  rto_minutes: number;
  rpo_minutes: number;
  backup_encrypted: boolean;
  immutable_backup: boolean;
  drill_passed: boolean;
  readiness_status: string;
}

export interface IncidentCostRecord {
  id: string;
  incident_ref: string;
  severity: string;
  sla_target_minutes: number;
  actual_resolution_minutes: number;
  sla_breached: boolean;
  total_cost_usd: number;
}

export interface ThreatHuntQuery {
  id: string;
  hunt_name: string;
  hypothesis: string;
  query_language: string;
  query_expression: string;
  mitre_tactic: string;
  findings_count: number;
  status: string;
}

export interface ThreatHuntExecutionResult {
  hunt: ThreatHuntQuery;
  matched_event_ids: string[];
  matched_summaries: string[];
}

export interface KnowledgeArticle {
  id: string;
  slug: string;
  title: string;
  category: string;
  mitre_technique: string;
  author_email: string;
  tags: string[];
}

export const operationsSuiteApi = {
  listCampaigns: () => apiFetch<AwarenessCampaign[]>("/operations/awareness/campaigns"),
  listPolicies: () => apiFetch<SecurityPolicy[]>("/operations/policies"),
  approvePolicy: (id: string) =>
    apiFetch<SecurityPolicy>(`/operations/policies/${id}/approve`, { method: "POST" }),
  listDrPlans: () => apiFetch<DisasterRecoveryPlan[]>("/operations/dr-plans"),
  listSlaCosts: () => apiFetch<IncidentCostRecord[]>("/operations/sla-costs"),
  listHunts: () => apiFetch<ThreatHuntQuery[]>("/operations/threat-hunts"),
  executeHunt: (id: string) =>
    apiFetch<ThreatHuntExecutionResult>(`/operations/threat-hunts/${id}/execute`, {
      method: "POST",
    }),
  listKnowledgeBase: () => apiFetch<KnowledgeArticle[]>("/operations/knowledge-base"),
};

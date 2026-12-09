import { apiFetch } from "./client";
import type { PaginatedResponse, SeverityLevel } from "../types/api";

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  rule_type: string;
  severity: SeverityLevel;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  is_enabled: boolean;
  trigger_count: number;
  false_positive_count: number;
}

export interface SecurityAlertRecord {
  id: string;
  rule_id?: string | null;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: "open" | "triaging" | "acknowledged" | "suppressed" | "resolved" | "false_positive";
  fingerprint: string;
  priority_score: number;
  event_count: number;
  first_seen_at: string;
  last_seen_at: string;
  explanation: Record<string, unknown>;
  evidence_event_ids: string[];
}

export const detectionApi = {
  listRules: () => apiFetch<DetectionRule[]>("/detection/rules"),
  evaluateRules: () =>
    apiFetch<{
      rules_evaluated: number;
      events_scanned: number;
      alerts_created: number;
      alerts_updated: number;
    }>("/detection/evaluate", { method: "POST" }),
  listAlerts: (status = "", severity = "") => {
    const params = new URLSearchParams({ page: "1", page_size: "50" });
    if (status) params.set("status", status);
    if (severity) params.set("severity", severity);
    return apiFetch<PaginatedResponse<SecurityAlertRecord>>(`/detection/alerts?${params.toString()}`);
  },
  triageAlert: (alertId: string, status: SecurityAlertRecord["status"]) =>
    apiFetch<SecurityAlertRecord>(`/detection/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
};

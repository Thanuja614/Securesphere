import { apiFetch } from "./client";
import type { PaginatedResponse, SeverityLevel } from "../types/api";

export interface IncidentSummary {
  id: string;
  incident_number: string;
  title: string;
  summary: string;
  classification: string;
  severity: SeverityLevel;
  status: string;
  escalation_level: number;
  sla_due_at?: string | null;
  resolved_at?: string | null;
  root_cause?: string | null;
  lessons_learned?: string | null;
  affected_asset_ids: string[];
  linked_alert_ids: string[];
  created_at: string;
}

export interface IncidentTask {
  id: string;
  title: string;
  assignee_email: string;
  status: "pending" | "in_progress" | "done";
}

export interface IncidentTimelineEntry {
  id: string;
  entry_type: string;
  actor_email: string;
  summary: string;
  occurred_at: string;
}

export interface IncidentEvidence {
  id: string;
  evidence_type: string;
  reference_uri: string;
  sha256_hash?: string | null;
  collected_by_email: string;
}

export interface IncidentDetail extends IncidentSummary {
  tasks: IncidentTask[];
  timeline_entries: IncidentTimelineEntry[];
  evidence_items: IncidentEvidence[];
}

export interface IncidentMetrics {
  total_incidents: number;
  open_incidents: number;
  closed_incidents: number;
  mean_time_to_resolve_hours: number;
  by_severity: Record<string, number>;
}

export const incidentsApi = {
  listIncidents: (status = "") => {
    const params = new URLSearchParams({ page: "1", page_size: "50" });
    if (status) params.set("status", status);
    return apiFetch<PaginatedResponse<IncidentSummary>>(`/incidents?${params.toString()}`);
  },
  getIncident: (id: string) => apiFetch<IncidentDetail>(`/incidents/${id}`),
  createIncident: (payload: {
    title: string;
    summary: string;
    classification: string;
    severity: SeverityLevel;
    linked_alert_ids?: string[];
  }) =>
    apiFetch<IncidentDetail>("/incidents", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateIncident: (
    id: string,
    payload: { status?: string; root_cause?: string; lessons_learned?: string }
  ) =>
    apiFetch<IncidentDetail>(`/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  escalateIncident: (id: string, reason: string) =>
    apiFetch<IncidentDetail>(`/incidents/${id}/escalate`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  addTask: (id: string, title: string, assignee_email = "") =>
    apiFetch<IncidentTask>(`/incidents/${id}/tasks`, {
      method: "POST",
      body: JSON.stringify({ title, assignee_email }),
    }),
  updateTask: (id: string, taskId: string, status: "pending" | "in_progress" | "done") =>
    apiFetch<IncidentTask>(`/incidents/${id}/tasks/${taskId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  getMetrics: () => apiFetch<IncidentMetrics>("/incidents/metrics"),
};

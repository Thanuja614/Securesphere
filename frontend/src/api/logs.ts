import { apiFetch } from "./client";
import type { PaginatedResponse, SeverityLevel } from "../types/api";

export interface LogSource {
  id: string;
  name: string;
  source_type: string;
  ingestion_format: "json" | "csv" | "syslog" | "cef";
  retention_days: number;
  is_active: boolean;
  events_ingested: number;
  last_event_at?: string | null;
  created_at: string;
}

export interface SecurityEventRecord {
  id: string;
  event_timestamp: string;
  log_source_id?: string | null;
  category: string;
  event_action: string;
  severity: SeverityLevel;
  outcome: string;
  actor_username?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  destination_port?: number | null;
  protocol?: string | null;
  process_name?: string | null;
  hostname?: string | null;
  message: string;
  raw_payload: Record<string, unknown>;
  tags: string[];
}

export interface LogStats {
  total_events: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  active_sources: number;
}

export const logsApi = {
  listSources: () => apiFetch<LogSource[]>("/logs/sources"),
  createSource: (payload: {
    name: string;
    source_type: string;
    ingestion_format: "json" | "csv" | "syslog" | "cef";
    retention_days: number;
  }) =>
    apiFetch<LogSource>("/logs/sources", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  searchEvents: (filters: {
    query?: string;
    category?: string;
    severity?: string;
    source_ip?: string;
  }) => {
    const params = new URLSearchParams({ page: "1", page_size: "50" });
    if (filters.query) params.set("query", filters.query);
    if (filters.category) params.set("category", filters.category);
    if (filters.severity) params.set("severity", filters.severity);
    if (filters.source_ip) params.set("source_ip", filters.source_ip);
    return apiFetch<PaginatedResponse<SecurityEventRecord>>(`/logs/events?${params.toString()}`);
  },
  getStats: () => apiFetch<LogStats>("/logs/stats"),
  ingestLogs: (payload: {
    log_source_id?: string;
    log_format: "json" | "csv" | "syslog" | "cef";
    raw_payload: string;
  }) =>
    apiFetch<{ ingested_count: number; categories: Record<string, number> }>("/logs/ingest", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};

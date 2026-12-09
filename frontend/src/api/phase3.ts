import { apiFetch, getStoredTokens } from "./client";
import type { PaginatedResponse } from "../types/api";

export interface ThreatIndicator {
  id: string;
  indicator_type: string;
  value: string;
  threat_type: string;
  confidence_score: number;
  reliability: string;
  source_name: string;
  tlp: string;
  age_days: number;
  is_active: boolean;
}

export interface NetworkFlow {
  id: string;
  observed_at: string;
  source_ip: string;
  destination_ip: string;
  destination_port: number;
  protocol: string;
  bytes_sent: number;
  packet_count: number;
  dns_query?: string | null;
  anomaly_score: number;
  is_anomalous: boolean;
  anomaly_reason?: string | null;
}

export interface NetworkSummary {
  total_flows: number;
  anomalous_flows: number;
  total_bytes_sent: number;
  total_bytes_received: number;
  protocol_distribution: Record<string, number>;
  top_talkers: Array<{ source_ip: string; bytes_sent: number }>;
}

export interface FileAnalysisRecord {
  id: string;
  filename: string;
  file_size_bytes: number;
  md5_hash: string;
  sha256_hash: string;
  file_type: string;
  entropy: number;
  matched_yara_rules: string[];
  threat_intel_matched: boolean;
  risk_score: number;
  verdict: "clean" | "suspicious" | "malicious";
  quarantine_recommended: boolean;
  indicators: string[];
  created_at: string;
}

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api/v1";

export const intelApi = {
  listIndicators: (query = "") =>
    apiFetch<PaginatedResponse<ThreatIndicator>>(
      `/intel/indicators?page=1&page_size=50${query ? `&query=${encodeURIComponent(query)}` : ""}`
    ),
  createIndicator: (payload: {
    indicator_type: string;
    value: string;
    threat_type: string;
    confidence_score: number;
    reliability: string;
    tlp: string;
  }) =>
    apiFetch<ThreatIndicator>("/intel/indicators", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  lookup: (value: string) =>
    apiFetch<{ query: string; matched: boolean; highest_confidence: number }>(
      `/intel/lookup?value=${encodeURIComponent(value)}`
    ),
};

export const networkApi = {
  getSummary: () => apiFetch<NetworkSummary>("/network/summary"),
  listFlows: (anomalousOnly = false) =>
    apiFetch<PaginatedResponse<NetworkFlow>>(
      `/network/flows?page=1&page_size=50&anomalous_only=${anomalousOnly}`
    ),
};

export const malwareApi = {
  listHistory: () =>
    apiFetch<PaginatedResponse<FileAnalysisRecord>>("/malware/history?page=1&page_size=50"),
  scanFile: async (file: File): Promise<FileAnalysisRecord> => {
    const form = new FormData();
    form.append("file", file);
    const { access } = getStoredTokens();
    const res = await fetch(`${API_BASE}/malware/scan`, {
      method: "POST",
      headers: access ? { Authorization: `Bearer ${access}` } : {},
      body: form,
    });
    if (!res.ok) {
      throw new Error(`Static scan failed (HTTP ${res.status})`);
    }
    return (await res.json()) as FileAnalysisRecord;
  },
};

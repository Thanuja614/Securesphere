import { apiFetch } from "./client";
import type { PaginatedResponse, SeverityLevel } from "../types/api";

export interface AssetVulnerabilityFinding {
  id: string;
  asset_id: string;
  vulnerability_id: string;
  cve_id: string;
  title: string;
  severity: SeverityLevel;
  cvss_v3_score: number;
  status: "open" | "in_progress" | "patched" | "mitigated" | "accepted_risk";
  priority_score: number;
  discovered_at: string;
  remediated_at?: string | null;
  verified_by_email?: string | null;
  patch_reference?: string | null;
}

export interface VulnerabilitySummary {
  total_cves: number;
  open_findings: number;
  patched_findings: number;
  critical_open: number;
  high_open: number;
  aging_over_30_days: number;
  by_severity: Record<string, number>;
}

export const vulnerabilitiesApi = {
  getSummary: () => apiFetch<VulnerabilitySummary>("/vulnerabilities/summary"),
  listFindings: (status = "") => {
    const params = new URLSearchParams({ page: "1", page_size: "50" });
    if (status) params.set("status", status);
    return apiFetch<PaginatedResponse<AssetVulnerabilityFinding>>(
      `/vulnerabilities/findings?${params.toString()}`
    );
  },
  correlate: () =>
    apiFetch<{ findings_created: number; software_scanned: number; cves_checked: number }>(
      "/vulnerabilities/correlate",
      { method: "POST" }
    ),
  importCve: (payload: {
    cve_id: string;
    title: string;
    cvss_v3_score: number;
    affected_product: string;
    affected_version_prefix: string;
    fixed_version: string;
    exploit_available: boolean;
  }) =>
    apiFetch<{ inserted: number; updated: number }>("/vulnerabilities/import-feed", {
      method: "POST",
      body: JSON.stringify({ items: [payload] }),
    }),
  verifyPatch: (findingId: string, patchReference: string) =>
    apiFetch<AssetVulnerabilityFinding>(`/vulnerabilities/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify({ status: "patched", patch_reference: patchReference }),
    }),
};

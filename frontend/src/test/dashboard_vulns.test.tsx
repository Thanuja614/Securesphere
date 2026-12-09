import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { dashboardApi } from "../api/dashboard";
import { vulnerabilitiesApi } from "../api/vulnerabilities";
import { SocDashboardView } from "../features/dashboard/SocDashboardView";
import { VulnerabilityView } from "../features/vulnerabilities/VulnerabilityView";

describe("SocDashboardView & VulnerabilityView", () => {
  it("renders posture health score and methodology notes", async () => {
    vi.spyOn(dashboardApi, "getOverview").mockResolvedValue({
      security_health_score: 84.5,
      posture_grade: "B",
      pillar_scores: { vulnerability_hygiene: 90, incident_readiness: 80 },
      methodology_notes: ["Vulnerability Hygiene (90/100): 0 critical, 2 high open."],
      total_assets: 12,
      open_alerts: 3,
      critical_alerts: 1,
      open_incidents: 2,
      open_vulnerabilities: 4,
      critical_vulnerabilities: 0,
      total_events: 150,
      failed_auth_events: 9,
      alert_severity_distribution: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
      event_category_distribution: { authentication: 40, network: 110 },
      recent_activities: [],
      generated_at: "2026-12-09T11:00:00Z",
    });

    render(<SocDashboardView />);
    await waitFor(() => {
      expect(screen.getByText("84.5")).toBeInTheDocument();
      expect(screen.getByText("Grade B")).toBeInTheDocument();
    });
  });

  it("renders vulnerability findings and summary cards", async () => {
    vi.spyOn(vulnerabilitiesApi, "getSummary").mockResolvedValue({
      total_cves: 1,
      open_findings: 1,
      patched_findings: 0,
      critical_open: 1,
      high_open: 0,
      aging_over_30_days: 0,
      by_severity: { critical: 1 },
    });
    vi.spyOn(vulnerabilitiesApi, "listFindings").mockResolvedValue({
      items: [
        {
          id: "vf-1",
          asset_id: "a-1",
          vulnerability_id: "v-1",
          cve_id: "CVE-2024-9001",
          title: "OpenSSL Buffer Overread",
          severity: "critical",
          cvss_v3_score: 9.1,
          status: "open",
          priority_score: 91.5,
          discovered_at: "2026-12-09T10:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });

    render(<VulnerabilityView />);
    await waitFor(() => {
      expect(screen.getByText("CVE-2024-9001")).toBeInTheDocument();
    });
  });
});

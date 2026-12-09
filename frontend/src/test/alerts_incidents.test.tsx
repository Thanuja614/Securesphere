import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { detectionApi } from "../api/detection";
import { incidentsApi } from "../api/incidents";
import { AlertQueueView } from "../features/alerts/AlertQueueView";
import { IncidentWorkspaceView } from "../features/incidents/IncidentWorkspaceView";

describe("AlertQueueView & IncidentWorkspaceView", () => {
  it("renders alerts and detection rules count", async () => {
    vi.spyOn(detectionApi, "listRules").mockResolvedValue([]);
    vi.spyOn(detectionApi, "listAlerts").mockResolvedValue({
      items: [
        {
          id: "al-1",
          title: "Brute Force Login Attempts (198.51.100.22 x5)",
          description: "Threshold reached",
          severity: "high",
          status: "open",
          fingerprint: "abc",
          priority_score: 78,
          event_count: 5,
          first_seen_at: "2026-12-09T10:00:00Z",
          last_seen_at: "2026-12-09T10:05:00Z",
          explanation: { threshold: 5 },
          evidence_event_ids: ["e-1"],
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });

    render(<AlertQueueView />);
    await waitFor(() => {
      expect(screen.getByText("Brute Force Login Attempts (198.51.100.22 x5)")).toBeInTheDocument();
    });
  });

  it("renders incident list and detail timeline", async () => {
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue({
      items: [
        {
          id: "inc-1",
          incident_number: "INC-0001",
          title: "VPN Credential Stuffing",
          summary: "Detected automated login attempts",
          classification: "credential_attack",
          severity: "high",
          status: "investigating",
          escalation_level: 1,
          affected_asset_ids: [],
          linked_alert_ids: [],
          created_at: "2026-12-09T10:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });
    vi.spyOn(incidentsApi, "getMetrics").mockResolvedValue({
      total_incidents: 1,
      open_incidents: 1,
      closed_incidents: 0,
      mean_time_to_resolve_hours: 0,
      by_severity: { high: 1 },
    });
    vi.spyOn(incidentsApi, "getIncident").mockResolvedValue({
      id: "inc-1",
      incident_number: "INC-0001",
      title: "VPN Credential Stuffing",
      summary: "Detected automated login attempts",
      classification: "credential_attack",
      severity: "high",
      status: "investigating",
      escalation_level: 1,
      affected_asset_ids: [],
      linked_alert_ids: [],
      created_at: "2026-12-09T10:00:00Z",
      tasks: [{ id: "t-1", title: "Block ASN", assignee_email: "ir@ops.local", status: "pending" }],
      timeline_entries: [
        {
          id: "tl-1",
          entry_type: "created",
          actor_email: "ir@ops.local",
          summary: "Incident INC-0001 opened.",
          occurred_at: "2026-12-09T10:00:00Z",
        },
      ],
      evidence_items: [],
    });

    render(<IncidentWorkspaceView />);
    await waitFor(() => {
      expect(screen.getByText("Block ASN")).toBeInTheDocument();
      expect(screen.getByText("Incident INC-0001 opened.")).toBeInTheDocument();
    });
  });
});

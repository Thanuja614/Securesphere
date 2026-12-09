import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { logsApi } from "../api/logs";
import { LogExplorerView } from "../features/logs/LogExplorerView";

describe("LogExplorerView", () => {
  it("renders normalized events and stats", async () => {
    vi.spyOn(logsApi, "listSources").mockResolvedValue([]);
    vi.spyOn(logsApi, "getStats").mockResolvedValue({
      total_events: 1,
      by_severity: { high: 1 },
      by_category: { authentication: 1 },
      active_sources: 1,
    });
    vi.spyOn(logsApi, "searchEvents").mockResolvedValue({
      items: [
        {
          id: "ev-1",
          event_timestamp: "2026-12-09T10:05:00Z",
          category: "authentication",
          event_action: "sshd_event",
          severity: "high",
          outcome: "failure",
          actor_username: "root",
          source_ip: "203.0.113.44",
          message: "Failed password for root from 203.0.113.44",
          raw_payload: { raw: "syslog-line" },
          tags: ["syslog"],
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });

    render(<LogExplorerView />);

    await waitFor(() => {
      expect(screen.getByText("Failed password for root from 203.0.113.44")).toBeInTheDocument();
      expect(screen.getByText("Events: 1")).toBeInTheDocument();
    });
  });
});

import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { intelApi, malwareApi, networkApi } from "../api/phase3";
import { ThreatIntelView } from "../features/intel/ThreatIntelView";
import { MalwareAnalysisView } from "../features/malware/MalwareAnalysisView";
import { NetworkMonitorView } from "../features/network/NetworkMonitorView";

describe("Phase 3 Threat Intel, Network, and Malware Views", () => {
  it("renders ThreatIntelView indicators", async () => {
    vi.spyOn(intelApi, "listIndicators").mockResolvedValue({
      items: [
        {
          id: "ind-1",
          indicator_type: "ipv4",
          value: "198.51.100.88",
          threat_type: "c2",
          confidence_score: 92,
          reliability: "A",
          source_name: "misp",
          tlp: "GREEN",
          age_days: 3,
          is_active: true,
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });
    render(<ThreatIntelView />);
    await waitFor(() => expect(screen.getByText("198.51.100.88")).toBeInTheDocument());
  });

  it("renders NetworkMonitorView flows and MalwareAnalysisView verdicts", async () => {
    vi.spyOn(networkApi, "getSummary").mockResolvedValue({
      total_flows: 2,
      anomalous_flows: 1,
      total_bytes_sent: 1024,
      total_bytes_received: 0,
      protocol_distribution: { TCP: 1, DNS: 1 },
      top_talkers: [],
    });
    vi.spyOn(networkApi, "listFlows").mockResolvedValue({
      items: [
        {
          id: "fl-1",
          observed_at: "2026-12-09T11:00:00Z",
          source_ip: "10.10.1.9",
          destination_ip: "198.51.100.44",
          destination_port: 4444,
          protocol: "TCP",
          bytes_sent: 512,
          packet_count: 3,
          anomaly_score: 48,
          is_anomalous: true,
          anomaly_reason: "Uncommon C2/tunnel port 4444",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });
    vi.spyOn(malwareApi, "listHistory").mockResolvedValue({
      items: [
        {
          id: "m-1",
          filename: "dropper.exe",
          file_size_bytes: 1200,
          md5_hash: "abc",
          sha256_hash: "deadbeef1234567890abcdef1234567890",
          file_type: "PE/Windows Executable",
          entropy: 6.4,
          matched_yara_rules: ["Lab_Dropper_URL"],
          threat_intel_matched: true,
          risk_score: 95,
          verdict: "malicious",
          quarantine_recommended: true,
          indicators: [],
          created_at: "2026-12-09T11:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });

    render(<NetworkMonitorView />);
    await waitFor(() => expect(screen.getByText("Uncommon C2/tunnel port 4444")).toBeInTheDocument());

    render(<MalwareAnalysisView />);
    await waitFor(() => expect(screen.getByText("dropper.exe")).toBeInTheDocument());
  });
});

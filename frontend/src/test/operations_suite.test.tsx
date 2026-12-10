import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { operationsSuiteApi } from "../api/operationsSuite";
import { SecurityOperationsSuiteView } from "../features/operations/SecurityOperationsSuiteView";

describe("SecurityOperationsSuiteView", () => {
  it("renders proactive threat hunts, awareness, policy, DR, SLA, and KB tabs", async () => {
    vi.spyOn(operationsSuiteApi, "listHunts").mockResolvedValue([
      {
        id: "h-1",
        hunt_name: "Certutil Ingress Tool Hunt",
        hypothesis: "Unauthorized certutil usage",
        query_language: "keyword",
        query_expression: "certutil",
        mitre_tactic: "Defense Evasion",
        findings_count: 2,
        status: "findings_detected",
      },
    ]);
    vi.spyOn(operationsSuiteApi, "listCampaigns").mockResolvedValue([]);
    vi.spyOn(operationsSuiteApi, "listPolicies").mockResolvedValue([]);
    vi.spyOn(operationsSuiteApi, "listDrPlans").mockResolvedValue([]);
    vi.spyOn(operationsSuiteApi, "listSlaCosts").mockResolvedValue([]);
    vi.spyOn(operationsSuiteApi, "listKnowledgeBase").mockResolvedValue([]);

    render(<SecurityOperationsSuiteView />);
    await waitFor(() => {
      expect(screen.getByText("Certutil Ingress Tool Hunt")).toBeInTheDocument();
      expect(screen.getByText("Defense Evasion")).toBeInTheDocument();
    });
  });
});

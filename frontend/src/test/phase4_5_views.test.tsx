import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { governanceApi, intelligenceApi, mlApi } from "../api/phase4_5";
import { CompliancePostureView } from "../features/compliance/CompliancePostureView";
import { InvestigationWorkspaceView } from "../features/investigations/InvestigationWorkspaceView";
import { AnomalyMlView } from "../features/ml/AnomalyMlView";

describe("Phase 4 & 5 ML, Investigations, and Compliance Views", () => {
  it("renders AnomalyMlView with XGBoost metrics and anomaly results", async () => {
    vi.spyOn(mlApi, "listResults").mockResolvedValue({
      items: [
        {
          id: "an-1",
          model_name: "isolation_forest_authentication_v1",
          domain: "authentication",
          entity_key: "compromised_svc",
          anomaly_score: 91.4,
          is_anomaly: true,
          risk_level: "critical",
          feature_contributions: { failure_ratio: 3.1 },
          explanation_summary: "Primary deviating feature failure_ratio",
          false_positive_marked: false,
          evaluated_at: "2026-12-09T12:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });
    vi.spyOn(mlApi, "listEvaluations").mockResolvedValue([
      {
        id: "ev-1",
        model_name: "securesphere_threat_xgb_v1",
        algorithm: "XGBClassifier",
        sample_count: 320,
        precision_score: 0.96,
        recall_score: 0.95,
        f1_score: 0.955,
        roc_auc: 0.992,
        false_positive_rate: 0.02,
        evaluated_at: "2026-12-09T12:00:00Z",
      },
    ]);

    render(<AnomalyMlView />);
    await waitFor(() => {
      expect(screen.getByText("compromised_svc")).toBeInTheDocument();
      expect(screen.getByText("0.992")).toBeInTheDocument();
    });
  });

  it("renders InvestigationWorkspaceView and CompliancePostureView", async () => {
    vi.spyOn(intelligenceApi, "listInvestigations").mockResolvedValue([]);
    vi.spyOn(intelligenceApi, "generateRecommendations").mockResolvedValue([]);
    vi.spyOn(intelligenceApi, "getRiskForecast").mockResolvedValue({
      current_posture_score: 82.0,
      projected_30d_unmitigated: 77.5,
      projected_30d_with_remediation: 94.0,
      net_posture_gain: 16.5,
      pending_recommendations: 1,
    });
    vi.spyOn(governanceApi, "listComplianceSummary").mockResolvedValue([
      {
        framework: "ISO_27001",
        total_controls: 2,
        implemented: 1,
        partial: 1,
        gaps: 0,
        readiness_percent: 75.0,
        disclaimer: "Internal technical readiness assessment only.",
      },
    ]);
    vi.spyOn(governanceApi, "listControls").mockResolvedValue([]);

    render(<InvestigationWorkspaceView />);
    await waitFor(() => expect(screen.getByText("+16.5")).toBeInTheDocument());

    render(<CompliancePostureView />);
    await waitFor(() => expect(screen.getByText("ISO_27001")).toBeInTheDocument());
  });
});

import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { enterpriseApi, expansionApi } from "../api/enterprise";
import { AttackSurfaceConfigView } from "../features/enterprise/AttackSurfaceConfigView";
import { EnterpriseExpansionView } from "../features/enterprise/EnterpriseExpansionView";

describe("Enterprise Attack Surface, Config & Expansion Views", () => {
  it("renders AttackSurfaceConfigView with external exposures", async () => {
    vi.spyOn(enterpriseApi, "listExposures").mockResolvedValue([
      {
        id: "exp-1",
        domain: "corp.example",
        subdomain: "vpn.corp.example",
        exposed_service: "https",
        port: 443,
        tls_cert_expires_at: null,
        exposure_risk: "low",
        change_alert_active: false,
        notes: "",
        created_at: "2026-12-10T01:00:00Z",
      },
    ]);
    vi.spyOn(enterpriseApi, "listBaselines").mockResolvedValue([]);
    vi.spyOn(enterpriseApi, "listEndpoints").mockResolvedValue([]);

    render(<AttackSurfaceConfigView />);
    await waitFor(() => {
      expect(screen.getByText("vpn.corp.example")).toBeInTheDocument();
      expect(screen.getByText("https:443")).toBeInTheDocument();
    });
  });

  it("renders EnterpriseExpansionView with cloud posture findings", async () => {
    vi.spyOn(expansionApi, "listCloudPosture").mockResolvedValue([
      {
        id: "cp-1",
        provider: "aws",
        resource_type: "s3_bucket",
        resource_identifier: "securesphere-audit-archive",
        region: "us-east-1",
        is_public: false,
        encryption_enabled: true,
        privileged_container: false,
        posture_status: "compliant",
        findings: [],
        created_at: "2026-12-10T01:00:00Z",
      },
    ]);
    vi.spyOn(expansionApi, "listDlpEvents").mockResolvedValue([]);
    vi.spyOn(expansionApi, "listForensicCases").mockResolvedValue([]);
    vi.spyOn(expansionApi, "listVendors").mockResolvedValue([]);
    vi.spyOn(expansionApi, "listApiInventory").mockResolvedValue([]);

    render(<EnterpriseExpansionView />);
    await waitFor(() => {
      expect(screen.getByText("securesphere-audit-archive")).toBeInTheDocument();
      expect(screen.getByText("s3_bucket")).toBeInTheDocument();
    });
  });
});

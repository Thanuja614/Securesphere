import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { assetsApi } from "../api/assets";
import { AssetInventoryView } from "../features/assets/AssetInventoryView";

describe("AssetInventoryView", () => {
  it("renders authorized scopes and enrolled asset inventory rows", async () => {
    vi.spyOn(assetsApi, "listScopes").mockResolvedValue([
      {
        id: "sc-1",
        name: "Prod CIDR",
        cidr_ranges: ["10.20.0.0/16"],
        allowed_domains: ["gridops.internal"],
        max_rate_per_sec: 15,
        approved_by_email: "ops@gridops.example.com",
        is_active: true,
        created_at: "2026-12-09T10:00:00Z",
      },
    ]);
    vi.spyOn(assetsApi, "listAssets").mockResolvedValue({
      items: [
        {
          id: "a-1",
          organization_id: "org-1",
          hostname: "db-01.gridops.internal",
          ip_address: "10.20.1.15",
          device_class: "database",
          environment: "production",
          os_name: "Ubuntu",
          os_version: "24.04",
          owner_email: "dba@gridops.example.com",
          business_unit: "Core Data",
          criticality_score: 90,
          risk_score: 59.5,
          lifecycle_state: "active",
          exposure: "internal",
          tags: ["tier-0"],
          created_at: "2026-12-09T10:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });

    render(<AssetInventoryView />);

    await waitFor(() => {
      expect(screen.getByText("db-01.gridops.internal")).toBeInTheDocument();
      expect(screen.getByText("Active Scopes: 1")).toBeInTheDocument();
    });
  });
});

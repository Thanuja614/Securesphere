import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SocShell } from "../components/layout/SocShell";
import { DataTable } from "../components/ui/DataTable";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import type { AuthenticatedUser } from "../types/api";

const MOCK_USER: AuthenticatedUser = {
  id: "u-1",
  organization_id: "org-1",
  organization_slug: "cybergrid",
  email: "analyst@cybergrid.example.com",
  full_name: "SOC Analyst",
  status: "active",
  is_privileged: false,
  mfa_enabled: true,
  roles: ["soc_analyst"],
  permissions: ["alerts:read"],
};

describe("SecureSphere UI Foundation", () => {
  it("renders SeverityBadge with semantic level text", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("critical")).toBeInTheDocument();
  });

  it("renders DataTable rows and empty state", () => {
    const { rerender } = render(
      <DataTable
        columns={[{ key: "host", header: "Hostname", render: (r: { host: string }) => r.host }]}
        rows={[{ host: "dc-01.internal" }]}
        rowKey={(r) => r.host}
      />
    );
    expect(screen.getByText("dc-01.internal")).toBeInTheDocument();

    rerender(
      <DataTable
        columns={[{ key: "host", header: "Hostname", render: (r: { host: string }) => r.host }]}
        rows={[]}
        rowKey={(r) => r.host}
        emptyTitle="No assets enrolled"
      />
    );
    expect(screen.getByText("No assets enrolled")).toBeInTheDocument();
  });

  it("renders SocShell navigation and switches active views", () => {
    const onSelect = vi.fn();
    const onLogout = vi.fn();
    render(
      <SocShell
        user={MOCK_USER}
        activeNav="dashboard"
        onSelectNav={onSelect}
        onLogout={onLogout}
      >
        <div>Workspace Content</div>
      </SocShell>
    );
    expect(screen.getByText("SecureSphere")).toBeInTheDocument();
    expect(screen.getByText("Workspace Content")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Identity & Access"));
    expect(onSelect).toHaveBeenCalledWith("iam");
  });
});

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { iamApi } from "../api/iam";
import { IamAdminView } from "../features/iam/IamAdminView";

describe("IamAdminView", () => {
  it("loads users and switches to Access Review tab", async () => {
    vi.spyOn(iamApi, "listUsers").mockResolvedValue({
      items: [
        {
          id: "u-1",
          organization_id: "org-1",
          email: "ciso@cybergrid.example.com",
          full_name: "CISO Admin",
          status: "active",
          is_privileged: true,
          mfa_enabled: false,
          roles: ["org_admin"],
          created_at: "2026-12-09T10:00:00Z",
        },
      ],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    });
    vi.spyOn(iamApi, "listRoles").mockResolvedValue([]);
    vi.spyOn(iamApi, "getPasswordPolicy").mockResolvedValue({
      min_length: 12,
      require_uppercase: true,
      require_lowercase: true,
      require_digit: true,
      require_symbol: true,
      max_age_days: 90,
      history_count: 5,
      mfa_required_for_admins: true,
    });
    vi.spyOn(iamApi, "listAuditLogs").mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 50,
      total_pages: 0,
    });
    vi.spyOn(iamApi, "getAccessReview").mockResolvedValue({
      organization_id: "org-1",
      total_users: 1,
      active_users: 1,
      privileged_users: 1,
      privileged_without_mfa: 1,
      mfa_adoption_percent: 0,
      inactive_or_suspended_users: 0,
      findings: [
        {
          severity: "high",
          finding_type: "privileged_account_without_mfa",
          user_id: "u-1",
          email: "ciso@cybergrid.example.com",
          recommendation: "Enforce TOTP MFA enrollment for this privileged account.",
        },
      ],
    });

    render(<IamAdminView />);

    await waitFor(() => {
      expect(screen.getByText("CISO Admin")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Access Review"));
    await waitFor(() => {
      expect(screen.getByText("Privileged Without MFA")).toBeInTheDocument();
      expect(screen.getByText("privileged_account_without_mfa")).toBeInTheDocument();
    });
  });
});

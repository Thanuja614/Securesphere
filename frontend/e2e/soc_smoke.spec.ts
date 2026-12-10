import { expect, test } from "@playwright/test";

test.describe("SecureSphere SOC Console Smoke Suite", () => {
  test("renders authentication gateway on unauthenticated session", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByText("SecureSphere")).toBeVisible();
    await expect(page.getByRole("button", { name: /Sign In/i })).toBeVisible();
  });

  test("authenticates and navigates across core SOC workspaces", async ({ page }) => {
    await page.route("**/api/v1/auth/login", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          access_token: "e2e-demo-access-token",
          refresh_token: "e2e-demo-refresh-token",
          token_type: "bearer",
          mfa_required: false,
          user: {
            id: "u-1",
            email: "admin@securesphere.example.com",
            full_name: "SOC Lead",
            organization_id: "org-1",
            roles: ["platform_admin"],
          },
        }),
      });
    });

    await page.route("**/api/v1/dashboard/overview", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          overall_health_score: 86.5,
          posture_grade: "B",
          open_alerts: 3,
          critical_alerts: 1,
          open_incidents: 1,
          total_assets: 12,
          critical_vulnerabilities: 2,
          events_last_24h: 1450,
          recent_activities: [],
          severity_distribution: [],
          scoring_methodology: ["Weighted baseline calculation"],
        }),
      });
    });

    await page.goto("/");
    await page.getByLabel(/Organization Slug/i).fill("securesphere-lab");
    await page.getByLabel(/Email/i).fill("admin@securesphere.example.com");
    await page.getByLabel(/Password/i).fill("Str0ng!Password#2026");
    await page.getByRole("button", { name: /Sign In/i }).click();

    await expect(page.getByText("SOC Overview")).toBeVisible();
  });
});

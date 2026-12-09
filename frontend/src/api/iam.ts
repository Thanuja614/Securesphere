import { apiFetch } from "./client";
import type { PaginatedResponse } from "../types/api";

export interface UserSummary {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  status: "active" | "suspended" | "disabled";
  is_privileged: boolean;
  mfa_enabled: boolean;
  roles: string[];
  last_login_at?: string | null;
  last_login_ip?: string | null;
  created_at: string;
}

export interface RoleRecord {
  id: string;
  name: string;
  description: string;
  is_system: boolean;
  permissions: string[];
}

export interface PasswordPolicy {
  min_length: number;
  require_uppercase: boolean;
  require_lowercase: boolean;
  require_digit: boolean;
  require_symbol: boolean;
  max_age_days: number;
  history_count: number;
  mfa_required_for_admins: boolean;
}

export interface AuditLogEntry {
  id: string;
  actor_user_id?: string | null;
  actor_email: string;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  outcome: string;
  source_ip?: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AccessReviewReport {
  organization_id: string;
  total_users: number;
  active_users: number;
  privileged_users: number;
  privileged_without_mfa: number;
  mfa_adoption_percent: number;
  inactive_or_suspended_users: number;
  findings: Array<{
    severity: "critical" | "high" | "medium" | "low" | "info";
    finding_type: string;
    user_id: string;
    email: string;
    recommendation: string;
  }>;
}

export const iamApi = {
  listUsers: (search = "") =>
    apiFetch<PaginatedResponse<UserSummary>>(
      `/iam/users?page=1&page_size=50${search ? `&search=${encodeURIComponent(search)}` : ""}`
    ),
  createUser: (payload: {
    email: string;
    full_name: string;
    password: string;
    role_names: string[];
    is_privileged: boolean;
  }) =>
    apiFetch<UserSummary>("/iam/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUserStatus: (userId: string, status: "active" | "suspended" | "disabled") =>
    apiFetch<UserSummary>(`/iam/users/${userId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  listRoles: () => apiFetch<RoleRecord[]>("/iam/roles"),
  getPasswordPolicy: () => apiFetch<PasswordPolicy>("/iam/password-policy"),
  updatePasswordPolicy: (payload: Partial<PasswordPolicy>) =>
    apiFetch<PasswordPolicy>("/iam/password-policy", {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  listAuditLogs: () => apiFetch<PaginatedResponse<AuditLogEntry>>("/iam/audit-logs?page=1&page_size=50"),
  getAccessReview: () => apiFetch<AccessReviewReport>("/iam/access-review"),
};

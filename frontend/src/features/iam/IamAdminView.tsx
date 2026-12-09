import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  iamApi,
  type AccessReviewReport,
  type AuditLogEntry,
  type PasswordPolicy,
  type RoleRecord,
  type UserSummary,
} from "../../api/iam";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

type IamTab = "users" | "roles" | "policy" | "audit" | "review";

export function IamAdminView() {
  const [tab, setTab] = useState<IamTab>("users");
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [roles, setRoles] = useState<RoleRecord[]>([]);
  const [policy, setPolicy] = useState<PasswordPolicy | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [review, setReview] = useState<AccessReviewReport | null>(null);
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newPrivileged, setNewPrivileged] = useState(false);

  async function refreshAll() {
    setError(null);
    try {
      const [userPage, roleRows, pol, auditPage, rev] = await Promise.all([
        iamApi.listUsers(search),
        iamApi.listRoles(),
        iamApi.getPasswordPolicy(),
        iamApi.listAuditLogs(),
        iamApi.getAccessReview(),
      ]);
      setUsers(userPage.items);
      setRoles(roleRows);
      setPolicy(pol);
      setAuditLogs(auditPage.items);
      setReview(rev);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load IAM telemetry.");
    }
  }

  useEffect(() => {
    void refreshAll();
  }, []);

  async function handleCreateUser(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await iamApi.createUser({
        email: newEmail,
        full_name: newName,
        password: newPassword,
        role_names: ["soc_analyst"],
        is_privileged: newPrivileged,
      });
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNewPrivileged(false);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to create user.");
    }
  }

  async function handleToggleUserStatus(user: UserSummary) {
    const next = user.status === "active" ? "suspended" : "active";
    try {
      await iamApi.updateUserStatus(user.id, next);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to update user status.");
    }
  }

  async function handleSavePolicy(e: FormEvent) {
    e.preventDefault();
    if (!policy) return;
    try {
      const updated = await iamApi.updatePasswordPolicy(policy);
      setPolicy(updated);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to update password policy.");
    }
  }

  const userColumns: DataColumn<UserSummary>[] = [
    {
      key: "email",
      header: "Operator",
      render: (u) => (
        <div>
          <div className="font-medium text-soc-ink">{u.full_name}</div>
          <div className="font-mono text-[11px] text-soc-muted">{u.email}</div>
        </div>
      ),
    },
    {
      key: "roles",
      header: "Roles",
      render: (u) => <span className="font-mono text-[11px]">{u.roles.join(", ") || "—"}</span>,
    },
    {
      key: "mfa",
      header: "MFA",
      render: (u) => (
        <StatusPill status={u.mfa_enabled ? "Enrolled" : "Missing"} tone={u.mfa_enabled ? "success" : "warning"} />
      ),
    },
    {
      key: "privilege",
      header: "Privilege",
      render: (u) => (
        <StatusPill status={u.is_privileged ? "Privileged" : "Standard"} tone={u.is_privileged ? "danger" : "neutral"} />
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (u) => (
        <StatusPill status={u.status} tone={u.status === "active" ? "success" : "danger"} />
      ),
    },
    {
      key: "actions",
      header: "Control",
      align: "right",
      render: (u) => (
        <button
          type="button"
          onClick={() => void handleToggleUserStatus(u)}
          className="rounded border border-soc-border px-2.5 py-1 text-[11px] font-medium text-soc-ink hover:bg-slate-100"
        >
          {u.status === "active" ? "Suspend" : "Activate"}
        </button>
      ),
    },
  ];

  const auditColumns: DataColumn<AuditLogEntry>[] = [
    {
      key: "created_at",
      header: "Timestamp",
      render: (a) => <span className="font-mono text-[11px]">{a.created_at.slice(0, 19).replace("T", " ")}</span>,
    },
    { key: "actor", header: "Actor", render: (a) => a.actor_email },
    { key: "action", header: "Action", render: (a) => <span className="font-mono text-[11px]">{a.action}</span> },
    { key: "resource", header: "Resource", render: (a) => a.resource_type },
    {
      key: "outcome",
      header: "Outcome",
      render: (a) => (
        <StatusPill status={a.outcome} tone={a.outcome === "success" ? "success" : "danger"} />
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Identity & Access Security</h1>
          <p className="text-xs text-soc-muted">
            RBAC roles, operator lifecycle, password policy enforcement, MFA coverage, and immutable audit logs.
          </p>
        </div>
        <div className="flex gap-1 rounded border border-soc-border bg-white p-1 text-xs">
          {(
            [
              ["users", "Users"],
              ["roles", "Roles"],
              ["policy", "Password Policy"],
              ["audit", "Audit Logs"],
              ["review", "Access Review"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded px-3 py-1 font-medium ${
                tab === id ? "bg-soc-rail text-white" : "text-soc-muted hover:bg-slate-100"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      {tab === "users" ? (
        <div className="grid gap-5 lg:grid-cols-3">
          <div className="space-y-3 lg:col-span-2">
            <div className="flex gap-2">
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter users by email or name..."
                className="flex-1 rounded border border-soc-border bg-white px-3 py-1.5 text-xs focus:border-soc-accent focus:outline-none"
              />
              <button
                type="button"
                onClick={() => void refreshAll()}
                className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
              >
                Filter
              </button>
            </div>
            <DataTable columns={userColumns} rows={users} rowKey={(u) => u.id} />
          </div>

          <form
            onSubmit={handleCreateUser}
            className="h-fit space-y-3 rounded border border-soc-border bg-white p-4"
          >
            <h2 className="text-xs font-semibold uppercase tracking-wider text-soc-muted">
              Provision Operator
            </h2>
            <input
              required
              type="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="analyst@org.example.com"
              className="w-full rounded border border-soc-border px-3 py-1.5 text-xs"
            />
            <input
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Full Name"
              className="w-full rounded border border-soc-border px-3 py-1.5 text-xs"
            />
            <input
              required
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Policy-compliant password"
              className="w-full rounded border border-soc-border px-3 py-1.5 text-xs"
            />
            <label className="flex items-center gap-2 text-xs text-soc-ink">
              <input
                type="checkbox"
                checked={newPrivileged}
                onChange={(e) => setNewPrivileged(e.target.checked)}
              />
              Privileged account (requires MFA enforcement)
            </label>
            <button
              type="submit"
              className="w-full rounded bg-soc-accent px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-800"
            >
              Create Operator
            </button>
          </form>
        </div>
      ) : null}

      {tab === "roles" ? (
        <div className="grid gap-4 md:grid-cols-2">
          {roles.map((role) => (
            <div key={role.id} className="rounded border border-soc-border bg-white p-4">
              <div className="flex items-center justify-between">
                <div className="font-mono text-xs font-semibold text-soc-ink">{role.name}</div>
                <StatusPill status={role.is_system ? "System" : "Custom"} />
              </div>
              <p className="mt-1 text-xs text-soc-muted">{role.description}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {role.permissions.map((perm) => (
                  <span
                    key={perm}
                    className="rounded border border-soc-border bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-soc-ink"
                  >
                    {perm}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      ) : null}

      {tab === "policy" && policy ? (
        <form
          onSubmit={handleSavePolicy}
          className="max-w-lg space-y-3 rounded border border-soc-border bg-white p-5 text-xs"
        >
          <h2 className="font-semibold text-soc-ink">Organizational Password Policy</h2>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-soc-muted">Minimum Length</span>
              <input
                type="number"
                min={8}
                max={64}
                value={policy.min_length}
                onChange={(e) => setPolicy({ ...policy, min_length: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-soc-border px-2.5 py-1.5 tabular-nums"
              />
            </label>
            <label className="block">
              <span className="text-soc-muted">Max Password Age (days)</span>
              <input
                type="number"
                min={1}
                max={365}
                value={policy.max_age_days}
                onChange={(e) => setPolicy({ ...policy, max_age_days: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-soc-border px-2.5 py-1.5 tabular-nums"
              />
            </label>
          </div>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={policy.mfa_required_for_admins}
              onChange={(e) => setPolicy({ ...policy, mfa_required_for_admins: e.target.checked })}
            />
            Require TOTP MFA for privileged administrators
          </label>
          <button
            type="submit"
            className="rounded bg-soc-accent px-4 py-1.5 font-semibold text-white hover:bg-blue-800"
          >
            Save Policy
          </button>
        </form>
      ) : null}

      {tab === "audit" ? (
        <DataTable columns={auditColumns} rows={auditLogs} rowKey={(a) => a.id} />
      ) : null}

      {tab === "review" && review ? (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-4">
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">Active Operators</div>
              <div className="mt-1 text-xl font-semibold tabular-nums">{review.active_users}</div>
            </div>
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">MFA Adoption</div>
              <div className="mt-1 text-xl font-semibold tabular-nums">{review.mfa_adoption_percent}%</div>
            </div>
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">Privileged Users</div>
              <div className="mt-1 text-xl font-semibold tabular-nums">{review.privileged_users}</div>
            </div>
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">Privileged Without MFA</div>
              <div className="mt-1 text-xl font-semibold tabular-nums text-red-700">
                {review.privileged_without_mfa}
              </div>
            </div>
          </div>

          <DataTable
            columns={[
              { key: "severity", header: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
              { key: "email", header: "Account", render: (f) => <span className="font-mono">{f.email}</span> },
              { key: "type", header: "Finding", render: (f) => f.finding_type },
              { key: "rec", header: "Recommendation", render: (f) => f.recommendation },
            ]}
            rows={review.findings}
            rowKey={(f) => f.user_id}
            emptyTitle="Zero access review gaps"
            emptyDescription="All privileged accounts satisfy MFA and lifecycle requirements."
          />
        </div>
      ) : null}
    </div>
  );
}

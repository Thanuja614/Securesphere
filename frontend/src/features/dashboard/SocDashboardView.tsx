import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ApiClientError } from "../../api/client";
import { dashboardApi, type DashboardOverview } from "../../api/dashboard";
import { StatusPill } from "../../components/ui/StatusPill";

export function SocDashboardView() {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadOverview() {
    setError(null);
    try {
      setData(await dashboardApi.getOverview());
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to load SOC telemetry.");
    }
  }

  useEffect(() => {
    void loadOverview();
  }, []);

  if (error) {
    return (
      <div className="rounded border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
        {error}
      </div>
    );
  }

  if (!data) {
    return (
      <div className="rounded border border-soc-border bg-white p-6 text-xs text-soc-muted">
        Loading real-time SOC posture telemetry...
      </div>
    );
  }

  const severityData = Object.entries(data.alert_severity_distribution).map(([name, count]) => ({
    name: name.toUpperCase(),
    count,
  }));

  const categoryData = Object.entries(data.event_category_distribution).map(([name, count]) => ({
    name,
    count,
  }));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Security Operations Overview</h1>
          <p className="text-xs text-soc-muted">
            Live posture telemetry, open incident backlog, alert severity distribution, and authentication health.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadOverview()}
          className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
        >
          Refresh Telemetry
        </button>
      </div>

      {/* Top KPI Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded border border-soc-border bg-white p-4">
          <div className="text-[11px] font-medium uppercase text-soc-muted">Security Health Score</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-bold tabular-nums text-soc-ink">
              {data.security_health_score.toFixed(1)}
            </span>
            <span className="rounded border border-soc-border bg-slate-50 px-1.5 py-0.5 font-mono text-xs font-semibold">
              Grade {data.posture_grade}
            </span>
          </div>
        </div>

        <div className="rounded border border-soc-border bg-white p-4">
          <div className="text-[11px] font-medium uppercase text-soc-muted">Open Alerts</div>
          <div className="mt-1 text-2xl font-bold tabular-nums text-soc-ink">{data.open_alerts}</div>
          <div className="text-[11px] text-red-700">{data.critical_alerts} critical</div>
        </div>

        <div className="rounded border border-soc-border bg-white p-4">
          <div className="text-[11px] font-medium uppercase text-soc-muted">Open Incidents</div>
          <div className="mt-1 text-2xl font-bold tabular-nums text-soc-ink">{data.open_incidents}</div>
          <div className="text-[11px] text-soc-muted">Active IR cases</div>
        </div>

        <div className="rounded border border-soc-border bg-white p-4">
          <div className="text-[11px] font-medium uppercase text-soc-muted">Open CVEs</div>
          <div className="mt-1 text-2xl font-bold tabular-nums text-soc-ink">
            {data.open_vulnerabilities}
          </div>
          <div className="text-[11px] text-orange-700">{data.critical_vulnerabilities} critical</div>
        </div>

        <div className="rounded border border-soc-border bg-white p-4">
          <div className="text-[11px] font-medium uppercase text-soc-muted">Events & Auth Fails</div>
          <div className="mt-1 text-2xl font-bold tabular-nums text-soc-ink">{data.total_events}</div>
          <div className="text-[11px] text-soc-muted">
            {data.failed_auth_events} failed auth • {data.total_assets} assets
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="rounded border border-soc-border bg-white p-4">
          <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-soc-muted">
            Open Alert Severity Distribution
          </h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#1D4ED8" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded border border-soc-border bg-white p-4">
          <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-soc-muted">
            Security Event Categories
          </h2>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#0F172A" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Posture Methodology & Recent Activity */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="rounded border border-soc-border bg-white p-4 text-xs">
          <h2 className="mb-3 font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
            Explainable Security Posture Pillars
          </h2>
          <div className="space-y-2.5">
            {Object.entries(data.pillar_scores).map(([pillar, score]) => (
              <div key={pillar}>
                <div className="flex justify-between font-medium">
                  <span className="capitalize">{pillar.replace(/_/g, " ")}</span>
                  <span className="font-mono tabular-nums">{score.toFixed(1)}/100</span>
                </div>
                <div className="mt-1 h-1.5 w-full rounded bg-slate-100">
                  <div
                    className="h-1.5 rounded bg-soc-accent"
                    style={{ width: `${Math.min(100, Math.max(0, score))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
          <ul className="mt-3 space-y-1 border-t border-soc-border pt-2.5 text-[11px] text-soc-muted">
            {data.methodology_notes.map((note) => (
              <li key={note}>• {note}</li>
            ))}
          </ul>
        </div>

        <div className="rounded border border-soc-border bg-white p-4 text-xs">
          <h2 className="mb-3 font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
            Recent Security & Audit Activity
          </h2>
          {data.recent_activities.length === 0 ? (
            <p className="text-soc-muted">No recent operational events recorded.</p>
          ) : (
            <ul className="divide-y divide-soc-border">
              {data.recent_activities.map((item) => (
                <li key={item.id} className="flex items-center justify-between py-2">
                  <div>
                    <div className="font-mono font-medium text-soc-ink">{item.action}</div>
                    <div className="text-[11px] text-soc-muted">
                      {item.actor_email} • {item.resource_type}
                    </div>
                  </div>
                  <StatusPill
                    status={item.outcome}
                    tone={item.outcome === "success" ? "success" : "danger"}
                  />
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

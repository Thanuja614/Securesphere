import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  enterpriseApi,
  type ConfigBaseline,
  type EndpointAgent,
  type ExternalExposure,
} from "../../api/enterprise";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";
import type { SeverityLevel } from "../../types/api";

export function AttackSurfaceConfigView() {
  const [tab, setTab] = useState<"asm" | "config" | "endpoints">("asm");
  const [exposures, setExposures] = useState<ExternalExposure[]>([]);
  const [baselines, setBaselines] = useState<ConfigBaseline[]>([]);
  const [endpoints, setEndpoints] = useState<EndpointAgent[]>([]);
  const [driftOnly, setDriftOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [domain, setDomain] = useState("");
  const [subdomain, setSubdomain] = useState("");
  const [service, setService] = useState("https");
  const [port, setPort] = useState(443);

  async function refreshAll() {
    try {
      const [exp, cfg, eps] = await Promise.all([
        enterpriseApi.listExposures(),
        enterpriseApi.listBaselines(driftOnly),
        enterpriseApi.listEndpoints(),
      ]);
      setExposures(exp);
      setBaselines(cfg);
      setEndpoints(eps);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load enterprise posture data.");
    }
  }

  useEffect(() => {
    void refreshAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [driftOnly]);

  async function handleAddExposure(event: FormEvent) {
    event.preventDefault();
    if (!domain.trim() || !subdomain.trim()) return;
    try {
      await enterpriseApi.createExposure({
        domain: domain.trim(),
        subdomain: subdomain.trim(),
        exposed_service: service,
        port,
      });
      setDomain("");
      setSubdomain("");
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to register authorized exposure.");
    }
  }

  const exposureCols: DataColumn<ExternalExposure>[] = [
    { key: "sub", header: "Subdomain", render: (r) => <span className="font-mono font-medium">{r.subdomain}</span> },
    { key: "dom", header: "Root Domain", render: (r) => <span className="font-mono text-soc-muted">{r.domain}</span> },
    { key: "svc", header: "Service", render: (r) => <span className="font-mono">{r.exposed_service}:{r.port}</span> },
    {
      key: "risk",
      header: "Exposure Risk",
      render: (r) => <SeverityBadge severity={(r.exposure_risk as SeverityLevel) || "low"} />,
    },
    {
      key: "alert",
      header: "Change Alert",
      render: (r) => (
        <StatusPill
          status={r.change_alert_active ? "Review Change" : "Baseline"}
          tone={r.change_alert_active ? "warning" : "neutral"}
        />
      ),
    },
  ];

  const baselineCols: DataColumn<ConfigBaseline>[] = [
    { key: "base", header: "Baseline", render: (b) => <span className="font-medium">{b.baseline_name}</span> },
    { key: "ctrl", header: "Control Key", render: (b) => <span className="font-mono text-xs">{b.control_key}</span> },
    { key: "exp", header: "Expected", render: (b) => <span className="font-mono text-emerald-700">{b.expected_value}</span> },
    { key: "act", header: "Actual", render: (b) => <span className="font-mono">{b.actual_value}</span> },
    {
      key: "status",
      header: "Drift",
      render: (b) => (
        <StatusPill
          status={b.drift_detected ? "Drift Detected" : "Compliant"}
          tone={b.drift_detected ? "danger" : "success"}
        />
      ),
    },
  ];

  const endpointCols: DataColumn<EndpointAgent>[] = [
    { key: "host", header: "Hostname", render: (e) => <span className="font-mono font-medium">{e.hostname}</span> },
    { key: "ver", header: "Agent", render: (e) => <span className="font-mono">{e.agent_version}</span> },
    {
      key: "consent",
      header: "Consent",
      render: (e) => (
        <StatusPill
          status={e.consent_verified ? "Verified" : "Unverified"}
          tone={e.consent_verified ? "success" : "danger"}
        />
      ),
    },
    { key: "scope", header: "Telemetry Scope", render: (e) => <span className="font-mono text-xs">{e.telemetry_scope}</span> },
    { key: "patch", header: "Patch Level", render: (e) => e.os_patch_level },
    { key: "risk", header: "Risk", render: (e) => <span className="font-mono tabular-nums">{e.risk_score.toFixed(1)}</span> },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Attack Surface, Configuration Drift & Endpoints</h1>
          <p className="text-xs text-soc-muted">
            Authorized external domain inventory, CIS/NIST configuration baseline drift checks, and consent-based endpoint health.
          </p>
        </div>
        <div className="flex rounded border border-soc-border bg-white p-0.5 text-xs">
          {(["asm", "config", "endpoints"] as const).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded px-3 py-1 font-medium ${
                tab === key ? "bg-soc-rail text-white" : "text-soc-muted hover:text-soc-ink"
              }`}
            >
              {key === "asm" ? "Attack Surface" : key === "config" ? "Config Baselines" : "Endpoint Agents"}
            </button>
          ))}
        </div>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      {tab === "asm" ? (
        <div className="space-y-4">
          <form onSubmit={handleAddExposure} className="grid gap-3 rounded border border-soc-border bg-white p-4 sm:grid-cols-5">
            <input
              placeholder="Root domain (corp.example)"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              className="rounded border border-soc-border px-2.5 py-1.5 text-xs"
            />
            <input
              placeholder="Subdomain (vpn.corp.example)"
              value={subdomain}
              onChange={(e) => setSubdomain(e.target.value)}
              className="rounded border border-soc-border px-2.5 py-1.5 text-xs"
            />
            <input
              placeholder="Service (https, ssh)"
              value={service}
              onChange={(e) => setService(e.target.value)}
              className="rounded border border-soc-border px-2.5 py-1.5 text-xs"
            />
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
              className="rounded border border-soc-border px-2.5 py-1.5 text-xs"
            />
            <button type="submit" className="rounded bg-blue-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-800">
              Record Authorized Exposure
            </button>
          </form>
          <DataTable
            columns={exposureCols}
            rows={exposures}
            rowKey={(r) => r.id}
            emptyTitle="No authorized external service exposures recorded."
          />
        </div>
      ) : null}

      {tab === "config" ? (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-xs text-soc-ink">
              <input
                type="checkbox"
                checked={driftOnly}
                onChange={(e) => setDriftOnly(e.target.checked)}
              />
              Show drifted controls only
            </label>
          </div>
          <DataTable
            columns={baselineCols}
            rows={baselines}
            rowKey={(b) => b.id}
            emptyTitle="No configuration baseline checks recorded."
          />
        </div>
      ) : null}

      {tab === "endpoints" ? (
        <DataTable
          columns={endpointCols}
          rows={endpoints}
          rowKey={(e) => e.id}
          emptyTitle="No consent-verified endpoint telemetry agents registered."
        />
      ) : null}
    </div>
  );
}

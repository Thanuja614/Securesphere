import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  expansionApi,
  type ApiInventoryItem,
  type CloudPostureRecord,
  type DlpPolicyFinding,
  type ForensicCase,
  type VendorRisk,
} from "../../api/enterprise";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";
import type { SeverityLevel } from "../../types/api";

type ExpansionTab = "cloud" | "dlp" | "forensics" | "tprm" | "api";

export function EnterpriseExpansionView() {
  const [tab, setTab] = useState<ExpansionTab>("cloud");
  const [cloud, setCloud] = useState<CloudPostureRecord[]>([]);
  const [dlp, setDlp] = useState<DlpPolicyFinding[]>([]);
  const [cases, setCases] = useState<ForensicCase[]>([]);
  const [vendors, setVendors] = useState<VendorRisk[]>([]);
  const [apis, setApis] = useState<ApiInventoryItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const [dlpLocation, setDlpLocation] = useState("repo://securesphere/config.yml");
  const [dlpContent, setDlpContent] = useState("");

  async function refreshAll() {
    try {
      const [c, d, f, v, a] = await Promise.all([
        expansionApi.listCloudPosture(),
        expansionApi.listDlpEvents(),
        expansionApi.listForensicCases(),
        expansionApi.listVendors(),
        expansionApi.listApiInventory(),
      ]);
      setCloud(c);
      setDlp(d);
      setCases(f);
      setVendors(v);
      setApis(a);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load enterprise governance modules.");
    }
  }

  useEffect(() => {
    void refreshAll();
  }, []);

  async function handleDlpScan(event: FormEvent) {
    event.preventDefault();
    if (!dlpContent.trim()) return;
    try {
      await expansionApi.scanDlpSecrets({
        source_location: dlpLocation.trim() || "manual-sample",
        channel: "repository",
        content_sample: dlpContent,
      });
      setDlpContent("");
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "DLP secret scan failed.");
    }
  }

  const cloudCols: DataColumn<CloudPostureRecord>[] = [
    { key: "prov", header: "Provider", render: (r) => <span className="font-mono uppercase">{r.provider}</span> },
    { key: "id", header: "Resource", render: (r) => <span className="font-mono font-medium">{r.resource_identifier}</span> },
    { key: "type", header: "Type", render: (r) => r.resource_type },
    {
      key: "status",
      header: "Posture",
      render: (r) => (
        <StatusPill
          status={r.posture_status}
          tone={r.posture_status === "compliant" ? "success" : "danger"}
        />
      ),
    },
    { key: "findings", header: "Findings", render: (r) => r.findings.join("; ") || "None" },
  ];

  const dlpCols: DataColumn<DlpPolicyFinding>[] = [
    { key: "src", header: "Source", render: (d) => <span className="font-mono text-xs">{d.source_location}</span> },
    { key: "type", header: "Finding", render: (d) => <span className="font-mono">{d.finding_type}</span> },
    {
      key: "sev",
      header: "Severity",
      render: (d) => <SeverityBadge severity={(d.severity as SeverityLevel) || "medium"} />,
    },
    { key: "excerpt", header: "Redacted Excerpt", render: (d) => <span className="font-mono text-xs">{d.redacted_excerpt}</span> },
  ];

  const caseCols: DataColumn<ForensicCase>[] = [
    { key: "num", header: "Case #", render: (c) => <span className="font-mono font-semibold">{c.case_number}</span> },
    { key: "title", header: "Investigation", render: (c) => c.title },
    { key: "examiner", header: "Lead Examiner", render: (c) => c.lead_examiner_email },
    { key: "events", header: "Custody Events", render: (c) => c.custody_events.length },
    { key: "status", header: "Status", render: (c) => <StatusPill status={c.status} tone="neutral" /> },
  ];

  const vendorCols: DataColumn<VendorRisk>[] = [
    { key: "name", header: "Vendor", render: (v) => <span className="font-medium">{v.vendor_name}</span> },
    { key: "cat", header: "Service", render: (v) => v.service_category },
    { key: "tier", header: "Data Tier", render: (v) => <span className="font-mono">{v.data_access_tier}</span> },
    { key: "soc2", header: "SOC 2", render: (v) => (v.soc2_verified ? "Verified" : "Pending") },
    { key: "risk", header: "Risk Score", render: (v) => <span className="font-mono tabular-nums">{v.inherent_risk_score.toFixed(1)}</span> },
  ];

  const apiCols: DataColumn<ApiInventoryItem>[] = [
    { key: "svc", header: "Service", render: (a) => <span className="font-medium">{a.service_name}</span> },
    { key: "url", header: "Base URL", render: (a) => <span className="font-mono text-xs">{a.base_url}</span> },
    { key: "auth", header: "Auth", render: (a) => <span className="font-mono">{a.auth_scheme}</span> },
    { key: "rpm", header: "Rate Limit", render: (a) => `${a.rate_limit_rpm} rpm` },
    { key: "risk", header: "Security Findings", render: (a) => a.risk_findings.join("; ") || "Pass" },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Cloud, DLP, Forensics, TPRM & API Security</h1>
          <p className="text-xs text-soc-muted">
            Extended enterprise security posture modules connected to live PostgreSQL inventories.
          </p>
        </div>
        <div className="flex flex-wrap rounded border border-soc-border bg-white p-0.5 text-xs">
          {([
            ["cloud", "Cloud & Containers"],
            ["dlp", "DLP & Secrets"],
            ["forensics", "Digital Forensics"],
            ["tprm", "Vendor Risk"],
            ["api", "API Inventory"],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded px-2.5 py-1 font-medium ${
                tab === key ? "bg-soc-rail text-white" : "text-soc-muted hover:text-soc-ink"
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

      {tab === "cloud" ? (
        <DataTable columns={cloudCols} rows={cloud} rowKey={(r) => r.id} emptyTitle="No cloud resources evaluated." />
      ) : null}

      {tab === "dlp" ? (
        <div className="space-y-4">
          <form onSubmit={handleDlpScan} className="space-y-2 rounded border border-soc-border bg-white p-4">
            <div className="flex gap-2">
              <input
                value={dlpLocation}
                onChange={(e) => setDlpLocation(e.target.value)}
                placeholder="Authorized repository or storage path"
                className="flex-1 rounded border border-soc-border px-2.5 py-1.5 text-xs"
              />
              <button type="submit" className="rounded bg-blue-700 px-3 py-1.5 text-xs font-medium text-white">
                Scan Sample (Redacted)
              </button>
            </div>
            <textarea
              rows={2}
              value={dlpContent}
              onChange={(e) => setDlpContent(e.target.value)}
              placeholder="Paste authorized config snippet to inspect for leaked tokens or sensitive patterns..."
              className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono text-xs"
            />
          </form>
          <DataTable columns={dlpCols} rows={dlp} rowKey={(d) => d.id} emptyTitle="No DLP or secret exposure findings recorded." />
        </div>
      ) : null}

      {tab === "forensics" ? (
        <DataTable columns={caseCols} rows={cases} rowKey={(c) => c.id} emptyTitle="No digital forensics cases opened." />
      ) : null}

      {tab === "tprm" ? (
        <DataTable columns={vendorCols} rows={vendors} rowKey={(v) => v.id} emptyTitle="No third-party vendors assessed." />
      ) : null}

      {tab === "api" ? (
        <DataTable columns={apiCols} rows={apis} rowKey={(a) => a.id} emptyTitle="No internal/external APIs inventoried." />
      ) : null}
    </div>
  );
}

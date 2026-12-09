import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  assetsApi,
  type AssetRecord,
  type AssetRelationship,
  type AuthorizationScope,
  type SoftwareItem,
} from "../../api/assets";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { StatusPill } from "../../components/ui/StatusPill";

export function AssetInventoryView() {
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [scopes, setScopes] = useState<AuthorizationScope[]>([]);
  const [selectedAsset, setSelectedAsset] = useState<AssetRecord | null>(null);
  const [software, setSoftware] = useState<SoftwareItem[]>([]);
  const [relationships, setRelationships] = useState<AssetRelationship[]>([]);
  const [search, setSearch] = useState("");
  const [deviceClass, setDeviceClass] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [scopeName, setScopeName] = useState("");
  const [scopeCidr, setScopeCidr] = useState("10.0.0.0/8");
  const [scopeDomain, setScopeDomain] = useState("internal");

  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [newClass, setNewClass] = useState("server");
  const [exposure, setExposure] = useState("internal");
  const [criticality, setCriticality] = useState(70);

  async function refresh() {
    setError(null);
    try {
      const [assetPage, scopeRows] = await Promise.all([
        assetsApi.listAssets(search, deviceClass),
        assetsApi.listScopes(),
      ]);
      setAssets(assetPage.items);
      setScopes(scopeRows);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load asset inventory.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function inspectAsset(asset: AssetRecord) {
    setSelectedAsset(asset);
    try {
      const [sw, rels] = await Promise.all([
        assetsApi.listSoftware(asset.id),
        assetsApi.listRelationships(asset.id),
      ]);
      setSoftware(sw);
      setRelationships(rels);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load asset details.");
    }
  }

  async function handleCreateScope(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await assetsApi.createScope({
        name: scopeName,
        cidr_ranges: scopeCidr.split(",").map((s) => s.trim()).filter(Boolean),
        allowed_domains: scopeDomain.split(",").map((s) => s.trim()).filter(Boolean),
        max_rate_per_sec: 15,
      });
      setScopeName("");
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to add scope.");
    }
  }

  async function handleEnrollAsset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await assetsApi.createAsset({
        hostname,
        ip_address: ipAddress,
        device_class: newClass,
        os_name: "Ubuntu Linux",
        criticality_score: criticality,
        exposure,
        owner_email: "infra-team@securesphere.example.com",
      });
      setHostname("");
      setIpAddress("");
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Asset rejected by scope policy.");
    }
  }

  const columns: DataColumn<AssetRecord>[] = [
    {
      key: "hostname",
      header: "Asset",
      render: (a) => (
        <button
          type="button"
          onClick={() => void inspectAsset(a)}
          className="text-left hover:underline"
        >
          <div className="font-medium text-soc-accent">{a.hostname}</div>
          <div className="font-mono text-[11px] text-soc-muted">{a.ip_address}</div>
        </button>
      ),
    },
    { key: "class", header: "Class", render: (a) => a.device_class },
    { key: "os", header: "OS", render: (a) => `${a.os_name} ${a.os_version}`.trim() },
    {
      key: "exposure",
      header: "Exposure",
      render: (a) => (
        <StatusPill
          status={a.exposure}
          tone={a.exposure === "internet" ? "danger" : a.exposure === "dmz" ? "warning" : "neutral"}
        />
      ),
    },
    {
      key: "criticality",
      header: "Criticality",
      align: "right",
      render: (a) => <span className="font-mono">{a.criticality_score}</span>,
    },
    {
      key: "risk",
      header: "Risk Score",
      align: "right",
      render: (a) => (
        <span className={`font-mono font-semibold ${a.risk_score >= 70 ? "text-red-700" : "text-soc-ink"}`}>
          {a.risk_score.toFixed(1)}
        </span>
      ),
    },
    {
      key: "lifecycle",
      header: "Lifecycle",
      render: (a) => (
        <StatusPill status={a.lifecycle_state} tone={a.lifecycle_state === "active" ? "success" : "warning"} />
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Authorized Asset Inventory</h1>
          <p className="text-xs text-soc-muted">
            Scope-validated servers, endpoints, software CPEs, criticality scoring, and service dependencies.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className="rounded border border-soc-border bg-white px-2.5 py-1 font-mono">
            Active Scopes: {scopes.length}
          </span>
          <span className="rounded border border-soc-border bg-white px-2.5 py-1 font-mono">
            Enrolled Assets: {assets.length}
          </span>
        </div>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3 lg:col-span-2">
          <div className="flex flex-wrap gap-2">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search hostname or IP..."
              className="flex-1 rounded border border-soc-border bg-white px-3 py-1.5 text-xs"
            />
            <select
              value={deviceClass}
              onChange={(e) => setDeviceClass(e.target.value)}
              className="rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="">All Device Classes</option>
              <option value="server">Server</option>
              <option value="database">Database</option>
              <option value="endpoint">Endpoint</option>
              <option value="firewall">Firewall</option>
              <option value="cloud_workload">Cloud Workload</option>
            </select>
            <button
              type="button"
              onClick={() => void refresh()}
              className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
            >
              Apply
            </button>
          </div>

          <DataTable
            columns={columns}
            rows={assets}
            rowKey={(a) => a.id}
            emptyTitle="No authorized assets enrolled"
            emptyDescription="Define an authorized CIDR/domain scope and enroll verified organizational assets."
          />

          {selectedAsset ? (
            <div className="rounded border border-soc-border bg-white p-4">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <div>
                  <h2 className="text-sm font-semibold text-soc-ink">{selectedAsset.hostname}</h2>
                  <p className="font-mono text-[11px] text-soc-muted">
                    {selectedAsset.ip_address} • {selectedAsset.business_unit} • Risk{" "}
                    {selectedAsset.risk_score}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedAsset(null)}
                  className="text-xs text-soc-muted hover:text-soc-ink"
                >
                  Close
                </button>
              </div>
              <div className="mt-3 grid gap-4 md:grid-cols-2 text-xs">
                <div>
                  <div className="mb-1.5 font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
                    Software Inventory ({software.length})
                  </div>
                  {software.length === 0 ? (
                    <p className="text-soc-muted">No software records attached.</p>
                  ) : (
                    <ul className="space-y-1">
                      {software.map((s) => (
                        <li key={s.id} className="rounded border border-soc-border px-2.5 py-1.5">
                          <span className="font-medium">
                            {s.vendor} {s.product}
                          </span>{" "}
                          <span className="font-mono text-[11px] text-soc-muted">{s.version}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div>
                  <div className="mb-1.5 font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
                    Dependencies ({relationships.length})
                  </div>
                  {relationships.length === 0 ? (
                    <p className="text-soc-muted">No mapped dependencies.</p>
                  ) : (
                    <ul className="space-y-1">
                      {relationships.map((r) => (
                        <li key={r.id} className="rounded border border-soc-border px-2.5 py-1.5 font-mono text-[11px]">
                          {r.relationship_type} → {r.target_asset_id.slice(0, 8)} ({r.protocol_port ?? "any"})
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          ) : null}
        </div>

        <div className="space-y-4">
          <form onSubmit={handleCreateScope} className="space-y-2.5 rounded border border-soc-border bg-white p-4 text-xs">
            <h2 className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
              1. Add Authorization Scope
            </h2>
            <input
              required
              value={scopeName}
              onChange={(e) => setScopeName(e.target.value)}
              placeholder="Scope Name (e.g. Corp Production)"
              className="w-full rounded border border-soc-border px-2.5 py-1.5"
            />
            <input
              value={scopeCidr}
              onChange={(e) => setScopeCidr(e.target.value)}
              placeholder="CIDRs (10.0.0.0/8)"
              className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
            />
            <input
              value={scopeDomain}
              onChange={(e) => setScopeDomain(e.target.value)}
              placeholder="Allowed domains (corp.internal)"
              className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
            />
            <button
              type="submit"
              className="w-full rounded border border-soc-border bg-slate-900 px-3 py-1.5 font-semibold text-white hover:bg-slate-800"
            >
              Authorize Scope
            </button>
          </form>

          <form onSubmit={handleEnrollAsset} className="space-y-2.5 rounded border border-soc-border bg-white p-4 text-xs">
            <h2 className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
              2. Enroll Authorized Asset
            </h2>
            <input
              required
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="db-prod-01.corp.internal"
              className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
            />
            <input
              required
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              placeholder="10.20.1.10"
              className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={newClass}
                onChange={(e) => setNewClass(e.target.value)}
                className="rounded border border-soc-border px-2 py-1.5"
              >
                <option value="server">Server</option>
                <option value="database">Database</option>
                <option value="endpoint">Endpoint</option>
                <option value="firewall">Firewall</option>
              </select>
              <select
                value={exposure}
                onChange={(e) => setExposure(e.target.value)}
                className="rounded border border-soc-border px-2 py-1.5"
              >
                <option value="internal">Internal</option>
                <option value="dmz">DMZ</option>
                <option value="internet">Internet</option>
              </select>
            </div>
            <label className="block">
              <span className="text-soc-muted">Criticality (0–100): {criticality}</span>
              <input
                type="range"
                min={0}
                max={100}
                value={criticality}
                onChange={(e) => setCriticality(Number(e.target.value))}
                className="mt-1 w-full"
              />
            </label>
            <button
              type="submit"
              className="w-full rounded bg-soc-accent px-3 py-1.5 font-semibold text-white hover:bg-blue-800"
            >
              Enroll Asset
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}

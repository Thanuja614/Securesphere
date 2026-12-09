import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ApiClientError } from "../../api/client";
import { networkApi, type NetworkFlow, type NetworkSummary } from "../../api/phase3";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { StatusPill } from "../../components/ui/StatusPill";

export function NetworkMonitorView() {
  const [summary, setSummary] = useState<NetworkSummary | null>(null);
  const [flows, setFlows] = useState<NetworkFlow[]>([]);
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refresh(filterAnom = anomalousOnly) {
    setError(null);
    try {
      const [sum, page] = await Promise.all([
        networkApi.getSummary(),
        networkApi.listFlows(filterAnom),
      ]);
      setSummary(sum);
      setFlows(page.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load network telemetry.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  const protoData = summary
    ? Object.entries(summary.protocol_distribution).map(([protocol, count]) => ({ protocol, count }))
    : [];

  const columns: DataColumn<NetworkFlow>[] = [
    { key: "proto", header: "Protocol", render: (f) => <StatusPill status={f.protocol} /> },
    {
      key: "src",
      header: "Source → Destination",
      render: (f) => (
        <span className="font-mono text-[11px]">
          {f.source_ip} → {f.destination_ip}:{f.destination_port}
        </span>
      ),
    },
    { key: "dns", header: "DNS Query", render: (f) => <span className="font-mono text-[11px]">{f.dns_query ?? "—"}</span> },
    { key: "bytes", header: "Bytes", align: "right", render: (f) => f.bytes_sent.toLocaleString() },
    {
      key: "anom",
      header: "Anomaly",
      render: (f) => (
        <StatusPill
          status={f.is_anomalous ? `Score ${f.anomaly_score}` : "Normal"}
          tone={f.is_anomalous ? "danger" : "success"}
        />
      ),
    },
    { key: "reason", header: "Reason", render: (f) => f.anomaly_reason ?? "—" },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Network Security Monitoring</h1>
          <p className="text-xs text-soc-muted">
            Authorized passive flow metadata, Scapy PCAP capture telemetry, protocol distribution, and DNS DGA heuristics.
          </p>
        </div>
        <label className="flex items-center gap-2 rounded border border-soc-border bg-white px-3 py-1.5 text-xs">
          <input
            type="checkbox"
            checked={anomalousOnly}
            onChange={(e) => {
              const checked = e.target.checked;
              setAnomalousOnly(checked);
              void refresh(checked);
            }}
          />
          Anomalous flows only
        </label>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      {summary ? (
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">Total Flows</div>
              <div className="mt-1 text-xl font-semibold tabular-nums">{summary.total_flows}</div>
            </div>
            <div className="rounded border border-soc-border bg-white p-3.5">
              <div className="text-[11px] uppercase text-soc-muted">Anomalies</div>
              <div className="mt-1 text-xl font-semibold tabular-nums text-red-700">
                {summary.anomalous_flows}
              </div>
            </div>
          </div>

          <div className="rounded border border-soc-border bg-white p-3.5 lg:col-span-2">
            <div className="mb-2 text-[11px] font-semibold uppercase text-soc-muted">Protocol Distribution</div>
            <div className="h-36">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={protoData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="protocol" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#0F172A" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      ) : null}

      <DataTable columns={columns} rows={flows} rowKey={(f) => f.id} />
    </div>
  );
}

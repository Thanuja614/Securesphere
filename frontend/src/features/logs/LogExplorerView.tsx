import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  logsApi,
  type LogSource,
  type LogStats,
  type SecurityEventRecord,
} from "../../api/logs";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

export function LogExplorerView() {
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [sources, setSources] = useState<LogSource[]>([]);
  const [stats, setStats] = useState<LogStats | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRecord | null>(null);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [ingestFormat, setIngestFormat] = useState<"json" | "csv" | "syslog" | "cef">("syslog");
  const [rawPayload, setRawPayload] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [eventPage, srcRows, st] = await Promise.all([
        logsApi.searchEvents({ query, category, severity }),
        logsApi.listSources(),
        logsApi.getStats(),
      ]);
      setEvents(eventPage.items);
      setSources(srcRows);
      setStats(st);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to query security logs.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleIngest(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await logsApi.ingestLogs({
        log_source_id: sources[0]?.id,
        log_format: ingestFormat,
        raw_payload: rawPayload,
      });
      setRawPayload("");
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to parse and ingest log batch.");
    }
  }

  const columns: DataColumn<SecurityEventRecord>[] = [
    {
      key: "ts",
      header: "Timestamp",
      render: (ev) => (
        <span className="font-mono text-[11px]">{ev.event_timestamp.slice(0, 19).replace("T", " ")}</span>
      ),
    },
    { key: "severity", header: "Severity", render: (ev) => <SeverityBadge severity={ev.severity} /> },
    { key: "category", header: "Category", render: (ev) => <StatusPill status={ev.category} /> },
    {
      key: "actor",
      header: "Actor / Src IP",
      render: (ev) => (
        <div className="font-mono text-[11px]">
          <div>{ev.actor_username ?? "—"}</div>
          <div className="text-soc-muted">{ev.source_ip ?? "—"}</div>
        </div>
      ),
    },
    {
      key: "message",
      header: "Normalized Event",
      render: (ev) => (
        <button
          type="button"
          onClick={() => setSelectedEvent(ev)}
          className="max-w-md truncate text-left text-soc-ink hover:text-soc-accent hover:underline"
        >
          {ev.message}
        </button>
      ),
    },
    {
      key: "outcome",
      header: "Outcome",
      render: (ev) => (
        <StatusPill
          status={ev.outcome}
          tone={ev.outcome === "failure" || ev.outcome === "denied" ? "danger" : "neutral"}
        />
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Security Log Explorer</h1>
          <p className="text-xs text-soc-muted">
            Normalized ECS-aligned SIEM log search, ingestion across JSON/CSV/Syslog/CEF, and retention telemetry.
          </p>
        </div>
        {stats ? (
          <div className="flex gap-2 font-mono text-xs">
            <span className="rounded border border-soc-border bg-white px-2.5 py-1">
              Events: {stats.total_events}
            </span>
            <span className="rounded border border-soc-border bg-white px-2.5 py-1">
              Sources: {stats.active_sources}
            </span>
            <span className="rounded border border-red-200 bg-red-50 px-2.5 py-1 text-red-800">
              High/Crit: {(stats.by_severity.high ?? 0) + (stats.by_severity.critical ?? 0)}
            </span>
          </div>
        ) : null}
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3 lg:col-span-2">
          <div className="flex flex-wrap gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search message, hostname, or event action..."
              className="flex-1 rounded border border-soc-border bg-white px-3 py-1.5 text-xs"
            />
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="">All Categories</option>
              <option value="authentication">Authentication</option>
              <option value="network">Network</option>
              <option value="process">Process</option>
              <option value="malware">Malware</option>
              <option value="iam">IAM</option>
              <option value="system">System</option>
            </select>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <button
              type="button"
              onClick={() => void refresh()}
              className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
            >
              Query
            </button>
          </div>

          <DataTable
            columns={columns}
            rows={events}
            rowKey={(e) => e.id}
            emptyTitle="No security events match this query"
            emptyDescription="Ingest JSON, CSV, Syslog, or CEF logs using the pipeline panel or broaden search filters."
          />

          {selectedEvent ? (
            <div className="rounded border border-soc-border bg-white p-4 text-xs">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <span className="font-mono font-semibold">{selectedEvent.event_action}</span>
                <button
                  type="button"
                  onClick={() => setSelectedEvent(null)}
                  className="text-soc-muted hover:text-soc-ink"
                >
                  Close
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
                {JSON.stringify(selectedEvent.raw_payload, null, 2)}
              </pre>
            </div>
          ) : null}
        </div>

        <form onSubmit={handleIngest} className="h-fit space-y-3 rounded border border-soc-border bg-white p-4 text-xs">
          <h2 className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
            Ingest Telemetry Batch
          </h2>
          <select
            value={ingestFormat}
            onChange={(e) => setIngestFormat(e.target.value as "json" | "csv" | "syslog" | "cef")}
            className="w-full rounded border border-soc-border px-2.5 py-1.5"
          >
            <option value="syslog">Syslog (RFC3164/5424)</option>
            <option value="json">JSON / NDJSON</option>
            <option value="csv">CSV</option>
            <option value="cef">CEF (ArcSight)</option>
          </select>
          <textarea
            required
            rows={7}
            value={rawPayload}
            onChange={(e) => setRawPayload(e.target.value)}
            placeholder="Paste authorized Syslog, JSON, CSV, or CEF log lines..."
            className="w-full rounded border border-soc-border p-2.5 font-mono text-[11px]"
          />
          <button
            type="submit"
            className="w-full rounded bg-soc-accent px-3 py-1.5 font-semibold text-white hover:bg-blue-800"
          >
            Normalize & Ingest Events
          </button>
        </form>
      </div>
    </div>
  );
}

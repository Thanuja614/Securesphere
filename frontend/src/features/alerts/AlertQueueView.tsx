import { useEffect, useState } from "react";
import { ApiClientError } from "../../api/client";
import {
  detectionApi,
  type DetectionRule,
  type SecurityAlertRecord,
} from "../../api/detection";
import { incidentsApi } from "../../api/incidents";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

export function AlertQueueView() {
  const [alerts, setAlerts] = useState<SecurityAlertRecord[]>([]);
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [selected, setSelected] = useState<SecurityAlertRecord | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [alertPage, ruleList] = await Promise.all([
        detectionApi.listAlerts(statusFilter, severityFilter),
        detectionApi.listRules(),
      ]);
      setAlerts(alertPage.items);
      setRules(ruleList);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load alerts.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleEvaluate() {
    setError(null);
    setMessage(null);
    try {
      const res = await detectionApi.evaluateRules();
      setMessage(
        `Evaluated ${res.rules_evaluated} rules across ${res.events_scanned} events (${res.alerts_created} new, ${res.alerts_updated} updated).`
      );
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Rule evaluation failed.");
    }
  }

  async function handleTriage(alertId: string, status: SecurityAlertRecord["status"]) {
    try {
      const updated = await detectionApi.triageAlert(alertId, status);
      if (selected?.id === alertId) setSelected(updated);
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to triage alert.");
    }
  }

  async function handlePromote(alert: SecurityAlertRecord) {
    try {
      const inc = await incidentsApi.createIncident({
        title: alert.title,
        summary: alert.description,
        classification: "detected_threat",
        severity: alert.severity,
        linked_alert_ids: [alert.id],
      });
      setMessage(`Promoted alert to ${inc.incident_number}.`);
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to promote alert.");
    }
  }

  const columns: DataColumn<SecurityAlertRecord>[] = [
    { key: "severity", header: "Severity", render: (a) => <SeverityBadge severity={a.severity} /> },
    {
      key: "priority",
      header: "Priority",
      align: "right",
      render: (a) => <span className="font-mono font-semibold">{a.priority_score.toFixed(0)}</span>,
    },
    {
      key: "title",
      header: "Alert",
      render: (a) => (
        <button
          type="button"
          onClick={() => setSelected(a)}
          className="text-left font-medium text-soc-accent hover:underline"
        >
          {a.title}
        </button>
      ),
    },
    { key: "events", header: "Events", align: "right", render: (a) => a.event_count },
    {
      key: "status",
      header: "Status",
      render: (a) => (
        <StatusPill
          status={a.status}
          tone={a.status === "open" ? "danger" : a.status === "resolved" ? "success" : "warning"}
        />
      ),
    },
    {
      key: "actions",
      header: "Triage",
      align: "right",
      render: (a) => (
        <div className="flex justify-end gap-1.5">
          <button
            type="button"
            onClick={() => void handlePromote(a)}
            className="rounded border border-soc-border px-2 py-0.5 text-[11px] font-medium hover:bg-slate-100"
          >
            Promote
          </button>
          <button
            type="button"
            onClick={() => void handleTriage(a.id, "false_positive")}
            className="rounded border border-soc-border px-2 py-0.5 text-[11px] text-soc-muted hover:bg-slate-100"
          >
            FP
          </button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Alert Triage Queue</h1>
          <p className="text-xs text-soc-muted">
            Sigma-compatible detection rules ({rules.length} active), explainable alert scoring, and incident promotion.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleEvaluate()}
          className="rounded bg-soc-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-800"
        >
          Run Detection Engine
        </button>
      </div>

      {message ? (
        <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
          {message}
        </div>
      ) : null}
      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="triaging">Triaging</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
        >
          Filter Queue
        </button>
      </div>

      <DataTable
        columns={columns}
        rows={alerts}
        rowKey={(a) => a.id}
        emptyTitle="Alert queue is clear"
        emptyDescription="Ingest security logs and click 'Run Detection Engine' to evaluate active Sigma and threshold rules."
      />

      {selected ? (
        <div className="rounded border border-soc-border bg-white p-4 text-xs">
          <div className="flex items-center justify-between border-b border-soc-border pb-2">
            <div>
              <h2 className="font-semibold text-soc-ink">{selected.title}</h2>
              <p className="text-soc-muted">{selected.description}</p>
            </div>
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="text-soc-muted hover:text-soc-ink"
            >
              Close
            </button>
          </div>
          <pre className="mt-3 overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
            {JSON.stringify(selected.explanation, null, 2)}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

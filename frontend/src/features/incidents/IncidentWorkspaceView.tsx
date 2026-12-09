import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  incidentsApi,
  type IncidentDetail,
  type IncidentMetrics,
  type IncidentSummary,
} from "../../api/incidents";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

export function IncidentWorkspaceView() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [metrics, setMetrics] = useState<IncidentMetrics | null>(null);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [newTitle, setNewTitle] = useState("");
  const [newTask, setNewTask] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [page, m] = await Promise.all([
        incidentsApi.listIncidents(),
        incidentsApi.getMetrics(),
      ]);
      setIncidents(page.items);
      setMetrics(m);
      if (!selected && page.items[0]) {
        const detail = await incidentsApi.getIncident(page.items[0].id);
        setSelected(detail);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load incidents.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function selectIncident(id: string) {
    try {
      const detail = await incidentsApi.getIncident(id);
      setSelected(detail);
      setRootCause(detail.root_cause ?? "");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to load incident detail.");
    }
  }

  async function handleCreateIncident(e: FormEvent) {
    e.preventDefault();
    try {
      const created = await incidentsApi.createIncident({
        title: newTitle,
        summary: "Opened manually from SOC Incident Workspace",
        classification: "security_event",
        severity: "high",
      });
      setNewTitle("");
      setSelected(created);
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create incident.");
    }
  }

  async function handleAddTask(e: FormEvent) {
    e.preventDefault();
    if (!selected || !newTask.trim()) return;
    await incidentsApi.addTask(selected.id, newTask.trim());
    setNewTask("");
    await selectIncident(selected.id);
  }

  async function handleEscalate() {
    if (!selected) return;
    const updated = await incidentsApi.escalateIncident(selected.id, "Requires Tier-3 IR escalation");
    setSelected(updated);
    await refresh();
  }

  async function handleCloseIncident() {
    if (!selected) return;
    const updated = await incidentsApi.updateIncident(selected.id, {
      status: "closed",
      root_cause: rootCause || "Remediation verified by SOC responder",
    });
    setSelected(updated);
    await refresh();
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Incident Response Workspace</h1>
          <p className="text-xs text-soc-muted">
            Case tracking, containment tasks, evidence locker, chronological timelines, and MTTR telemetry.
          </p>
        </div>
        {metrics ? (
          <div className="flex gap-2 font-mono text-xs">
            <span className="rounded border border-soc-border bg-white px-2.5 py-1">
              Open: {metrics.open_incidents}
            </span>
            <span className="rounded border border-soc-border bg-white px-2.5 py-1">
              Closed: {metrics.closed_incidents}
            </span>
            <span className="rounded border border-soc-border bg-white px-2.5 py-1">
              MTTR: {metrics.mean_time_to_resolve_hours}h
            </span>
          </div>
        ) : null}
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3">
          <form onSubmit={handleCreateIncident} className="flex gap-2">
            <input
              required
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="New incident title..."
              className="flex-1 rounded border border-soc-border bg-white px-2.5 py-1.5 text-xs"
            />
            <button
              type="submit"
              className="rounded bg-soc-accent px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-800"
            >
              Open
            </button>
          </form>

          <div className="divide-y divide-soc-border rounded border border-soc-border bg-white">
            {incidents.length === 0 ? (
              <div className="p-4 text-xs text-soc-muted">No incidents recorded yet.</div>
            ) : (
              incidents.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => void selectIncident(inc.id)}
                  className={`block w-full p-3 text-left text-xs hover:bg-slate-50 ${
                    selected?.id === inc.id ? "bg-slate-100" : ""
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-soc-ink">{inc.incident_number}</span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <div className="mt-1 font-medium text-soc-ink">{inc.title}</div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-soc-muted">
                    <span>{inc.status}</span>
                    <span>Tier {inc.escalation_level}</span>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-2">
          {selected ? (
            <div className="space-y-4 rounded border border-soc-border bg-white p-5 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-2 border-b border-soc-border pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-bold">{selected.incident_number}</span>
                    <SeverityBadge severity={selected.severity} />
                    <StatusPill status={selected.status} />
                  </div>
                  <h2 className="mt-1 text-base font-semibold text-soc-ink">{selected.title}</h2>
                  <p className="mt-0.5 text-soc-muted">{selected.summary}</p>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => void handleEscalate()}
                    className="rounded border border-amber-300 bg-amber-50 px-3 py-1 font-medium text-amber-900 hover:bg-amber-100"
                  >
                    Escalate (Tier {selected.escalation_level})
                  </button>
                  {selected.status !== "closed" ? (
                    <button
                      type="button"
                      onClick={() => void handleCloseIncident()}
                      className="rounded bg-slate-900 px-3 py-1 font-medium text-white hover:bg-slate-800"
                    >
                      Close Incident
                    </button>
                  ) : null}
                </div>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <div className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
                    Response Tasks ({selected.tasks.length})
                  </div>
                  <form onSubmit={handleAddTask} className="flex gap-1.5">
                    <input
                      value={newTask}
                      onChange={(e) => setNewTask(e.target.value)}
                      placeholder="Add containment task..."
                      className="flex-1 rounded border border-soc-border px-2.5 py-1"
                    />
                    <button
                      type="submit"
                      className="rounded border border-soc-border px-2.5 py-1 font-medium hover:bg-slate-50"
                    >
                      Add
                    </button>
                  </form>
                  <ul className="space-y-1">
                    {selected.tasks.map((t) => (
                      <li
                        key={t.id}
                        className="flex items-center justify-between rounded border border-soc-border px-2.5 py-1.5"
                      >
                        <span className={t.status === "done" ? "line-through text-soc-muted" : ""}>
                          {t.title}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            void incidentsApi
                              .updateTask(selected.id, t.id, t.status === "done" ? "pending" : "done")
                              .then(() => selectIncident(selected.id))
                          }
                          className="font-mono text-[10px] text-soc-accent hover:underline"
                        >
                          {t.status}
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-2">
                  <div className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
                    Chronological Timeline ({selected.timeline_entries.length})
                  </div>
                  <ul className="space-y-1.5">
                    {selected.timeline_entries.map((entry) => (
                      <li key={entry.id} className="rounded border border-soc-border px-2.5 py-1.5">
                        <div className="flex justify-between font-mono text-[10px] text-soc-muted">
                          <span>{entry.entry_type}</span>
                          <span>{entry.occurred_at.slice(0, 19).replace("T", " ")}</span>
                        </div>
                        <div className="mt-0.5 text-soc-ink">{entry.summary}</div>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="border-t border-soc-border pt-3">
                <label className="block font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
                  Post-Incident Root Cause Notes
                  <textarea
                    rows={2}
                    value={rootCause}
                    onChange={(e) => setRootCause(e.target.value)}
                    placeholder="Document confirmed root cause and containment lessons..."
                    className="mt-1 w-full rounded border border-soc-border p-2 font-normal text-soc-ink"
                  />
                </label>
              </div>
            </div>
          ) : (
            <div className="rounded border border-soc-border bg-white p-8 text-center text-xs text-soc-muted">
              Select or open an incident to manage response tasks, evidence, and timelines.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

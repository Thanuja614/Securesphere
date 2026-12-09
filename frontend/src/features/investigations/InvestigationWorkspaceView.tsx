import { useEffect, useState } from "react";
import { ApiClientError } from "../../api/client";
import {
  intelligenceApi,
  type RiskForecast,
  type SecurityRecommendation,
  type ThreatInvestigation,
} from "../../api/phase4_5";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

export function InvestigationWorkspaceView() {
  const [investigations, setInvestigations] = useState<ThreatInvestigation[]>([]);
  const [selected, setSelected] = useState<ThreatInvestigation | null>(null);
  const [recommendations, setRecommendations] = useState<SecurityRecommendation[]>([]);
  const [forecast, setForecast] = useState<RiskForecast | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [invs, recs, fc] = await Promise.all([
        intelligenceApi.listInvestigations(),
        intelligenceApi.generateRecommendations(),
        intelligenceApi.getRiskForecast(),
      ]);
      setInvestigations(invs);
      setRecommendations(recs);
      setForecast(fc);
      if (!selected && invs[0]) setSelected(invs[0]);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load investigations.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Security Investigation & Risk Workspace</h1>
          <p className="text-xs text-soc-muted">
            Correlated multi-stage attack chains, predictive 30-day posture modeling, and approval-gated remediation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void intelligenceApi.correlate().then(refresh)}
          className="rounded bg-soc-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-800"
        >
          Correlate Threat Signals
        </button>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      {forecast ? (
        <div className="grid gap-3 sm:grid-cols-4">
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">Current Posture</div>
            <div className="mt-1 text-xl font-semibold tabular-nums">{forecast.current_posture_score}</div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">30d Unmitigated</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-red-700">
              {forecast.projected_30d_unmitigated}
            </div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">30d With Remediation</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-emerald-700">
              {forecast.projected_30d_with_remediation}
            </div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">Net Posture Gain</div>
            <div className="mt-1 text-xl font-semibold tabular-nums">+{forecast.net_posture_gain}</div>
          </div>
        </div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-soc-muted">
            Correlated Investigations ({investigations.length})
          </div>
          <div className="divide-y divide-soc-border rounded border border-soc-border bg-white">
            {investigations.length === 0 ? (
              <div className="p-4 text-xs text-soc-muted">No correlated multi-stage cases yet.</div>
            ) : (
              investigations.map((inv) => (
                <button
                  key={inv.id}
                  type="button"
                  onClick={() => setSelected(inv)}
                  className={`block w-full p-3 text-left text-xs hover:bg-slate-50 ${
                    selected?.id === inv.id ? "bg-slate-100" : ""
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold">{inv.investigation_key}</span>
                    <SeverityBadge severity={inv.severity} />
                  </div>
                  <div className="mt-1 font-medium">{inv.title}</div>
                  <div className="mt-1 text-[11px] text-soc-muted">
                    Confidence {inv.confidence_score}% • {inv.correlated_event_count} events
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="space-y-4 lg:col-span-2">
          {selected ? (
            <div className="rounded border border-soc-border bg-white p-4 text-xs">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <h2 className="text-sm font-semibold">{selected.title}</h2>
                <span className="font-mono text-soc-muted">Confidence {selected.confidence_score}%</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {selected.kill_chain_stages.map((st) => (
                  <StatusPill key={st} status={st} tone="warning" />
                ))}
              </div>
              <ul className="mt-3 space-y-1.5">
                {selected.timeline.map((ev, idx) => (
                  <li key={idx} className="rounded border border-soc-border px-2.5 py-1.5">
                    <div className="flex justify-between font-mono text-[10px] text-soc-muted">
                      <span>{ev.stage} ({ev.signal_type})</span>
                      <span>{ev.timestamp.slice(0, 19).replace("T", " ")}</span>
                    </div>
                    <div className="mt-0.5 text-soc-ink">{ev.summary}</div>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="rounded border border-soc-border bg-white p-4 text-xs">
            <h2 className="mb-2.5 font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
              Approval-Gated Security Recommendations ({recommendations.length})
            </h2>
            {recommendations.length === 0 ? (
              <p className="text-soc-muted">No pending recommendations.</p>
            ) : (
              <div className="space-y-2">
                {recommendations.map((rec) => (
                  <div
                    key={rec.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-soc-border p-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={rec.priority} />
                        <span className="font-semibold text-soc-ink">{rec.title}</span>
                      </div>
                      <div className="mt-1 text-[11px] text-soc-muted">{rec.proposed_action}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusPill status={rec.status} />
                      {rec.status === "proposed" ? (
                        <button
                          type="button"
                          onClick={() =>
                            void intelligenceApi.decideRecommendation(rec.id, "approved").then(refresh)
                          }
                          className="rounded bg-soc-accent px-2.5 py-1 font-medium text-white hover:bg-blue-800"
                        >
                          Approve
                        </button>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

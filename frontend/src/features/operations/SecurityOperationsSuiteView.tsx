import { useEffect, useState } from "react";
import { ApiClientError } from "../../api/client";
import {
  operationsSuiteApi,
  type AwarenessCampaign,
  type DisasterRecoveryPlan,
  type IncidentCostRecord,
  type KnowledgeArticle,
  type SecurityPolicy,
  type ThreatHuntQuery,
} from "../../api/operationsSuite";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";
import type { SeverityLevel } from "../../types/api";

type ProgramTab = "hunts" | "awareness" | "policies" | "dr" | "sla" | "kb";

export function SecurityOperationsSuiteView() {
  const [tab, setTab] = useState<ProgramTab>("hunts");
  const [campaigns, setCampaigns] = useState<AwarenessCampaign[]>([]);
  const [policies, setPolicies] = useState<SecurityPolicy[]>([]);
  const [drPlans, setDrPlans] = useState<DisasterRecoveryPlan[]>([]);
  const [slaCosts, setSlaCosts] = useState<IncidentCostRecord[]>([]);
  const [hunts, setHunts] = useState<ThreatHuntQuery[]>([]);
  const [articles, setArticles] = useState<KnowledgeArticle[]>([]);
  const [huntSummaries, setHuntSummaries] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function refreshAll() {
    try {
      const [c, p, d, s, h, k] = await Promise.all([
        operationsSuiteApi.listCampaigns(),
        operationsSuiteApi.listPolicies(),
        operationsSuiteApi.listDrPlans(),
        operationsSuiteApi.listSlaCosts(),
        operationsSuiteApi.listHunts(),
        operationsSuiteApi.listKnowledgeBase(),
      ]);
      setCampaigns(c);
      setPolicies(p);
      setDrPlans(d);
      setSlaCosts(s);
      setHunts(h);
      setArticles(k);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load security program records.");
    }
  }

  useEffect(() => {
    void refreshAll();
  }, []);

  async function handleRunHunt(id: string) {
    try {
      const res = await operationsSuiteApi.executeHunt(id);
      setHuntSummaries(res.matched_summaries);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Threat hunt execution failed.");
    }
  }

  async function handleApprovePolicy(id: string) {
    try {
      await operationsSuiteApi.approvePolicy(id);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Policy approval failed.");
    }
  }

  const huntCols: DataColumn<ThreatHuntQuery>[] = [
    { key: "name", header: "Hunt", render: (h) => <span className="font-medium">{h.hunt_name}</span> },
    { key: "tactic", header: "MITRE Tactic", render: (h) => <span className="font-mono text-xs">{h.mitre_tactic}</span> },
    { key: "expr", header: "Query", render: (h) => <span className="font-mono text-xs">{h.query_expression}</span> },
    { key: "cnt", header: "Matches", align: "right", render: (h) => <span className="font-mono">{h.findings_count}</span> },
    {
      key: "status",
      header: "Status",
      render: (h) => (
        <StatusPill
          status={h.status}
          tone={h.status === "findings_detected" ? "warning" : h.status === "clean" ? "success" : "neutral"}
        />
      ),
    },
    {
      key: "act",
      header: "Action",
      render: (h) => (
        <button
          type="button"
          onClick={() => void handleRunHunt(h.id)}
          className="rounded border border-soc-border px-2 py-0.5 text-[11px] font-medium hover:bg-slate-50"
        >
          Run Hunt
        </button>
      ),
    },
  ];

  const campaignCols: DataColumn<AwarenessCampaign>[] = [
    { key: "title", header: "Campaign", render: (c) => <span className="font-medium">{c.title}</span> },
    { key: "type", header: "Program", render: (c) => <span className="font-mono text-xs">{c.campaign_type}</span> },
    { key: "auth", header: "Authorized By", render: (c) => c.authorized_by },
    {
      key: "comp",
      header: "Completion",
      render: (c) => `${c.completed_count}/${c.assigned_count} (${c.completion_rate_percent}%)`,
    },
    { key: "rep", header: "Reported", align: "right", render: (c) => c.reported_count },
  ];

  const policyCols: DataColumn<SecurityPolicy>[] = [
    { key: "code", header: "Code", render: (p) => <span className="font-mono font-semibold">{p.policy_code}</span> },
    { key: "title", header: "Policy", render: (p) => p.title },
    { key: "ret", header: "Retention", render: (p) => `${p.retention_days}d` },
    {
      key: "status",
      header: "Approval",
      render: (p) => (
        <StatusPill status={p.approval_status} tone={p.approval_status === "approved" ? "success" : "warning"} />
      ),
    },
    {
      key: "act",
      header: "Action",
      render: (p) =>
        p.approval_status !== "approved" ? (
          <button
            type="button"
            onClick={() => void handleApprovePolicy(p.id)}
            className="rounded border border-soc-border px-2 py-0.5 text-[11px] font-medium hover:bg-slate-50"
          >
            Approve
          </button>
        ) : (
          <span className="text-[11px] text-soc-muted">Approved</span>
        ),
    },
  ];

  const drCols: DataColumn<DisasterRecoveryPlan>[] = [
    { key: "name", header: "DR Plan", render: (d) => <span className="font-medium">{d.plan_name}</span> },
    { key: "tier", header: "Tier", render: (d) => <span className="font-mono">{d.tier}</span> },
    { key: "rto", header: "RTO / RPO", render: (d) => `${d.rto_minutes}m / ${d.rpo_minutes}m` },
    {
      key: "ready",
      header: "Readiness",
      render: (d) => (
        <StatusPill
          status={d.readiness_status}
          tone={d.readiness_status === "ready" ? "success" : d.readiness_status === "needs_drill" ? "warning" : "danger"}
        />
      ),
    },
  ];

  const slaCols: DataColumn<IncidentCostRecord>[] = [
    { key: "ref", header: "Incident", render: (s) => <span className="font-mono font-medium">{s.incident_ref}</span> },
    { key: "sev", header: "Severity", render: (s) => <SeverityBadge severity={(s.severity as SeverityLevel) || "medium"} /> },
    { key: "dur", header: "Resolution vs SLA", render: (s) => `${s.actual_resolution_minutes}m / ${s.sla_target_minutes}m` },
    {
      key: "breach",
      header: "SLA",
      render: (s) => <StatusPill status={s.sla_breached ? "Breached" : "Met"} tone={s.sla_breached ? "danger" : "success"} />,
    },
    { key: "cost", header: "Total Impact", align: "right", render: (s) => `$${s.total_cost_usd.toLocaleString()}` },
  ];

  const kbCols: DataColumn<KnowledgeArticle>[] = [
    { key: "slug", header: "Slug", render: (k) => <span className="font-mono text-xs">{k.slug}</span> },
    { key: "title", header: "Runbook Title", render: (k) => <span className="font-medium">{k.title}</span> },
    { key: "tech", header: "MITRE", render: (k) => <span className="font-mono">{k.mitre_technique || "-"}</span> },
    { key: "tags", header: "Tags", render: (k) => k.tags.join(", ") },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">Threat Hunting, Awareness, Policies & DR</h1>
          <p className="text-xs text-soc-muted">
            Proactive telemetry hunts, authorized awareness drills, retention policies, DR readiness, and SLA cost tracking.
          </p>
        </div>
        <div className="flex flex-wrap rounded border border-soc-border bg-white p-0.5 text-xs">
          {([
            ["hunts", "Threat Hunting"],
            ["awareness", "Awareness & Training"],
            ["policies", "Policies & Retention"],
            ["dr", "Backup & DR"],
            ["sla", "SLA & Costs"],
            ["kb", "Knowledge Base"],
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

      {tab === "hunts" ? (
        <div className="space-y-3">
          <DataTable columns={huntCols} rows={hunts} rowKey={(h) => h.id} emptyTitle="No threat hunt hypotheses saved." />
          {huntSummaries.length > 0 ? (
            <div className="rounded border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              <div className="font-semibold">Latest Hunt Matches</div>
              <ul className="mt-1 list-disc pl-4 font-mono text-[11px]">
                {huntSummaries.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}

      {tab === "awareness" ? (
        <DataTable columns={campaignCols} rows={campaigns} rowKey={(c) => c.id} emptyTitle="No security awareness campaigns." />
      ) : null}

      {tab === "policies" ? (
        <DataTable columns={policyCols} rows={policies} rowKey={(p) => p.id} emptyTitle="No security policies defined." />
      ) : null}

      {tab === "dr" ? (
        <DataTable columns={drCols} rows={drPlans} rowKey={(d) => d.id} emptyTitle="No DR plans documented." />
      ) : null}

      {tab === "sla" ? (
        <DataTable columns={slaCols} rows={slaCosts} rowKey={(s) => s.id} emptyTitle="No incident SLA cost records." />
      ) : null}

      {tab === "kb" ? (
        <DataTable columns={kbCols} rows={articles} rowKey={(k) => k.id} emptyTitle="No knowledge base runbooks published." />
      ) : null}
    </div>
  );
}

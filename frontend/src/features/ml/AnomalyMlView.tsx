import { useEffect, useState } from "react";
import { ApiClientError } from "../../api/client";
import {
  mlApi,
  type AnomalyDetectionResult,
  type MLModelEvaluation,
} from "../../api/phase4_5";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { SeverityBadge } from "../../components/ui/SeverityBadge";
import { StatusPill } from "../../components/ui/StatusPill";

export function AnomalyMlView() {
  const [results, setResults] = useState<AnomalyDetectionResult[]>([]);
  const [evaluations, setEvaluations] = useState<MLModelEvaluation[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const [resPage, evals] = await Promise.all([
        mlApi.listResults(),
        mlApi.listEvaluations(),
      ]);
      setResults(resPage.items);
      setEvaluations(evals);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load ML analytics.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  const latestEval = evaluations[0];

  const columns: DataColumn<AnomalyDetectionResult>[] = [
    { key: "risk", header: "Risk", render: (r) => <SeverityBadge severity={r.risk_level} /> },
    { key: "entity", header: "Entity", render: (r) => <span className="font-mono font-semibold">{r.entity_key}</span> },
    { key: "domain", header: "Domain", render: (r) => <StatusPill status={r.domain} /> },
    {
      key: "score",
      header: "Anomaly Score",
      align: "right",
      render: (r) => <span className="font-mono font-semibold">{r.anomaly_score.toFixed(1)}</span>,
    },
    { key: "exp", header: "Explainable Attribution", render: (r) => r.explanation_summary },
    {
      key: "fp",
      header: "Feedback",
      align: "right",
      render: (r) =>
        r.false_positive_marked ? (
          <StatusPill status="False Positive" />
        ) : (
          <button
            type="button"
            onClick={() => void mlApi.markFalsePositive(r.id).then(refresh)}
            className="rounded border border-soc-border px-2 py-0.5 text-[11px] hover:bg-slate-100"
          >
            Mark FP
          </button>
        ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border pb-3">
        <div>
          <h1 className="text-lg font-semibold text-soc-ink">AI-Based Security Anomaly Detection</h1>
          <p className="text-xs text-soc-muted">
            IsolationForest behavioral scoring with z-score feature attribution and XGBoost evaluation benchmarks.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void mlApi.evaluateModels().then(refresh)}
            className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            Benchmark XGBoost
          </button>
          <button
            type="button"
            onClick={() => void mlApi.runDetection().then(refresh)}
            className="rounded bg-soc-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-800"
          >
            Run ML Scoring
          </button>
        </div>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      {latestEval ? (
        <div className="grid gap-3 sm:grid-cols-5">
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">Algorithm</div>
            <div className="mt-1 font-mono text-sm font-semibold">{latestEval.algorithm}</div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">ROC-AUC</div>
            <div className="mt-1 font-mono text-lg font-bold">{latestEval.roc_auc.toFixed(3)}</div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">F1 Score</div>
            <div className="mt-1 font-mono text-lg font-bold">{latestEval.f1_score.toFixed(3)}</div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">Precision / Recall</div>
            <div className="mt-1 font-mono text-sm font-semibold">
              {latestEval.precision_score.toFixed(2)} / {latestEval.recall_score.toFixed(2)}
            </div>
          </div>
          <div className="rounded border border-soc-border bg-white p-3.5">
            <div className="text-[11px] uppercase text-soc-muted">False Positive Rate</div>
            <div className="mt-1 font-mono text-lg font-bold">{(latestEval.false_positive_rate * 100).toFixed(1)}%</div>
          </div>
        </div>
      ) : null}

      <DataTable
        columns={columns}
        rows={results}
        rowKey={(r) => r.id}
        emptyTitle="No ML anomaly runs recorded"
        emptyDescription="Ingest authentication or network telemetry and click 'Run ML Scoring' to compute IsolationForest anomaly scores."
      />
    </div>
  );
}

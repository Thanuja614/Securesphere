import { useEffect, useState } from "react";
import { ApiClientError } from "../../api/client";
import {
  governanceApi,
  type ComplianceControl,
  type ComplianceSummary,
} from "../../api/phase4_5";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { StatusPill } from "../../components/ui/StatusPill";

export function CompliancePostureView() {
  const [summaries, setSummaries] = useState<ComplianceSummary[]>([]);
  const [controls, setControls] = useState<ComplianceControl[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([governanceApi.listComplianceSummary(), governanceApi.listControls()])
      .then(([sum, ctrls]) => {
        setSummaries(sum);
        setControls(ctrls);
      })
      .catch((err) =>
        setError(err instanceof ApiClientError ? err.message : "Failed to load compliance readiness.")
      );
  }, []);

  const columns: DataColumn<ComplianceControl>[] = [
    { key: "fw", header: "Framework", render: (c) => <span className="font-mono font-semibold">{c.framework}</span> },
    { key: "code", header: "Control", render: (c) => <span className="font-mono">{c.control_code}</span> },
    { key: "title", header: "Requirement", render: (c) => c.title },
    { key: "cat", header: "Domain", render: (c) => c.category },
    {
      key: "status",
      header: "Readiness",
      render: (c) => (
        <StatusPill
          status={c.implementation_status}
          tone={
            c.implementation_status === "implemented"
              ? "success"
              : c.implementation_status === "partial"
                ? "warning"
                : "danger"
          }
        />
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="border-b border-soc-border pb-3">
        <h1 className="text-lg font-semibold text-soc-ink">Compliance & Control Readiness</h1>
        <p className="text-xs text-soc-muted">
          ISO 27001, NIST CSF, CIS Controls v8, and SOC 2 internal control mapping and gap tracking.
        </p>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {summaries.map((s) => (
          <div key={s.framework} className="rounded border border-soc-border bg-white p-4">
            <div className="font-mono text-xs font-semibold text-soc-muted">{s.framework}</div>
            <div className="mt-1 text-2xl font-bold tabular-nums">{s.readiness_percent}%</div>
            <div className="mt-1 text-[11px] text-soc-muted">
              {s.implemented} implemented • {s.partial} partial • {s.gaps} gaps
            </div>
          </div>
        ))}
      </div>

      {summaries[0] ? (
        <div className="rounded border border-amber-200 bg-amber-50 px-3.5 py-2 text-[11px] text-amber-900">
          {summaries[0].disclaimer}
        </div>
      ) : null}

      <DataTable columns={columns} rows={controls} rowKey={(c) => c.id} />
    </div>
  );
}

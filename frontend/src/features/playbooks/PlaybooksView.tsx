import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import {
  governanceApi,
  type AutomationPlaybook,
  type PlaybookExecution,
} from "../../api/phase4_5";
import { StatusPill } from "../../components/ui/StatusPill";

export function PlaybooksView() {
  const [playbooks, setPlaybooks] = useState<AutomationPlaybook[]>([]);
  const [lastExecution, setLastExecution] = useState<PlaybookExecution | null>(null);
  const [name, setName] = useState("");
  const [target, setTarget] = useState("soc-oncall");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      setPlaybooks(await governanceApi.listPlaybooks());
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load playbooks.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    try {
      await governanceApi.createPlaybook({
        name,
        description: "Defensive SOC orchestration workflow",
        trigger_type: "alert_high",
        requires_approval: true,
        actions: [{ type: "notify_and_assign", target }],
      });
      setName("");
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create playbook.");
    }
  }

  async function handleTrigger(pbId: string) {
    const exec = await governanceApi.triggerPlaybook(pbId);
    setLastExecution(exec);
    await refresh();
  }

  async function handleApprove(execId: string) {
    const exec = await governanceApi.approveExecution(execId);
    setLastExecution(exec);
    await refresh();
  }

  return (
    <div className="space-y-5">
      <div className="border-b border-soc-border pb-3">
        <h1 className="text-lg font-semibold text-soc-ink">Security Automation & Playbooks</h1>
        <p className="text-xs text-soc-muted">
          Approval-gated defensive orchestration workflows with immutable step-by-step audit trails.
        </p>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3 lg:col-span-2">
          {playbooks.length === 0 ? (
            <div className="rounded border border-soc-border bg-white p-6 text-xs text-soc-muted">
              No automation playbooks defined yet. Create an approval-gated workflow on the right.
            </div>
          ) : (
            playbooks.map((pb) => (
              <div
                key={pb.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded border border-soc-border bg-white p-4 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-soc-ink">{pb.name}</span>
                    <StatusPill status={pb.requires_approval ? "Approval Gate" : "Auto"} tone="warning" />
                  </div>
                  <div className="mt-1 text-soc-muted">
                    Trigger: <span className="font-mono">{pb.trigger_type}</span> • Runs: {pb.execution_count}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleTrigger(pb.id)}
                  className="rounded border border-soc-border px-3 py-1.5 font-medium hover:bg-slate-50"
                >
                  Trigger Run
                </button>
              </div>
            ))
          )}

          {lastExecution ? (
            <div className="rounded border border-soc-border bg-white p-4 text-xs">
              <div className="flex items-center justify-between border-b border-soc-border pb-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-semibold">Run {lastExecution.id.slice(0, 8)}</span>
                  <StatusPill status={lastExecution.status} />
                </div>
                {lastExecution.status === "awaiting_approval" ? (
                  <button
                    type="button"
                    onClick={() => void handleApprove(lastExecution.id)}
                    className="rounded bg-soc-accent px-3 py-1 font-semibold text-white hover:bg-blue-800"
                  >
                    Approve & Execute
                  </button>
                ) : null}
              </div>
              <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
                {JSON.stringify(lastExecution.audit_steps, null, 2)}
              </pre>
            </div>
          ) : null}
        </div>

        <form onSubmit={handleCreate} className="h-fit space-y-2.5 rounded border border-soc-border bg-white p-4 text-xs">
          <h2 className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
            Create Playbook
          </h2>
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Escalate Critical Alert & Notify"
            className="w-full rounded border border-soc-border px-2.5 py-1.5"
          />
          <input
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Target queue (soc-oncall)"
            className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
          />
          <button
            type="submit"
            className="w-full rounded bg-soc-accent px-3 py-1.5 font-semibold text-white hover:bg-blue-800"
          >
            Save Playbook
          </button>
        </form>
      </div>
    </div>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError } from "../../api/client";
import { intelApi, type ThreatIndicator } from "../../api/phase3";
import { DataTable, type DataColumn } from "../../components/ui/DataTable";
import { StatusPill } from "../../components/ui/StatusPill";

export function ThreatIntelView() {
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([]);
  const [query, setQuery] = useState("");
  const [lookupResult, setLookupResult] = useState<string | null>(null);
  const [indType, setIndType] = useState("ipv4");
  const [indValue, setIndValue] = useState("");
  const [threatType, setThreatType] = useState("c2");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const page = await intelApi.listIndicators(query);
      setIndicators(page.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load threat indicators.");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleLookup() {
    if (!query.trim()) return;
    const res = await intelApi.lookup(query.trim());
    setLookupResult(
      res.matched
        ? `MATCHED (${res.highest_confidence}% confidence)`
        : "No active threat indicator match"
    );
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await intelApi.createIndicator({
        indicator_type: indType,
        value: indValue,
        threat_type: threatType,
        confidence_score: 85,
        reliability: "B",
        tlp: "AMBER",
      });
      setIndValue("");
      await refresh();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Unable to add indicator.");
    }
  }

  const columns: DataColumn<ThreatIndicator>[] = [
    { key: "type", header: "Type", render: (i) => <span className="font-mono">{i.indicator_type}</span> },
    { key: "value", header: "Indicator", render: (i) => <span className="font-mono font-medium">{i.value}</span> },
    { key: "threat", header: "Threat", render: (i) => <StatusPill status={i.threat_type} tone="danger" /> },
    { key: "conf", header: "Confidence", align: "right", render: (i) => `${i.confidence_score}%` },
    { key: "rel", header: "Source / Rel", render: (i) => `${i.source_name} (${i.reliability})` },
    { key: "tlp", header: "TLP", render: (i) => <StatusPill status={`TLP:${i.tlp}`} /> },
    { key: "age", header: "Age", align: "right", render: (i) => `${i.age_days}d` },
  ];

  return (
    <div className="space-y-5">
      <div className="border-b border-soc-border pb-3">
        <h1 className="text-lg font-semibold text-soc-ink">Threat Intelligence Management</h1>
        <p className="text-xs text-soc-muted">
          STIX 2.1 indicator catalog, source reliability grading, TLP classification, and IOC reputation lookup.
        </p>
      </div>

      {error ? (
        <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">{error}</div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-3 lg:col-span-2">
          <div className="flex gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search or lookup IP, domain, URL, or SHA-256..."
              className="flex-1 rounded border border-soc-border bg-white px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="button"
              onClick={() => void refresh()}
              className="rounded border border-soc-border bg-white px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
            >
              Filter
            </button>
            <button
              type="button"
              onClick={() => void handleLookup()}
              className="rounded bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              Reputation Lookup
            </button>
          </div>

          {lookupResult ? (
            <div className="rounded border border-soc-border bg-white px-3 py-2 font-mono text-xs">
              Lookup Result: {lookupResult}
            </div>
          ) : null}

          <DataTable columns={columns} rows={indicators} rowKey={(i) => i.id} />
        </div>

        <form onSubmit={handleCreate} className="h-fit space-y-2.5 rounded border border-soc-border bg-white p-4 text-xs">
          <h2 className="font-semibold uppercase tracking-wider text-[11px] text-soc-muted">
            Add Threat Indicator
          </h2>
          <select
            value={indType}
            onChange={(e) => setIndType(e.target.value)}
            className="w-full rounded border border-soc-border px-2.5 py-1.5"
          >
            <option value="ipv4">IPv4 Address</option>
            <option value="domain">Domain Name</option>
            <option value="sha256">File SHA-256</option>
            <option value="url">URL</option>
          </select>
          <input
            required
            value={indValue}
            onChange={(e) => setIndValue(e.target.value)}
            placeholder="198.51.100.88 or bad.example.net"
            className="w-full rounded border border-soc-border px-2.5 py-1.5 font-mono"
          />
          <input
            required
            value={threatType}
            onChange={(e) => setThreatType(e.target.value)}
            placeholder="Threat type (c2, phishing, malware)"
            className="w-full rounded border border-soc-border px-2.5 py-1.5"
          />
          <button
            type="submit"
            className="w-full rounded bg-soc-accent px-3 py-1.5 font-semibold text-white hover:bg-blue-800"
          >
            Publish Indicator
          </button>
        </form>
      </div>
    </div>
  );
}

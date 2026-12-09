import type { ReactNode } from "react";

export interface DataColumn<T> {
  key: string;
  header: string;
  align?: "left" | "right";
  render: (row: T) => ReactNode;
}

interface DataTableProps<T> {
  columns: DataColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  emptyTitle?: string;
  emptyDescription?: string;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  emptyTitle = "No records found",
  emptyDescription = "Adjust active filters or ingest telemetry to populate this view.",
}: DataTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div className="rounded border border-soc-border bg-white p-8 text-center">
        <p className="text-sm font-semibold text-soc-ink">{emptyTitle}</p>
        <p className="mt-1 text-xs text-soc-muted">{emptyDescription}</p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded border border-soc-border bg-white">
      <table className="min-w-full border-collapse text-left text-xs">
        <thead className="border-b border-soc-border bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-soc-muted">
          <tr>
            {columns.map((col) => (
              <th
                key={col.key}
                className={`px-3.5 py-2.5 ${col.align === "right" ? "text-right" : "text-left"}`}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-soc-border">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="hover:bg-slate-50/80">
              {columns.map((col) => (
                <td
                  key={col.key}
                  className={`px-3.5 py-2.5 text-soc-ink ${col.align === "right" ? "text-right tabular-nums" : ""}`}
                >
                  {col.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

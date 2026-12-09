import type { ReactNode } from "react";

interface EmptyStateProps {
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center rounded border border-dashed border-soc-border bg-white px-6 py-10 text-center">
      <h3 className="text-sm font-semibold text-soc-ink">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-soc-muted">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

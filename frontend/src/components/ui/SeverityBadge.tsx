import type { SeverityLevel } from "../../types/api";

const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  critical: "bg-red-50 text-red-800 border-red-300",
  high: "bg-orange-50 text-orange-800 border-orange-300",
  medium: "bg-amber-50 text-amber-800 border-amber-300",
  low: "bg-sky-50 text-sky-800 border-sky-300",
  info: "bg-slate-100 text-slate-700 border-slate-300",
};

const DOT_STYLES: Record<SeverityLevel, string> = {
  critical: "bg-red-600",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-sky-600",
  info: "bg-slate-500",
};

interface SeverityBadgeProps {
  severity: SeverityLevel;
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${DOT_STYLES[severity]}`} />
      {severity}
    </span>
  );
}

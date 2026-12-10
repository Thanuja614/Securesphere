import { useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Bug,
  Cloud,
  FileSearch,
  Globe,
  HardDrive,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  Radar,
  Search,
  Shield,
  ShieldCheck,
  Terminal,
  Users,
  Workflow,
} from "lucide-react";
import type { AuthenticatedUser } from "../../types/api";

export type NavSectionId =
  | "dashboard"
  | "alerts"
  | "incidents"
  | "investigations"
  | "assets"
  | "vulnerabilities"
  | "attack-surface"
  | "expansion"
  | "logs"
  | "network"
  | "threat-intel"
  | "malware"
  | "anomaly-ml"
  | "compliance"
  | "sec-programs"
  | "playbooks"
  | "iam";

interface NavGroup {
  label: string;
  items: { id: NavSectionId; label: string; icon: ReactNode }[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: "Operations",
    items: [
      { id: "dashboard", label: "SOC Overview", icon: <LayoutDashboard className="h-4 w-4" /> },
      { id: "alerts", label: "Alert Queue", icon: <AlertTriangle className="h-4 w-4" /> },
      { id: "incidents", label: "Incidents", icon: <Shield className="h-4 w-4" /> },
      { id: "investigations", label: "Investigations", icon: <FileSearch className="h-4 w-4" /> },
    ],
  },
  {
    label: "Telemetry & Threat",
    items: [
      { id: "logs", label: "Log Explorer", icon: <Terminal className="h-4 w-4" /> },
      { id: "network", label: "Network Monitor", icon: <Network className="h-4 w-4" /> },
      { id: "threat-intel", label: "Threat Intel", icon: <Globe className="h-4 w-4" /> },
      { id: "malware", label: "File & Malware", icon: <Bug className="h-4 w-4" /> },
      { id: "anomaly-ml", label: "ML Anomalies", icon: <Activity className="h-4 w-4" /> },
    ],
  },
  {
    label: "Exposure & Governance",
    items: [
      { id: "assets", label: "Asset Inventory", icon: <HardDrive className="h-4 w-4" /> },
      { id: "vulnerabilities", label: "Vulnerabilities", icon: <Lock className="h-4 w-4" /> },
      { id: "attack-surface", label: "Attack Surface & Config", icon: <Radar className="h-4 w-4" /> },
      { id: "expansion", label: "Cloud, DLP & Forensics", icon: <Cloud className="h-4 w-4" /> },
      { id: "compliance", label: "Compliance & Posture", icon: <ShieldCheck className="h-4 w-4" /> },
      { id: "sec-programs", label: "Programs & Hunting", icon: <Search className="h-4 w-4" /> },
      { id: "playbooks", label: "Automation Playbooks", icon: <Workflow className="h-4 w-4" /> },
      { id: "iam", label: "Identity & Access", icon: <Users className="h-4 w-4" /> },
    ],
  },
];

interface SocShellProps {
  user: AuthenticatedUser;
  activeNav: NavSectionId;
  onSelectNav: (id: NavSectionId) => void;
  onLogout: () => void;
  children: ReactNode;
}

export function SocShell({
  user,
  activeNav,
  onSelectNav,
  onLogout,
  children,
}: SocShellProps) {
  const [searchQuery, setSearchQuery] = useState("");

  return (
    <div className="flex min-h-screen bg-soc-canvas text-soc-ink">
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-800 bg-soc-rail text-slate-200">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-800 px-4">
          <div className="flex h-7 w-7 items-center justify-center rounded bg-blue-700 text-xs font-bold text-white">
            SS
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">SecureSphere</div>
            <div className="text-[11px] text-slate-400">Enterprise SOC Platform</div>
          </div>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4" aria-label="SOC Navigation">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const active = item.id === activeNav;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelectNav(item.id)}
                      className={`flex w-full items-center gap-2.5 rounded px-2.5 py-1.5 text-left text-xs font-medium transition-colors ${
                        active
                          ? "bg-soc-railActive text-white"
                          : "text-slate-300 hover:bg-soc-railHover hover:text-white"
                      }`}
                    >
                      <span className={active ? "text-blue-400" : "text-slate-400"}>{item.icon}</span>
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-slate-800 p-3 text-xs">
          <div className="truncate font-medium text-white">{user.full_name}</div>
          <div className="truncate text-[11px] text-slate-400">{user.email}</div>
          <div className="mt-2 flex items-center justify-between">
            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
              {user.organization_slug}
            </span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-soc-border bg-white px-6">
          <div className="relative w-full max-w-md">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search assets, CVEs, indicators, or incident IDs..."
              className="w-full rounded border border-soc-border bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-soc-ink placeholder:text-slate-400 focus:border-soc-accent focus:bg-white focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-4 text-xs text-soc-muted">
            <span className="inline-flex items-center gap-1.5 rounded border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-800">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-600" />
              Defensive Telemetry Active
            </span>
            <span className="hidden font-mono text-[11px] sm:inline">
              Role: {user.roles[0] ?? "operator"}
            </span>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}

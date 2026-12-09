import { useEffect, useState } from "react";
import { authApi, clearTokens, getStoredTokens } from "./api/client";
import { SocShell, type NavSectionId } from "./components/layout/SocShell";
import { EmptyState } from "./components/ui/EmptyState";
import { AlertQueueView } from "./features/alerts/AlertQueueView";
import { AssetInventoryView } from "./features/assets/AssetInventoryView";
import { AuthScreen } from "./features/auth/AuthScreen";
import { SocDashboardView } from "./features/dashboard/SocDashboardView";
import { IamAdminView } from "./features/iam/IamAdminView";
import { IncidentWorkspaceView } from "./features/incidents/IncidentWorkspaceView";
import { ThreatIntelView } from "./features/intel/ThreatIntelView";
import { LogExplorerView } from "./features/logs/LogExplorerView";
import { MalwareAnalysisView } from "./features/malware/MalwareAnalysisView";
import { NetworkMonitorView } from "./features/network/NetworkMonitorView";
import { VulnerabilityView } from "./features/vulnerabilities/VulnerabilityView";
import type { AuthenticatedUser } from "./types/api";

const SECTION_TITLES: Record<NavSectionId, { title: string; subtitle: string }> = {
  dashboard: {
    title: "Security Operations Overview",
    subtitle: "Organizational security posture, open incidents, alert queue, and telemetry health.",
  },
  alerts: { title: "Alert Triage Queue", subtitle: "Detection rules, alert deduplication, and escalation." },
  incidents: { title: "Incident Response", subtitle: "Active cases, tasks, timelines, and evidence locker." },
  investigations: { title: "Investigation Workspace", subtitle: "Correlated attack chains and analyst notes." },
  assets: { title: "Authorized Asset Inventory", subtitle: "Servers, endpoints, software, and scope controls." },
  vulnerabilities: { title: "Vulnerability Management", subtitle: "CVE prioritization, CVSS scoring, and patching." },
  logs: { title: "Security Log Explorer", subtitle: "Normalized JSON, CSV, Syslog, and CEF event search." },
  network: { title: "Network Security Monitor", subtitle: "Authorized passive flow and DNS telemetry." },
  "threat-intel": { title: "Threat Intelligence", subtitle: "STIX indicators, reputation, and expiry tracking." },
  malware: { title: "Static File & Malware Analysis", subtitle: "Hash lookup, metadata, and YARA scanning." },
  "anomaly-ml": { title: "AI Anomaly Detection", subtitle: "Explainable ML risk scoring and evaluation metrics." },
  compliance: { title: "Compliance & Security Posture", subtitle: "ISO 27001, NIST CSF, CIS, and SOC 2 evidence." },
  playbooks: { title: "Automation Playbooks", subtitle: "Approval-gated defensive orchestration workflows." },
  iam: { title: "Identity & Access Security", subtitle: "Users, RBAC roles, MFA, sessions, and audit logs." },
};

export function App() {
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeNav, setActiveNav] = useState<NavSectionId>("dashboard");

  useEffect(() => {
    const { access } = getStoredTokens();
    if (!access) {
      setLoading(false);
      return;
    }
    authApi
      .me()
      .then((profile) => setUser(profile))
      .catch(() => clearTokens())
      .finally(() => setLoading(false));
  }, []);

  async function handleLogout() {
    await authApi.logout();
    setUser(null);
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-soc-canvas text-xs text-soc-muted">
        Initializing SecureSphere Console...
      </div>
    );
  }

  if (!user) {
    return <AuthScreen onAuthenticated={setUser} />;
  }

  const meta = SECTION_TITLES[activeNav];

  return (
    <SocShell
      user={user}
      activeNav={activeNav}
      onSelectNav={setActiveNav}
      onLogout={handleLogout}
    >
      {activeNav === "dashboard" ? (
        <SocDashboardView />
      ) : activeNav === "iam" ? (
        <IamAdminView />
      ) : activeNav === "assets" ? (
        <AssetInventoryView />
      ) : activeNav === "logs" ? (
        <LogExplorerView />
      ) : activeNav === "alerts" ? (
        <AlertQueueView />
      ) : activeNav === "incidents" ? (
        <IncidentWorkspaceView />
      ) : activeNav === "vulnerabilities" ? (
        <VulnerabilityView />
      ) : activeNav === "threat-intel" ? (
        <ThreatIntelView />
      ) : activeNav === "network" ? (
        <NetworkMonitorView />
      ) : activeNav === "malware" ? (
        <MalwareAnalysisView />
      ) : (
        <div className="space-y-4">
          <div className="border-b border-soc-border pb-3">
            <h1 className="text-lg font-semibold text-soc-ink">{meta.title}</h1>
            <p className="text-xs text-soc-muted">{meta.subtitle}</p>
          </div>

          <EmptyState
            title={`${meta.title} Ready`}
            description="Module backend APIs and live operational views are connected progressively across Phase 1 and Phase 2 pull requests."
          />
        </div>
      )}
    </SocShell>
  );
}

export default App;

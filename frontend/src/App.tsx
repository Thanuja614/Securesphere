import { useEffect, useState } from "react";
import { authApi, clearTokens, getStoredTokens } from "./api/client";
import { SocShell, type NavSectionId } from "./components/layout/SocShell";
import { AlertQueueView } from "./features/alerts/AlertQueueView";
import { AssetInventoryView } from "./features/assets/AssetInventoryView";
import { AuthScreen } from "./features/auth/AuthScreen";
import { CompliancePostureView } from "./features/compliance/CompliancePostureView";
import { SocDashboardView } from "./features/dashboard/SocDashboardView";
import { AttackSurfaceConfigView } from "./features/enterprise/AttackSurfaceConfigView";
import { EnterpriseExpansionView } from "./features/enterprise/EnterpriseExpansionView";
import { IamAdminView } from "./features/iam/IamAdminView";
import { IncidentWorkspaceView } from "./features/incidents/IncidentWorkspaceView";
import { ThreatIntelView } from "./features/intel/ThreatIntelView";
import { InvestigationWorkspaceView } from "./features/investigations/InvestigationWorkspaceView";
import { LogExplorerView } from "./features/logs/LogExplorerView";
import { MalwareAnalysisView } from "./features/malware/MalwareAnalysisView";
import { AnomalyMlView } from "./features/ml/AnomalyMlView";
import { NetworkMonitorView } from "./features/network/NetworkMonitorView";
import { SecurityOperationsSuiteView } from "./features/operations/SecurityOperationsSuiteView";
import { PlaybooksView } from "./features/playbooks/PlaybooksView";
import { VulnerabilityView } from "./features/vulnerabilities/VulnerabilityView";
import type { AuthenticatedUser } from "./types/api";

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

  function renderSection() {
    switch (activeNav) {
      case "dashboard":
        return <SocDashboardView />;
      case "alerts":
        return <AlertQueueView />;
      case "incidents":
        return <IncidentWorkspaceView />;
      case "investigations":
        return <InvestigationWorkspaceView />;
      case "logs":
        return <LogExplorerView />;
      case "network":
        return <NetworkMonitorView />;
      case "threat-intel":
        return <ThreatIntelView />;
      case "malware":
        return <MalwareAnalysisView />;
      case "anomaly-ml":
        return <AnomalyMlView />;
      case "assets":
        return <AssetInventoryView />;
      case "vulnerabilities":
        return <VulnerabilityView />;
      case "attack-surface":
        return <AttackSurfaceConfigView />;
      case "expansion":
        return <EnterpriseExpansionView />;
      case "compliance":
        return <CompliancePostureView />;
      case "sec-programs":
        return <SecurityOperationsSuiteView />;
      case "playbooks":
        return <PlaybooksView />;
      case "iam":
        return <IamAdminView />;
    }
  }

  return (
    <SocShell
      user={user}
      activeNav={activeNav}
      onSelectNav={setActiveNav}
      onLogout={handleLogout}
    >
      {renderSection()}
    </SocShell>
  );
}

export default App;

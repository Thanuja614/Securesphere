import { apiFetch } from "./client";

export interface DashboardOverview {
  security_health_score: number;
  posture_grade: string;
  pillar_scores: Record<string, number>;
  methodology_notes: string[];
  total_assets: number;
  open_alerts: number;
  critical_alerts: number;
  open_incidents: number;
  open_vulnerabilities: number;
  critical_vulnerabilities: number;
  total_events: number;
  failed_auth_events: number;
  alert_severity_distribution: Record<string, number>;
  event_category_distribution: Record<string, number>;
  recent_activities: Array<{
    id: string;
    action: string;
    actor_email: string;
    resource_type: string;
    outcome: string;
    created_at: string;
  }>;
  generated_at: string;
}

export const dashboardApi = {
  getOverview: () => apiFetch<DashboardOverview>("/dashboard/overview"),
};

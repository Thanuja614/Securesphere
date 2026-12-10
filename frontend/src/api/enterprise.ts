import { apiFetch } from "./client";

export interface ExternalExposure {
  id: string;
  domain: string;
  subdomain: string;
  exposed_service: string;
  port: number;
  tls_cert_expires_at: string | null;
  exposure_risk: string;
  change_alert_active: boolean;
  notes: string;
  created_at: string;
}

export interface ConfigBaseline {
  id: string;
  asset_id: string | null;
  baseline_name: string;
  control_key: string;
  expected_value: string;
  actual_value: string;
  drift_detected: boolean;
  compliance_status: string;
  remediation_step: string;
  created_at: string;
}

export interface EndpointAgent {
  id: string;
  asset_id: string | null;
  hostname: string;
  agent_version: string;
  consent_verified: boolean;
  telemetry_scope: string;
  health_status: string;
  os_patch_level: string;
  risk_score: number;
  last_heartbeat_at: string;
}

export interface CloudPostureRecord {
  id: string;
  provider: string;
  resource_type: string;
  resource_identifier: string;
  region: string;
  is_public: boolean;
  encryption_enabled: boolean;
  privileged_container: boolean;
  posture_status: string;
  findings: string[];
  created_at: string;
}

export interface DlpPolicyFinding {
  id: string;
  source_location: string;
  channel: string;
  finding_type: string;
  severity: string;
  redacted_excerpt: string;
  status: string;
  created_at: string;
}

export interface ForensicCase {
  id: string;
  case_number: string;
  title: string;
  lead_examiner_email: string;
  status: string;
  summary: string;
  custody_events: Array<{
    id: string;
    artifact_label: string;
    artifact_sha256: string;
    action: string;
    custodian_email: string;
    notes: string;
    occurred_at: string;
  }>;
  created_at: string;
}

export interface VendorRisk {
  id: string;
  vendor_name: string;
  service_category: string;
  data_access_tier: string;
  inherent_risk_score: number;
  assessment_status: string;
  soc2_verified: boolean;
  notes: string;
  created_at: string;
}

export interface ApiInventoryItem {
  id: string;
  service_name: string;
  base_url: string;
  auth_scheme: string;
  tls_enforced: boolean;
  rate_limit_rpm: number;
  risk_findings: string[];
  created_at: string;
}

export const enterpriseApi = {
  listExposures: () => apiFetch<ExternalExposure[]>("/enterprise/asm/exposures"),
  createExposure: (payload: {
    domain: string;
    subdomain: string;
    exposed_service: string;
    port: number;
    notes?: string;
  }) =>
    apiFetch<ExternalExposure>("/enterprise/asm/exposures", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listBaselines: (driftOnly = false) =>
    apiFetch<ConfigBaseline[]>(`/enterprise/config/baselines?drift_only=${driftOnly}`),
  createBaselineCheck: (payload: {
    baseline_name: string;
    control_key: string;
    expected_value: string;
    actual_value: string;
    remediation_step?: string;
  }) =>
    apiFetch<ConfigBaseline>("/enterprise/config/baselines", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listEndpoints: () => apiFetch<EndpointAgent[]>("/enterprise/endpoints"),
  registerEndpoint: (payload: {
    hostname: string;
    agent_version: string;
    consent_verified: boolean;
    telemetry_scope: string;
    os_patch_level: string;
  }) =>
    apiFetch<EndpointAgent>("/enterprise/endpoints", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};

export const expansionApi = {
  listCloudPosture: () => apiFetch<CloudPostureRecord[]>("/expansion/cloud-posture"),
  evaluateCloudPosture: (payload: {
    provider: string;
    resource_type: string;
    resource_identifier: string;
    region: string;
    is_public: boolean;
    encryption_enabled: boolean;
    privileged_container: boolean;
  }) =>
    apiFetch<CloudPostureRecord>("/expansion/cloud-posture", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listDlpEvents: () => apiFetch<DlpPolicyFinding[]>("/expansion/dlp/events"),
  scanDlpSecrets: (payload: {
    source_location: string;
    channel: string;
    content_sample: string;
  }) =>
    apiFetch<DlpPolicyFinding[]>("/expansion/dlp/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listForensicCases: () => apiFetch<ForensicCase[]>("/expansion/forensics/cases"),
  createForensicCase: (payload: { title: string; summary: string }) =>
    apiFetch<ForensicCase>("/expansion/forensics/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listVendors: () => apiFetch<VendorRisk[]>("/expansion/tprm/vendors"),
  registerVendor: (payload: {
    vendor_name: string;
    service_category: string;
    data_access_tier: string;
    soc2_verified: boolean;
    notes: string;
  }) =>
    apiFetch<VendorRisk>("/expansion/tprm/vendors", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listApiInventory: () => apiFetch<ApiInventoryItem[]>("/expansion/api-inventory"),
  registerApiEndpoint: (payload: {
    service_name: string;
    base_url: string;
    auth_scheme: string;
    tls_enforced: boolean;
    rate_limit_rpm: number;
  }) =>
    apiFetch<ApiInventoryItem>("/expansion/api-inventory", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};

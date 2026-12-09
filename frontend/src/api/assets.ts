import { apiFetch } from "./client";
import type { PaginatedResponse } from "../types/api";

export interface AuthorizationScope {
  id: string;
  name: string;
  cidr_ranges: string[];
  allowed_domains: string[];
  max_rate_per_sec: number;
  approved_by_email: string;
  is_active: boolean;
  created_at: string;
}

export interface AssetRecord {
  id: string;
  organization_id: string;
  hostname: string;
  ip_address: string;
  mac_address?: string | null;
  device_class: string;
  environment: string;
  os_name: string;
  os_version: string;
  owner_email: string;
  business_unit: string;
  criticality_score: number;
  risk_score: number;
  lifecycle_state: string;
  exposure: string;
  tags: string[];
  last_seen_at?: string | null;
  created_at: string;
}

export interface SoftwareItem {
  id: string;
  asset_id: string;
  vendor: string;
  product: string;
  version: string;
  cpe_uri?: string | null;
  install_path?: string | null;
  created_at: string;
}

export interface AssetRelationship {
  id: string;
  source_asset_id: string;
  target_asset_id: string;
  relationship_type: string;
  protocol_port?: string | null;
  created_at: string;
}

export const assetsApi = {
  listScopes: () => apiFetch<AuthorizationScope[]>("/assets/scopes"),
  createScope: (payload: {
    name: string;
    cidr_ranges: string[];
    allowed_domains: string[];
    max_rate_per_sec: number;
  }) =>
    apiFetch<AuthorizationScope>("/assets/scopes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAssets: (search = "", deviceClass = "") => {
    const params = new URLSearchParams({ page: "1", page_size: "50" });
    if (search) params.set("search", search);
    if (deviceClass) params.set("device_class", deviceClass);
    return apiFetch<PaginatedResponse<AssetRecord>>(`/assets?${params.toString()}`);
  },
  createAsset: (payload: {
    hostname: string;
    ip_address: string;
    device_class: string;
    os_name: string;
    criticality_score: number;
    exposure: string;
    owner_email: string;
  }) =>
    apiFetch<AssetRecord>("/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSoftware: (assetId: string) => apiFetch<SoftwareItem[]>(`/assets/${assetId}/software`),
  addSoftware: (
    assetId: string,
    payload: { vendor: string; product: string; version: string; cpe_uri?: string }
  ) =>
    apiFetch<SoftwareItem>(`/assets/${assetId}/software`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listRelationships: (assetId: string) =>
    apiFetch<AssetRelationship[]>(`/assets/${assetId}/relationships`),
};

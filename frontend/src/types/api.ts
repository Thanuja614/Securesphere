export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
    request_id?: string;
  };
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface AuthenticatedUser {
  id: string;
  organization_id: string;
  organization_slug: string;
  email: string;
  full_name: string;
  status: string;
  is_privileged: boolean;
  mfa_enabled: boolean;
  roles: string[];
  permissions: string[];
  last_login_at?: string | null;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  mfa_required: boolean;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

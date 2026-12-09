import type {
  ApiErrorEnvelope,
  AuthenticatedUser,
  HealthResponse,
  TokenPair,
} from "../types/api";

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api/v1";

const ACCESS_KEY = "securesphere_access_token";
const REFRESH_KEY = "securesphere_refresh_token";

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    message: string,
    status: number,
    code = "API_ERROR",
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function getStoredTokens(): { access: string | null; refresh: string | null } {
  return {
    access: localStorage.getItem(ACCESS_KEY),
    refresh: localStorage.getItem(REFRESH_KEY),
  };
}

export function storeTokens(tokens: TokenPair): void {
  localStorage.setItem(ACCESS_KEY, tokens.access_token);
  localStorage.setItem(REFRESH_KEY, tokens.refresh_token);
}

export function clearTokens(): void {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

async function parseErrorResponse(res: Response): Promise<ApiClientError> {
  try {
    const body = (await res.json()) as Partial<ApiErrorEnvelope>;
    if (body?.error) {
      return new ApiClientError(
        body.error.message || "Request failed",
        res.status,
        body.error.code || "API_ERROR",
        body.error.details
      );
    }
  } catch {
    // Fallback to HTTP status message
  }
  return new ApiClientError(`HTTP ${res.status}: ${res.statusText}`, res.status);
}

async function refreshSession(): Promise<string | null> {
  const { refresh } = getStoredTokens();
  if (!refresh) return null;
  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refresh }),
  });
  if (!res.ok) {
    clearTokens();
    return null;
  }
  const tokens = (await res.json()) as TokenPair;
  storeTokens(tokens);
  return tokens.access_token;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true
): Promise<T> {
  const { access } = getStoredTokens();
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (access) {
    headers.set("Authorization", `Bearer ${access}`);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401 && retryOn401) {
    const newAccess = await refreshSession();
    if (newAccess) {
      headers.set("Authorization", `Bearer ${newAccess}`);
      const retried = await fetch(`${API_BASE}${path}`, { ...options, headers });
      if (retried.ok) {
        return (await retried.json()) as T;
      }
      throw await parseErrorResponse(retried);
    }
  }

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  return (await res.json()) as T;
}

export const authApi = {
  health: () => apiFetch<HealthResponse>("/health", {}, false),
  bootstrap: (payload: {
    organization_name: string;
    organization_slug: string;
    admin_email: string;
    admin_full_name: string;
    password: string;
  }) =>
    apiFetch<AuthenticatedUser>(
      "/auth/bootstrap",
      { method: "POST", body: JSON.stringify(payload) },
      false
    ),
  login: async (payload: {
    organization_slug: string;
    email: string;
    password: string;
    mfa_code?: string;
  }): Promise<TokenPair> => {
    const tokens = await apiFetch<TokenPair>(
      "/auth/login",
      { method: "POST", body: JSON.stringify(payload) },
      false
    );
    storeTokens(tokens);
    return tokens;
  },
  me: () => apiFetch<AuthenticatedUser>("/auth/me"),
  logout: async () => {
    const { refresh } = getStoredTokens();
    try {
      await apiFetch("/auth/logout", {
        method: "POST",
        body: JSON.stringify(refresh ? { refresh_token: refresh } : undefined),
      });
    } finally {
      clearTokens();
    }
  },
};

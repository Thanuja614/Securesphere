import { useState, type FormEvent } from "react";
import { Shield } from "lucide-react";
import { ApiClientError, authApi } from "../../api/client";
import type { AuthenticatedUser } from "../../types/api";

interface AuthScreenProps {
  onAuthenticated: (user: AuthenticatedUser) => void;
}

export function AuthScreen({ onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<"login" | "bootstrap">("login");
  const [orgSlug, setOrgSlug] = useState("");
  const [orgName, setOrgName] = useState("");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "bootstrap") {
        await authApi.bootstrap({
          organization_name: orgName,
          organization_slug: orgSlug,
          admin_email: email,
          admin_full_name: fullName,
          password,
        });
      }
      await authApi.login({
        organization_slug: orgSlug,
        email,
        password,
        mfa_code: mfaCode.trim() ? mfaCode.trim() : undefined,
      });
      const profile = await authApi.me();
      onAuthenticated(profile);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(`${err.message} (${err.code})`);
      } else {
        setError("Unable to reach SecureSphere authentication service.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-canvas px-4">
      <div className="w-full max-w-md rounded border border-soc-border bg-white p-7 shadow-sm">
        <div className="flex items-center gap-2.5 border-b border-soc-border pb-4">
          <div className="flex h-8 w-8 items-center justify-center rounded bg-soc-rail text-white">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-soc-ink">SecureSphere SOC Console</h1>
            <p className="text-xs text-soc-muted">Authorized Security Operations Sign-In</p>
          </div>
        </div>

        <div className="mt-4 flex gap-2 border-b border-soc-border pb-3 text-xs">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={`rounded px-3 py-1 font-medium ${
              mode === "login" ? "bg-soc-rail text-white" : "text-soc-muted hover:bg-slate-100"
            }`}
          >
            Operator Sign-In
          </button>
          <button
            type="button"
            onClick={() => setMode("bootstrap")}
            className={`rounded px-3 py-1 font-medium ${
              mode === "bootstrap" ? "bg-soc-rail text-white" : "text-soc-muted hover:bg-slate-100"
            }`}
          >
            Initialize Organization
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          {mode === "bootstrap" ? (
            <>
              <div>
                <label className="block text-xs font-medium text-soc-ink">Organization Name</label>
                <input
                  required
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Security Operations"
                  className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 text-xs focus:border-soc-accent focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-soc-ink">Admin Full Name</label>
                <input
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="SOC Director"
                  className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 text-xs focus:border-soc-accent focus:outline-none"
                />
              </div>
            </>
          ) : null}

          <div>
            <label className="block text-xs font-medium text-soc-ink">Organization Slug</label>
            <input
              required
              value={orgSlug}
              onChange={(e) => setOrgSlug(e.target.value)}
              placeholder="acme-sec"
              className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 font-mono text-xs focus:border-soc-accent focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-soc-ink">Work Email</label>
            <input
              required
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@acme-sec.example.com"
              className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 text-xs focus:border-soc-accent focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-soc-ink">Password</label>
            <input
              required
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 text-xs focus:border-soc-accent focus:outline-none"
            />
          </div>

          {mode === "login" ? (
            <div>
              <label className="block text-xs font-medium text-soc-ink">
                MFA Code (if enrolled)
              </label>
              <input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="6-digit TOTP or backup code"
                className="mt-1 w-full rounded border border-soc-border px-3 py-1.5 font-mono text-xs focus:border-soc-accent focus:outline-none"
              />
            </div>
          ) : null}

          {error ? (
            <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
              {error}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded bg-soc-accent px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:opacity-60"
          >
            {submitting
              ? "Authenticating..."
              : mode === "bootstrap"
                ? "Create Organization & Sign In"
                : "Sign In to Console"}
          </button>
        </form>
      </div>
    </div>
  );
}

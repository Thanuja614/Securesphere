# SecureSphere Defensive Security Design

## Core Principles

SecureSphere is engineered strictly for **authorized defensive cybersecurity operations**:

1. **Tenant Isolation & RBAC**: Every domain model mixes in `TenantMixin` (`organization_id`) and queries flow through `TenantRepository` and FastAPI permission dependencies (`require_permission`).
2. **Credential & Session Security**:
   - Passwords are hashed using Argon2 (`passlib[argon2]`).
   - Account lockout triggers after `max_failed_login_attempts` failures for `lockout_duration_minutes`.
   - Short-lived JWT access tokens + revocable refresh tokens tracked in `UserSession` / Redis revocation lists.
   - Optional RFC 6238 TOTP MFA (`pyotp`) with encrypted/hashed backup recovery codes.
3. **Authorized Scope Guardrails**:
   - Asset discovery requires an active `AuthorizationScope` CIDR/domain allowance and enforces `max_authorized_scan_rate_per_sec`.
   - External Attack Surface checks only record explicitly registered organizational domains.
   - Endpoint agent telemetry requires `consent_verified=True` and transparent `telemetry_scope` declaration.
4. **Safe Malware & Network Inspection**:
   - Uploaded artifacts are analyzed statically (hashes, entropy, MIME/magic signatures, YARA string/pattern matching) and **never** executed on the host.
   - Network traffic inspection reads passive lab PCAPs with Scapy (`rdpcap`) and computes DNS DGA Shannon entropy metrics without active packet injection or interception.
5. **Human-in-the-Loop Automation**:
   - Automated recommendations and security playbooks enforce `requires_approval` gates and record immutable `AuditLog` entries for every administrative or remediation decision.
6. **Secret Redaction in DLP**:
   - Authorized repository/sample DLP scans store only redacted token excerpts (`redacted_excerpt`), never persisting raw discovered credentials.
7. **HTTP Hardening**:
   - `SecurityContextMiddleware` attaches `X-Request-ID`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store`.
   - `RateLimitMiddleware` enforces per-client per-minute quotas via Redis (with thread-safe memory fallback when running offline tests).

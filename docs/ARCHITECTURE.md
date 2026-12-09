# SecureSphere Architecture Specification

## 1. Platform Overview

**SecureSphere** is a defensive enterprise cybersecurity management, threat detection, and security intelligence platform designed for Security Operations Centers (SOC), vulnerability analysts, incident responders, compliance auditors, and security leadership.

### Core Architectural Principles

1. **Defensive-Only Operation:** All scanning, telemetry collection, packet inspection, and endpoint monitoring modules operate strictly on explicitly authorized organizational scope with audit logging, rate limits, and human approval gates for sensitive remediation actions.
2. **Modular Domain Separation:** Each cybersecurity domain is isolated into clean vertical slices across `models`, `schemas`, `repositories`, `services`, `engines`, `workers`, and `api/v1/endpoints`, mirrored by feature modules in `frontend/src/features`.
3. **Explainable Security Intelligence:** Every anomaly score, threat correlation timeline, posture score, and automated recommendation stores deterministic contributing factors, confidence metrics, and source evidence references.
4. **Multi-Database Persistence:**
   - **PostgreSQL 16** (via SQLAlchemy 2.0 + Alembic): Normalized system-of-record for IAM, organizations, assets, vulnerabilities, alerts, incidents, policies, compliance controls, workflows, and audit logs.
   - **Redis 7**: Session/token revocation store, sliding-window API rate limiting, dashboard metric caching, and Celery task broker/result backend.
   - **MongoDB 7**: High-volume semi-structured raw log payloads, network flow telemetry documents, and parsed forensic artifact records.

---

## 2. System Component Topology

```mermaid
flowchart LR
    UI["React + TypeScript SOC UI (Vite + Tailwind)"] -->|HTTPS / REST + SSE| API["FastAPI API Gateway (/api/v1)"]
    API --> AUTH["IAM / RBAC / MFA / Audit Middleware"]
    API --> SVC["Domain Services Layer"]
    SVC --> ENG["Security & ML Engines (Sigma, YARA, Scapy, Sklearn/XGBoost/PyTorch)"]
    SVC --> PG[("PostgreSQL 16")]
    SVC --> RD[("Redis 7")]
    SVC --> MG[("MongoDB 7")]
    API --> CEL["Celery Workers & Beat Scheduler"]
    CEL --> ENG
    CEL --> PG
    CEL --> RD
    CEL --> MG
```

---

## 3. Backend Layering (`backend/app`)

- `core/`: Settings management (`pydantic-settings`), Argon2id password hashing, JWT access/refresh lifecycle, TOTP MFA verification, RBAC permission decorators, structured JSON logging, custom exception handlers, and security headers.
- `db/`: SQLAlchemy engine/session management, base declarative mixins (`UUIDMixin`, `TimestampMixin`, `TenantMixin`, `SoftDeleteMixin`), Redis connection pool, and MongoDB async/sync client wrappers.
- `models/`: Normalized relational tables with foreign keys, composite indexes, and check constraints.
- `schemas/`: Strict Pydantic v2 DTOs, paginated response envelopes (`PaginatedResponse[T]`), sort/filter query schemas, and error payloads.
- `repositories/`: Generic `BaseRepository` with reusable pagination, filtering, and tenant scoping plus domain query extensions.
- `services/`: Transactional business logic orchestrating repositories, audit logging, and background tasks.
- `engines/`: Pure computational modules (log parsers, Sigma rule matcher, static file/YARA scanner, passive Scapy metadata analyzer, STIX 2.1 parser, ML feature extractors, IsolationForest/XGBoost/autoencoder anomaly detectors, correlation graph builder, posture calculator).
- `workers/`: Background tasks for log batch ingestion, CVE feed synchronization, scheduled compliance checks, ML model scoring, and report generation.
- `api/v1/`: Versioned FastAPI routers with OpenAPI documentation and dependency-injected RBAC guards.

---

## 4. Frontend Layering (`frontend/src`)

- **Commercial SOC Design System:** Restrained slate/graphite neutral palette, crisp 1px borders, high-density tabular typography, tabular-nums for metrics/CVSS/IPs, semantic severity tokens (`critical`, `high`, `medium`, `low`, `info`), and zero decorative bloat.
- **Navigation Shell:** Persistent left rail grouped by operational domain (Operations, Threat & Detection, Assets & Exposure, Governance & Intelligence, Administration), top contextual status bar with organization switcher, global search (`Ctrl+K`), active alert indicator, and user session controls.
- **Module-Specific Layouts:** Distinct layouts tailored to each operational workflow (SOC timeline + KPI strip for Dashboard, master-detail split for Incidents & Investigations, dense filterable matrix for Vulnerabilities & Logs, dependency/topology view for Attack Surface & Assets).

---

## 5. Security & Testing Strategy

- **Backend:** Pytest unit tests, FastAPI `TestClient` API integration tests, database constraint/migration tests, Sigma/YARA/log parser fixtures, ML evaluation benchmarks (precision/recall/FPR), and RBAC/auth regression tests.
- **Frontend:** TypeScript strict compilation (`tsc --noEmit`), ESLint, Vitest + React Testing Library component tests, and Playwright end-to-end tests.
- **CI/CD:** GitHub Actions workflows validating every pull request prior to merge.

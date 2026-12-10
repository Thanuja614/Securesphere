# SecureSphere REST API Reference

Base URL: `/api/v1` (Interactive OpenAPI docs available at `/api/v1/docs`)

All authenticated routes require a Bearer JWT access token issued by `/api/v1/auth/login` (and MFA verification when TOTP is enrolled), enforced with per-tenant RBAC permissions (`<module>:<read|write>`). Requests are subject to Redis-backed sliding-bucket rate limiting (`RATE_LIMIT_REQUESTS_PER_MINUTE`) with `/api/v1/health/live` and `/api/v1/health/ready` exempt for orchestrator probes.

## Registered Route Groups

| Prefix | Domain | Key Capabilities |
|---|---|---|
| `/api/v1/health` | Health | Platform status (`/health`), liveness (`/live`), DB readiness (`/ready`) |
| `/api/v1/auth` | Authentication | Organization bootstrap, login, token refresh, logout revocation, TOTP MFA setup/verify |
| `/api/v1/iam` | Identity & Access | Users, RBAC roles/permissions, password policy, audit log export |
| `/api/v1/assets` | Asset Management | Authorized scopes, asset inventory, software packages, asset dependency relationships |
| `/api/v1/logs` | Security Logs | Log sources, JSON/CSV/Syslog/CEF ingestion & normalization, full-text search |
| `/api/v1/detection` | Threat Detection | Sigma-compatible rule management, event rule evaluation, prioritized alert queue |
| `/api/v1/incidents` | Incident Response | Incident lifecycle, evidence links, response tasks, escalation & timelines |
| `/api/v1/vulnerabilities` | Vulnerabilities | Offline CVE feed ingestion, CVSS analysis, asset vulnerability mapping & remediation |
| `/api/v1/dashboard` | SOC Overview | Explainable weighted security posture score, alert/vulnerability/event rollups |
| `/api/v1/threat-intel` | Threat Intelligence | IOC management, STIX 2.1 bundle import/export, source/confidence metadata |
| `/api/v1/network` | Network Monitoring | Authorized passive PCAP upload (Scapy) & metadata flow inspection, DNS DGA entropy scoring |
| `/api/v1/malware` | Static File Analysis | Safe hash calculation (MD5/SHA256), Shannon entropy, static YARA rule scanning |
| `/api/v1/ml` | AI Anomaly Detection | IsolationForest anomaly scoring, XGBoost classifier evaluation metrics, FP feedback |
| `/api/v1/intelligence` | Threat Correlation & Risk | Cross-signal investigations, automated security recommendations (approval-gated), 30d risk forecast |
| `/api/v1/enterprise` | ASM, Config & Endpoints | External exposure registry, CIS/NIST configuration drift baselines, consent-verified endpoint agents |
| `/api/v1/governance` | Compliance & Automation | ISO 27001/NIST/CIS/SOC 2 control mapping, approval-gated playbooks, executive KPI summary |
| `/api/v1/expansion` | Extended Enterprise Ops | Cloud/container CSPM, DLP/secrets redaction scanner, forensic chain-of-custody, TPRM, API inventory |
| `/api/v1/operations` | Programs & Threat Hunting | Awareness/phishing drills, policy retention lifecycle, backup/DR readiness, SLA & cost tracking, live threat hunts, knowledge base |

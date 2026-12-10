-- Performance index proposal for audit_logs
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_02_audit_logs_org_ts ON audit_logs (organization_id, created_at);

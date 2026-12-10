-- Performance index proposal for security_alerts
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_01_alerts_severity_status ON security_alerts (organization_id, severity, status, created_at);

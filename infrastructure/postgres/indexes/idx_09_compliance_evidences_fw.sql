-- Performance index proposal for compliance_evidences
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_09_compliance_evidences_fw ON compliance_evidences (framework, control_id, status);

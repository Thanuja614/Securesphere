-- Performance index proposal for playbook_executions
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_10_playbook_runs_status ON playbook_executions (playbook_id, approval_status, executed_at);

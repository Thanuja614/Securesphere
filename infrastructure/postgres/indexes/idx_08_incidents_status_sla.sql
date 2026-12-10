-- Performance index proposal for incidents
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_08_incidents_status_sla ON incidents (organization_id, status, sla_deadline);

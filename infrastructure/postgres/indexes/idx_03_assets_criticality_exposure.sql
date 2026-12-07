-- Performance index proposal for assets
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_03_assets_criticality_exposure ON assets (organization_id, criticality, exposure);

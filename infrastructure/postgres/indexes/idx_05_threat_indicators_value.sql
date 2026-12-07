-- Performance index proposal for threat_indicators
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_05_threat_indicators_value ON threat_indicators (indicator_type, value, expires_at);

-- Performance index proposal for vulnerabilities
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_04_vulnerabilities_cvss ON vulnerabilities (cvss_v3_score, exploit_available);

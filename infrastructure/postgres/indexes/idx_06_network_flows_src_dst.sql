-- Performance index proposal for network_flows
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_06_network_flows_src_dst ON network_flows (source_ip, destination_ip, observed_at);

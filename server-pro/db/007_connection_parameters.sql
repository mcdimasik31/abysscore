ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS endpoint_ipv4 text;
ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS endpoint_port integer CHECK (endpoint_port BETWEEN 1 AND 65535);
ALTER TABLE vpn_nodes ADD COLUMN IF NOT EXISTS dns_ipv4 text;

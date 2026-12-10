Ticket #401 — Client: Acme Corp
Owner: Network Operations

Summary:
Core VPN gateway vpn-east.acme-internal.net experienced a 14-minute outage during business hours.
Root cause: expired IPsec tunnel certificate on primary firewall cluster fw-prod-02 triggered BGP failover to secondary datacenter.
Action taken: renewed IPsec certificate and verified active-active routing stability.

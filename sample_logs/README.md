# Sample logs (synthetic demo data)

All lines here are synthetic, written for demos and evaluation. IP addresses
use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and do not refer to real hosts.

| File | Scenario | Ingested as |
| --- | --- | --- |
| `ssh_brute_force.log` | Repeated SSH password failures, then a valid login | `server` / `web-01` |
| `sql_injection.log` | HTTP SQL-injection attempts | `application` / `web-01` |
| `port_scan_firewall.log` | Firewall denies on sensitive ports + scan indicator | `firewall` / `edge-01` |
| `benign.log` | Normal activity that should not raise incidents | `application` / `app-01` |

Seed them into a running local instance with `scripts/seed_demo.py`
(see the Demo section in the top-level README).

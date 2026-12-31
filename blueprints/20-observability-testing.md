# Blueprint 20 - Observability and Testing

## Observability
- Prometheus metrics: runs, phase transitions, queue depth, egress health, WS clients, auth failures, token/cost.
- OpenTelemetry traces across API -> orchestrator -> runner -> script/tool.
- Structured JSON logs with tenant/target/run/phase IDs (no secrets).

## Testing
- Rust: unit/integration, cargo fmt/clippy/test/deny.
- DB: sqlx migration up/down/up and fixture migration tests.
- Python: pytest for script manifests/parsers/adapters.
- UI: Playwright end-to-end.
- Security: Trivy, dependency audit, secret scan, ZAP/baseline API checks.
- Lab range: dnsmasq wildcard DNS, Traefik vhost+soft-404, DVWA, Juice Shop, Tomcat, Redis, WSGI behind proxy, ICMP-blocked host, 429 canary.

## Required assertions
- Scope isolation across two concurrent targets.
- SIGKILL then resume.
- Killswitch rotation on canary.
- Loud parser failure on truncated fixtures.
- nmap against ICMP-blocked host.
- RBAC denial.
- Upgrade/rollback round-trip.

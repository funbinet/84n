<p align="center">
  <img src="assets/brand/84n-white.png" alt="84N" width="360" />
</p>

# 84N

84N is an operator-owned offensive-security automation platform. The v1.5.0 baseline is a Linux host-run console (Rust/Axum + Vite/React + SQLite + 11 phase scripts). The active re-engineering program targets a server-hosted, multi-tenant, deterministic, graph-driven platform delivered in shippable releases v2.0.0 -> v3.0.0 -> v3.5.0.

## Current baseline (v1.5.0, runnable)
- Runtime: local web app (`E84N_BIND`, default `0.0.0.0:8411` in code; prefer localhost/reverse proxy for exposed hosts)
- Engine/UI: Rust (Axum/Tokio) + Vite/React/TypeScript
- Orchestration: 11 phase scripts under `scripts/phases/`
- Storage: SQLite at `./data/db/84n.db`, run artifacts under `./data/runs/`
- Status: functional baseline with known defects tracked in `docs/84n-reengineering-reading-report.md`

### Run baseline locally
```bash
git clone https://github.com/funbinet/84n.git
cd 84n
./scripts/run.sh
# open http://127.0.0.1:8411
```

## Re-engineering (docs-first, authoritative)
Read in order:
1. `AGENTS.md`
2. `.skills/84n-guard/SKILL.md`
3. `docs/STATE-OF-THE-UNION.md`
4. `docs/84n-reengineering-reading-report.md`
5. `docs/84n-reengineering-design.md`
6. `docs/releases/v2.0.0-plan.md` (active), then v3.0.0/v3.5.0

## Release targets
- **v2.0.0 Foundation:** dossier graph, deterministic orchestrator, auth/RBAC/audit, egress broker, Dockerized deploy, CI/gates.
- **v3.0.0 Platform:** operator console, AI operator (typed tool-calls), provider egress plugins, workers/queue, Helm/K8s, observability.
- **v3.5.0 Lethal:** Sliver/Havoc C2, post-exploitation, credential/lateral/persistence/exfil, approvals + kill-switch.

## Security/legal
84N is for authorized security testing, research, lab, and defensive validation on systems you own or have explicit permission to assess. Deployment hardening (auth/TLS/RBAC/audit/secrets) is mandatory for operator infrastructure.

## License
See [LICENSE](LICENSE).

## Current status (2027-01-02)
- v2.0.0 core is implemented on `main` (commit `a238531`) but was not tagged.
- v3.0.0 and v3.5.0 were docs/tickets only; no AI operator, C2 console, payload
  generation, worker queue, or output database existed.
- Active plan is now `docs/releases/v4.0.0-plan.md`, with phase-script
  advancement as the primary track (`docs/PHASE-SCRIPTS-ADVANCEMENT.md`).
- Honest audit: `docs/PROJECT-STATUS-2027-01-02.md`.
- Phase scripts are upgraded one at a time (recon first), committed/pushed per
  script, and await operator approval before the next.

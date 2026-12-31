# Blueprint 00 - Overview

## Baseline (v1.5.0, current runnable)
84N is a Linux-first local operator console: Rust/Axum API + Vite/React UI + SQLite + 11 phase Python scripts executed as host tools. This baseline remains runnable until v2.0.0 cutover gates pass.

Evidence: `README.md:24-35`, `engine/crates/e84n-api/src/main.rs:66`, `scripts/run.sh:20`.

## Target (v2.0.0 -> v3.5.0)
84N becomes a server-hosted, multi-tenant, espionage-grade offensive automation platform with deterministic orchestration, target dossier graph, egress/obfuscation control, and optional AI operator.

## Version map
- v2.0.0 Foundation: auth/RBAC/audit, dossier graph, orchestrator state machine, egress broker, Dockerized deployment, CI gates.
- v3.0.0 Platform: full operator console, AI operator, provider plugins, queue/workers, Helm/K8s, observability.
- v3.5.0 Lethal: C2 (Sliver/Havoc), post-exploitation, credential/lateral/persistence/exfil, approvals/kill-switch.

## Non-negotiables
- Work docs-first; code follows approved docs/tickets.
- No half-migrated release; each version ships green with upgrade+rollback.
- Offensive capability is in scope; operator infrastructure is hardened.
- No secrets in git; no TODO on release branch; no runtime package installs.

## Blueprint index
00 Overview, 01 Identity/Brand, 02 Design System, 03 Architecture, 04 Tech Stack, 05 Catalog Model, 06 Execution Engine, 07 API/Realtime, 08 Data/Storage/Reports, 09 Frontend, 10 Containerization, 11 Security/Testing/Release, 12 Showcase, 13 Target Normalization, 14 Data Bus & Target Graph, 15 Orchestrator & Decision Gates, 16 Tenancy/RBAC/Audit, 17 Egress & Obfuscation, 18 C2 & Post-Exploitation, 19 Hosting/Deployment/Hardening, 20 Observability & Testing, 21 AI Operator, 22 Capability Authoring, 23 Backup & Disaster Recovery, 24 Upgrade & Deprecation Policy.

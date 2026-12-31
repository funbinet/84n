# 84n Re-engineering Design (v1.5.0 -> v3.5.0)

## 0. Status
- Date: 2026-12-31
- Baseline: v1.5.0 (main, commit `becab36 fix(core): harden script-orchestrated run dispatch`)
- Scope: docs-first target architecture for sequential shippable releases v2.0.0, v3.0.0, v3.5.0.
- No runtime code changes in this document.

## 1. Baseline (evidence)
- Local single-operator console, no auth, host-tool execution, SQLite runs/settings/reports/credentials only.
  - `README.md:24-35` "Linux...", "Local web app (`0.0.0.0:8411`)", "11 phase scripts...", "Host-installed tools...", "No container runtime is used."
  - `engine/crates/e84n-api/src/main.rs:66` `let bind = std::env::var("E84N_BIND").unwrap_or_else(|_| "0.0.0.0:8411".to_string());`
  - `engine/crates/e84n-storage/migrations/001_init.sql:1` creates only `runs`.
- Execution model is per-action run planning/dispatch.
  - `engine/crates/e84n-core/src/dispatch.rs:154` passes `idempotent: op.idempotent`; model defaults are permissive.
  - `engine/crates/e84n-core/src/runner.rs:804` `cap_string` uses byte slicing (`s[..max]`).
- Job state is process-memory only.
  - `engine/crates/e84n-api/src/jobs.rs:15` keeps `channels/results/cancel` in `RwLock<HashMap<...>>`.
- Credentials are stored as plaintext despite schema name.
  - `engine/crates/e84n-storage/migrations/002_providers_credentials.sql:14` `value_enc TEXT NOT NULL,`
  - `engine/crates/e84n-api/src/providers.rs` inserts selected secret value into `value_enc`.

## 2. Target product
A server-hosted, multi-tenant, espionage-grade offensive automation platform. Operator supplies target + policy + optional keys/endpoints; 84n executes deterministic phases to evidence-backed exploitation/takeover.

### Core invariants
- Target-centric dossier/graph is the source of truth.
- Deterministic orchestrator/state machine; LLM only at typed decision gates.
- Every action attributable (tenant/user/target/run/phase/tool/artifact).
- Safe-by-default deployment posture for the operator infrastructure (auth/TLS/audit), without neutering offensive capability.
- Self-hosted first; paid services optional and pluggable.

## 3. Architecture

```text
                        +-----------------------------+
Operator Browser ------>| 84n UI (Vite/React)         |
                        | Dashboard/Dossier/AI/Live   |
                        +---------------+-------------+
                                        | HTTPS (JWT cookie/bearer)
                                        v
+--------------------+        +-------------------------------+        +----------------------+
| Reverse Proxy      |------->| 84n API (Axum)                |<------>| OIDC/local auth      |
| Caddy/Traefik TLS  |        | REST + WS + RBAC + audit      |        | (v3)                 |
+--------------------+        +---+-----------+---------------+        +----------------------+
                               |           |            
                    +----------+           +-------------------+
                    v                                            v
          +-------------------+                       +----------------------+
          | Orchestrator      |                       | AI Operator Adapter  |
          | State machine     |                       | tool-calls only      |
          | gates/backoff     |                       | OpenAI/Ollama/local  |
          +---------+---------+                       +----------+-----------+
                    |                                            |
                    v                                            v
          +-------------------+       +-------------------+   +-------------------+
          | Job/Worker Runner |<----->| Egress Broker     |   | Policy/Approval   |
          | queue + leases    |       | Tor/Proxy/VPN hop |   | dry-run/human-gate|
          +--+------+------+--+       +-------------------+   +-------------------+
             |      |      |
   +---------+  +---+---+  +---------+
   v            v          v
+------+   +--------+  +---------+   +-----------+
|Recon |   |Exploit |  |Post/C2  |   |Report/    |
|tools |   |tools   |  |sliver/  |   |Evidence   |
+------+   +--------+  |havoc    |   +-----------+
                       +---------+
             \            |            /
              \           v           /
               +----------------------+
               | Postgres + Artifacts |
               | graph/dossier/audit  |
               +----------------------+
```

## 4. Data model (target)

### Tenancy/RBAC
- `tenants(id, name, slug, created_at)`
- `users(id, tenant_id, email, display_name, password_hash_argon2id, role, disabled, created_at)`
- `sessions(id, user_id, refresh_hash, expires_at, ip, ua, revoked_at)`
- `api_keys(id, tenant_id, user_id, name, hash, scopes, last_used_at)`

### Target dossier / graph
- `targets(id, tenant_id, name, scope_json, status, created_by, created_at)`
- `resolutions(id, target_id, input, normalized, kind, created_at)`
- `hosts(id, target_id, hostname, ip, source, first_seen, last_seen)`
- `ports(id, host_id, port, proto, state, service, source, last_seen)`
- `services(id, port_id, name, product, version, tls, source, last_seen)`
- `urls(id, target_id, service_id, url, method, status_code, title, source, last_seen)`
- `vulns(id, target_id, asset_ref, kind, severity, confidence, evidence_ref, status, dedupe_key)`
- `creds(id, target_id, kind, principal, secret_ciphertext, secret_nonce, source, scope, valid, last_tested_at)`
- `sessions_c2(id, target_id, host_id, kind, c2, remote, user, status, opened_at, closed_at)`
- `edges(id, target_id, from_type, from_id, to_type, to_id, kind, weight, evidence_ref)`

### Execution/audit
- `runs(id, tenant_id, target_id, capability_id, operation, phase, state, status, requested_by, started_at, finished_at, exit_code, failure_reason, idempotency_key)`
- `phase_state(target_id, phase, status, attempt, next_eligible_at, last_run_id, blocked_reason, resume_cursor)`
- `artifacts(id, tenant_id, target_id, run_id, kind, path, sha256, size, content_type, created_at)`
- `findings_raw`/`findings_norm` (schema-versioned parser outputs)
- `audit_log(id, tenant_id, actor_user_id, target_id, action, object_type, object_id, payload_json, prev_hash, hash, created_at)`
- `egress_profiles(id, tenant_id, name, mode, provider, config_ciphertext, health)`
- `ai_sessions(id, tenant_id, target_id, mode, model, caps_json, token_budget, cost_budget, status)`

All tenant-owned tables include `tenant_id` and are filtered by authenticated tenant context; Postgres RLS is enabled in v2.0.0 as defense-in-depth.

## 5. Orchestrator state machine

States: `INIT -> RECON_PASSIVE -> RECON_ACTIVE -> ENUM_PORTS -> ENUM_WEB -> VULN_SCAN -> DECISION_GATE -> EXPLOIT -> VERIFY -> REPORT` (+ `PARKED`, `FAILED`, `CANCELLED`).

```text
INIT -> RECON_PASSIVE -> RECON_ACTIVE -> ENUM_PORTS -> ENUM_WEB -> VULN_SCAN -> DECISION_GATE
  ^           |                |              |            |           |             |  \
  | retry<=3  | retry<=3       | retry<=3     | retry<=3   | retry<=3  | rule/LLM     |   -> PARKED (killswitch/egress risk) -> resume
  +-----------+----------------+--------------+------------+-----------+              +-> EXPLOIT -> VERIFY -> REPORT
                                                                                          |         |
                                                                                          +--retry--+
```

PhaseResult contract:
```json
{"phase":"ENUM_WEB","status":"done|partial|failed|exploitable","findings":[...],"next_phase":"VULN_SCAN","evidence":["artifact:..."],"errors":[]}
```

Rules:
- Rule gates first (deterministic scoring from normalized findings).
- LLM gate only when rules return `ambiguous`; LLM receives typed summary, not raw tool stdout.
- Backoff: 5s, 10s, 20s, 40s, 64s cap; then `PARKED` with reason.
- Killswitch: manual or automatic (canary/429/banned/egress-health fail) => park + rotate identity + require resume approval.
- `--resume` loads `phase_state.resume_cursor` and last good artifact graph checkpoint.

## 6. Egress and obfuscation

| Phase | Default egress | Notes |
|---|---|---|
| RECON_PASSIVE | Tor or HTTPS proxy | DNS-over-HTTPS; no direct resolver leaks |
| RECON_ACTIVE | Rotating residential SOCKS5 | per-target/per-phase/per-N-requests rotation |
| ENUM/VULN_SCAN | Rotating residential SOCKS5 | rate-limited, jittered, concurrency cap |
| EXPLOIT | VPS A -> WireGuard -> VPS B (hop) | stable callback IP, separated from operator infra |
| POST/C2 | C2-approved hop/VPN | explicit operator-controlled profile |

Controls:
- Provider adapters: Smartproxy, Bright Data, Oxylabs, IPRoyal; mock adapter for tests; `direct` fallback when no key.
- TLS fingerprint realism for HTTP tooling via `curl_cffi`/`tls-client` adapter where applicable.
- Real UA/header profiles (pinned list, rotated) and human jitter.
- Per-target egress policy stored in dossier; audit log records egress profile used.
- Attribution separation: hosting cloud != egress cloud != operator home IP.

## 7. AI operator

- User supplies provider config: OpenAI-compatible, Anthropic-compatible, Ollama, llama.cpp, vLLM endpoint + key (local endpoints may use placeholder key).
- AI sees typed tools only: `list_targets`, `get_dossier`, `propose_plan`, `run_phase`, `get_run`, `query_graph`, `add_note`, `request_approval`.
- No raw shell from model output. Tool args validated by schema; policy engine enforces scope/egress/approval.
- Modes: `manual`, `assist` (suggestions), `autopilot` (gated). Human approval toggle and dry-run required for exploit/post actions by default.
- Prompt-injection defenses: target content is untrusted data; tool results are structured and quoted; system/tool policies override; secrets never included in model context.
- Streaming transcript + token/cost caps + per-session kill switch.

## 8. Deployment / ops

- Self-hosted Docker Compose (v2) and Helm/K8s (v3) with digest-pinned images.
- Non-root, read-only rootfs, dropped caps, seccomp, no-new-privileges.
- Reverse proxy (Caddy/Traefik) terminates TLS (ACME), HSTS, CSP, secure cookies, rate limits.
- Secrets via age/sops env files injected at deploy; never git.
- Observability: Prometheus `/metrics`, OTLP traces, JSON logs, `/healthz`, `/readyz`, graceful shutdown.
- Backups: Postgres dump + artifact/object-store sync; documented RPO/RTO; restore drill required per release.

## 9. Release map
- **v2.0.0 Foundation:** dossier graph, deterministic orchestrator, auth/RBAC/audit, egress broker (Tor/proxy), Dockerized deployment, CI gates, migration framework. Manual-first; AI/pluggable C2 behind flags off.
- **v3.0.0 Platform:** full multi-tenant ops console, AI operator, proxy/VPN egress providers, K8s/Helm, observability, report builder, resumable distributed workers.
- **v3.5.0 Lethal:** C2 profiles (sliver/havoc), post-exploitation playbooks, persistence/creds/lateral/exfil modules, approval-gated lethal automation, full lab validation.

Each release is deployable, green-gated, has upgrade+rollback runbooks, and passes previous release regression suite.

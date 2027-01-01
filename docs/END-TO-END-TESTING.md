# 84n End-to-End Testing

This document defines the end-to-end (E2E) verification standard for every
release phase. Unit tests prove individual functions. E2E proves that a real
operator can authenticate, create a target, run work, read evidence, and trust
the result across the whole stack.

## 1. Scope and gates

Each release phase must pass three gates before it is marked complete:

1. **Compile gate**: engine formats and builds, UI builds, phase scripts pass
   Python syntax checks.
2. **Automated gate**: unit and integration tests pass, including migrations,
   auth/RBAC, tenant isolation, audit chain, orchestrator, egress, and UI build.
3. **Commissioned E2E gate**: the running system is exercised through its real
   HTTP and WebSocket interfaces by `scripts/e2e-v2.sh` against a clean data
   directory. Results are recorded with timestamp, commit, and command output.

A phase is not complete if only the compile gate passes.

## 2. Test environment

- OS: Linux container or host with Python 3.11+, Node 22+, Rust stable.
- Engine binds to `127.0.0.1:<port>` for tests, not `0.0.0.0`.
- Data directory is a fresh temporary path per E2E run.
- Ports used by E2E are configurable with `E2E_PORT` (default `18411`).
- No real target is required for v2.0.0. Network-dependent tool actions use
  local echo/fixture capabilities and mock egress providers.
- Secrets are test-only values set through environment variables; none are
  committed to the repository.

## 3. Bootstrap and credentials

Start the binary with explicit test configuration:

```bash
E84N_BIND=127.0.0.1:18411
E84N_DATA_DIR=/tmp/84n-e2e-data
E84N_BOOTSTRAP_EMAIL=owner@e2e.local
E84N_BOOTSTRAP_PASSWORD=e2e-owner-pass
E84N_JWT_SECRET=e2e-jwt-secret
E84N_MASTER_KEY=e2e-master-key
E84N_EGRESS_ALLOW_DIRECT=true
TERMINAL_ENABLED=true
```

The test flow logs in once and stores the access token. Every later request
must carry `Authorization: Bearer <token>`.

## 4. Required E2E scenarios for v2.0.0

### E2E-01 Health and readiness
- `GET /healthz` returns 200.
- `GET /readyz` returns 200 only when the catalog is loaded.

### E2E-02 Authentication lifecycle
- Unauthenticated `GET /api/v2/me` returns 401.
- `POST /api/v2/auth/login` with bootstrap credentials returns access and refresh tokens and a user object.
- `GET /api/v2/me` with the access token returns the owner identity and tenant.
- `POST /api/v2/auth/refresh` with the refresh token returns a new access token.
- `POST /api/v2/auth/logout` revokes the refresh session.
- Refresh after logout fails with 401.
- Wrong password returns 401 and does not leak whether the email exists.

### E2E-03 RBAC
- Create an operator and a viewer in the owner tenant (direct storage seed or
  admin endpoint) and log in as each.
- Viewer can read targets, runs, graph, dossier, and audit.
- Viewer POST to `/api/v2/targets` and `/api/v2/runs` returns 403.
- Operator can create a target and start a run.
- Owner-only actions: egress profile creation and terminal WebSocket.
- Operator terminal WebSocket is rejected with 403.
- Viewer mutation rejection must be checked for at least one v1 compatibility
  route as well.

### E2E-04 Tenant isolation
- Seed tenant A and tenant B with separate users and targets.
- Tenant A creates a target, graph node, edge, run, and artifact reference.
- Tenant B reads its own empty target list and cannot read tenant A target by ID.
- Tenant B graph/dossier/run/artifact reads for tenant A IDs return 403 or 404.
- Tenant B audit log contains only tenant B events.

### E2E-05 Target dossier graph
- `POST /api/v2/targets` creates a target with scope.
- `GET /api/v2/targets` lists it for the owning tenant.
- `POST /api/v2/targets/{id}/graph/nodes` adds host, port, service, and finding nodes.
- `POST /api/v2/targets/{id}/graph/edges` connects nodes with evidence reference.
- `GET /api/v2/targets/{id}/graph` returns nodes and edges.
- `GET /api/v2/targets/{id}/dossier` returns target, graph, findings, artifacts, and recent audit events.
- Deleting or archiving the target changes status and is audited.

### E2E-06 Orchestrator state machine
- `POST /api/v2/orchestrator/plan` initializes the phase state for a target.
- Legal transition succeeds and is persisted in `phase_state`.
- Illegal transition is rejected with 400.
- Backoff schedule is exactly 5, 10, 20, 40, 64 seconds; next attempt parks at cap.
- `POST /api/v2/orchestrator/pause` parks the phase with a reason.
- `POST /api/v2/orchestrator/resume` resumes from the parked phase and records an audit event.
- `POST /api/v2/orchestrator/killswitch` parks the phase, rotates egress identity counter, and records an audit event.
- State survives engine restart.

### E2E-07 Egress broker
- `POST /api/v2/egress-profiles` creates direct, tor, http_proxy, and socks5_rotating profiles.
- Policy selection:
  - passive recon selects tor or http_proxy;
  - active recon selects socks5_rotating;
  - exploit selects vpn_hop;
  - direct fallback occurs only when allowed by `E84N_EGRESS_ALLOW_DIRECT` or explicit lab profile.
- Mock rotation returns profiles in deterministic rotation order and records the chosen profile in run metadata and audit.
- Unhealthy profile parks the phase instead of silently using a different profile.

### E2E-08 Run, artifacts, and parser output
- Start a deterministic run through `/api/v2/runs` (capability/operation inputs).
- Run transitions from queued/running to terminal state and persists across restart.
- Run metadata includes tenant, target, actor, capability, phase, operation, status, exit code, and artifact paths.
- Artifact paths contain tenant and target namespace and a unique run directory.
- Two targets running the same capability and output filename do not collide.
- `/api/v2/artifacts/{id}` returns only artifacts belonging to the authenticated tenant.
- Parsed output contains normalized assets/findings or a typed empty reason, never silent empty success.

### E2E-09 Audit chain
- `GET /api/v2/audit` returns ordered entries for the tenant.
- `GET /api/v2/audit/verify` returns `valid: true`.
- Tampering a test copy of one payload causes verification to return `valid: false` with the broken entry index.

### E2E-10 WebSocket auth and terminal gate
- `/api/v1/ws/runs/{id}` without token is rejected with 401.
- With a valid token belonging to the run tenant it streams status/completion.
- Cross-tenant token is rejected with 403.
- `/api/v1/ws/terminal` without token is rejected.
- Owner token connects only when `TERMINAL_ENABLED=true`.
- Operator token is rejected with 403.
- With `TERMINAL_ENABLED=false`, even owner receives a clear disabled message or 403.

### E2E-11 v1 compatibility
- Existing UI calls `/api/v1/phases`, `/api/v1/capabilities`, `/api/v1/runs`, `/api/v1/settings` with a bearer token.
- A v1 run plan/execute flow still works for a local echo capability.
- v1 run list is tenant filtered.
- Existing v1 reports and payloads routes respond when authenticated.
- UI login screen appears when no token exists and loads the existing screens after login.

### E2E-12 Migrations and rollback
- Fresh database migration up succeeds.
- Down migration for v2 tables succeeds without deleting v1 tables.
- Second up succeeds and restores v2 tables.
- v1 rows inserted before v2 migration remain readable and default to the default tenant.

### E2E-13 Container deployment
- `docker compose config` validates.
- If Docker is available, image builds with a non-root user.
- `/healthz` and `/readyz` pass through the reverse proxy.
- Container filesystem is read-only and writable paths are explicit volumes.
- TLS proxy serves HTTPS with a test certificate and redirects or rejects plain HTTP according to config.
- Follow-up logged request reaches the API only after login.

## 5. Execution procedure

1. Confirm clean state and record commit hash:
   ```bash
   git rev-parse HEAD
   ```
2. Run compile and unit gates:
   ```bash
   PATH="$HOME/.cargo/bin:$PATH" cargo fmt --manifest-path engine/Cargo.toml --check
   PATH="$HOME/.cargo/bin:$PATH" cargo clippy --manifest-path engine/Cargo.toml --all-targets -- -D warnings
   PATH="$HOME/.cargo/bin:$PATH" cargo test --manifest-path engine/Cargo.toml
   (cd ui && npm ci && npm run build)
   python3 -m py_compile $(git ls-files 'scripts/phases/*/*.py')
   ```
3. Run the E2E harness:
   ```bash
   scripts/e2e-v2.sh
   ```
4. Capture output to `changelog/evidence/v2.0.0-e2e-<commit>.log` when a
   formal commissioning run is requested. Keep only redacted test values.
5. On failure, record the scenario ID, request, expected result, actual result,
   engine log excerpt, and whether the issue is a test defect or product defect.
6. Product defects are fixed with a ticket and the full procedure restarts from
   step 1.

## 6. Pass criteria

- Every scenario `E2E-01` to `E2E-12` passes.
- `E2E-13` passes when Docker is available; otherwise it is marked `SKIPPED` with
  the exact command and reason, never silently treated as passed.
- No unauthenticated access to non-health endpoints.
- No cross-tenant read or mutation succeeds.
- Audit verification passes after the full run.
- UI production build succeeds and the login flow works against the built UI.
- No TODO or FIXME markers in release docs or changed code.

## 7. Evidence format

Each phase records a short table in its changelog plan:

| Scenario | Result | Evidence |
|---|---|---|
| E2E-02 auth | PASS/FAIL/SKIP | command or log path |

Every claim of completion must cite a command result or a `path:line` code
reference. Claims without evidence are treated as unverified.

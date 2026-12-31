# Blueprint 16 - Tenancy, RBAC, and Audit

## Tenancy
- Every record is tenant-scoped; tenant context comes from authenticated session/API key.
- Default single-tenant bootstrap for local install; multi-tenant ready by schema.

## RBAC
- Roles: `owner`, `operator`, `viewer`.
- Owner: manage tenants/users/keys/egress profiles.
- Operator: run phases, manage targets, view secrets metadata/use approved secrets.
- Viewer: read dossier/reports/runs only.

## Auth
- Argon2id password hashes.
- JWT access + refresh tokens (rotating), revocable sessions.
- Optional OIDC in v3.

## Audit
- Append-only `audit_log` hash-chained (`prev_hash`,`hash`).
- Records actor, tenant, target, action, object, timestamp, request id, egress profile, result.
- AI/operator/tool actions all audited; no bypass path.

## v1.5.0 gap
- No auth, permissive CORS, unauthenticated terminal WS (`engine/crates/e84n-api/src/main.rs`), plaintext credentials (`engine/crates/e84n-storage/migrations/002_providers_credentials.sql`).

## Acceptance
- Cross-tenant access tests denied.
- Audit chain verification detects tampering.

# Blueprint 19 - Hosting, Deployment, and Hardening

## Deployment targets
- v2: Docker Compose single host.
- v3: Helm/K8s.

## Hardening baseline
- Images digest-pinned, non-root, read-only rootfs, dropped capabilities, seccomp, `no-new-privileges`.
- Reverse proxy (Caddy/Traefik) with ACME TLS, HSTS, CSP, secure cookies, rate limits.
- API/WS behind auth; terminal disabled by default.
- Secrets via age/sops injected at deploy; no secrets in git or images.

## Runtime
- `/healthz` liveness, `/readyz` readiness (DB/migrations/workers/egress checks).
- Graceful shutdown drains jobs/leases.
- Resource limits and per-tenant quotas.

## Acceptance
- Compose boots clean host to healthy UI/API.
- Trivy image scan policy passes.
- Unauthenticated requests rejected.

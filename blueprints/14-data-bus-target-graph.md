# Blueprint 14 - Data Bus and Target Graph

## Purpose
Make the target dossier graph the source of truth for assets, findings, credentials, sessions, and evidence.

## v1.5.0 gap
- Flat run rows and per-run JSON/text artifacts only (`engine/crates/e84n-storage/migrations/001_init.sql`, `engine/crates/e84n-core/src/store/mod.rs`).
- `schemas/graph.schema.json` is minimal and unused by runtime.

## v2.0.0 contract
- Nodes: target, host, port, service, url, vuln, cred, session, artifact, note.
- Edges: resolves_to, has_port, has_service, serves_url, has_vuln, yielded_cred, opened_session, evidenced_by.
- Every node/edge carries `tenant_id`, `target_id`, `source_run_id`, `confidence`, `first_seen`, `last_seen`.
- Event bus topics: `run.started`, `run.output`, `run.parsed`, `graph.upsert`, `phase.transition`, `audit.append`.

## Storage
- Postgres normalized tables + graph edges table; materialized views for dossier queries.
- Artifacts stored by `tenant/target/run/<sha256>-<safe-name>`; DB stores immutable metadata.

## Acceptance
- Graph query returns deterministic dossier for target.
- Concurrent targets cannot collide artifact paths.

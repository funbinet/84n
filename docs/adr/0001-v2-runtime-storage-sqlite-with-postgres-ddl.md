# ADR 0001: v2 runtime storage uses hardened SQLite with a Postgres DDL port

## Status
Accepted for v2.0.0

## Context
The v2.0.0 plan names Postgres as the primary store. The v1.5.0 runtime ships
SQLite through `rusqlite` and all existing run, report, settings, credential,
and artifact paths are built on that synchronous storage handle. There is no
Postgres server in the baseline test environment.

Switching the entire storage layer to distributed Postgres in the same change
as auth, RBAC, auditing, dossier graph, orchestrator, and egress would create a
large unverifiable migration surface and risk making v2.0.0 un-runnable.

## Decision
For v2.0.0:

1. Add the full v2 logical model as SQLite migration `005_v2_core.sql` with
   idempotent application tracking and a down migration for rollback tests.
2. Keep v1 tables and rows readable through compatibility views and default
   tenant backfill.
3. Ship a Postgres DDL port in
   `engine/crates/e84n-storage/migrations_pg/0001_init_v2_core.sql` and its
   down script so the schema is not SQLite-only in design.
4. Keep the storage boundary behind `e84n_storage::Storage` so v3.0.0 can add a
   Postgres adapter without changing API contracts.
5. Use tenant-scoped queries and hash-chained audit now, so moving to Postgres
   RLS later is additive rather than a redesign.

## Consequences
- v2.0.0 is testable end to end in one process and one data directory.
- Postgres is not yet the live runtime store; this is recorded as a known v3
  upgrade item rather than hidden.
- The logical schema and audit/auth behavior are identical across both DDL
  files, reducing the later port risk.
- The plan wording "Postgres primary" is interpreted for v2.0.0 as "Postgres
  ready schema and DDL port, with SQLite as the embedded runtime adapter".

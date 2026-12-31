# Blueprint 24 - Upgrade and Deprecation Policy

## Versioning
- SemVer for releases. v1.5.0 baseline, v2.0.0 foundation, v3.0.0 platform, v3.5.0 lethal.
- Feature branches from `release/vX.Y.Z`; no direct commits to main.

## Upgrade policy
- Additive migrations first; dual-write/compat window for one minor release.
- `84n migrate` is idempotent and reports schema version.
- Release requires upgrade + rollback drill.

## Deprecation
- Mark deprecated endpoints/fields with ticket, sunset version, and migration note.
- Keep compat endpoints until next major/minor cutoff stated in plan.
- Load-bearing scripts/blueprint numbering never renamed/collapsed.

## Acceptance
- Every release has runbook and tested rollback.
- Deprecated items listed in STATE-OF-THE-UNION and release notes.

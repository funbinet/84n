# Blueprint 23 - Backup and Disaster Recovery

## Backups
- Postgres logical backups + WAL/point-in-time where available.
- Artifact/object storage sync with checksum manifest.
- Encrypted secrets backup (age/sops) separately from DB.

## RPO/RTO (v2 target)
- RPO: 15 minutes for DB (WAL) / 1 hour for artifacts.
- RTO: 60 minutes for single-host compose restore.

## Drills
- Quarterly restore drill to clean environment.
- Verify audit chain continuity and artifact hash integrity after restore.

## Acceptance
- Backup/restore runbook executed in CI-like staging drill before release.

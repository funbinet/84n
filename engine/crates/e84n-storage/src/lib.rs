use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

use e84n_core::model::RunResult;

pub mod v2;

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create db dir {}", parent.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("open db {}", path.display()))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.migrate()?;
        Ok(storage)
    }

    fn migrate(&self) -> Result<()> {
        let sql1 = include_str!("../migrations/001_init.sql");
        let sql2 = include_str!("../migrations/002_providers_credentials.sql");
        let sql3 = include_str!("../migrations/003_run_inputs.sql");
        let sql4 = include_str!("../migrations/004_run_artifacts.sql");
        let sql5 = include_str!("../migrations/005_v2_core.sql");
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);"
        )?;
        let applied = |version: i64| -> Result<bool> {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE version=?1",
                [version],
                |r| r.get(0),
            )?;
            Ok(n > 0)
        };
        let record = |version: i64, name: &str| -> Result<()> {
            conn.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![version, name, chrono::Utc::now().to_rfc3339()],
            )?;
            Ok(())
        };
        if !applied(1)? {
            conn.execute_batch(sql1).context("run migration 001")?;
            record(1, "001_init")?;
        }
        if !applied(2)? {
            conn.execute_batch(sql2).context("run migration 002")?;
            record(2, "002_providers_credentials")?;
        }
        if !applied(3)? {
            let _ = conn.execute_batch(sql3);
            record(3, "003_run_inputs")?;
        }
        if !applied(4)? {
            for stmt in sql4.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let _ = conn.execute(stmt, []);
            }
            record(4, "004_run_artifacts")?;
        }
        // Make legacy columns idempotent for both fresh and pre-versioned databases.
        ensure_column(&conn, "runs", "inputs_json", "TEXT")?;
        ensure_column(&conn, "runs", "stage", "TEXT")?;
        ensure_column(&conn, "runs", "failure_reason", "TEXT")?;
        ensure_column(&conn, "runs", "run_dir", "TEXT")?;
        ensure_column(&conn, "runs", "raw_stdout_path", "TEXT")?;
        ensure_column(&conn, "runs", "raw_stderr_path", "TEXT")?;
        ensure_column(&conn, "runs", "manifest_path", "TEXT")?;
        ensure_column(&conn, "runs", "processed_txt_path", "TEXT")?;
        ensure_column(&conn, "runs", "processed_json_path", "TEXT")?;
        ensure_column(&conn, "runs", "tenant_id", "TEXT")?;
        ensure_column(&conn, "runs", "target_id", "TEXT")?;
        ensure_column(&conn, "runs", "requested_by", "TEXT")?;
        if !applied(5)? {
            conn.execute_batch(sql5).context("run migration 005")?;
            conn.execute(
                "UPDATE runs SET tenant_id='tnt_default' WHERE tenant_id IS NULL OR tenant_id=''",
                [],
            )?;
            record(5, "005_v2_core")?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn migration_down_v2_for_test(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        conn.execute_batch(include_str!("../migrations/005_v2_core_down.sql"))?;
        conn.execute("DELETE FROM schema_migrations WHERE version=5", [])?;
        Ok(())
    }

    #[cfg(test)]
    pub fn migration_up_v2_for_test(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        conn.execute_batch(include_str!("../migrations/005_v2_core.sql"))?;
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, name, applied_at) VALUES (5, '005_v2_core', ?1)",
            [chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn insert_run(&self, run: &RunResult) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let inputs_json = serde_json::to_string(&run.inputs).unwrap_or_else(|_| "{}".to_string());
        conn.execute(
            "INSERT OR REPLACE INTO runs (id, capability_id, operation_index, operation_name, provider, command_preview, status, exit_code, stdout, stderr, duration_ms, parse_assets, parse_findings, parse_unparsed, started_at, finished_at, inputs_json, stage, failure_reason, run_dir, raw_stdout_path, raw_stderr_path, manifest_path, processed_txt_path, processed_json_path, tenant_id, target_id, requested_by)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28)",
            params![
                run.run_id, run.capability_id, run.operation_index as i64, run.operation_name, run.provider, run.command_preview,
                run.status, run.exit_code, run.stdout, run.stderr, run.duration_ms as i64,
                run.parse_stats.assets as i64, run.parse_stats.findings as i64, run.parse_stats.unparsed as i64,
                run.started_at, run.finished_at, inputs_json,
                run.stage, run.failure_reason, run.artifacts.run_dir, run.artifacts.raw_stdout, run.artifacts.raw_stderr,
                run.artifacts.manifest, run.artifacts.processed_txt, run.artifacts.processed_json,
                run.tenant_id, run.target_id, run.requested_by
            ],
        ).context("insert run")?;
        Ok(())
    }

    pub fn list_runs(&self, limit: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, capability_id, operation_index, operation_name, status, exit_code, duration_ms, parse_assets, parse_findings, parse_unparsed, started_at, stage, failure_reason, tenant_id, target_id, requested_by FROM runs ORDER BY started_at DESC LIMIT ?1"
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "capability_id": row.get::<_, String>(1)?,
                "operation_index": row.get::<_, i64>(2)?,
                "operation_name": row.get::<_, String>(3)?,
                "status": row.get::<_, String>(4)?,
                "exit_code": row.get::<_, Option<i64>>(5)?,
                "duration_ms": row.get::<_, Option<i64>>(6)?,
                "parse_assets": row.get::<_, i64>(7)?,
                "parse_findings": row.get::<_, i64>(8)?,
                "parse_unparsed": row.get::<_, i64>(9)?,
                "started_at": row.get::<_, String>(10)?,
                "stage": row.get::<_, Option<String>>(11)?.unwrap_or_default(),
                "failure_reason": row.get::<_, Option<String>>(12)?.unwrap_or_default(),
                "tenant_id": row.get::<_, Option<String>>(13)?.unwrap_or_default(),
                "target_id": row.get::<_, Option<String>>(14)?.unwrap_or_default(),
                "requested_by": row.get::<_, Option<String>>(15)?.unwrap_or_default(),
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_runs_by_capability(
        &self,
        capability_id: &str,
        limit: i64,
    ) -> Result<Vec<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, capability_id, operation_index, operation_name, status, exit_code, duration_ms, parse_assets, parse_findings, parse_unparsed, started_at, stage, failure_reason, tenant_id, target_id, requested_by FROM runs WHERE capability_id=?1 ORDER BY started_at DESC LIMIT ?2"
        )?;
        let rows = stmt.query_map(params![capability_id, limit], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "capability_id": row.get::<_, String>(1)?,
                "operation_index": row.get::<_, i64>(2)?,
                "operation_name": row.get::<_, String>(3)?,
                "status": row.get::<_, String>(4)?,
                "exit_code": row.get::<_, Option<i64>>(5)?,
                "duration_ms": row.get::<_, Option<i64>>(6)?,
                "parse_assets": row.get::<_, i64>(7)?,
                "parse_findings": row.get::<_, i64>(8)?,
                "parse_unparsed": row.get::<_, i64>(9)?,
                "started_at": row.get::<_, String>(10)?,
                "stage": row.get::<_, Option<String>>(11)?.unwrap_or_default(),
                "failure_reason": row.get::<_, Option<String>>(12)?.unwrap_or_default(),
                "tenant_id": row.get::<_, Option<String>>(13)?.unwrap_or_default(),
                "target_id": row.get::<_, Option<String>>(14)?.unwrap_or_default(),
                "requested_by": row.get::<_, Option<String>>(15)?.unwrap_or_default(),
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_run(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, capability_id, operation_index, operation_name, provider, command_preview, status, exit_code, stdout, stderr, duration_ms, parse_assets, parse_findings, parse_unparsed, started_at, finished_at, inputs_json, stage, failure_reason, run_dir, raw_stdout_path, raw_stderr_path, manifest_path, processed_txt_path, processed_json_path, tenant_id, target_id, requested_by FROM runs WHERE id = ?1"
        )?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            let inputs_json: Option<String> = row.get(16).ok();
            let inputs: serde_json::Value = inputs_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(serde_json::json!({}));
            let run_dir: String = row.get::<_, Option<String>>(19)?.unwrap_or_default();
            let raw_stdout_path: String = row.get::<_, Option<String>>(20)?.unwrap_or_default();
            let raw_stderr_path: String = row.get::<_, Option<String>>(21)?.unwrap_or_default();
            let manifest_path: String = row.get::<_, Option<String>>(22)?.unwrap_or_default();
            let processed_txt_path: String = row.get::<_, Option<String>>(23)?.unwrap_or_default();
            let processed_json_path: String = row.get::<_, Option<String>>(24)?.unwrap_or_default();
            let processed_text = std::fs::read_to_string(&processed_txt_path).unwrap_or_default();
            Ok(Some(serde_json::json!({
                "run_id": row.get::<_, String>(0)?,
                "capability_id": row.get::<_, String>(1)?,
                "operation_index": row.get::<_, i64>(2)?,
                "operation_name": row.get::<_, String>(3)?,
                "provider": row.get::<_, String>(4)?,
                "command_preview": row.get::<_, String>(5)?,
                "status": row.get::<_, String>(6)?,
                "exit_code": row.get::<_, Option<i64>>(7)?,
                "stdout": row.get::<_, Option<String>>(8)?,
                "stderr": row.get::<_, Option<String>>(9)?,
                "duration_ms": row.get::<_, Option<i64>>(10)?,
                "parse_stats": {"assets": row.get::<_, i64>(11)?, "findings": row.get::<_, i64>(12)?, "unparsed": row.get::<_, i64>(13)?},
                "started_at": row.get::<_, String>(14)?,
                "finished_at": row.get::<_, String>(15)?,
                "inputs": inputs,
                "stage": row.get::<_, Option<String>>(17)?.unwrap_or_default(),
                "failure_reason": row.get::<_, Option<String>>(18)?.unwrap_or_default(),
                "artifacts": {
                    "run_dir": run_dir,
                    "raw_stdout": raw_stdout_path,
                    "raw_stderr": raw_stderr_path,
                    "manifest": manifest_path,
                    "processed_txt": processed_txt_path,
                    "processed_json": processed_json_path,
                },
                "processed_text": processed_text,
                "tenant_id": row.get::<_, Option<String>>(25)?.unwrap_or_default(),
                "target_id": row.get::<_, Option<String>>(26)?.unwrap_or_default(),
                "requested_by": row.get::<_, Option<String>>(27)?.unwrap_or_default(),
            })))
        } else {
            Ok(None)
        }
    }

    pub fn latest_run_by_capability(
        &self,
        capability_id: &str,
    ) -> Result<Option<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id FROM runs WHERE capability_id=?1 ORDER BY started_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([capability_id])?;
        if let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            drop(rows);
            drop(stmt);
            return self.get_run(&id);
        }
        Ok(None)
    }

    pub fn mark_stale_running(&self, id: &str, reason: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE runs SET status='failed', stage='failed', failure_reason=?2, finished_at=?3 WHERE id=?1 AND status='running'",
            params![id, reason, now],
        ).context("mark stale running")?;
        Ok(())
    }

    pub fn set_setting(&self, key: &str, value: &serde_json::Value) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            params![key, value.to_string(), now],
        )?;
        Ok(())
    }

    pub fn get_settings(&self) -> Result<serde_json::Value> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare("SELECT key, value_json FROM settings")?;
        let rows = stmt.query_map([], |row| {
            let k: String = row.get(0)?;
            let v: String = row.get(1)?;
            Ok((k, v))
        })?;
        let mut obj = serde_json::Map::new();
        for r in rows {
            let (k, v) = r?;
            obj.insert(
                k,
                serde_json::from_str(&v).unwrap_or(serde_json::Value::String(v)),
            );
        }
        if !obj.contains_key("theme_mode") {
            obj.insert("theme_mode".into(), serde_json::json!("dark"));
        }
        if !obj.contains_key("autosave_reports") {
            obj.insert("autosave_reports".into(), serde_json::json!(false));
        }
        if !obj.contains_key("sudo_enabled") {
            obj.insert("sudo_enabled".into(), serde_json::json!(false));
        }
        let has_sudo_pw = obj
            .get("sudo_password")
            .and_then(|v| v.as_str())
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        obj.insert("sudo_password_set".into(), serde_json::json!(has_sudo_pw));
        obj.remove("sudo_password"); // never return secret
        Ok(serde_json::Value::Object(obj))
    }

    pub fn get_setting_raw(&self, key: &str) -> Result<Option<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare("SELECT value_json FROM settings WHERE key=?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            let v: String = row.get(0)?;
            Ok(Some(
                serde_json::from_str(&v).unwrap_or(serde_json::Value::String(v)),
            ))
        } else {
            Ok(None)
        }
    }

    pub fn insert_report(&self, report: &serde_json::Value) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        conn.execute(
            "INSERT OR REPLACE INTO reports (id, run_id, capability_id, operation_name, phase, status, dir_path, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                report.get("id").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("run_id").and_then(|v| v.as_str()),
                report.get("capability_id").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("operation_name").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("phase").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("status").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("dir_path").and_then(|v| v.as_str()).unwrap_or_default(),
                report.get("created_at").and_then(|v| v.as_str()).unwrap_or_default(),
            ],
        )?;
        Ok(())
    }

    pub fn list_reports(&self, limit: i64) -> Result<Vec<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare("SELECT id, run_id, capability_id, operation_name, phase, status, dir_path, created_at FROM reports ORDER BY created_at DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "run_id": row.get::<_, Option<String>>(1)?,
                "capability_id": row.get::<_, String>(2)?,
                "operation_name": row.get::<_, String>(3)?,
                "phase": row.get::<_, String>(4)?,
                "status": row.get::<_, String>(5)?,
                "dir_path": row.get::<_, String>(6)?,
                "created_at": row.get::<_, String>(7)?,
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_report(&self, id: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        conn.execute("DELETE FROM reports WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn get_report(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare("SELECT id, run_id, capability_id, operation_name, phase, status, dir_path, created_at FROM reports WHERE id = ?1")?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "run_id": row.get::<_, Option<String>>(1)?,
                "capability_id": row.get::<_, String>(2)?,
                "operation_name": row.get::<_, String>(3)?,
                "phase": row.get::<_, String>(4)?,
                "status": row.get::<_, String>(5)?,
                "dir_path": row.get::<_, String>(6)?,
                "created_at": row.get::<_, String>(7)?,
            })))
        } else {
            Ok(None)
        }
    }

    // Credentials (simple persistence; values should be redacted in logs/UI where appropriate)
    pub fn upsert_credential(&self, provider: &str, key_name: &str, value: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let now = chrono::Utc::now().to_rfc3339();
        let id = format!(
            "cred_{}_{}",
            provider.replace('.', "_"),
            key_name.replace('.', "_")
        );
        let encrypted =
            e84n_core::security::encrypt_secret(value, &e84n_core::security::master_key_from_env())
                .map_err(|e| anyhow::anyhow!(e))?;
        conn.execute(
            "INSERT INTO credentials (id, provider, key_name, value_enc, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(provider, key_name) DO UPDATE SET value_enc=excluded.value_enc, updated_at=excluded.updated_at",
            params![id, provider, key_name, encrypted, now, now],
        )?;
        Ok(())
    }

    pub fn list_credentials(&self) -> Result<Vec<serde_json::Value>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare("SELECT provider, key_name, updated_at, CASE WHEN length(value_enc)>0 THEN 1 ELSE 0 END as has_value FROM credentials ORDER BY provider, key_name")?;
        let rows = stmt.query_map([], |row| {
            Ok(serde_json::json!({
                "provider": row.get::<_, String>(0)?,
                "key_name": row.get::<_, String>(1)?,
                "updated_at": row.get::<_, String>(2)?,
                "configured": row.get::<_, i64>(3)? == 1,
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_credential_value(&self, provider: &str, key_name: &str) -> Result<Option<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt =
            conn.prepare("SELECT value_enc FROM credentials WHERE provider=?1 AND key_name=?2")?;
        let mut rows = stmt.query(params![provider, key_name])?;
        if let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            Ok(Some(
                e84n_core::security::decrypt_secret(
                    &raw,
                    &e84n_core::security::master_key_from_env(),
                )
                .unwrap_or(raw),
            ))
        } else {
            Ok(None)
        }
    }

    pub fn credential_env_for_provider(
        &self,
        provider: &str,
    ) -> Result<std::collections::BTreeMap<String, String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT key_name, value_enc FROM credentials WHERE provider=?1 OR provider='*'",
        )?;
        let rows = stmt.query_map([provider], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut env = std::collections::BTreeMap::new();
        let master = e84n_core::security::master_key_from_env();
        for r in rows {
            let (k, v) = r?;
            if !v.is_empty() {
                let plain = e84n_core::security::decrypt_secret(&v, &master).unwrap_or(v);
                env.insert(k, plain);
            }
        }
        Ok(env)
    }
}

fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<()> {
    let count: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM pragma_table_info('{}') WHERE name=?1",
            table
        ),
        [column],
        |r| r.get(0),
    )?;
    if count == 0 {
        conn.execute(
            &format!("ALTER TABLE {} ADD COLUMN {} {}", table, column, decl),
            [],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use e84n_core::model::{ParseOutcome, ParseStats, RunResult};

    #[test]
    fn inserts_and_lists_run() {
        let dir = std::env::temp_dir().join(format!("84n-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        let store = Storage::open(&db).unwrap();
        let run = RunResult {
            run_id: "run_1".into(),
            capability_id: "recon.test".into(),
            operation_index: 0,
            operation_name: "Run".into(),
            provider: "echo".into(),
            command_preview: "echo hi".into(),
            inputs: std::collections::BTreeMap::new(),
            exit_code: 0,
            status: "ok".into(),
            stdout: "hi".into(),
            stderr: "".into(),
            duration_ms: 10,
            parsed: ParseOutcome::default(),
            parse_stats: ParseStats {
                assets: 0,
                findings: 0,
                unparsed: 1,
            },
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:01Z".into(),
            ..Default::default()
        };
        store.insert_run(&run).unwrap();
        let runs = store.list_runs(10).unwrap();
        assert_eq!(runs.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}

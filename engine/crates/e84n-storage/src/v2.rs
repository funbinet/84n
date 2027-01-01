use super::Storage;
use anyhow::Result;
use e84n_core::orchestrator::PhaseState;
use e84n_core::security;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUserRecord {
    pub id: String,
    pub tenant_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub disabled: bool,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub seq: i64,
    pub tenant_id: String,
    pub actor_user_id: Option<String>,
    pub target_id: Option<String>,
    pub action: String,
    pub object_type: String,
    pub object_id: String,
    pub payload_json: Value,
    pub prev_hash: String,
    pub hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub entries: usize,
    pub broken_at: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub scope: Value,
    pub status: String,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub tenant_id: String,
    pub target_id: String,
    pub kind: String,
    pub key: String,
    pub label: String,
    pub attrs: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub tenant_id: String,
    pub target_id: String,
    pub from_type: String,
    pub from_id: String,
    pub to_type: String,
    pub to_id: String,
    pub kind: String,
    pub weight: f64,
    pub evidence_ref: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProfileRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub mode: String,
    pub provider: String,
    pub config_ciphertext: String,
    pub health: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub tenant_id: String,
    pub target_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub content_type: String,
    pub created_at: String,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn lock_err() -> anyhow::Error {
    anyhow::anyhow!("db lock poisoned")
}

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuthUserRecord> {
    Ok(AuthUserRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        email: row.get(2)?,
        display_name: row.get(3)?,
        role: row.get(4)?,
        disabled: row.get::<_, i64>(5)? != 0,
        password_hash: row.get(6)?,
        created_at: row.get(7)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn audit_hash(
    prev_hash: &str,
    seq: i64,
    tenant_id: &str,
    actor_user_id: Option<&str>,
    target_id: Option<&str>,
    action: &str,
    object_type: &str,
    object_id: &str,
    payload_json: &str,
) -> String {
    let input = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        prev_hash,
        seq,
        tenant_id,
        actor_user_id.unwrap_or(""),
        target_id.unwrap_or(""),
        action,
        object_type,
        object_id,
        payload_json
    );
    security::sha256_hex(input.as_bytes())
}

impl Storage {
    pub fn ensure_default_tenant(&self) -> Result<String> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT OR IGNORE INTO tenants (id, name, slug, created_at) VALUES ('tnt_default', 'Default Tenant', 'default', ?1)",
            [now()],
        )?;
        Ok("tnt_default".to_string())
    }

    pub fn create_tenant(&self, id: &str, name: &str, slug: &str) -> Result<Tenant> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let created_at = now();
        conn.execute(
            "INSERT INTO tenants (id, name, slug, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, slug, created_at],
        )?;
        Ok(Tenant {
            id: id.to_string(),
            name: name.to_string(),
            slug: slug.to_string(),
            created_at,
        })
    }

    pub fn tenant_exists(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM tenants WHERE id=?1", [id], |r| {
            r.get(0)
        })?;
        Ok(n > 0)
    }

    pub fn list_tenants(&self) -> Result<Vec<Tenant>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt =
            conn.prepare("SELECT id, name, slug, created_at FROM tenants ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok(Tenant {
                id: r.get(0)?,
                name: r.get(1)?,
                slug: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn create_user(
        &self,
        tenant_id: &str,
        email: &str,
        display_name: &str,
        password: &str,
        role: &str,
    ) -> Result<AuthUserRecord> {
        if !security::valid_role(role) {
            anyhow::bail!("invalid role: {}", role);
        }
        let hash = security::hash_password(password).map_err(|e| anyhow::anyhow!(e))?;
        let id = format!("usr_{}", uuid::Uuid::new_v4().simple());
        let created_at = now();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO users (id, tenant_id, email, display_name, password_hash, role, disabled, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![id, tenant_id, email.to_lowercase(), display_name, hash, role, created_at],
        )?;
        Ok(AuthUserRecord {
            id,
            tenant_id: tenant_id.to_string(),
            email: email.to_lowercase(),
            display_name: display_name.to_string(),
            role: role.to_string(),
            disabled: false,
            password_hash: hash,
            created_at,
        })
    }

    pub fn bootstrap_owner(&self, email: &str, password: &str) -> Result<AuthUserRecord> {
        let tenant_id = self.ensure_default_tenant()?;
        {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            if count > 0 {
                let user = conn.query_row(
                    "SELECT id, tenant_id, email, display_name, role, disabled, password_hash, created_at
                     FROM users ORDER BY CASE WHEN role='owner' THEN 0 ELSE 1 END, created_at ASC LIMIT 1",
                    [],
                    row_to_user,
                )?;
                return Ok(user);
            }
        }
        self.create_user(&tenant_id, email, "Owner", password, security::ROLE_OWNER)
    }

    pub fn list_users_for_tenant(&self, tenant_id: &str) -> Result<Vec<AuthUserRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, email, display_name, role, disabled, password_hash, created_at
             FROM users WHERE tenant_id=?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([tenant_id], row_to_user)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn find_user_by_email(&self, email: &str) -> Result<Option<AuthUserRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let user = conn
            .query_row(
                "SELECT id, tenant_id, email, display_name, role, disabled, password_hash, created_at
                 FROM users WHERE lower(email)=lower(?1) ORDER BY created_at ASC LIMIT 1",
                [email.trim()],
                row_to_user,
            )
            .optional()?;
        Ok(user)
    }

    pub fn get_user_by_id(&self, id: &str) -> Result<Option<AuthUserRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let user = conn
            .query_row(
                "SELECT id, tenant_id, email, display_name, role, disabled, password_hash, created_at
                 FROM users WHERE id=?1",
                [id],
                row_to_user,
            )
            .optional()?;
        Ok(user)
    }

    pub fn create_session(
        &self,
        tenant_id: &str,
        user_id: &str,
        refresh_hash: &str,
        expires_at: &str,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<String> {
        let id = format!("ses_{}", uuid::Uuid::new_v4().simple());
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO sessions (id, user_id, tenant_id, refresh_hash, expires_at, ip, ua, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, user_id, tenant_id, refresh_hash, expires_at, ip, ua, now()],
        )?;
        Ok(id)
    }

    pub fn validate_refresh_session(&self, refresh_hash: &str) -> Result<Option<AuthUserRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let row: Option<(String, Option<String>, String)> = conn
            .query_row(
                "SELECT s.user_id, s.revoked_at, s.expires_at FROM sessions s WHERE s.refresh_hash=?1 ORDER BY s.created_at DESC LIMIT 1",
                [refresh_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((user_id, revoked_at, expires_at)) = row else {
            return Ok(None);
        };
        if revoked_at.is_some() {
            return Ok(None);
        }
        let expires = chrono::DateTime::parse_from_rfc3339(&expires_at)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now() - chrono::Duration::seconds(1));
        if expires <= chrono::Utc::now() {
            return Ok(None);
        }
        let user: Option<AuthUserRecord> = conn
            .query_row(
                "SELECT id, tenant_id, email, display_name, role, disabled, password_hash, created_at
                 FROM users WHERE id=?1 AND disabled=0",
                [user_id],
                row_to_user,
            )
            .optional()?;
        Ok(user)
    }

    pub fn revoke_session(&self, refresh_hash: &str) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let n = conn.execute(
            "UPDATE sessions SET revoked_at=?1 WHERE refresh_hash=?2 AND revoked_at IS NULL",
            params![now(), refresh_hash],
        )?;
        Ok(n > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        tenant_id: &str,
        actor_user_id: Option<&str>,
        target_id: Option<&str>,
        action: &str,
        object_type: &str,
        object_id: &str,
        payload: &Value,
    ) -> Result<AuditEntry> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let last: Option<(i64, String)> = conn
            .query_row(
                "SELECT seq, hash FROM audit_log WHERE tenant_id=?1 ORDER BY seq DESC LIMIT 1",
                [tenant_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (seq, prev_hash) = match last {
            Some((s, h)) => (s + 1, h),
            None => (1, "GENESIS".to_string()),
        };
        let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
        let hash = audit_hash(
            &prev_hash,
            seq,
            tenant_id,
            actor_user_id,
            target_id,
            action,
            object_type,
            object_id,
            &payload_json,
        );
        let id = format!("aud_{}", uuid::Uuid::new_v4().simple());
        let created_at = now();
        conn.execute(
            "INSERT INTO audit_log (id, seq, tenant_id, actor_user_id, target_id, action, object_type, object_id, payload_json, prev_hash, hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![id, seq, tenant_id, actor_user_id, target_id, action, object_type, object_id, payload_json, prev_hash, hash, created_at],
        )?;
        Ok(AuditEntry {
            id,
            seq,
            tenant_id: tenant_id.to_string(),
            actor_user_id: actor_user_id.map(|s| s.to_string()),
            target_id: target_id.map(|s| s.to_string()),
            action: action.to_string(),
            object_type: object_type.to_string(),
            object_id: object_id.to_string(),
            payload_json: payload.clone(),
            prev_hash,
            hash,
            created_at,
        })
    }

    pub fn list_audit(&self, tenant_id: &str, limit: i64) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, seq, tenant_id, actor_user_id, target_id, action, object_type, object_id, payload_json, prev_hash, hash, created_at
             FROM audit_log WHERE tenant_id=?1 ORDER BY seq DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, limit], |row| {
            let payload_raw: String = row.get(8)?;
            let payload: Value = serde_json::from_str(&payload_raw).unwrap_or(Value::Null);
            Ok(AuditEntry {
                id: row.get(0)?,
                seq: row.get(1)?,
                tenant_id: row.get(2)?,
                actor_user_id: row.get(3)?,
                target_id: row.get(4)?,
                action: row.get(5)?,
                object_type: row.get(6)?,
                object_id: row.get(7)?,
                payload_json: payload,
                prev_hash: row.get(9)?,
                hash: row.get(10)?,
                created_at: row.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn verify_audit_chain(&self, tenant_id: &str) -> Result<AuditVerification> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, seq, tenant_id, actor_user_id, target_id, action, object_type, object_id, payload_json, prev_hash, hash
             FROM audit_log WHERE tenant_id=?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([tenant_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
            ))
        })?;
        let mut expected_prev = "GENESIS".to_string();
        let mut entries = 0usize;
        for r in rows {
            let (
                _id,
                seq,
                tenant,
                actor,
                target,
                action,
                object_type,
                object_id,
                payload_json,
                prev_hash,
                hash,
            ) = r?;
            entries += 1;
            let computed = audit_hash(
                &prev_hash,
                seq,
                &tenant,
                actor.as_deref(),
                target.as_deref(),
                &action,
                &object_type,
                &object_id,
                &payload_json,
            );
            if prev_hash != expected_prev || computed != hash {
                return Ok(AuditVerification {
                    valid: false,
                    entries,
                    broken_at: Some(seq),
                    detail: format!("audit chain broken at seq {}", seq),
                });
            }
            expected_prev = hash;
        }
        Ok(AuditVerification {
            valid: true,
            entries,
            broken_at: None,
            detail: "ok".to_string(),
        })
    }

    pub fn tamper_audit_for_test(&self, id: &str, new_payload: &Value) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE audit_log SET payload_json=?1 WHERE id=?2",
            params![
                serde_json::to_string(new_payload).unwrap_or_else(|_| "{}".to_string()),
                id
            ],
        )?;
        Ok(())
    }

    pub fn create_target(
        &self,
        tenant_id: &str,
        name: &str,
        scope: &Value,
        created_by: Option<&str>,
    ) -> Result<Target> {
        let id = format!("tgt_{}", uuid::Uuid::new_v4().simple());
        let ts = now();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO targets (id, tenant_id, name, scope_json, status, created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?6)",
            params![id, tenant_id, name, scope.to_string(), created_by, ts],
        )?;
        Ok(Target {
            id,
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            scope: scope.clone(),
            status: "active".to_string(),
            created_by: created_by.map(|s| s.to_string()),
            created_at: ts.clone(),
            updated_at: ts,
        })
    }

    fn target_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Target> {
        let scope_raw: String = row.get(3)?;
        Ok(Target {
            id: row.get(0)?,
            tenant_id: row.get(1)?,
            name: row.get(2)?,
            scope: serde_json::from_str(&scope_raw).unwrap_or(Value::Object(Default::default())),
            status: row.get(4)?,
            created_by: row.get(5)?,
            created_at: row.get(6)?,
            updated_at: row.get(7)?,
        })
    }

    pub fn list_targets(&self, tenant_id: &str) -> Result<Vec<Target>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, name, scope_json, status, created_by, created_at, updated_at
             FROM targets WHERE tenant_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([tenant_id], Self::target_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_target(&self, tenant_id: &str, target_id: &str) -> Result<Option<Target>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let t = conn
            .query_row(
                "SELECT id, tenant_id, name, scope_json, status, created_by, created_at, updated_at
                 FROM targets WHERE tenant_id=?1 AND id=?2",
                params![tenant_id, target_id],
                Self::target_from_row,
            )
            .optional()?;
        Ok(t)
    }

    pub fn update_target_status(
        &self,
        tenant_id: &str,
        target_id: &str,
        status: &str,
    ) -> Result<bool> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let n = conn.execute(
            "UPDATE targets SET status=?1, updated_at=?2 WHERE tenant_id=?3 AND id=?4",
            params![status, now(), tenant_id, target_id],
        )?;
        Ok(n > 0)
    }

    pub fn add_graph_node(
        &self,
        tenant_id: &str,
        target_id: &str,
        kind: &str,
        key: &str,
        label: &str,
        attrs: &Value,
    ) -> Result<GraphNode> {
        if self.get_target(tenant_id, target_id)?.is_none() {
            anyhow::bail!("target not found in tenant");
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM graph_nodes WHERE target_id=?1 AND kind=?2 AND key=?3",
                params![target_id, kind, key],
                |r| r.get(0),
            )
            .optional()?;
        let id = existing.unwrap_or_else(|| format!("node_{}", uuid::Uuid::new_v4().simple()));
        let ts = now();
        conn.execute(
            "INSERT INTO graph_nodes (id, tenant_id, target_id, kind, key, label, attrs_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(target_id, kind, key) DO UPDATE SET
                tenant_id=excluded.tenant_id, label=excluded.label, attrs_json=excluded.attrs_json",
            params![id, tenant_id, target_id, kind, key, label, attrs.to_string(), ts],
        )?;
        Ok(GraphNode {
            id,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            kind: kind.to_string(),
            key: key.to_string(),
            label: label.to_string(),
            attrs: attrs.clone(),
            created_at: ts,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_graph_edge(
        &self,
        tenant_id: &str,
        target_id: &str,
        from_type: &str,
        from_id: &str,
        to_type: &str,
        to_id: &str,
        kind: &str,
        weight: f64,
        evidence_ref: Option<&str>,
    ) -> Result<GraphEdge> {
        if self.get_target(tenant_id, target_id)?.is_none() {
            anyhow::bail!("target not found in tenant");
        }
        let id = format!("edge_{}", uuid::Uuid::new_v4().simple());
        let ts = now();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO edges (id, tenant_id, target_id, from_type, from_id, to_type, to_id, kind, weight, evidence_ref, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![id, tenant_id, target_id, from_type, from_id, to_type, to_id, kind, weight, evidence_ref, ts],
        )?;
        Ok(GraphEdge {
            id,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            from_type: from_type.to_string(),
            from_id: from_id.to_string(),
            to_type: to_type.to_string(),
            to_id: to_id.to_string(),
            kind: kind.to_string(),
            weight,
            evidence_ref: evidence_ref.map(|s| s.to_string()),
            created_at: ts,
        })
    }

    pub fn get_graph(&self, tenant_id: &str, target_id: &str) -> Result<Value> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut nstmt = conn.prepare(
            "SELECT id, tenant_id, target_id, kind, key, label, attrs_json, created_at
             FROM graph_nodes WHERE tenant_id=?1 AND target_id=?2 ORDER BY created_at ASC",
        )?;
        let nodes = nstmt.query_map(params![tenant_id, target_id], |r| {
            let attrs_raw: String = r.get(6)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "tenant_id": r.get::<_, String>(1)?,
                "target_id": r.get::<_, String>(2)?,
                "kind": r.get::<_, String>(3)?,
                "key": r.get::<_, String>(4)?,
                "label": r.get::<_, String>(5)?,
                "attrs": serde_json::from_str::<Value>(&attrs_raw).unwrap_or(Value::Null),
                "created_at": r.get::<_, String>(7)?,
            }))
        })?;
        let mut node_out = Vec::new();
        for n in nodes {
            node_out.push(n?);
        }
        let mut estmt = conn.prepare(
            "SELECT id, tenant_id, target_id, from_type, from_id, to_type, to_id, kind, weight, evidence_ref, created_at
             FROM edges WHERE tenant_id=?1 AND target_id=?2 ORDER BY created_at ASC",
        )?;
        let edges = estmt.query_map(params![tenant_id, target_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "tenant_id": r.get::<_, String>(1)?,
                "target_id": r.get::<_, String>(2)?,
                "from_type": r.get::<_, String>(3)?,
                "from_id": r.get::<_, String>(4)?,
                "to_type": r.get::<_, String>(5)?,
                "to_id": r.get::<_, String>(6)?,
                "kind": r.get::<_, String>(7)?,
                "weight": r.get::<_, f64>(8)?,
                "evidence_ref": r.get::<_, Option<String>>(9)?,
                "created_at": r.get::<_, String>(10)?,
            }))
        })?;
        let mut edge_out = Vec::new();
        for e in edges {
            edge_out.push(e?);
        }
        Ok(json!({
            "target_id": target_id,
            "nodes": node_out,
            "edges": edge_out,
        }))
    }

    pub fn insert_finding_norm(
        &self,
        tenant_id: &str,
        target_id: Option<&str>,
        run_id: Option<&str>,
        schema_version: &str,
        payload: &Value,
        dedupe_key: Option<&str>,
    ) -> Result<String> {
        let id = format!("fnd_{}", uuid::Uuid::new_v4().simple());
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO findings_norm (id, tenant_id, target_id, run_id, schema_version, payload_json, dedupe_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, tenant_id, target_id, run_id, schema_version, payload.to_string(), dedupe_key, now()],
        )?;
        Ok(id)
    }

    pub fn list_findings_norm(
        &self,
        tenant_id: &str,
        target_id: &str,
        limit: i64,
    ) -> Result<Vec<Value>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, run_id, schema_version, payload_json, dedupe_key, created_at
             FROM findings_norm WHERE tenant_id=?1 AND target_id=?2 ORDER BY created_at DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![tenant_id, target_id, limit], |r| {
            let raw: String = r.get(3)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "run_id": r.get::<_, Option<String>>(1)?,
                "schema_version": r.get::<_, String>(2)?,
                "payload": serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null),
                "dedupe_key": r.get::<_, Option<String>>(4)?,
                "created_at": r.get::<_, String>(5)?,
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_target_artifacts(
        &self,
        tenant_id: &str,
        target_id: &str,
        limit: i64,
    ) -> Result<Vec<ArtifactRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, target_id, run_id, kind, path, sha256, size, content_type, created_at
             FROM artifacts WHERE tenant_id=?1 AND target_id=?2 ORDER BY created_at DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![tenant_id, target_id, limit], |r| {
            Ok(ArtifactRecord {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                target_id: r.get(2)?,
                run_id: r.get(3)?,
                kind: r.get(4)?,
                path: r.get(5)?,
                sha256: r.get(6)?,
                size: r.get(7)?,
                content_type: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_dossier(&self, tenant_id: &str, target_id: &str) -> Result<Option<Value>> {
        let Some(target) = self.get_target(tenant_id, target_id)? else {
            return Ok(None);
        };
        let graph = self.get_graph(tenant_id, target_id)?;
        let findings = self.list_findings_norm(tenant_id, target_id, 100)?;
        let artifacts = self.list_target_artifacts(tenant_id, target_id, 100)?;
        let audit = self.list_audit(tenant_id, 50)?;
        let target_audit: Vec<Value> = audit
            .into_iter()
            .filter(|a| a.target_id.as_deref() == Some(target_id))
            .map(|a| serde_json::to_value(a).unwrap_or(Value::Null))
            .collect();
        Ok(Some(json!({
            "target": target,
            "graph": graph,
            "findings": findings,
            "artifacts": artifacts,
            "audit": target_audit,
        })))
    }

    pub fn save_phase_state(&self, state: &PhaseState) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO phase_state (tenant_id, target_id, phase, status, attempt, next_eligible_at, last_run_id, blocked_reason, resume_cursor, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(tenant_id, target_id) DO UPDATE SET
               phase=excluded.phase, status=excluded.status, attempt=excluded.attempt,
               next_eligible_at=excluded.next_eligible_at, last_run_id=excluded.last_run_id,
               blocked_reason=excluded.blocked_reason, resume_cursor=excluded.resume_cursor,
               updated_at=excluded.updated_at",
            params![
                state.tenant_id,
                state.target_id,
                state.phase,
                state.status,
                state.attempt as i64,
                state.next_eligible_at,
                state.last_run_id,
                state.blocked_reason,
                state.resume_cursor,
                now()
            ],
        )?;
        Ok(())
    }

    pub fn load_phase_state(&self, tenant_id: &str, target_id: &str) -> Result<Option<PhaseState>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let state = conn
            .query_row(
                "SELECT tenant_id, target_id, phase, status, attempt, next_eligible_at, last_run_id, blocked_reason, resume_cursor
                 FROM phase_state WHERE tenant_id=?1 AND target_id=?2",
                params![tenant_id, target_id],
                |r| {
                    Ok(PhaseState {
                        tenant_id: r.get(0)?,
                        target_id: r.get(1)?,
                        phase: r.get(2)?,
                        status: r.get(3)?,
                        attempt: r.get::<_, i64>(4)? as u32,
                        next_eligible_at: r.get(5)?,
                        last_run_id: r.get(6)?,
                        blocked_reason: r.get(7)?,
                        resume_cursor: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(state)
    }

    pub fn upsert_egress_profile(
        &self,
        tenant_id: &str,
        name: &str,
        mode: &str,
        provider: &str,
        config_ciphertext: &str,
        health: &str,
    ) -> Result<EgressProfileRecord> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM egress_profiles WHERE tenant_id=?1 AND name=?2",
                params![tenant_id, name],
                |r| r.get(0),
            )
            .optional()?;
        let id = existing.unwrap_or_else(|| format!("egr_{}", uuid::Uuid::new_v4().simple()));
        let ts = now();
        conn.execute(
            "INSERT INTO egress_profiles (id, tenant_id, name, mode, provider, config_ciphertext, health, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(tenant_id, name) DO UPDATE SET
               mode=excluded.mode, provider=excluded.provider, config_ciphertext=excluded.config_ciphertext,
               health=excluded.health, updated_at=excluded.updated_at",
            params![id, tenant_id, name, mode, provider, config_ciphertext, health, ts],
        )?;
        Ok(EgressProfileRecord {
            id,
            tenant_id: tenant_id.to_string(),
            name: name.to_string(),
            mode: mode.to_string(),
            provider: provider.to_string(),
            config_ciphertext: config_ciphertext.to_string(),
            health: health.to_string(),
            created_at: ts.clone(),
            updated_at: ts,
        })
    }

    pub fn list_egress_profiles(&self, tenant_id: &str) -> Result<Vec<EgressProfileRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, name, mode, provider, config_ciphertext, health, created_at, updated_at
             FROM egress_profiles WHERE tenant_id=?1 ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([tenant_id], |r| {
            Ok(EgressProfileRecord {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                name: r.get(2)?,
                mode: r.get(3)?,
                provider: r.get(4)?,
                config_ciphertext: r.get(5)?,
                health: r.get(6)?,
                created_at: r.get(7)?,
                updated_at: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn register_artifact(
        &self,
        tenant_id: &str,
        target_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        path: &std::path::Path,
        content_type: &str,
    ) -> Result<ArtifactRecord> {
        let bytes = std::fs::read(path).unwrap_or_default();
        let sha256 = security::sha256_hex(&bytes);
        let size = bytes.len() as i64;
        let id = format!("art_{}", uuid::Uuid::new_v4().simple());
        let ts = now();
        let path_s = path.to_string_lossy().to_string();
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT INTO artifacts (id, tenant_id, target_id, run_id, kind, path, sha256, size, content_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![id, tenant_id, target_id, run_id, kind, path_s, sha256, size, content_type, ts],
        )?;
        Ok(ArtifactRecord {
            id,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.map(|s| s.to_string()),
            run_id: run_id.map(|s| s.to_string()),
            kind: kind.to_string(),
            path: path_s,
            sha256,
            size,
            content_type: content_type.to_string(),
            created_at: ts,
        })
    }

    pub fn list_artifacts(&self, tenant_id: &str, limit: i64) -> Result<Vec<ArtifactRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, target_id, run_id, kind, path, sha256, size, content_type, created_at
             FROM artifacts WHERE tenant_id=?1 ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, limit], |r| {
            Ok(ArtifactRecord {
                id: r.get(0)?,
                tenant_id: r.get(1)?,
                target_id: r.get(2)?,
                run_id: r.get(3)?,
                kind: r.get(4)?,
                path: r.get(5)?,
                sha256: r.get(6)?,
                size: r.get(7)?,
                content_type: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_artifact(
        &self,
        tenant_id: &str,
        artifact_id: &str,
    ) -> Result<Option<ArtifactRecord>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let a = conn
            .query_row(
                "SELECT id, tenant_id, target_id, run_id, kind, path, sha256, size, content_type, created_at
                 FROM artifacts WHERE tenant_id=?1 AND id=?2",
                params![tenant_id, artifact_id],
                |r| {
                    Ok(ArtifactRecord {
                        id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        target_id: r.get(2)?,
                        run_id: r.get(3)?,
                        kind: r.get(4)?,
                        path: r.get(5)?,
                        sha256: r.get(6)?,
                        size: r.get(7)?,
                        content_type: r.get(8)?,
                        created_at: r.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(a)
    }

    pub fn list_runs_for_tenant(&self, tenant_id: &str, limit: i64) -> Result<Vec<Value>> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn.prepare(
            "SELECT id, capability_id, operation_index, operation_name, status, exit_code, duration_ms, parse_assets, parse_findings, parse_unparsed, started_at, stage, failure_reason, tenant_id, target_id, requested_by
             FROM runs WHERE tenant_id=?1 ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![tenant_id, limit], |row| {
            Ok(json!({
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> (Storage, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("84n-v2-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        (Storage::open(&db).unwrap(), dir)
    }

    #[test]
    fn migrations_up_down_up_and_v1_rows_survive() {
        let (store, dir) = temp_storage();
        let tenant = store.ensure_default_tenant().unwrap();
        assert_eq!(tenant, "tnt_default");
        store.migration_down_v2_for_test().unwrap();
        // v1 runs table still exists
        let conn = store.conn.lock().unwrap();
        let _: i64 = conn
            .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        store.migration_up_v2_for_test().unwrap();
        let conn = store.conn.lock().unwrap();
        let _: i64 = conn
            .query_row("SELECT COUNT(*) FROM targets", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bootstrap_owner_login_and_sessions() {
        let (store, dir) = temp_storage();
        let owner = store.bootstrap_owner("o@test.local", "pass-123").unwrap();
        assert_eq!(owner.role, "owner");
        let user = store.find_user_by_email("o@test.local").unwrap().unwrap();
        assert!(security::verify_password("pass-123", &user.password_hash));
        let refresh_hash = security::random_token_hash("refresh-1");
        let expires = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
        store
            .create_session(
                &owner.tenant_id,
                &owner.id,
                &refresh_hash,
                &expires,
                None,
                None,
            )
            .unwrap();
        assert!(store
            .validate_refresh_session(&refresh_hash)
            .unwrap()
            .is_some());
        assert!(store.revoke_session(&refresh_hash).unwrap());
        assert!(store
            .validate_refresh_session(&refresh_hash)
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_chain_verifies_and_detects_tamper() {
        let (store, dir) = temp_storage();
        let tenant = store.ensure_default_tenant().unwrap();
        let e1 = store
            .append_audit(
                &tenant,
                None,
                None,
                "login",
                "user",
                "u1",
                &json!({"ok": true}),
            )
            .unwrap();
        store
            .append_audit(
                &tenant,
                None,
                None,
                "target.create",
                "target",
                "t1",
                &json!({"name": "x"}),
            )
            .unwrap();
        assert!(store.verify_audit_chain(&tenant).unwrap().valid);
        store
            .tamper_audit_for_test(&e1.id, &json!({"ok": false}))
            .unwrap();
        let v = store.verify_audit_chain(&tenant).unwrap();
        assert!(!v.valid);
        assert_eq!(v.broken_at, Some(1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn target_graph_dossier_and_tenant_isolation() {
        let (store, dir) = temp_storage();
        store.create_tenant("t_a", "A", "a").unwrap();
        store.create_tenant("t_b", "B", "b").unwrap();
        let t = store
            .create_target("t_a", "Example", &json!({"domains":["example.com"]}), None)
            .unwrap();
        let n1 = store
            .add_graph_node(
                "t_a",
                &t.id,
                "host",
                "www.example.com",
                "www",
                &json!({"ip":"1.2.3.4"}),
            )
            .unwrap();
        let n2 = store
            .add_graph_node(
                "t_a",
                &t.id,
                "port",
                "www.example.com:443",
                "443",
                &json!({"proto":"tcp"}),
            )
            .unwrap();
        store
            .add_graph_edge(
                "t_a",
                &t.id,
                "host",
                &n1.id,
                "port",
                &n2.id,
                "has_port",
                1.0,
                Some("artifact:1"),
            )
            .unwrap();
        let graph = store.get_graph("t_a", &t.id).unwrap();
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(graph["edges"].as_array().unwrap().len(), 1);
        let dossier = store.get_dossier("t_a", &t.id).unwrap().unwrap();
        assert_eq!(dossier["target"]["name"], "Example");
        assert!(store.get_target("t_b", &t.id).unwrap().is_none());
        assert!(store.get_dossier("t_b", &t.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn phase_state_persists() {
        let (store, dir) = temp_storage();
        let mut state = PhaseState::initial("tnt_default", "tgt_1");
        state.phase = "RECON_PASSIVE".into();
        store.save_phase_state(&state).unwrap();
        let loaded = store
            .load_phase_state("tnt_default", "tgt_1")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.phase, "RECON_PASSIVE");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn credential_encryption_at_rest() {
        let (store, dir) = temp_storage();
        store
            .upsert_credential("shodan", "api_key", "super-secret")
            .unwrap();
        assert_eq!(
            store
                .get_credential_value("shodan", "api_key")
                .unwrap()
                .unwrap(),
            "super-secret"
        );
        let conn = store.conn.lock().unwrap();
        let raw: String = conn
            .query_row(
                "SELECT value_enc FROM credentials WHERE provider='shodan'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(raw.starts_with("enc:v1:"));
        assert!(!raw.contains("super-secret"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

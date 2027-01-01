use e84n_core::catalog::Catalog;
use e84n_core::egress::{self, EgressProfile};
use e84n_core::{
    dispatch,
    model::{RunEvent, RunResult},
    runner,
};
use e84n_storage::Storage;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{broadcast, RwLock};

#[derive(Clone, Debug, Default)]
pub struct RunScope {
    pub tenant_id: String,
    pub target_id: String,
    pub requested_by: String,
}

fn sanitize_scope_part(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[derive(Clone)]
pub struct JobManager {
    inner: Arc<JobManagerInner>,
}

struct JobManagerInner {
    catalog_path: std::path::PathBuf,
    phases_dir: std::path::PathBuf,
    catalog: std::sync::RwLock<Arc<Catalog>>,
    storage: Arc<Storage>,
    channels: RwLock<HashMap<String, broadcast::Sender<RunEvent>>>,
    results: RwLock<HashMap<String, RunResult>>,
    cancel: RwLock<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
}

impl JobManager {
    pub fn new(
        catalog_path: std::path::PathBuf,
        phases_dir: std::path::PathBuf,
        catalog: Arc<Catalog>,
        storage: Arc<Storage>,
    ) -> Self {
        Self {
            inner: Arc::new(JobManagerInner {
                catalog_path,
                phases_dir,
                catalog: std::sync::RwLock::new(catalog),
                storage,
                channels: RwLock::new(HashMap::new()),
                results: RwLock::new(HashMap::new()),
                cancel: RwLock::new(HashMap::new()),
            }),
        }
    }

    fn catalog(&self) -> Arc<Catalog> {
        self.inner.catalog.read().unwrap().clone()
    }

    fn reload_catalog(&self) -> Arc<Catalog> {
        let loaded = Catalog::load_merged(&self.inner.phases_dir, &self.inner.catalog_path)
            .or_else(|_| Catalog::load_from_file(&self.inner.catalog_path));
        match loaded {
            Ok(cat) => {
                let cat = Arc::new(cat);
                *self.inner.catalog.write().unwrap() = cat.clone();
                cat
            }
            Err(e) => {
                tracing::warn!("catalog reload failed (using cached): {}", e);
                self.catalog()
            }
        }
    }

    pub async fn subscribe(&self, run_id: &str) -> broadcast::Receiver<RunEvent> {
        let mut channels = self.inner.channels.write().await;
        let tx = channels
            .entry(run_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0);
        tx.subscribe()
    }

    pub async fn get_result(&self, run_id: &str) -> Option<RunResult> {
        self.inner.results.read().await.get(run_id).cloned()
    }

    pub async fn get_or_reconcile(&self, run_id: &str) -> Option<serde_json::Value> {
        if let Some(r) = self.get_result(run_id).await {
            let v = serde_json::to_value(&r).ok()?;
            // if terminal in memory but DB might be stale, best-effort persist
            if r.status != "running" {
                let _ = self.inner.storage.insert_run(&r);
            }
            return Some(v);
        }
        match self.inner.storage.get_run(run_id) {
            Ok(Some(mut run)) => {
                let status = run
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if status == "running" {
                    // stale detection: no active channel means process is not being tracked by this process
                    let has_channel = self.inner.channels.read().await.contains_key(run_id);
                    if !has_channel {
                        let _ = self.inner.storage.mark_stale_running(run_id, "Run was interrupted before completion (server restarted or process lost).");
                        if let Ok(Some(updated)) = self.inner.storage.get_run(run_id) {
                            run = updated;
                        }
                    }
                }
                Some(run)
            }
            _ => None,
        }
    }

    pub async fn list_runs_reconciled(&self, limit: i64) -> Result<Vec<serde_json::Value>, String> {
        let mut runs = self
            .inner
            .storage
            .list_runs(limit)
            .map_err(|e| e.to_string())?;
        for run in &mut runs {
            let id = run
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() {
                continue;
            }
            if let Some(mem) = self.get_result(&id).await {
                if mem.status != "running" {
                    let _ = self.inner.storage.insert_run(&mem);
                    *run = serde_json::json!({
                        "id": mem.run_id,
                        "capability_id": mem.capability_id,
                        "operation_index": mem.operation_index,
                        "operation_name": mem.operation_name,
                        "status": mem.status,
                        "exit_code": mem.exit_code,
                        "duration_ms": mem.duration_ms,
                        "parse_assets": mem.parse_stats.assets,
                        "parse_findings": mem.parse_stats.findings,
                        "parse_unparsed": mem.parse_stats.unparsed,
                        "started_at": mem.started_at,
                        "stage": mem.stage,
                        "failure_reason": mem.failure_reason,
                        "tenant_id": mem.tenant_id,
                        "target_id": mem.target_id,
                        "requested_by": mem.requested_by,
                    });
                }
            } else {
                let status = run.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if status == "running" {
                    let has_channel = self.inner.channels.read().await.contains_key(&id);
                    if !has_channel {
                        let _ = self.inner.storage.mark_stale_running(&id, "Run was interrupted before completion (server restarted or process lost).");
                        if let Ok(Some(updated)) = self.inner.storage.get_run(&id) {
                            *run = serde_json::json!({
                                "id": updated.get("run_id").and_then(|v| v.as_str()).unwrap_or(&id),
                                "capability_id": updated.get("capability_id").and_then(|v| v.as_str()).unwrap_or(""),
                                "operation_index": updated.get("operation_index").and_then(|v| v.as_i64()).unwrap_or(0),
                                "operation_name": updated.get("operation_name").and_then(|v| v.as_str()).unwrap_or(""),
                                "status": updated.get("status").and_then(|v| v.as_str()).unwrap_or("failed"),
                                "exit_code": updated.get("exit_code").and_then(|v| v.as_i64()),
                                "duration_ms": updated.get("duration_ms").and_then(|v| v.as_i64()),
                                "parse_assets": updated.get("parse_stats").and_then(|p| p.get("assets")).and_then(|v| v.as_i64()).unwrap_or(0),
                                "parse_findings": updated.get("parse_stats").and_then(|p| p.get("findings")).and_then(|v| v.as_i64()).unwrap_or(0),
                                "parse_unparsed": updated.get("parse_stats").and_then(|p| p.get("unparsed")).and_then(|v| v.as_i64()).unwrap_or(0),
                                "started_at": updated.get("started_at").and_then(|v| v.as_str()).unwrap_or(""),
                                "stage": updated.get("stage").and_then(|v| v.as_str()).unwrap_or("failed"),
                                "failure_reason": updated.get("failure_reason").and_then(|v| v.as_str()).unwrap_or(""),
                                "tenant_id": updated.get("tenant_id").and_then(|v| v.as_str()).unwrap_or(""),
                                "target_id": updated.get("target_id").and_then(|v| v.as_str()).unwrap_or(""),
                                "requested_by": updated.get("requested_by").and_then(|v| v.as_str()).unwrap_or(""),
                            });
                        }
                    }
                }
            }
        }
        Ok(runs)
    }

    pub async fn cancel_run(&self, run_id: &str) -> Result<bool, String> {
        if let Some(tx) = self.inner.cancel.write().await.remove(run_id) {
            let _ = tx.send(());
            // optimistic in-memory status so UI updates instantly
            let mut results = self.inner.results.write().await;
            if let Some(r) = results.get_mut(run_id) {
                r.status = "cancelled".to_string();
                r.stage = "failed".to_string();
                r.failure_reason = "Run cancelled by user".to_string();
                r.finished_at = chrono::Utc::now().to_rfc3339();
                let snap = r.clone();
                drop(results);
                let _ = self.inner.storage.insert_run(&snap);
            }
            return Ok(true);
        }
        // if running but no handle (stale), mark cancelled in db
        if let Ok(Some(run)) = self.inner.storage.get_run(run_id) {
            let status = run.get("status").and_then(|v| v.as_str()).unwrap_or("");
            if status == "running" {
                let _ = self
                    .inner
                    .storage
                    .mark_stale_running(run_id, "Run cancelled by user.");
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(dead_code)]
    pub async fn start_run(
        &self,
        capability_id: String,
        operation_index: usize,
        inputs: std::collections::BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.start_run_scoped(capability_id, operation_index, inputs, RunScope::default())
            .await
    }

    pub async fn start_run_scoped(
        &self,
        capability_id: String,
        operation_index: usize,
        inputs: std::collections::BTreeMap<String, String>,
        scope: RunScope,
    ) -> Result<String, String> {
        let catalog = self.reload_catalog();
        let cap = catalog
            .capability(&capability_id)
            .ok_or_else(|| "capability not found".to_string())?;
        let scope_path = if !scope.tenant_id.trim().is_empty() && !scope.target_id.trim().is_empty()
        {
            format!(
                "{}/{}",
                sanitize_scope_part(&scope.tenant_id),
                sanitize_scope_part(&scope.target_id)
            )
        } else {
            String::new()
        };
        let plan = dispatch::plan_operation_with_scope(cap, operation_index, &inputs, &scope_path)
            .map_err(|e| e.to_string())?;
        let mut egress_env: Vec<(String, String)> = Vec::new();
        let allow_direct = std::env::var("E84N_EGRESS_ALLOW_DIRECT")
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        if !scope.tenant_id.trim().is_empty() {
            let recs = self
                .inner
                .storage
                .list_egress_profiles(&scope.tenant_id)
                .unwrap_or_default();
            let master = e84n_core::security::master_key_from_env();
            let profiles: Vec<EgressProfile> = recs
                .into_iter()
                .map(|r| EgressProfile {
                    id: r.id,
                    tenant_id: r.tenant_id,
                    name: r.name,
                    mode: r.mode,
                    provider: r.provider,
                    config_ciphertext: e84n_core::security::decrypt_secret(
                        &r.config_ciphertext,
                        &master,
                    )
                    .unwrap_or_default(),
                    health: r.health,
                })
                .collect();
            let phase = cap.phase.clone();
            if egress::select_profile(&profiles, &phase, allow_direct).is_err()
                && !profiles.is_empty()
            {
                return Err(format!(
                    "egress policy has no healthy profile for phase {}",
                    phase
                ));
            }
            if let Ok(chosen) = egress::select_profile(&profiles, &phase, allow_direct) {
                egress_env = egress::proxy_env_for_profile(&chosen);
            }
        }

        let (tx, _rx) = broadcast::channel::<RunEvent>(256);
        let temp_id = format!("run_{}", uuid::Uuid::new_v4().simple());
        self.inner
            .channels
            .write()
            .await
            .insert(temp_id.clone(), tx.clone());
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        self.inner
            .cancel
            .write()
            .await
            .insert(temp_id.clone(), cancel_tx);

        let now = chrono::Utc::now().to_rfc3339();
        let running = e84n_core::model::RunResult {
            run_id: temp_id.clone(),
            capability_id: plan.capability_id.clone(),
            operation_index: plan.operation_index,
            operation_name: plan.operation_name.clone(),
            provider: plan.provider.clone(),
            command_preview: plan.command_preview.clone(),
            inputs: plan.resolved_inputs.clone(),
            exit_code: 0,
            status: "running".to_string(),
            stdout: String::new(),
            stderr: String::new(),
            duration_ms: 0,
            parsed: e84n_core::model::ParseOutcome::default(),
            parse_stats: e84n_core::model::ParseStats::default(),
            started_at: now.clone(),
            finished_at: now,
            stage: "prepare".to_string(),
            failure_reason: String::new(),
            artifacts: e84n_core::model::RunArtifacts::default(),
            proof_status: String::new(),
            proof_line: String::new(),
            tenant_id: scope.tenant_id.clone(),
            target_id: scope.target_id.clone(),
            requested_by: scope.requested_by.clone(),
        };
        let scope_for_task = scope.clone();
        if let Err(e) = self.inner.storage.insert_run(&running) {
            tracing::error!("failed to persist running run {}: {}", temp_id, e);
        }
        self.inner
            .results
            .write()
            .await
            .insert(temp_id.clone(), running);

        let mgr = self.clone();
        let run_id = temp_id.clone();
        tokio::spawn(async move {
            tracing::info!("run task started {}", run_id);
            let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<RunEvent>();
            let tx2 = tx.clone();
            let run_id2 = run_id.clone();
            let mgr2 = mgr.clone();
            tokio::spawn(async move {
                while let Some(ev) = event_rx.recv().await {
                    // update in-memory snapshot for live consumers/reconciliation
                    {
                        let mut results = mgr2.inner.results.write().await;
                        if let Some(r) = results.get_mut(&run_id2) {
                            match &ev {
                                RunEvent::Status { status, .. } => {
                                    r.status = status.clone();
                                }
                                RunEvent::Stage { stage, message, .. } => {
                                    r.stage = stage.clone();
                                    if stage == "failed" {
                                        r.failure_reason = message.clone();
                                        r.status = "failed".to_string();
                                    }
                                }
                                RunEvent::Stdout { line, .. } => {
                                    if !r.stdout.is_empty() {
                                        r.stdout.push('\n');
                                    }
                                    r.stdout.push_str(line);
                                }
                                RunEvent::Stderr { line, .. } => {
                                    if !r.stderr.is_empty() {
                                        r.stderr.push('\n');
                                    }
                                    r.stderr.push_str(line);
                                }
                                RunEvent::Parsed {
                                    assets,
                                    findings,
                                    unparsed,
                                    ..
                                } => {
                                    r.parse_stats.assets = *assets;
                                    r.parse_stats.findings = *findings;
                                    r.parse_stats.unparsed = *unparsed;
                                }
                                RunEvent::Completed {
                                    exit_code,
                                    status,
                                    duration_ms,
                                    ..
                                } => {
                                    r.exit_code = *exit_code;
                                    r.status = status.clone();
                                    r.duration_ms = *duration_ms;
                                    r.finished_at = chrono::Utc::now().to_rfc3339();
                                    if r.stage != "failed" {
                                        r.stage = "complete".to_string();
                                    }
                                }
                                RunEvent::Error { message, .. } => {
                                    r.status = "failed".to_string();
                                    r.stage = "failed".to_string();
                                    r.failure_reason = message.clone();
                                    r.finished_at = chrono::Utc::now().to_rfc3339();
                                }
                            }
                            let snapshot = r.clone();
                            drop(results);
                            // persist progress for important events (best effort but logged)
                            let persist = matches!(
                                ev,
                                RunEvent::Stage { .. }
                                    | RunEvent::Completed { .. }
                                    | RunEvent::Error { .. }
                            );
                            if persist {
                                if let Err(e) = mgr2.inner.storage.insert_run(&snapshot) {
                                    tracing::error!(
                                        "failed to persist run progress {}: {}",
                                        run_id2,
                                        e
                                    );
                                }
                            }
                        }
                    }
                    let _ = tx2.send(ev);
                }
            });

            let mut cred_env = mgr
                .inner
                .storage
                .credential_env_for_provider(&plan.provider)
                .unwrap_or_default();
            for (k, v) in &egress_env {
                cred_env.insert(k.clone(), v.clone());
            }
            let run_outcome = runner::run_plan_with_events_cancel(
                &plan,
                Some(event_tx),
                Some(run_id.clone()),
                cred_env,
                Some(cancel_rx),
            )
            .await;
            mgr.inner.cancel.write().await.remove(&run_id);
            tracing::info!(
                "run {} finished: {}",
                run_id,
                match &run_outcome {
                    Ok(r) => format!("ok status={}", r.status),
                    Err(e) => format!("err {e}"),
                }
            );
            match run_outcome {
                Ok(mut result) => {
                    result.tenant_id = scope_for_task.tenant_id.clone();
                    result.target_id = scope_for_task.target_id.clone();
                    result.requested_by = scope_for_task.requested_by.clone();
                    if let Err(e) = mgr.inner.storage.insert_run(&result) {
                        tracing::error!("failed to persist completed run {}: {}", result.run_id, e);
                    }
                    mgr.inner
                        .results
                        .write()
                        .await
                        .insert(result.run_id.clone(), result.clone());
                    if !scope_for_task.tenant_id.is_empty() {
                        let target_opt = if scope_for_task.target_id.is_empty() {
                            None
                        } else {
                            Some(scope_for_task.target_id.as_str())
                        };
                        let artifact_candidates = [
                            (
                                "raw_stdout",
                                result.artifacts.raw_stdout.as_str(),
                                "text/plain",
                            ),
                            (
                                "raw_stderr",
                                result.artifacts.raw_stderr.as_str(),
                                "text/plain",
                            ),
                            (
                                "manifest",
                                result.artifacts.manifest.as_str(),
                                "application/json",
                            ),
                            (
                                "processed_txt",
                                result.artifacts.processed_txt.as_str(),
                                "text/plain",
                            ),
                            (
                                "processed_json",
                                result.artifacts.processed_json.as_str(),
                                "application/json",
                            ),
                            (
                                "proof_txt",
                                result.artifacts.proof_txt.as_str(),
                                "text/plain",
                            ),
                            ("out_file", result.artifacts.out_file.as_str(), "text/plain"),
                        ];
                        for (kind, path_s, ctype) in artifact_candidates {
                            if path_s.is_empty() {
                                continue;
                            }
                            let p = std::path::Path::new(path_s);
                            if p.exists() {
                                let _ = mgr.inner.storage.register_artifact(
                                    &scope_for_task.tenant_id,
                                    target_opt,
                                    Some(&result.run_id),
                                    kind,
                                    p,
                                    ctype,
                                );
                            }
                        }
                        if let Some(target_id) = target_opt {
                            for f in &result.parsed.findings {
                                let payload = serde_json::to_value(f)
                                    .unwrap_or_else(|_| serde_json::json!({}));
                                let _ = mgr.inner.storage.insert_finding_norm(
                                    &scope_for_task.tenant_id,
                                    Some(target_id),
                                    Some(&result.run_id),
                                    "v1",
                                    &payload,
                                    Some(&format!(
                                        "{}:{}:{}",
                                        result.capability_id, result.operation_index, f.title
                                    )),
                                );
                            }
                        }
                    }
                    if let Ok(settings) = mgr.inner.storage.get_settings() {
                        let autosave = settings
                            .get("autosave_reports")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let meaningful = e84n_core::harvest::has_meaningful_output(
                            &result.stdout,
                            &result.parsed,
                        );
                        if autosave
                            && (result.status == "ok" || result.status == "findings-present")
                            && meaningful
                        {
                            let data_dir = std::env::var("E84N_DATA_DIR")
                                .unwrap_or_else(|_| "/app/data".to_string());
                            let report_root = settings
                                .get("report_dir")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| format!("{}/reports", data_dir));
                            let ts = chrono::Utc::now().format("%Y/%m/%d");
                            let report_id = format!("rep_{}", uuid::Uuid::new_v4().simple());
                            let dir = std::path::PathBuf::from(&report_root)
                                .join(ts.to_string())
                                .join(&report_id);
                            if std::fs::create_dir_all(&dir).is_ok() {
                                let _ = std::fs::write(dir.join("raw.stdout.txt"), &result.stdout);
                                let _ = std::fs::write(dir.join("raw.stderr.txt"), &result.stderr);
                                let _ = std::fs::write(
                                    dir.join("parsed.findings.json"),
                                    serde_json::to_string_pretty(&result.parsed.findings)
                                        .unwrap_or_default(),
                                );
                                let _ = std::fs::write(
                                    dir.join("parsed.assets.json"),
                                    serde_json::to_string_pretty(&result.parsed.assets)
                                        .unwrap_or_default(),
                                );
                                let rec = serde_json::json!({
                                    "id": report_id, "run_id": result.run_id, "capability_id": result.capability_id,
                                    "operation_name": result.operation_name, "phase": result.capability_id.split('.').next().unwrap_or(""),
                                    "status": result.status, "dir_path": dir.to_string_lossy(), "created_at": chrono::Utc::now().to_rfc3339()
                                });
                                let _ = mgr.inner.storage.insert_report(&rec);
                            }
                        }
                    }
                }
                Err(e) => {
                    let now = chrono::Utc::now().to_rfc3339();
                    let result = e84n_core::model::RunResult {
                        run_id: run_id.clone(),
                        capability_id: plan.capability_id.clone(),
                        operation_index: plan.operation_index,
                        operation_name: plan.operation_name.clone(),
                        provider: plan.provider.clone(),
                        command_preview: plan.command_preview.clone(),
                        inputs: plan.resolved_inputs.clone(),
                        exit_code: 127,
                        status: "provider-error".to_string(),
                        stdout: String::new(),
                        stderr: e.to_string(),
                        duration_ms: 0,
                        parsed: e84n_core::model::ParseOutcome::default(),
                        parse_stats: e84n_core::model::ParseStats::default(),
                        started_at: now.clone(),
                        finished_at: now,
                        stage: "failed".to_string(),
                        failure_reason: e.to_string(),
                        artifacts: e84n_core::model::RunArtifacts::default(),
                        proof_status: "failed".to_string(),
                        proof_line: String::new(),
                        tenant_id: scope_for_task.tenant_id.clone(),
                        target_id: scope_for_task.target_id.clone(),
                        requested_by: scope_for_task.requested_by.clone(),
                    };
                    if let Err(db_err) = mgr.inner.storage.insert_run(&result) {
                        tracing::error!("failed to persist failed run {}: {}", run_id, db_err);
                    }
                    mgr.inner
                        .results
                        .write()
                        .await
                        .insert(run_id.clone(), result);
                    let _ = tx.send(RunEvent::Error {
                        run_id,
                        message: e.to_string(),
                    });
                }
            }
        });

        Ok(temp_id)
    }
}

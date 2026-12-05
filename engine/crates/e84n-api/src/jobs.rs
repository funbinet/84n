use std::{collections::HashMap, sync::Arc};
use tokio::sync::{broadcast, RwLock};
use e84n_core::{model::{RunEvent, RunResult}, runner, dispatch};
use e84n_core::catalog::Catalog;
use e84n_storage::Storage;

#[derive(Clone)]
pub struct JobManager {
    inner: Arc<JobManagerInner>,
}

struct JobManagerInner {
    catalog: Arc<Catalog>,
    storage: Arc<Storage>,
    channels: RwLock<HashMap<String, broadcast::Sender<RunEvent>>>,
    results: RwLock<HashMap<String, RunResult>>,
}

impl JobManager {
    pub fn new(catalog: Arc<Catalog>, storage: Arc<Storage>) -> Self {
        Self {
            inner: Arc::new(JobManagerInner {
                catalog,
                storage,
                channels: RwLock::new(HashMap::new()),
                results: RwLock::new(HashMap::new()),
            }),
        }
    }

    pub async fn subscribe(&self, run_id: &str) -> broadcast::Receiver<RunEvent> {
        let mut channels = self.inner.channels.write().await;
        let tx = channels.entry(run_id.to_string()).or_insert_with(|| broadcast::channel(256).0);
        tx.subscribe()
    }

    pub async fn get_result(&self, run_id: &str) -> Option<RunResult> {
        self.inner.results.read().await.get(run_id).cloned()
    }

    pub async fn start_run(&self, capability_id: String, operation_index: usize, inputs: std::collections::BTreeMap<String, String>) -> Result<String, String> {
        let cap = self.inner.catalog.capability(&capability_id).ok_or_else(|| "capability not found".to_string())?;
        let plan = dispatch::plan_operation(cap, operation_index, &inputs).map_err(|e| e.to_string())?;

        let (tx, _rx) = broadcast::channel::<RunEvent>(256);
        let temp_id = format!("run_{}", uuid::Uuid::new_v4().simple());
        self.inner.channels.write().await.insert(temp_id.clone(), tx.clone());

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
        };
        let _ = self.inner.storage.insert_run(&running);
        self.inner.results.write().await.insert(temp_id.clone(), running);

        let mgr = self.clone();
        let run_id = temp_id.clone();
        tokio::spawn(async move {
            tracing::info!("run task started {}", run_id);
            let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<RunEvent>();
            let tx2 = tx.clone();
            let run_id2 = run_id.clone();
            tokio::spawn(async move {
                while let Some(ev) = event_rx.recv().await {
                    let _ = tx2.send(ev);
                }
            });

            let cred_env = mgr.inner.storage.credential_env_for_provider(&plan.provider).unwrap_or_default();
            let run_outcome = runner::run_plan_with_events(&plan, Some(event_tx), Some(run_id2.clone()), cred_env).await;
            tracing::info!("run {} finished: {}", run_id2, match &run_outcome { Ok(r) => format!("ok status={}", r.status), Err(e) => format!("err {e}") });
            match run_outcome {
                Ok(result) => {
                    let _ = mgr.inner.storage.insert_run(&result);
                    mgr.inner.results.write().await.insert(result.run_id.clone(), result.clone());
                    if let Ok(settings) = mgr.inner.storage.get_settings() {
                        let autosave = settings.get("autosave_reports").and_then(|v| v.as_bool()).unwrap_or(false);
                        let meaningful = e84n_core::harvest::has_meaningful_output(&result.stdout, &result.parsed);
                        if autosave && (result.status == "ok" || result.status == "findings-present") && meaningful {
                            let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "/app/data".to_string());
                            let report_root = settings.get("report_dir").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty())
                                .map(|s| s.to_string()).unwrap_or_else(|| format!("{}/reports", data_dir));
                            let ts = chrono::Utc::now().format("%Y/%m/%d");
                            let report_id = format!("rep_{}", uuid::Uuid::new_v4().simple());
                            let dir = std::path::PathBuf::from(&report_root).join(ts.to_string()).join(&report_id);
                            if std::fs::create_dir_all(&dir).is_ok() {
                                let _ = std::fs::write(dir.join("raw.stdout.txt"), &result.stdout);
                                let _ = std::fs::write(dir.join("raw.stderr.txt"), &result.stderr);
                                let _ = std::fs::write(dir.join("parsed.findings.json"), serde_json::to_string_pretty(&result.parsed.findings).unwrap_or_default());
                                let _ = std::fs::write(dir.join("parsed.assets.json"), serde_json::to_string_pretty(&result.parsed.assets).unwrap_or_default());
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
                        run_id: run_id2.clone(),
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
                    };
                    if let Err(db_err) = mgr.inner.storage.insert_run(&result) {
                        tracing::error!("failed to persist failed run {}: {}", run_id2, db_err);
                    }
                    mgr.inner.results.write().await.insert(run_id2.clone(), result);
                    let _ = tx.send(RunEvent::Error { run_id: run_id2, message: e.to_string() });
                }
            }
        });

        Ok(temp_id)
    }
}

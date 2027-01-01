mod auth;
mod jobs;
mod providers;
mod v2;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Extension, Path, Query, State,
    },
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use e84n_core::{catalog::Catalog, dispatch};
use e84n_storage::Storage;
use futures_util::{SinkExt, StreamExt};
use jobs::JobManager;
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc};
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
struct AppState {
    catalog_path: PathBuf,
    phases_dir: PathBuf,
    catalog: Arc<std::sync::RwLock<Arc<Catalog>>>,
    storage: Arc<Storage>,
    jobs: JobManager,
    egress_rotations: Arc<std::sync::atomic::AtomicU64>,
}

impl AppState {
    fn catalog(&self) -> Arc<Catalog> {
        self.catalog.read().unwrap().clone()
    }
    fn reload_catalog(&self) -> anyhow::Result<Arc<Catalog>> {
        let cat = Arc::new(Catalog::load_merged(&self.phases_dir, &self.catalog_path)?);
        *self.catalog.write().unwrap() = cat.clone();
        Ok(cat)
    }
}

#[derive(Debug, Deserialize)]
struct PlanRequest {
    capability_id: String,
    operation_index: usize,
    #[serde(default)]
    inputs: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct RunRequest {
    capability_id: String,
    operation_index: usize,
    #[serde(default)]
    inputs: BTreeMap<String, String>,
    #[serde(default)]
    target_id: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "e84n_api=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let bind = std::env::var("E84N_BIND").unwrap_or_else(|_| "0.0.0.0:8411".to_string());
    let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let db_path =
        std::env::var("E84N_DB_PATH").unwrap_or_else(|_| format!("{}/db/84n.db", data_dir));
    let catalog_path = resolve_catalog_path();
    let phases_dir = resolve_phases_dir();
    let catalog = Arc::new(Catalog::load_merged(&phases_dir, &catalog_path)?);
    let storage = Arc::new(Storage::open(&db_path)?);
    let bootstrap_email =
        std::env::var("E84N_BOOTSTRAP_EMAIL").unwrap_or_else(|_| "owner@84n.local".to_string());
    let bootstrap_password =
        std::env::var("E84N_BOOTSTRAP_PASSWORD").unwrap_or_else(|_| "84n-local-dev".to_string());
    match storage.bootstrap_owner(&bootstrap_email, &bootstrap_password) {
        Ok(u) => tracing::info!(
            "auth bootstrap ready: {} ({}) tenant={}",
            u.email,
            u.role,
            u.tenant_id
        ),
        Err(e) => tracing::warn!("auth bootstrap failed: {}", e),
    }
    if std::env::var("E84N_JWT_SECRET")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        tracing::warn!("E84N_JWT_SECRET not set; using development fallback secret");
    }
    if std::env::var("E84N_MASTER_KEY")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        tracing::warn!("E84N_MASTER_KEY not set; using development fallback encryption key");
    }
    let jobs = JobManager::new(
        catalog_path.clone(),
        phases_dir.clone(),
        catalog.clone(),
        storage.clone(),
    );
    tracing::info!(
        "loaded catalog: {} capabilities (phases dir: {})",
        catalog.capabilities().len(),
        phases_dir.display()
    );
    let catalog = Arc::new(std::sync::RwLock::new(catalog));

    // host mode: ensure local dirs and unpack bundled wordlists if needed
    let wl_dir =
        std::env::var("E84N_WORDLISTS_DIR").unwrap_or_else(|_| format!("{}/wordlists", data_dir));
    let _ = std::fs::create_dir_all(&wl_dir);
    // make local scripts discoverable
    let scripts_dir = std::env::var("E84N_SCRIPTS_DIR").unwrap_or_else(|_| "./scripts".to_string());
    if let Ok(cur) = std::env::var("PATH") {
        if !cur.split(':').any(|p| p == scripts_dir) {
            std::env::set_var("PATH", format!("{}:{}", scripts_dir, cur));
        }
    }
    let wl_empty = std::fs::read_dir(&wl_dir)
        .map(|mut d| d.next().is_none())
        .unwrap_or(true);
    if wl_empty {
        for z in ["deploy/wordlists.zip", "assets/wordlists.zip"] {
            let zp = std::path::Path::new(z);
            if zp.exists() {
                let _ = std::process::Command::new("sh").arg("-lc").arg(format!(
                    "mkdir -p '{wl}' && unzip -oq '{}' -d /tmp/84n-wl-unpack && if [ -d /tmp/84n-wl-unpack/84n-wl ]; then cp -a /tmp/84n-wl-unpack/84n-wl/. '{wl}/'; else cp -a /tmp/84n-wl-unpack/. '{wl}/'; fi && rm -rf /tmp/84n-wl-unpack",
                    z, wl=wl_dir
                )).output();
                break;
            }
        }
    }

    let state = AppState {
        catalog_path: catalog_path.clone(),
        phases_dir: phases_dir.clone(),
        catalog,
        storage,
        jobs,
        egress_rotations: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };

    let api = Router::new()
        .route("/system/info", get(system_info))
        .route("/system/host", get(system_host))
        .route("/system/phase-availability", get(phase_availability))
        .route("/phases", get(phases))
        .route("/capabilities", get(capabilities))
        .route("/capabilities/{id}", get(capability_detail))
        .route("/capabilities/{id}/operations", get(capability_operations))
        .route("/capabilities/{id}/runs", get(list_capability_runs))
        .route("/capabilities/{id}/runs/latest", get(latest_capability_run))
        .route("/runs/plan", post(plan_run))
        .route("/runs", post(execute_run).get(list_runs))
        .route("/runs/{id}", get(get_run))
        .route("/runs/{id}/output", get(get_run_output))
        .route("/runs/{id}/raw", get(get_run_raw))
        .route(
            "/runs/{id}/processed",
            get(get_run_processed).put(put_run_processed),
        )
        .route("/runs/{id}/export", get(export_run))
        .route("/runs/{id}/proof", get(get_run_proof))
        .route("/runs/{id}/resume", post(resume_run))
        .route("/runs/{id}/stop", post(stop_run))
        .route("/artifacts", get(list_artifacts))
        .route("/runs/{id}/save-report", post(save_report))
        .route("/reports", get(list_reports))
        .route("/reports/{id}", delete(delete_report))
        .route(
            "/reports/{id}/content",
            get(get_report_content).put(put_report_content),
        )
        .route("/payloads", get(list_payloads))
        .route("/payloads/download", get(download_payload))
        .route("/payloads/delete", axum::routing::post(delete_payload))
        .route("/settings", get(get_settings).patch(patch_settings))
        .route("/providers", get(get_providers))
        .route("/providers/probe", post(probe_providers))
        .route("/providers/install", post(install_provider))
        .route("/credentials", get(list_credentials).put(upsert_credential))
        .route("/wordlists", get(get_wordlists))
        .route("/chains", post(run_chain))
        .route("/ws/runs/{id}", get(ws_run))
        .route("/ws/terminal", get(ws_terminal));

    let ui_dir = resolve_ui_dir();
    let index = ui_dir.join("index.html");
    let ui_fallback = ServeDir::new(&ui_dir).not_found_service(ServeFile::new(index));

    let auth_layer = middleware::from_fn_with_state(state.clone(), auth::require_auth);
    let api = api.layer(auth_layer.clone());
    let v2_protected = v2::router().layer(auth_layer);
    let app = Router::new()
        .merge(v2::public_router())
        .merge(v2_protected)
        .nest("/api/v1", api)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .fallback_service(ui_fallback)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = bind.parse()?;
    tracing::info!("84N engine listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn healthz() -> impl IntoResponse {
    Json(json!({"status":"ok"}))
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    if state.catalog().capabilities().is_empty() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"not_ready"})),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({"status":"ready","capabilities": state.catalog().capabilities().len()})),
        )
    }
}

async fn system_info(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.catalog().system_info())
}
async fn system_host(State(state): State<AppState>) -> impl IntoResponse {
    let os = state
        .storage
        .get_setting_raw("host_os")
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(|s| s.to_string()));
    Json(providers::host_info_with_override(os.as_deref()))
}
async fn phase_availability(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.catalog().phase_availability())
}
async fn phases(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.catalog().phases())
}
async fn capabilities(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.reload_catalog();
    Json(state.catalog().capabilities())
}

async fn capability_detail(
    Path(id): Path<String>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let _ = state.reload_catalog();
    match state.catalog().capability(&id) {
        Some(cap) => (StatusCode::OK, Json(json!(cap))).into_response(),
        None => err(StatusCode::NOT_FOUND, "NOT_FOUND", "capability not found"),
    }
}

async fn capability_operations(
    Path(id): Path<String>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let _ = state.reload_catalog();
    match state.catalog().capability(&id) {
        Some(cap) => (StatusCode::OK, Json(json!(cap.operations))).into_response(),
        None => err(StatusCode::NOT_FOUND, "NOT_FOUND", "capability not found"),
    }
}

async fn plan_run(
    State(state): State<AppState>,
    Json(req): Json<PlanRequest>,
) -> impl IntoResponse {
    let _ = state.reload_catalog();
    let cat = state.catalog();
    let Some(cap) = cat.capability(&req.capability_id) else {
        return err(StatusCode::NOT_FOUND, "NOT_FOUND", "capability not found");
    };
    match dispatch::plan_operation(cap, req.operation_index, &req.inputs) {
        Ok(plan) => (StatusCode::OK, Json(json!(plan))).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, "PLAN_ERROR", &e.to_string()),
    }
}

async fn execute_run(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(req): Json<RunRequest>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let target_id = req.target_id.unwrap_or_default();
    if !target_id.trim().is_empty() {
        match state.storage.get_target(&auth.tenant_id, &target_id) {
            Ok(Some(_)) => {}
            Ok(None) => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found"),
            Err(e) => {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DB_ERROR",
                    &e.to_string(),
                )
            }
        }
    }
    let scope = jobs::RunScope {
        tenant_id: auth.tenant_id.clone(),
        target_id,
        requested_by: auth.user_id.clone(),
    };
    match state
        .jobs
        .start_run_scoped(req.capability_id, req.operation_index, req.inputs, scope)
        .await
    {
        Ok(run_id) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                None,
                "v1.run.start",
                "run",
                &run_id,
                &json!({}),
            );
            (
                StatusCode::ACCEPTED,
                Json(json!({"run_id": run_id, "status": "queued"})),
            )
                .into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, "RUN_ERROR", &e),
    }
}

fn run_tenant_ok(run: &serde_json::Value, auth: &auth::AuthUser) -> bool {
    let tenant = run.get("tenant_id").and_then(|v| v.as_str()).unwrap_or("");
    tenant.is_empty() || tenant == auth.tenant_id
}

async fn list_runs(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.jobs.list_runs_reconciled(500).await {
        Ok(runs) => {
            let filtered: Vec<serde_json::Value> = runs
                .into_iter()
                .filter(|r| {
                    r.get("tenant_id").and_then(|v| v.as_str()).unwrap_or("") == auth.tenant_id
                })
                .collect();
            (StatusCode::OK, Json(json!(filtered))).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, "DB_ERROR", &e),
    }
}

async fn get_run(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.jobs.get_or_reconcile(&id).await {
        Some(mut run) => {
            if !run_tenant_ok(&run, &auth) {
                return err(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "run belongs to another tenant",
                );
            }
            if run.get("parsed").is_none() {
                let stdout = run.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
                let parsed =
                    e84n_core::normalize::normalize(e84n_core::parser::parse("lines", stdout));
                run["parsed"] = json!(parsed);
            }
            (StatusCode::OK, Json(run)).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found"),
    }
}

async fn get_run_output(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    if let Some(result) = state.jobs.get_result(&id).await {
        if !result.tenant_id.is_empty() && result.tenant_id != auth.tenant_id {
            return err(
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "run belongs to another tenant",
            );
        }
        return (StatusCode::OK, Json(json!({
            "run": {"id": result.run_id, "status": result.status, "exit_code": result.exit_code, "duration_ms": result.duration_ms, "stage": result.stage, "failure_reason": result.failure_reason},
            "raw": {"stdout": result.stdout, "stderr": result.stderr},
            "parsed": result.parsed,
            "parse_stats": result.parse_stats,
            "artifacts": result.artifacts
        }))).into_response();
    }
    match state.storage.get_run(&id) {
        Ok(Some(run)) => {
            if !run_tenant_ok(&run, &auth) {
                return err(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "run belongs to another tenant",
                );
            }
            let stdout = run.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
            let parsed = e84n_core::normalize::normalize(e84n_core::parser::parse("lines", stdout));
            (StatusCode::OK, Json(json!({
                "run": {"id": run.get("run_id"), "status": run.get("status"), "exit_code": run.get("exit_code"), "duration_ms": run.get("duration_ms"), "stage": run.get("stage"), "failure_reason": run.get("failure_reason")},
                "raw": {"stdout": run.get("stdout"), "stderr": run.get("stderr")},
                "parsed": parsed,
                "parse_stats": run.get("parse_stats"),
                "artifacts": run.get("artifacts")
            }))).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "run output not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_run_raw(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.storage.get_run(&id) {
        Ok(Some(run)) => {
            if !run_tenant_ok(&run, &auth) {
                return err(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "run belongs to another tenant",
                );
            }
            (
                StatusCode::OK,
                Json(json!({
                    "run_id": run.get("run_id"),
                    "stdout": run.get("stdout"),
                    "stderr": run.get("stderr"),
                    "artifacts": run.get("artifacts")
                })),
            )
                .into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_run_proof(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    if let Some(run) = state.jobs.get_or_reconcile(&id).await {
        if !run_tenant_ok(&run, &auth) {
            return err(
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "run belongs to another tenant",
            );
        }
        let proof = run
            .get("proof_status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let proof_line = run
            .get("proof_line")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let artifacts = run.get("artifacts").cloned().unwrap_or(json!({}));
        let proof_txt = artifacts
            .get("proof_txt")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let content = std::fs::read_to_string(proof_txt).unwrap_or_default();
        return (StatusCode::OK, Json(json!({"run_id": id, "proof_status": proof, "proof_line": proof_line, "proof_text": content, "artifacts": artifacts}))).into_response();
    }
    err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found")
}

async fn resume_run(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let Some(run) = state.jobs.get_or_reconcile(&id).await else {
        return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found");
    };
    if !run_tenant_ok(&run, &auth) {
        return err(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "run belongs to another tenant",
        );
    }
    let cap = run
        .get("capability_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let op = run
        .get("operation_index")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as usize;
    let inputs: std::collections::BTreeMap<String, String> = run
        .get("inputs")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    if cap.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "RESUME_ERROR",
            "run missing capability_id",
        );
    }
    let target_id = run
        .get("target_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let scope = jobs::RunScope {
        tenant_id: auth.tenant_id.clone(),
        target_id,
        requested_by: auth.user_id.clone(),
    };
    match state.jobs.start_run_scoped(cap, op, inputs, scope).await {
        Ok(run_id) => (
            StatusCode::ACCEPTED,
            Json(json!({"run_id": run_id, "status":"queued", "resumed_from": id})),
        )
            .into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, "RESUME_ERROR", &e),
    }
}

async fn stop_run(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    if let Ok(Some(run)) = state.storage.get_run(&id) {
        if !run_tenant_ok(&run, &auth) {
            return err(
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "run belongs to another tenant",
            );
        }
    }
    match state.jobs.cancel_run(&id).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({"ok": true, "run_id": id, "status": "cancelled"})),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::OK,
            Json(json!({"ok": false, "run_id": id, "status": "not-running"})),
        )
            .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, "STOP_ERROR", &e),
    }
}

async fn list_artifacts() -> impl IntoResponse {
    let root = e84n_core::artifact::artifacts_root();
    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let p = e.path();
            let meta = e.metadata().ok();
            items.push(json!({
                "name": e.file_name().to_string_lossy(),
                "path": p.to_string_lossy(),
                "is_file": p.is_file(),
                "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
            }));
        }
    }
    (
        StatusCode::OK,
        Json(json!({"root": root.to_string_lossy(), "items": items})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct ChainRequest {
    steps: Vec<ChainStep>,
}
#[derive(Debug, Deserialize)]
struct ChainStep {
    capability_id: String,
    operation_index: usize,
    #[serde(default)]
    inputs: std::collections::BTreeMap<String, String>,
}

async fn run_chain(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(req): Json<ChainRequest>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let mut started = Vec::new();
    let cat = state.reload_catalog().unwrap_or_else(|_| state.catalog());
    for step in req.steps {
        // plan first to enforce artifact gates
        let Some(cap) = cat.capability(&step.capability_id) else {
            return err(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                &format!("capability not found: {}", step.capability_id),
            );
        };
        if let Err(e) = dispatch::plan_operation(cap, step.operation_index, &step.inputs) {
            return err(
                StatusCode::BAD_REQUEST,
                "CHAIN_GATE",
                &format!("step {} blocked: {}", step.capability_id, e),
            );
        }
        let scope = jobs::RunScope {
            tenant_id: auth.tenant_id.clone(),
            target_id: String::new(),
            requested_by: auth.user_id.clone(),
        };
        match state.jobs.start_run_scoped(step.capability_id.clone(), step.operation_index, step.inputs.clone(), scope).await {
            Ok(run_id) => started.push(json!({"capability_id": step.capability_id, "operation_index": step.operation_index, "run_id": run_id, "status":"queued"})),
            Err(e) => return err(StatusCode::BAD_REQUEST, "CHAIN_ERROR", &e),
        }
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({"status":"queued", "steps": started})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct SaveProcessedRequest {
    text: String,
}

async fn get_run_processed(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.storage.get_run(&id) {
        Ok(Some(run)) => {
            if !run_tenant_ok(&run, &auth) {
                return err(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "run belongs to another tenant",
                );
            }
            let path = run
                .get("artifacts")
                .and_then(|a| a.get("processed_txt"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let text = if !path.is_empty() {
                std::fs::read_to_string(path).unwrap_or_default()
            } else {
                run.get("processed_text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            (
                StatusCode::OK,
                Json(json!({
                    "run_id": run.get("run_id"),
                    "processed_text": text,
                    "artifacts": run.get("artifacts")
                })),
            )
                .into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn put_run_processed(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(req): Json<SaveProcessedRequest>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let run = match state.storage.get_run(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found"),
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    };
    if !run_tenant_ok(&run, &auth) {
        return err(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "run belongs to another tenant",
        );
    }
    let artifacts = run.get("artifacts").cloned().unwrap_or(json!({}));
    let path = artifacts
        .get("processed_txt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let target = if !path.is_empty() {
        std::path::PathBuf::from(path)
    } else {
        let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
        let dir = std::path::PathBuf::from(&data_dir)
            .join("runs")
            .join(&id)
            .join("output");
        let _ = std::fs::create_dir_all(&dir);
        dir.join("processed.txt")
    };
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&target, &req.text) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "WRITE_ERROR",
            &format!("failed to save processed output: {e}"),
        );
    }
    // also update json artifact if present
    let json_path = artifacts
        .get("processed_json")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !json_path.is_empty() {
        let mut v = std::fs::read_to_string(json_path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .unwrap_or(json!({}));
        v["processed_text"] = json!(req.text);
        v["edited"] = json!(true);
        let _ = std::fs::write(
            json_path,
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".to_string()),
        );
    }
    (StatusCode::OK, Json(json!({"ok": true, "run_id": id, "processed_txt": target.to_string_lossy().to_string()}))).into_response()
}

async fn list_capability_runs(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.storage.list_runs_by_capability(&id, 500) {
        Ok(mut runs) => {
            runs.retain(|r| {
                r.get("tenant_id").and_then(|v| v.as_str()).unwrap_or("") == auth.tenant_id
            });
            for run in &mut runs {
                let rid = run
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if rid.is_empty() {
                    continue;
                }
                if let Some(v) = state.jobs.get_or_reconcile(&rid).await {
                    let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("");
                    *run = json!({
                        "id": rid,
                        "capability_id": v.get("capability_id").and_then(|x| x.as_str()).unwrap_or(""),
                        "operation_index": v.get("operation_index").and_then(|x| x.as_i64()).unwrap_or(0),
                        "operation_name": v.get("operation_name").and_then(|x| x.as_str()).unwrap_or(""),
                        "status": status,
                        "exit_code": v.get("exit_code").and_then(|x| x.as_i64()),
                        "duration_ms": v.get("duration_ms").and_then(|x| x.as_i64()),
                        "parse_assets": v.get("parse_stats").and_then(|p| p.get("assets")).and_then(|x| x.as_i64()).unwrap_or(0),
                        "parse_findings": v.get("parse_stats").and_then(|p| p.get("findings")).and_then(|x| x.as_i64()).unwrap_or(0),
                        "parse_unparsed": v.get("parse_stats").and_then(|p| p.get("unparsed")).and_then(|x| x.as_i64()).unwrap_or(0),
                        "started_at": v.get("started_at").and_then(|x| x.as_str()).unwrap_or(""),
                        "stage": v.get("stage").and_then(|x| x.as_str()).unwrap_or(""),
                        "failure_reason": v.get("failure_reason").and_then(|x| x.as_str()).unwrap_or(""),
                        "tenant_id": v.get("tenant_id").and_then(|x| x.as_str()).unwrap_or(""),
                        "target_id": v.get("target_id").and_then(|x| x.as_str()).unwrap_or(""),
                        "requested_by": v.get("requested_by").and_then(|x| x.as_str()).unwrap_or(""),
                    });
                }
            }
            (StatusCode::OK, Json(json!(runs))).into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn latest_capability_run(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> impl IntoResponse {
    match state.storage.latest_run_by_capability(&id) {
        Ok(Some(run)) => {
            if !run_tenant_ok(&run, &auth) {
                return err(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN",
                    "run belongs to another tenant",
                );
            }
            let rid = run
                .get("run_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !rid.is_empty() {
                if let Some(v) = state.jobs.get_or_reconcile(&rid).await {
                    if !run_tenant_ok(&v, &auth) {
                        return err(
                            StatusCode::FORBIDDEN,
                            "FORBIDDEN",
                            "run belongs to another tenant",
                        );
                    }
                    return (StatusCode::OK, Json(v)).into_response();
                }
            }
            (StatusCode::OK, Json(run)).into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "no runs for capability"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct ExportQuery {
    #[serde(default = "default_export_format")]
    format: String,
}
fn default_export_format() -> String {
    "json".to_string()
}

async fn export_run(
    Path(id): Path<String>,
    Query(q): Query<ExportQuery>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> Response {
    let Some(result) = state.jobs.get_result(&id).await else {
        return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found");
    };
    if !result.tenant_id.is_empty() && result.tenant_id != auth.tenant_id {
        return err(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "run belongs to another tenant",
        );
    }
    let fmt = q.format.to_lowercase();
    match fmt.as_str() {
        "json" => {
            let body = serde_json::to_string_pretty(&result).unwrap_or_default();
            (
                [
                    ("content-type", "application/json; charset=utf-8"),
                    ("content-disposition", "attachment; filename=\"run.json\""),
                ],
                body,
            )
                .into_response()
        }
        "txt" | "raw" => (
            [
                ("content-type", "text/plain; charset=utf-8"),
                ("content-disposition", "attachment; filename=\"run.txt\""),
            ],
            result.stdout.clone(),
        )
            .into_response(),
        "md" => {
            let mut md = format!("# 84N RUN {}\n\n- Capability: {}\n- Operation: {}\n- Status: {}\n- Exit: {}\n- Duration ms: {}\n\n## STDOUT\n\n```\n{}\n```\n\n## STDERR\n\n```\n{}\n```\n", result.run_id, result.capability_id, result.operation_name, result.status, result.exit_code, result.duration_ms, result.stdout, result.stderr);
            md.push_str("\n## FINDINGS\n\n");
            for f in &result.parsed.findings {
                md.push_str(&format!("- [{}] {}\n", f.severity.to_uppercase(), f.title));
            }
            (
                [
                    ("content-type", "text/markdown; charset=utf-8"),
                    ("content-disposition", "attachment; filename=\"run.md\""),
                ],
                md,
            )
                .into_response()
        }
        "csv" => {
            let mut csv = String::from("kind,key,title,severity,detail\n");
            for a in &result.parsed.assets {
                csv.push_str(&format!(
                    "asset,{},{},,\n",
                    csv_escape(&a.key),
                    csv_escape(&a.kind)
                ));
            }
            for f in &result.parsed.findings {
                csv.push_str(&format!(
                    "finding,,{},{},{}\n",
                    csv_escape(&f.title),
                    csv_escape(&f.severity),
                    csv_escape(&f.detail)
                ));
            }
            (
                [
                    ("content-type", "text/csv; charset=utf-8"),
                    ("content-disposition", "attachment; filename=\"run.csv\""),
                ],
                csv,
            )
                .into_response()
        }
        _ => err(
            StatusCode::BAD_REQUEST,
            "BAD_FORMAT",
            "supported formats: json,csv,txt,md",
        ),
    }
}

fn csv_escape(s: &str) -> String {
    let needs = s.contains(',') || s.contains('"') || s.contains('\n');
    if !needs {
        return s.to_string();
    }
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[derive(Debug, Deserialize)]
struct SaveReportRequest {
    #[serde(default = "default_scope")]
    scope: String,
}
fn default_scope() -> String {
    "all".to_string()
}

async fn save_report(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(req): Json<SaveReportRequest>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let Some(result) = state.jobs.get_result(&id).await else {
        return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found");
    };
    if !result.tenant_id.is_empty() && result.tenant_id != auth.tenant_id {
        return err(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "run belongs to another tenant",
        );
    }
    let meaningful = e84n_core::harvest::has_meaningful_output(&result.stdout, &result.parsed);
    let success = result.status == "ok" || result.status == "findings-present";
    if !success || !meaningful {
        return err(
            StatusCode::BAD_REQUEST,
            "NO_REPORTABLE_OUTPUT",
            "Run has no meaningful output to save",
        );
    }
    let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    let settings = state
        .storage
        .get_settings()
        .unwrap_or(serde_json::json!({}));
    let report_root = settings
        .get("report_dir")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .or_else(|| std::env::var("E84N_REPORT_DIR").ok())
        .unwrap_or_else(|| format!("{}/reports", data_dir));
    let ts = chrono::Utc::now().format("%Y/%m/%d");
    let report_id = format!("rep_{}", uuid::Uuid::new_v4().simple());
    let dir = std::path::PathBuf::from(&report_root)
        .join(ts.to_string())
        .join(&report_id);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FS_ERROR",
            &e.to_string(),
        );
    }
    let _scope = req.scope;
    let _ = std::fs::write(dir.join("raw.stdout.txt"), &result.stdout);
    let _ = std::fs::write(dir.join("raw.stderr.txt"), &result.stderr);
    let _ = std::fs::write(
        dir.join("parsed.findings.json"),
        serde_json::to_string_pretty(&result.parsed.findings).unwrap_or_default(),
    );
    let _ = std::fs::write(
        dir.join("parsed.assets.json"),
        serde_json::to_string_pretty(&result.parsed.assets).unwrap_or_default(),
    );
    let processed_txt = e84n_core::harvest::build_processed_text(
        &result.capability_id,
        &result.operation_name,
        &result.provider,
        &result.command_preview,
        &result.status,
        result.exit_code,
        result.duration_ms,
        &result.failure_reason,
        &result.stdout,
        &result.stderr,
        &result.parsed,
    );
    let _ = std::fs::write(dir.join("output.processed.txt"), &processed_txt);
    let processed_json = serde_json::json!({"run_id":result.run_id,"status":result.status,"exit_code":result.exit_code,"command_preview":result.command_preview,"inputs":result.inputs,"parsed":result.parsed,"parse_stats":result.parse_stats,"failure_reason":result.failure_reason,"artifacts":result.artifacts});
    let _ = std::fs::write(
        dir.join("output.processed.json"),
        serde_json::to_string_pretty(&processed_json).unwrap_or_default(),
    );
    let meta = json!({
        "id": report_id, "run_id": result.run_id, "capability_id": result.capability_id,
        "operation_name": result.operation_name, "status": result.status, "exit_code": result.exit_code,
        "command_preview": result.command_preview, "parse_stats": result.parse_stats,
        "created_at": chrono::Utc::now().to_rfc3339(), "dir_path": dir.to_string_lossy(),
    });
    let _ = std::fs::write(
        dir.join("report.json"),
        serde_json::to_string_pretty(&meta).unwrap_or_default(),
    );

    let rec = json!({
        "id": report_id, "run_id": result.run_id, "capability_id": result.capability_id,
        "operation_name": result.operation_name, "phase": result.capability_id.split('.').next().unwrap_or(""),
        "status": result.status, "dir_path": dir.to_string_lossy(), "created_at": chrono::Utc::now().to_rfc3339()
    });
    if let Err(e) = state.storage.insert_report(&rec) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    (
        StatusCode::OK,
        Json(json!({"report_id": rec["id"], "dir_path": rec["dir_path"]})),
    )
        .into_response()
}

fn payload_dir() -> std::path::PathBuf {
    if let Ok(v) = std::env::var("E84N_PAYLOAD_DIR") {
        let s = v.trim();
        if !s.is_empty() {
            return std::path::PathBuf::from(s);
        }
    }
    let data_dir = std::env::var("E84N_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    std::path::PathBuf::from(data_dir).join("payloads")
}

fn payload_name_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name != ".gitkeep"
}

async fn list_payloads() -> impl IntoResponse {
    let dir = payload_dir();
    let _ = std::fs::create_dir_all(&dir);
    let mut items = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if !payload_name_ok(&name) {
                continue;
            }
            let meta = e.metadata().ok();
            let modified = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .map(|t| {
                    let dt: chrono::DateTime<chrono::Utc> = t.into();
                    dt.to_rfc3339()
                })
                .unwrap_or_default();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&name)
                .to_string();
            let parts: Vec<&str> = stem.split("__").collect();
            let capability = if parts.len() > 1 {
                parts[0].to_string()
            } else {
                "".to_string()
            };
            let target = if parts.len() > 2 {
                parts[1].to_string()
            } else {
                "".to_string()
            };
            items.push(json!({
                "id": name,
                "name": name,
                "path": p.to_string_lossy(),
                "capability": capability,
                "target": target,
                "size": size,
                "created_at": modified
            }));
        }
    }
    items.sort_by(|a, b| {
        b.get("created_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(a.get("created_at").and_then(|v| v.as_str()).unwrap_or(""))
    });
    (
        StatusCode::OK,
        Json(json!({"root": dir.to_string_lossy(), "items": items})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct PayloadPathReq {
    name: String,
}

async fn download_payload(
    axum::extract::Query(req): axum::extract::Query<PayloadPathReq>,
) -> impl IntoResponse {
    let name = req.name.trim().to_string();
    if !payload_name_ok(&name) {
        return err(StatusCode::BAD_REQUEST, "BAD_NAME", "invalid payload name");
    }
    let path = payload_dir().join(&name);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "payload not found"),
    };
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    let disp = format!("attachment; filename=\"{}\"", name.replace('"', "_"));
    if let Ok(v) = axum::http::HeaderValue::from_str(&disp) {
        headers.insert(axum::http::header::CONTENT_DISPOSITION, v);
    }
    (headers, bytes).into_response()
}

async fn delete_payload(Json(req): Json<PayloadPathReq>) -> impl IntoResponse {
    let name = req.name.trim().to_string();
    if !payload_name_ok(&name) {
        return err(StatusCode::BAD_REQUEST, "BAD_NAME", "invalid payload name");
    }
    let path = payload_dir().join(&name);
    match std::fs::remove_file(&path) {
        Ok(_) => (StatusCode::OK, Json(json!({"deleted": name}))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FS_ERROR",
            &e.to_string(),
        ),
    }
}

async fn list_reports(State(state): State<AppState>) -> impl IntoResponse {
    match state.storage.list_reports(100) {
        Ok(r) => (StatusCode::OK, Json(json!(r))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn delete_report(Path(id): Path<String>, State(state): State<AppState>) -> impl IntoResponse {
    match state.storage.delete_report(&id) {
        Ok(_) => (StatusCode::OK, Json(json!({"deleted": id}))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_report_content(
    Path(id): Path<String>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let report = match state.storage.get_report(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "report not found"),
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    };
    let dir = report
        .get("dir_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let dirp = std::path::PathBuf::from(dir);
    let processed = dirp.join("output.processed.txt");
    let meta = dirp.join("report.json");
    let (path, content) = if processed.exists() {
        (
            processed.clone(),
            std::fs::read_to_string(&processed).unwrap_or_default(),
        )
    } else if meta.exists() {
        (
            meta.clone(),
            std::fs::read_to_string(&meta).unwrap_or_else(|_| "{}".to_string()),
        )
    } else {
        (meta.clone(), "{}".to_string())
    };
    (
        StatusCode::OK,
        Json(json!({"id":id,"content":content,"path":path.to_string_lossy()})),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct PutReportContent {
    content: String,
}

async fn put_report_content(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Json(body): Json<PutReportContent>,
) -> impl IntoResponse {
    let report = match state.storage.get_report(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "report not found"),
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    };
    let dir = report
        .get("dir_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let dirp = std::path::PathBuf::from(dir);
    let processed = dirp.join("output.processed.txt");
    let path = if processed.exists() {
        processed
    } else {
        dirp.join("report.json")
    };
    if let Err(e) = std::fs::write(&path, &body.content) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FS_ERROR",
            &e.to_string(),
        );
    }
    (
        StatusCode::OK,
        Json(json!({"ok":true,"path":path.to_string_lossy()})),
    )
        .into_response()
}

async fn get_settings(State(state): State<AppState>) -> impl IntoResponse {
    match state.storage.get_settings() {
        Ok(s) => (StatusCode::OK, Json(s)).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn patch_settings(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    if let Some(obj) = body.as_object() {
        for (k, v) in obj {
            let _ = state.storage.set_setting(k, v);
        }
    }
    get_settings(State(state)).await.into_response()
}

async fn get_providers(State(state): State<AppState>) -> impl IntoResponse {
    let cat = state.catalog();
    if !cat.declared_providers.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for p in &cat.declared_providers {
            if !seen.insert(p.binary.clone()) {
                continue;
            }
            let mut s = providers::provider_status(&p.binary);
            if let Some(obj) = s.as_object_mut() {
                obj.insert("name".to_string(), serde_json::json!(p.name));
                obj.insert("binary".to_string(), serde_json::json!(p.binary));
            }
            out.push(s);
        }
        return (StatusCode::OK, Json(json!(out))).into_response();
    }
    let mut bins = std::collections::BTreeSet::new();
    for c in cat.capabilities() {
        if let Some(detail) = cat.capability(&c.id) {
            for op in &detail.operations {
                bins.insert(op.binary.clone());
            }
        }
    }
    let out: Vec<_> = bins
        .into_iter()
        .map(|b| providers::provider_status(&b))
        .collect();
    (StatusCode::OK, Json(json!(out))).into_response()
}

async fn probe_providers(State(state): State<AppState>) -> impl IntoResponse {
    let cat = state.catalog();
    if !cat.declared_providers.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for p in &cat.declared_providers {
            if !seen.insert(p.binary.clone()) {
                continue;
            }
            let mut s = providers::provider_status(&p.binary);
            if let Some(obj) = s.as_object_mut() {
                obj.insert("name".to_string(), serde_json::json!(p.name));
                obj.insert("binary".to_string(), serde_json::json!(p.binary));
            }
            out.push(s);
        }
        return (StatusCode::OK, Json(json!(out))).into_response();
    }
    let mut bins = std::collections::BTreeSet::new();
    for c in cat.capabilities() {
        if let Some(detail) = cat.capability(&c.id) {
            for op in &detail.operations {
                bins.insert(op.binary.clone());
            }
        }
    }
    let mut out = Vec::new();
    for b in bins {
        out.push(providers::provider_status(&b));
    }
    (StatusCode::OK, Json(json!(out))).into_response()
}

#[derive(Debug, Deserialize)]
struct CredentialUpsert {
    provider: String,
    key_name: String,
    value: String,
}

async fn list_credentials(State(state): State<AppState>) -> impl IntoResponse {
    match state.storage.list_credentials() {
        Ok(v) => (StatusCode::OK, Json(json!(v))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn upsert_credential(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(body): Json<CredentialUpsert>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    if body.provider.trim().is_empty() || body.key_name.trim().is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "provider and key_name required",
        );
    }
    match state
        .storage
        .upsert_credential(body.provider.trim(), body.key_name.trim(), &body.value)
    {
        Ok(_) => (StatusCode::OK, Json(json!({"ok": true}))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct InstallProviderReq {
    name: String,
}

async fn install_provider(
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
    Json(body): Json<InstallProviderReq>,
) -> impl IntoResponse {
    if let Err(r) = auth::require_operator(&auth) {
        return r;
    }
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "VALIDATION", "name required");
    }
    // read raw sudo password (get_settings masks it)
    let sudo_enabled = state
        .storage
        .get_setting_raw("sudo_enabled")
        .ok()
        .flatten()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sudo_password = state
        .storage
        .get_setting_raw("sudo_password")
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .filter(|s| !s.is_empty());
    let host_os = state
        .storage
        .get_setting_raw("host_os")
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(|s| s.to_string()));
    let r =
        providers::install_provider(&name, sudo_enabled, sudo_password, host_os.as_deref()).await;
    let _ = state.storage.set_setting(
        &format!("provider_install_{}", r.name),
        &serde_json::json!({"status":r.status,"method":r.method,"log":r.log,"path":r.path}),
    );
    (
        StatusCode::OK,
        Json(json!({"name":r.name,"status":r.status,"method":r.method,"log":r.log,"path":r.path})),
    )
        .into_response()
}

async fn get_wordlists() -> impl IntoResponse {
    Json(json!([]))
}

async fn ws_run(
    ws: WebSocketUpgrade,
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(auth): Extension<auth::AuthUser>,
) -> Response {
    match state.jobs.get_or_reconcile(&id).await {
        Some(run) => {
            let run_tenant = run.get("tenant_id").and_then(|v| v.as_str()).unwrap_or("");
            if !run_tenant.is_empty() && run_tenant != auth.tenant_id {
                return auth::forbidden("run belongs to another tenant");
            }
        }
        None => return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found"),
    }
    ws.on_upgrade(move |socket| handle_ws(socket, id, state))
        .into_response()
}

async fn ws_terminal(ws: WebSocketUpgrade, Extension(auth): Extension<auth::AuthUser>) -> Response {
    let enabled = std::env::var("TERMINAL_ENABLED")
        .map(|v| {
            matches!(
                v.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    if !enabled {
        return err(
            StatusCode::FORBIDDEN,
            "TERMINAL_DISABLED",
            "terminal is disabled",
        );
    }
    if !auth.is_owner() {
        return auth::forbidden("terminal requires owner role");
    }
    ws.on_upgrade(handle_terminal_ws).into_response()
}

async fn handle_terminal_ws(socket: WebSocket) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::process::Command;

    let cwd = std::env::var("E84N_TERMINAL_CWD").unwrap_or_else(|_| {
        let p = std::path::PathBuf::from("terminal");
        if p.exists() {
            p.to_string_lossy().to_string()
        } else {
            std::env::var("PWD").unwrap_or_else(|_| ".".to_string())
        }
    });

    // Prefer original user context when server runs under sudo.
    let sudo_user = std::env::var("SUDO_USER")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let home = if let Some(ref u) = sudo_user {
        std::env::var("SUDO_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| Some(format!("/home/{}", u)))
            .unwrap_or_else(|| std::env::var("HOME").unwrap_or_else(|_| "/root".to_string()))
    } else {
        std::env::var("HOME").unwrap_or_else(|_| "/root".to_string())
    };
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
    let rcfile = std::path::PathBuf::from(&home).join(".bashrc");
    let shell_cmd = if shell.ends_with("bash") && rcfile.exists() {
        format!("exec {} --rcfile {} -i", shell, rcfile.to_string_lossy())
    } else {
        format!("exec {} -i", shell)
    };

    // Prefer util-linux `script` for a stable PTY over piped stdio.
    let mut cmd = if which::which("script").is_ok() {
        let mut c = Command::new("script");
        c.arg("-qfc").arg(&shell_cmd);
        c.arg("/dev/null");
        c
    } else {
        let mut c = Command::new("python3");
        c.arg("-c").arg(
            "import os,pty,sys; os.chdir(sys.argv[1]); os.environ.setdefault('TERM','xterm-256color'); os.environ.setdefault('COLORTERM','truecolor'); pty.spawn(['bash','--rcfile', sys.argv[3], '-i']) if sys.argv[3] else pty.spawn([sys.argv[2], '-i'])"
        );
        c.arg(&cwd);
        c.arg(&shell);
        c.arg(if rcfile.exists() {
            rcfile.to_string_lossy().to_string()
        } else {
            String::new()
        });
        c
    };
    cmd.current_dir(&cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("HOME", &home);
    if let Some(ref u) = sudo_user {
        cmd.env("USER", u);
        cmd.env("LOGNAME", u);
    }
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let (mut sender, _) = socket.split();
            let _ = sender
                .send(Message::Text(
                    format!("terminal start failed: {}\r\n", e).into(),
                ))
                .await;
            return;
        }
    };

    let mut stdin = match child.stdin.take() {
        Some(v) => v,
        None => return,
    };
    let mut stdout = match child.stdout.take() {
        Some(v) => v,
        None => return,
    };
    let mut stderr = match child.stderr.take() {
        Some(v) => v,
        None => return,
    };

    let (mut ws_sender, mut ws_receiver) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let tx_out = tx.clone();
    let out_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let _ = tx_out.send(String::from_utf8_lossy(&buf[..n]).to_string());
                }
                Err(_) => break,
            }
        }
    });

    let tx_err = tx.clone();
    let err_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let _ = tx_err.send(String::from_utf8_lossy(&buf[..n]).to_string());
                }
                Err(_) => break,
            }
        }
    });
    drop(tx);

    let send_task = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            if ws_sender.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
    });

    let in_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_receiver.next().await {
            match msg {
                Message::Text(t) => {
                    if stdin.write_all(t.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = stdin.flush().await;
                }
                Message::Binary(b) => {
                    if stdin.write_all(&b).await.is_err() {
                        break;
                    }
                    let _ = stdin.flush().await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = child.wait() => {},
        _ = send_task => {},
        _ = in_task => {},
    }
    let _ = child.kill().await;
    let _ = out_task.await;
    let _ = err_task.await;
}

async fn handle_ws(socket: WebSocket, run_id: String, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.jobs.subscribe(&run_id).await;

    // drain incoming (ignore client messages for now)
    tokio::spawn(async move { while let Some(Ok(_)) = receiver.next().await {} });

    // send current snapshot (terminal -> complete, running -> snapshot then stream)
    if let Some(run) = state.jobs.get_or_reconcile(&run_id).await {
        let status = run
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("running")
            .to_string();
        let terminal = !matches!(status.as_str(), "running" | "queued" | "planning");
        if terminal {
            let msg = json!({
                "type":"completed",
                "run_id": run.get("run_id").and_then(|v| v.as_str()).unwrap_or(&run_id),
                "exit_code": run.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(-1),
                "status": status,
                "duration_ms": run.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(0)
            });
            let _ = sender.send(Message::Text(msg.to_string().into())).await;
            return;
        }
        let stage = run
            .get("stage")
            .and_then(|v| v.as_str())
            .unwrap_or("prepare")
            .to_string();
        let _ = sender
            .send(Message::Text(
                json!({"type":"status","run_id":run_id,"status":status})
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = sender.send(Message::Text(json!({"type":"stage","run_id":run_id,"stage":stage,"message":"Resumed live stream"}).to_string().into())).await;
    }

    while let Ok(ev) = rx.recv().await {
        let text = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
        let terminal = matches!(
            ev,
            e84n_core::model::RunEvent::Completed { .. } | e84n_core::model::RunEvent::Error { .. }
        );
        if sender.send(Message::Text(text.into())).await.is_err() {
            break;
        }
        if terminal {
            break;
        }
    }
}

fn err(status: StatusCode, code: &str, message: &str) -> axum::response::Response {
    (
        status,
        Json(json!({"error":{"code":code,"message":message}})),
    )
        .into_response()
}

fn resolve_phases_dir() -> PathBuf {
    if let Ok(p) = std::env::var("E84N_PHASES_DIR") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb;
        }
    }
    for candidate in [
        "./scripts/phases",
        "../scripts/phases",
        "scripts/phases",
        "/app/scripts/phases",
    ] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("./scripts/phases")
}

fn resolve_catalog_path() -> PathBuf {
    if let Ok(p) = std::env::var("E84N_CATALOG_PATH") {
        return PathBuf::from(p);
    }
    for c in [
        "engine/catalog/capabilities.toml",
        "catalog/capabilities.toml",
        "../catalog/capabilities.toml",
        "/app/catalog/capabilities.toml",
    ] {
        let p = PathBuf::from(c);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("engine/catalog/capabilities.toml")
}

fn resolve_ui_dir() -> PathBuf {
    if let Ok(p) = std::env::var("E84N_UI_DIR") {
        return PathBuf::from(p);
    }
    for c in ["ui/dist", "../ui/dist", "dist", "/app/ui/dist"] {
        let p = PathBuf::from(c);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("ui/dist")
}

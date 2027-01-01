use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use e84n_core::egress::EgressMode;
use e84n_core::orchestrator::{self, Phase, PhaseState};
use e84n_core::security::{
    decode_jwt, encode_jwt, encrypt_secret, jwt_secret_from_env, master_key_from_env,
    random_token_hash, verify_password, JwtClaims,
};
use e84n_storage::v2::AuditEntry;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use uuid::Uuid;

use crate::auth::{forbidden, require_operator, require_owner, AuthUser};
use crate::jobs::RunScope;
use crate::AppState;

fn err(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

fn issue_tokens(
    user: &e84n_storage::v2::AuthUserRecord,
) -> Result<(String, String, String), String> {
    let secret = jwt_secret_from_env();
    let now = now_ts();
    let access = JwtClaims {
        sub: user.id.clone(),
        tenant_id: user.tenant_id.clone(),
        role: user.role.clone(),
        email: user.email.clone(),
        typ: "access".to_string(),
        iat: now,
        exp: now + 900,
        jti: Uuid::new_v4().simple().to_string(),
    };
    let refresh = JwtClaims {
        sub: user.id.clone(),
        tenant_id: user.tenant_id.clone(),
        role: user.role.clone(),
        email: user.email.clone(),
        typ: "refresh".to_string(),
        iat: now,
        exp: now + 7 * 24 * 3600,
        jti: Uuid::new_v4().simple().to_string(),
    };
    let access_token = encode_jwt(&access, &secret)?;
    let refresh_token = encode_jwt(&refresh, &secret)?;
    let refresh_hash = random_token_hash(&refresh_token);
    Ok((access_token, refresh_token, refresh_hash))
}

pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/auth/login", post(login))
        .route("/api/v2/auth/refresh", post(refresh))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/auth/logout", post(logout))
        .route("/api/v2/me", get(me))
        .route("/api/v2/tenants", get(list_tenants).post(create_tenant))
        .route("/api/v2/users", get(list_users).post(create_user))
        .route("/api/v2/targets", get(list_targets).post(create_target))
        .route("/api/v2/targets/{id}", get(get_target).patch(patch_target))
        .route("/api/v2/targets/{id}/graph", get(get_graph))
        .route("/api/v2/targets/{id}/graph/nodes", post(add_node))
        .route("/api/v2/targets/{id}/graph/edges", post(add_edge))
        .route("/api/v2/targets/{id}/dossier", get(get_dossier))
        .route("/api/v2/orchestrator/plan", post(orch_plan))
        .route("/api/v2/orchestrator/start", post(orch_start))
        .route("/api/v2/orchestrator/pause", post(orch_pause))
        .route("/api/v2/orchestrator/resume", post(orch_resume))
        .route("/api/v2/orchestrator/killswitch", post(orch_killswitch))
        .route("/api/v2/orchestrator/fail", post(orch_fail))
        .route("/api/v2/orchestrator/status", get(orch_status))
        .route(
            "/api/v2/egress-profiles",
            get(list_egress).post(create_egress),
        )
        .route("/api/v2/audit", get(list_audit))
        .route("/api/v2/audit/verify", get(verify_audit))
        .route("/api/v2/runs", get(list_v2_runs).post(start_v2_run))
        .route("/api/v2/runs/{id}", get(get_v2_run))
        .route("/api/v2/artifacts", get(list_v2_artifacts))
        .route("/api/v2/artifacts/{id}", get(get_v2_artifact))
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

async fn login(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> Response {
    let user = match state.storage.find_user_by_email(&req.email) {
        Ok(Some(u)) if !u.disabled => u,
        Ok(_) => {
            return err(
                StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "invalid email or password",
            )
        }
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    };
    if !verify_password(&req.password, &user.password_hash) {
        return err(
            StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "invalid email or password",
        );
    }
    let (access_token, refresh_token, refresh_hash) = match issue_tokens(&user) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, "TOKEN_ERROR", &e),
    };
    let expires = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();
    if let Err(e) = state.storage.create_session(
        &user.tenant_id,
        &user.id,
        &refresh_hash,
        &expires,
        None,
        None,
    ) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &user.tenant_id,
        Some(&user.id),
        None,
        "auth.login",
        "user",
        &user.id,
        &json!({"email": user.email}),
    );
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": 900,
            "user": {
                "id": user.id,
                "tenant_id": user.tenant_id,
                "email": user.email,
                "display_name": user.display_name,
                "role": user.role,
            }
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct RefreshRequest {
    refresh_token: String,
}

async fn refresh(State(state): State<AppState>, Json(req): Json<RefreshRequest>) -> Response {
    let claims = match decode_jwt(&req.refresh_token, &jwt_secret_from_env()) {
        Ok(c) if c.typ == "refresh" => c,
        _ => {
            return err(
                StatusCode::UNAUTHORIZED,
                "INVALID_REFRESH",
                "invalid refresh token",
            )
        }
    };
    let old_hash = random_token_hash(&req.refresh_token);
    let user = match state.storage.validate_refresh_session(&old_hash) {
        Ok(Some(u)) if u.id == claims.sub => u,
        Ok(_) => {
            return err(
                StatusCode::UNAUTHORIZED,
                "INVALID_REFRESH",
                "session revoked or expired",
            )
        }
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    };
    let (access_token, refresh_token, new_hash) = match issue_tokens(&user) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, "TOKEN_ERROR", &e),
    };
    let expires = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();
    let _ = state.storage.revoke_session(&old_hash);
    if let Err(e) =
        state
            .storage
            .create_session(&user.tenant_id, &user.id, &new_hash, &expires, None, None)
    {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &user.tenant_id,
        Some(&user.id),
        None,
        "auth.refresh",
        "user",
        &user.id,
        &json!({}),
    );
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": 900,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
struct LogoutRequest {
    #[serde(default)]
    refresh_token: Option<String>,
}

async fn logout(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<LogoutRequest>,
) -> Response {
    if let Some(rt) = req
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let _ = state.storage.revoke_session(&random_token_hash(rt));
    }
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        None,
        "auth.logout",
        "user",
        &auth.user_id,
        &json!({}),
    );
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

async fn list_tenants(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    if let Err(r) = require_owner(&auth) {
        return r;
    }
    match state.storage.list_tenants() {
        Ok(t) => (StatusCode::OK, Json(json!(t))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct CreateTenantRequest {
    #[serde(default)]
    id: Option<String>,
    name: String,
    slug: String,
}

async fn create_tenant(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateTenantRequest>,
) -> Response {
    if let Err(r) = require_owner(&auth) {
        return r;
    }
    let name = req.name.trim();
    let slug = req.slug.trim().to_lowercase();
    if name.is_empty() || slug.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "name and slug required",
        );
    }
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("tnt_{}", Uuid::new_v4().simple()));
    match state.storage.create_tenant(&id, name, &slug) {
        Ok(t) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                None,
                "tenant.create",
                "tenant",
                &t.id,
                &json!({"name": t.name, "slug": t.slug}),
            );
            (StatusCode::CREATED, Json(json!(t))).into_response()
        }
        Err(e) => err(StatusCode::CONFLICT, "TENANT_CREATE_ERROR", &e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct CreateUserRequest {
    email: String,
    password: String,
    role: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    tenant_id: Option<String>,
}

async fn list_users(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    if let Err(r) = require_owner(&auth) {
        return r;
    }
    match state.storage.list_users_for_tenant(&auth.tenant_id) {
        Ok(users) => (StatusCode::OK, Json(json!(users))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn create_user(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateUserRequest>,
) -> Response {
    if let Err(r) = require_owner(&auth) {
        return r;
    }
    let email = req.email.trim().to_lowercase();
    if email.is_empty() || req.password.len() < 6 {
        return err(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "email and password (min 6 chars) required",
        );
    }
    if !e84n_core::security::valid_role(req.role.trim()) {
        return err(
            StatusCode::BAD_REQUEST,
            "BAD_ROLE",
            "role must be owner, operator, or viewer",
        );
    }
    let tenant_id = req
        .tenant_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| auth.tenant_id.clone());
    match state.storage.tenant_exists(&tenant_id) {
        Ok(true) => {}
        Ok(false) => {
            return err(
                StatusCode::BAD_REQUEST,
                "TENANT_NOT_FOUND",
                "tenant does not exist",
            )
        }
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        }
    }
    let display_name = if req.display_name.trim().is_empty() {
        email.split('@').next().unwrap_or("user").to_string()
    } else {
        req.display_name.trim().to_string()
    };
    match state.storage.create_user(
        &tenant_id,
        &email,
        &display_name,
        &req.password,
        req.role.trim(),
    ) {
        Ok(u) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                None,
                "user.create",
                "user",
                &u.id,
                &json!({"email": u.email, "role": u.role, "tenant_id": u.tenant_id}),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": u.id,
                    "tenant_id": u.tenant_id,
                    "email": u.email,
                    "display_name": u.display_name,
                    "role": u.role,
                })),
            )
                .into_response()
        }
        Err(e) => err(StatusCode::CONFLICT, "USER_CREATE_ERROR", &e.to_string()),
    }
}

async fn me(Extension(auth): Extension<AuthUser>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "id": auth.user_id,
            "tenant_id": auth.tenant_id,
            "email": auth.email,
            "role": auth.role,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CreateTargetRequest {
    name: String,
    #[serde(default)]
    scope: Value,
}

async fn list_targets(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    match state.storage.list_targets(&auth.tenant_id) {
        Ok(targets) => (StatusCode::OK, Json(json!(targets))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn create_target(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateTargetRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    let name = req.name.trim();
    if name.is_empty() {
        return err(StatusCode::BAD_REQUEST, "VALIDATION", "name required");
    }
    let scope = if req.scope.is_null() {
        json!({})
    } else {
        req.scope
    };
    match state
        .storage
        .create_target(&auth.tenant_id, name, &scope, Some(&auth.user_id))
    {
        Ok(target) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                Some(&target.id),
                "target.create",
                "target",
                &target.id,
                &json!({"name": target.name}),
            );
            (StatusCode::CREATED, Json(json!(target))).into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_target(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Response {
    match state.storage.get_target(&auth.tenant_id, &id) {
        Ok(Some(t)) => (StatusCode::OK, Json(json!(t))).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct PatchTargetRequest {
    status: String,
}

async fn patch_target(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<PatchTargetRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    let status = req.status.trim().to_lowercase();
    if status.is_empty() {
        return err(StatusCode::BAD_REQUEST, "VALIDATION", "status required");
    }
    match state
        .storage
        .update_target_status(&auth.tenant_id, &id, &status)
    {
        Ok(true) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                Some(&id),
                "target.status",
                "target",
                &id,
                &json!({"status": status}),
            );
            match state.storage.get_target(&auth.tenant_id, &id) {
                Ok(Some(t)) => (StatusCode::OK, Json(json!(t))).into_response(),
                _ => err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found"),
            }
        }
        Ok(false) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn ensure_target(state: &AppState, auth: &AuthUser, target_id: &str) -> Result<(), Response> {
    match state.storage.get_target(&auth.tenant_id, target_id) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found")),
        Err(e) => Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        )),
    }
}

async fn get_graph(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = ensure_target(&state, &auth, &id).await {
        return r;
    }
    match state.storage.get_graph(&auth.tenant_id, &id) {
        Ok(g) => (StatusCode::OK, Json(g)).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct NodeRequest {
    kind: String,
    key: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    attrs: Value,
}

async fn add_node(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<NodeRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &id).await {
        return r;
    }
    if req.kind.trim().is_empty() || req.key.trim().is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "kind and key required",
        );
    }
    let attrs = if req.attrs.is_null() {
        json!({})
    } else {
        req.attrs
    };
    match state.storage.add_graph_node(
        &auth.tenant_id,
        &id,
        req.kind.trim(),
        req.key.trim(),
        req.label.trim(),
        &attrs,
    ) {
        Ok(node) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                Some(&id),
                "graph.node.add",
                "graph_node",
                &node.id,
                &json!({"kind": node.kind, "key": node.key}),
            );
            (StatusCode::CREATED, Json(json!(node))).into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct EdgeRequest {
    from_type: String,
    from_id: String,
    to_type: String,
    to_id: String,
    kind: String,
    #[serde(default = "default_weight")]
    weight: f64,
    #[serde(default)]
    evidence_ref: Option<String>,
}

fn default_weight() -> f64 {
    1.0
}

async fn add_edge(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<EdgeRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &id).await {
        return r;
    }
    if req.kind.trim().is_empty() || req.from_id.is_empty() || req.to_id.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "kind, from_id, to_id required",
        );
    }
    match state.storage.add_graph_edge(
        &auth.tenant_id,
        &id,
        req.from_type.trim(),
        req.from_id.trim(),
        req.to_type.trim(),
        req.to_id.trim(),
        req.kind.trim(),
        req.weight,
        req.evidence_ref.as_deref(),
    ) {
        Ok(edge) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                Some(&id),
                "graph.edge.add",
                "graph_edge",
                &edge.id,
                &json!({"kind": edge.kind}),
            );
            (StatusCode::CREATED, Json(json!(edge))).into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_dossier(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Response {
    match state.storage.get_dossier(&auth.tenant_id, &id) {
        Ok(Some(d)) => (StatusCode::OK, Json(d)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "target not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

fn state_json(state: &PhaseState, rotations: u64) -> Value {
    json!({
        "tenant_id": state.tenant_id,
        "target_id": state.target_id,
        "phase": state.phase,
        "status": state.status,
        "attempt": state.attempt,
        "next_eligible_at": state.next_eligible_at,
        "last_run_id": state.last_run_id,
        "blocked_reason": state.blocked_reason,
        "resume_cursor": state.resume_cursor,
        "egress_rotations": rotations,
    })
}

fn load_or_init_state(
    state: &AppState,
    auth: &AuthUser,
    target_id: &str,
) -> Result<PhaseState, Response> {
    let fresh = state
        .storage
        .load_phase_state(&auth.tenant_id, target_id)
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_ERROR",
                &e.to_string(),
            )
        })?;
    Ok(fresh.unwrap_or_else(|| PhaseState::initial(&auth.tenant_id, target_id)))
}

#[derive(Debug, Deserialize)]
struct TargetOnlyRequest {
    target_id: String,
}

async fn orch_plan(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<TargetOnlyRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let phase_state = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(e) = state.storage.save_phase_state(&phase_state) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        Some(&req.target_id),
        "orchestrator.plan",
        "phase_state",
        &req.target_id,
        &json!({"phase": phase_state.phase}),
    );
    let rotations = state.egress_rotations.load(Ordering::SeqCst);
    let path: Vec<&str> = orchestrator::canonical_path()
        .iter()
        .map(|p| p.as_str())
        .collect();
    (
        StatusCode::OK,
        Json(json!({"state": state_json(&phase_state, rotations), "path": path})),
    )
        .into_response()
}

async fn orch_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Query(q): Query<TargetOnlyRequest>,
) -> Response {
    if let Err(r) = ensure_target(&state, &auth, &q.target_id).await {
        return r;
    }
    match load_or_init_state(&state, &auth, &q.target_id) {
        Ok(s) => {
            let rotations = state.egress_rotations.load(Ordering::SeqCst);
            (StatusCode::OK, Json(state_json(&s, rotations))).into_response()
        }
        Err(r) => r,
    }
}

#[derive(Debug, Deserialize)]
struct StartRequest {
    target_id: String,
    #[serde(default)]
    phase: Option<String>,
}

fn advance_phase(current: Phase) -> Result<Phase, String> {
    let allowed: Vec<Phase> = current
        .next_allowed()
        .into_iter()
        .filter(|p| !matches!(p, Phase::Parked | Phase::Failed | Phase::Cancelled))
        .collect();
    allowed
        .into_iter()
        .next()
        .ok_or_else(|| format!("no forward phase from {}", current.as_str()))
}

async fn orch_start(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<StartRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let mut st = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let next = match &req.phase {
        Some(p) => match Phase::parse(p) {
            Ok(p) => p,
            Err(e) => return err(StatusCode::BAD_REQUEST, "BAD_PHASE", &e),
        },
        None => match st.current_phase().and_then(|c| {
            if c == Phase::Parked {
                Err("phase is parked; resume first".to_string())
            } else {
                advance_phase(c)
            }
        }) {
            Ok(p) => p,
            Err(e) => return err(StatusCode::CONFLICT, "NO_TRANSITION", &e),
        },
    };
    if let Err(e) = orchestrator::transition(&mut st, next) {
        return err(StatusCode::BAD_REQUEST, "ILLEGAL_TRANSITION", &e);
    }
    if let Err(e) = state.storage.save_phase_state(&st) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        Some(&req.target_id),
        "orchestrator.transition",
        "phase_state",
        &req.target_id,
        &json!({"phase": st.phase}),
    );
    let rotations = state.egress_rotations.load(Ordering::SeqCst);
    (StatusCode::OK, Json(state_json(&st, rotations))).into_response()
}

#[derive(Debug, Deserialize)]
struct PauseRequest {
    target_id: String,
    #[serde(default = "default_pause_reason")]
    reason: String,
}

fn default_pause_reason() -> String {
    "operator pause".to_string()
}

async fn orch_pause(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<PauseRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let mut st = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    orchestrator::pause(&mut st, &req.reason);
    if let Err(e) = state.storage.save_phase_state(&st) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        Some(&req.target_id),
        "orchestrator.pause",
        "phase_state",
        &req.target_id,
        &json!({"reason": req.reason}),
    );
    let rotations = state.egress_rotations.load(Ordering::SeqCst);
    (StatusCode::OK, Json(state_json(&st, rotations))).into_response()
}

async fn orch_resume(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<TargetOnlyRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let mut st = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut rotations = state.egress_rotations.load(Ordering::SeqCst);
    if let Err(e) = orchestrator::resume(&mut st, &mut rotations) {
        return err(StatusCode::BAD_REQUEST, "RESUME_ERROR", &e);
    }
    state.egress_rotations.store(rotations, Ordering::SeqCst);
    if let Err(e) = state.storage.save_phase_state(&st) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        Some(&req.target_id),
        "orchestrator.resume",
        "phase_state",
        &req.target_id,
        &json!({"phase": st.phase, "egress_rotations": rotations}),
    );
    (StatusCode::OK, Json(state_json(&st, rotations))).into_response()
}

async fn orch_killswitch(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<TargetOnlyRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let mut st = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    orchestrator::pause(&mut st, "killswitch");
    if let Err(e) = state.storage.save_phase_state(&st) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let rotations = state.egress_rotations.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = state.storage.append_audit(
        &auth.tenant_id,
        Some(&auth.user_id),
        Some(&req.target_id),
        "orchestrator.killswitch",
        "phase_state",
        &req.target_id,
        &json!({"phase": st.phase, "egress_rotations": rotations}),
    );
    (StatusCode::OK, Json(state_json(&st, rotations))).into_response()
}

#[derive(Debug, Deserialize)]
struct FailRequest {
    target_id: String,
    #[serde(default = "default_fail_reason")]
    reason: String,
}

fn default_fail_reason() -> String {
    "phase failure".to_string()
}

async fn orch_fail(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<FailRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    if let Err(r) = ensure_target(&state, &auth, &req.target_id).await {
        return r;
    }
    let mut st = match load_or_init_state(&state, &auth, &req.target_id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let outcome = orchestrator::fail(&mut st, &req.reason);
    if let Err(e) = state.storage.save_phase_state(&outcome.state) {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        );
    }
    let rotations = state.egress_rotations.load(Ordering::SeqCst);
    (
        StatusCode::OK,
        Json(json!({
            "state": state_json(&outcome.state, rotations),
            "delay_seconds": outcome.delay_seconds,
            "parked": outcome.parked,
        })),
    )
        .into_response()
}

async fn list_egress(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    match state.storage.list_egress_profiles(&auth.tenant_id) {
        Ok(rows) => {
            let out: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "mode": r.mode,
                        "provider": r.provider,
                        "health": r.health,
                        "has_config": !r.config_ciphertext.is_empty(),
                        "created_at": r.created_at,
                        "updated_at": r.updated_at,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!(out))).into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct EgressCreateRequest {
    name: String,
    mode: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    config: String,
    #[serde(default = "default_health")]
    health: String,
}

fn default_health() -> String {
    "up".to_string()
}

async fn create_egress(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<EgressCreateRequest>,
) -> Response {
    if let Err(r) = require_owner(&auth) {
        return r;
    }
    if req.name.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "VALIDATION", "name required");
    }
    let mode = match EgressMode::parse(&req.mode) {
        Ok(m) => m.as_str().to_string(),
        Err(e) => return err(StatusCode::BAD_REQUEST, "BAD_MODE", &e),
    };
    let enc = match encrypt_secret(&req.config, &master_key_from_env()) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, "ENCRYPT_ERROR", &e),
    };
    let provider = if req.provider.trim().is_empty() {
        "manual"
    } else {
        req.provider.trim()
    };
    match state.storage.upsert_egress_profile(
        &auth.tenant_id,
        req.name.trim(),
        &mode,
        provider,
        &enc,
        req.health.trim(),
    ) {
        Ok(r) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                None,
                "egress.profile.upsert",
                "egress_profile",
                &r.id,
                &json!({"name": r.name, "mode": r.mode}),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": r.id,
                    "name": r.name,
                    "mode": r.mode,
                    "provider": r.provider,
                    "health": r.health,
                    "has_config": !r.config_ciphertext.is_empty(),
                })),
            )
                .into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn list_audit(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    match state.storage.list_audit(&auth.tenant_id, limit) {
        Ok(entries) => (StatusCode::OK, Json(json!(entries))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    limit: Option<i64>,
}

async fn verify_audit(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    match state.storage.verify_audit_chain(&auth.tenant_id) {
        Ok(v) => (StatusCode::OK, Json(json!(v))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct V2RunRequest {
    capability_id: String,
    operation_index: usize,
    #[serde(default)]
    inputs: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    target_id: Option<String>,
}

async fn start_v2_run(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<V2RunRequest>,
) -> Response {
    if let Err(r) = require_operator(&auth) {
        return r;
    }
    let target_id = req.target_id.unwrap_or_default();
    if !target_id.trim().is_empty() {
        if let Err(r) = ensure_target(&state, &auth, &target_id).await {
            return r;
        }
    }
    let scope = RunScope {
        tenant_id: auth.tenant_id.clone(),
        target_id: target_id.clone(),
        requested_by: auth.user_id.clone(),
    };
    match state
        .jobs
        .start_run_scoped(
            req.capability_id.clone(),
            req.operation_index,
            req.inputs,
            scope,
        )
        .await
    {
        Ok(run_id) => {
            let _ = state.storage.append_audit(
                &auth.tenant_id,
                Some(&auth.user_id),
                if target_id.is_empty() { None } else { Some(&target_id) },
                "run.start",
                "run",
                &run_id,
                &json!({"capability_id": req.capability_id, "operation_index": req.operation_index}),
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

async fn list_v2_runs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    match state.storage.list_runs_for_tenant(&auth.tenant_id, 200) {
        Ok(runs) => (StatusCode::OK, Json(json!(runs))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_v2_run(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Response {
    let Some(mut run) = state.jobs.get_or_reconcile(&id).await else {
        return err(StatusCode::NOT_FOUND, "NOT_FOUND", "run not found");
    };
    let run_tenant = run
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !run_tenant.is_empty() && run_tenant != auth.tenant_id {
        return forbidden("run belongs to another tenant");
    }
    if run.get("parsed").is_none() {
        let stdout = run.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
        let parsed = e84n_core::normalize::normalize(e84n_core::parser::parse("lines", stdout));
        run["parsed"] = json!(parsed);
    }
    (StatusCode::OK, Json(run)).into_response()
}

async fn list_v2_artifacts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
) -> Response {
    match state.storage.list_artifacts(&auth.tenant_id, 200) {
        Ok(items) => (StatusCode::OK, Json(json!(items))).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

async fn get_v2_artifact(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Response {
    match state.storage.get_artifact(&auth.tenant_id, &id) {
        Ok(Some(a)) => (StatusCode::OK, Json(json!(a))).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "NOT_FOUND", "artifact not found"),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_ERROR",
            &e.to_string(),
        ),
    }
}

#[allow(dead_code)]
fn _audit_entry_type_anchor(_: AuditEntry) {}

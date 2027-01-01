use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use e84n_core::security::{
    decode_jwt, jwt_secret_from_env, ROLE_OPERATOR, ROLE_OWNER, ROLE_VIEWER,
};
use serde_json::json;

use crate::AppState;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub tenant_id: String,
    pub email: String,
    pub role: String,
}

impl AuthUser {
    pub fn can_write(&self) -> bool {
        matches!(self.role.as_str(), ROLE_OWNER | ROLE_OPERATOR)
    }

    pub fn is_owner(&self) -> bool {
        self.role == ROLE_OWNER
    }

    pub fn can_view(&self) -> bool {
        matches!(self.role.as_str(), ROLE_OWNER | ROLE_OPERATOR | ROLE_VIEWER)
    }
    #[allow(dead_code)]
    pub fn role_is_valid(&self) -> bool {
        self.can_view()
    }
}

pub fn unauthorized(code: &str, message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

pub fn forbidden(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": {"code": "FORBIDDEN", "message": message}})),
    )
        .into_response()
}

fn token_from_request(req: &Request) -> Option<String> {
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(rest) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(cookie) = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("84n_access=") {
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("token=") {
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(token) = token_from_request(&req) else {
        return unauthorized("UNAUTHENTICATED", "missing bearer token");
    };
    let claims = match decode_jwt(&token, &jwt_secret_from_env()) {
        Ok(c) => c,
        Err(e) => return unauthorized("INVALID_TOKEN", &e),
    };
    let user = match state.storage.get_user_by_id(&claims.sub) {
        Ok(Some(u)) => u,
        Ok(None) => return unauthorized("INVALID_TOKEN", "user not found"),
        Err(e) => return unauthorized("AUTH_DB_ERROR", &e.to_string()),
    };
    if user.disabled {
        return unauthorized("USER_DISABLED", "user disabled");
    }
    let auth = AuthUser {
        user_id: user.id,
        tenant_id: user.tenant_id,
        email: user.email,
        role: user.role,
    };
    req.extensions_mut().insert(auth);
    next.run(req).await
}

pub fn require_owner(auth: &AuthUser) -> Result<(), Response> {
    if auth.is_owner() {
        Ok(())
    } else {
        Err(forbidden("owner role required"))
    }
}

pub fn require_operator(auth: &AuthUser) -> Result<(), Response> {
    if auth.can_write() {
        Ok(())
    } else {
        Err(forbidden("operator or owner role required"))
    }
}

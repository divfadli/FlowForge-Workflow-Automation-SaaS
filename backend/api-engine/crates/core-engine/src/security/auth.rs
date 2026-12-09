//! Auth middleware.
//!
//! Two independent trust paths:
//!   * Management API  -> `Authorization: Bearer <api_key>` (SHA-256 compared in
//!     the database, so the raw key never round-trips).
//!   * Inbound webhook -> HMAC signature over the raw body; tenant is resolved
//!     from the URL slug + hook id, never from a client-supplied header.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
    Extension,
};

use crate::api::state::AppState;
use crate::error::{AppError, AppResult};
use crate::security::crypto::sha256_hex;
use crate::security::TenantContext;

pub async fn require_api_key(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> AppResult<Response> {
    let token = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(AppError::Unauthorized("missing bearer API key"))?;

    let hash = sha256_hex(&token);
    let row = sqlx::query_as::<_, (uuid::Uuid, String, String, i32)>(
        "SELECT id, slug, plan_tier, max_concurrency FROM tenants WHERE api_key_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&state.store.pool)
    .await
    .map_err(|e| AppError::Internal(e.into()))?
    .ok_or(AppError::Unauthorized("invalid API key"))?;

    req.extensions_mut().insert(TenantContext {
        tenant_id: row.0,
        slug: row.1,
        plan_tier: row.2,
        max_concurrency: row.3,
    });
    Ok(next.run(req).await)
}

/// Extract the tenant context that `require_api_key` inserted.
pub fn tenant_of(ext: &Extension<TenantContext>) -> &TenantContext {
    &ext.0
}

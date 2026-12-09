//! Inbound webhook ingress: `POST /hooks/:tenant_slug/:hook_id`.
//!
//! Ordered checks (cheapest + most security-relevant first):
//!   1. rate limit (Redis)                     -> 429
//!   2. resolve endpoint (tenant-scoped)        -> 404 (no enumeration oracle)
//!   3. HMAC signature + timestamp window       -> 401
//!   4. idempotency claim (Redis + DB unique)   -> 200 duplicate
//!   5. persist execution + publish job         -> 202

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    Json,
};

use crate::api::state::AppState;
use crate::bus::JobMessage;
use crate::error::{AppError, AppResult};
use crate::security::signature::verify_signature;
use crate::security::TenantContext;

#[derive(serde::Serialize)]
pub struct WebhookAccepted {
    pub accepted: bool,
    pub execution_id: uuid::Uuid,
    pub duplicate: bool,
    pub status: String,
}

pub async fn receive(
    State(state): State<AppState>,
    Path((tenant_slug, hook_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<(axum::http::StatusCode, Json<WebhookAccepted>)> {
    // 1. Per-tenant rate limit. Cheap, and it precedes any DB work.
    state.rate_limiter.check(&tenant_slug).await?;

    // 2. Resolve target. Decrypting the secret proves we own the endpoint row.
    let target = state.store.resolve_webhook(&tenant_slug, &hook_id).await?;
    let tenant = TenantContext {
        tenant_id: target.tenant_id,
        slug: target.tenant_slug.clone(),
        plan_tier: String::new(),
        max_concurrency: 1,
    };

    // 3. Cryptographic integrity + replay window.
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    let ts = headers.get("x-timestamp").and_then(|v| v.to_str().ok());
    let now = chrono::Utc::now().timestamp() as u64;

    verify_signature(
        &target.secret,
        sig,
        ts,
        &body,
        state.config.webhook_timestamp_tolerance_secs,
        now,
    )
    .map_err(|e| {
        tracing::warn!(tenant = %tenant_slug, hook = %hook_id, reason = %e, "webhook rejected");
        AppError::Unauthorized("invalid webhook signature")
    })?;

    // Parse only after the signature is verified: never deserialize untrusted,
    // unauthenticated bytes into our types.
    let payload: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| AppError::BadRequest("body must be valid JSON".into()))?;

    // 4. Idempotency. Header key wins; otherwise fall back to a natural key.
    let idem_key = headers
        .get("x-idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 200);

    if let Some(key) = &idem_key {
        match state.idempotency.claim(&tenant.id_str(), key).await? {
            crate::security::ratelimit::Idempotency::Duplicate => {
                // If a prior run already exists, return it instead of re-running.
                if let Some(existing) = state.store.find_by_idempotency(&tenant, key).await? {
                    return Ok((
                        axum::http::StatusCode::OK,
                        Json(WebhookAccepted {
                            accepted: true,
                            execution_id: existing,
                            duplicate: true,
                            status: "DUPLICATE_IGNORED".into(),
                        }),
                    ));
                }
                // Claimed in Redis but no row yet (in flight). Treat as duplicate.
                return Err(AppError::Conflict(
                    "request already in progress for this idempotency key",
                ));
            }
            crate::security::ratelimit::Idempotency::Fresh => {}
        }
    }

    // 5. Persist + publish.
    let execution_id = state
        .store
        .create_execution(
            &tenant,
            target.workflow_id,
            target.version_id,
            Some(&target.hook_id),
            idem_key.as_deref(),
            &payload,
        )
        .await?;

    // Hydrate tenant profile for the job payload (quota info travels with it).
    let profile = state.store.tenant_by_slug(&tenant_slug).await?;

    let job = JobMessage {
        tenant_id: profile.tenant_id,
        tenant_slug: profile.slug.clone(),
        plan_tier: profile.plan_tier.clone(),
        max_concurrency: profile.max_concurrency,
        execution_id,
        workflow_id: target.workflow_id,
        version_id: target.version_id,
        trigger_payload: payload,
        pre_succeeded: vec![],
        prior_outputs: Default::default(),
    };

    if let Err(e) = state.bus.publish_job(&job, &execution_id.to_string()).await {
        // Release the idempotency claim so the client can retry cleanly.
        if let Some(key) = &idem_key {
            let _ = state.idempotency.release(&tenant.id_str(), key).await;
        }
        tracing::error!(error = %e, "failed to publish job");
        return Err(AppError::Upstream);
    }

    let _ = state
        .store
        .audit(
            tenant.tenant_id,
            Some(execution_id),
            "webhook.accepted",
            &serde_json::json!({ "hook_id": target.hook_id }),
        )
        .await;

    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(WebhookAccepted {
            accepted: true,
            execution_id,
            duplicate: false,
            status: "QUEUED".into(),
        }),
    ))
}

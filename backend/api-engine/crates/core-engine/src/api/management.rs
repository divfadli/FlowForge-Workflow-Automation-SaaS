//! Management API (authenticated with a tenant API key).
//!
//!   GET  /api/v1/workflows
//!   POST /api/v1/workflows/:id/versions        validate + publish (immutable)
//!   POST /api/v1/workflows/:id/test-node       Step Debug (no graph run)
//!   POST /api/v1/workflows/:id/run             manual trigger
//!   GET  /api/v1/executions
//!   GET  /api/v1/executions/:id
//!   GET  /api/v1/executions/:id/steps
//!   GET  /api/v1/dlq
//!   POST /api/v1/dlq/:id/replay
//!   GET  /api/v1/tenants/me

use std::collections::HashMap;

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::state::AppState;
use crate::bus::JobMessage;
use crate::connectors::{execute_node, Connectors, NodeContext};
use crate::domain::{validate_dag, DagDefinition, NodeType};
use crate::error::{AppError, AppResult};
use crate::security::sanitize::sanitized;
use crate::security::TenantContext;

// ---------------------------------------------------------------------------
// Read models
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LimitQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
}
fn default_limit() -> i64 {
    50
}

pub async fn me(Extension(t): Extension<TenantContext>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "tenant_id": t.tenant_id,
        "slug": t.slug,
        "plan_tier": t.plan_tier,
        "max_concurrency": t.max_concurrency,
    }))
}

pub async fn list_workflows(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let rows = state.store.list_workflows(&t).await?;
    Ok(Json(serde_json::json!({ "workflows": rows })))
}

// ---------------------------------------------------------------------------
// Publish a new immutable version
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PublishVersion {
    /// Full graph: `{ "nodes": [...], "edges": [...] }`.
    pub dag_definition: serde_json::Value,
}

pub async fn publish_version(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(workflow_id): Path<Uuid>,
    Json(req): Json<PublishVersion>,
) -> AppResult<Json<serde_json::Value>> {
    // Ownership is checked before anything else (no IDOR).
    let (_, wf_id, _) = state.store.workflow_active_version(&t, workflow_id).await?;

    let dag: DagDefinition = serde_json::from_value(req.dag_definition).map_err(|e| {
        AppError::Validation(vec![crate::error::ValidationIssue::new(
            "malformed_graph",
            format!("could not parse graph: {e}"),
        )])
    })?;

    // Reject cycles / orphans / bad triggers with HTTP 422 + structured detail.
    let plan = validate_dag(&dag).map_err(AppError::Validation)?;

    // Append-only publish inside a transaction: allocate the next version
    // number and repoint the workflow's active version.
    let mut tx = state
        .store
        .pool
        .begin()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

    let next: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version_num), 0) + 1 FROM workflow_versions
         WHERE tenant_id = $1 AND workflow_id = $2",
    )
    .bind(t.tenant_id)
    .bind(wf_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| AppError::Internal(e.into()))?;

    let version_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workflow_versions (id, workflow_id, tenant_id, version_num, dag_definition)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(version_id)
    .bind(wf_id)
    .bind(t.tenant_id)
    .bind(next)
    .bind(serde_json::to_value(&dag).map_err(|e| AppError::Internal(e.into()))?)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::Internal(e.into()))?;

    sqlx::query("UPDATE workflows SET active_version_id = $1, updated_at = now() WHERE id = $2 AND tenant_id = $3")
        .bind(version_id)
        .bind(wf_id)
        .bind(t.tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

    tx.commit()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;

    let _ = state
        .store
        .audit(
            t.tenant_id,
            None,
            "workflow.version_published",
            &serde_json::json!({
                "workflow_id": wf_id, "version_id": version_id, "version_num": next
            }),
        )
        .await;

    Ok(Json(serde_json::json!({
        "validated": true,
        "version_id": version_id,
        "version_num": next,
        "trigger_id": plan.trigger_id,
        "node_count": plan.topological_order.len(),
        "topological_order": plan.topological_order,
    })))
}

// ---------------------------------------------------------------------------
// Step Debug: run exactly one node
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct TestNodeRequest {
    pub node_type: String,
    /// Omit to use the workflow's current version config for that node.
    pub node_id: Option<String>,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
    #[serde(default)]
    pub input: serde_json::Value,
}

pub async fn test_node(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(workflow_id): Path<Uuid>,
    Json(req): Json<TestNodeRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let (_, _, version_id) = state.store.workflow_active_version(&t, workflow_id).await?;

    let node_type = NodeType::parse(&req.node_type).ok_or_else(|| {
        AppError::Validation(vec![crate::error::ValidationIssue::new(
            "unknown_node_type",
            format!("unknown node type '{}'", req.node_type),
        )])
    })?;

    // Resolve config: explicit > stored node config.
    let config = match req.config {
        Some(c) => c,
        None => {
            let dag_json = state.store.dag_definition(t.tenant_id, version_id).await?;
            let dag: DagDefinition =
                serde_json::from_value(dag_json).map_err(|e| AppError::Internal(e.into()))?;
            dag.nodes
                .iter()
                .find(|n| Some(&n.id) == req.node_id.as_ref())
                .map(|n| n.config.clone())
                .unwrap_or(serde_json::json!({}))
        }
    };

    let cx = NodeContext {
        tenant: &t,
        execution_id: Uuid::now_v7(),
        workflow_id,
        node_id: req.node_id.as_deref().unwrap_or("test-node"),
        config: &config,
        input: &req.input,
        // In a step test the sample payload doubles as the trigger scope.
        trigger: &req.input,
        connectors: &state.connectors,
    };

    let started = std::time::Instant::now();
    match execute_node(node_type, &cx).await {
        Ok(out) => Ok(Json(serde_json::json!({
            "ok": true,
            "duration_ms": started.elapsed().as_millis(),
            "input": sanitized(&req.input),
            "output": sanitized(&out.output),
        }))),
        Err(e) => Ok(Json(serde_json::json!({
            "ok": false,
            "duration_ms": started.elapsed().as_millis(),
            "error_code": e.code(),
            "error": e.to_string(),
        }))),
    }
}

// ---------------------------------------------------------------------------
// Manual run
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RunRequest {
    #[serde(default)]
    pub payload: serde_json::Value,
}

pub async fn run_workflow(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(workflow_id): Path<Uuid>,
    Json(req): Json<RunRequest>,
) -> AppResult<(axum::http::StatusCode, Json<serde_json::Value>)> {
    let (_, wf_id, version_id) = state.store.workflow_active_version(&t, workflow_id).await?;
    let payload = if req.payload.is_null() {
        serde_json::json!({})
    } else {
        req.payload
    };

    let execution_id = state
        .store
        .create_execution(&t, wf_id, version_id, None, None, &payload)
        .await?;

    state
        .bus
        .publish_job(
            &JobMessage {
                tenant_id: t.tenant_id,
                tenant_slug: t.slug.clone(),
                plan_tier: t.plan_tier.clone(),
                max_concurrency: t.max_concurrency,
                execution_id,
                workflow_id: wf_id,
                version_id,
                trigger_payload: payload,
                pre_succeeded: vec![],
                prior_outputs: HashMap::new(),
            },
            &execution_id.to_string(),
        )
        .await
        .map_err(AppError::Internal)?;

    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(serde_json::json!({ "execution_id": execution_id, "status": "QUEUED" })),
    ))
}

// ---------------------------------------------------------------------------
// Executions
// ---------------------------------------------------------------------------

pub async fn list_executions(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Query(q): Query<LimitQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let rows = state.store.list_executions(&t, q.limit).await?;
    Ok(Json(serde_json::json!({ "executions": rows })))
}

pub async fn get_execution(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let exec = state.store.get_execution(&t, id).await?;
    let steps = state.store.list_steps(&t, id).await?;
    Ok(Json(
        serde_json::json!({ "execution": exec, "steps": steps }),
    ))
}

pub async fn get_steps(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    // Ownership check happens inside list_steps via tenant_id scoping, but an
    // explicit execution fetch gives a proper 404 for foreign ids.
    state.store.get_execution(&t, id).await?;
    let steps = state.store.list_steps(&t, id).await?;
    Ok(Json(serde_json::json!({ "steps": steps })))
}

// ---------------------------------------------------------------------------
// DLQ + replay
// ---------------------------------------------------------------------------

pub async fn list_dlq(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Query(q): Query<LimitQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let rows = state.store.list_dlq(&t, q.limit).await?;
    Ok(Json(serde_json::json!({ "dlq": rows })))
}

pub async fn replay(
    State(state): State<AppState>,
    Extension(t): Extension<TenantContext>,
    Path(dlq_id): Path<Uuid>,
) -> AppResult<(axum::http::StatusCode, Json<serde_json::Value>)> {
    let dlq = state.store.get_dlq(&t, dlq_id).await?;
    let parent = state.store.get_execution(&t, dlq.execution_id).await?;

    // Resume from the failed node, re-using every prior success as context.
    let succeeded = state.store.succeeded_nodes(t.tenant_id, parent.id).await?;
    let mut prior_outputs = HashMap::new();
    for node_id in &succeeded {
        if let Some(out) = state
            .store
            .last_success_output(t.tenant_id, parent.id, node_id)
            .await?
        {
            prior_outputs.insert(node_id.clone(), out);
        }
    }

    // Replay must not carry the failed node as already-succeeded.
    let pre: Vec<String> = succeeded
        .into_iter()
        .filter(|n| n != &dlq.failed_node_id)
        .collect();

    let new_id = state
        .store
        .create_replay(&t, &parent, &dlq.failed_node_id)
        .await?;

    state
        .bus
        .publish_job(
            &JobMessage {
                tenant_id: t.tenant_id,
                tenant_slug: t.slug.clone(),
                plan_tier: t.plan_tier.clone(),
                max_concurrency: t.max_concurrency,
                execution_id: new_id,
                workflow_id: parent.workflow_id,
                version_id: parent.version_id,
                trigger_payload: parent.trigger_payload.clone(),
                pre_succeeded: pre,
                prior_outputs,
            },
            &new_id.to_string(),
        )
        .await
        .map_err(AppError::Internal)?;

    state.store.mark_dlq_replayed(t.tenant_id, dlq.id).await?;
    let _ = state
        .store
        .audit(
            t.tenant_id,
            Some(new_id),
            "dlq.replayed",
            &serde_json::json!({ "dlq_id": dlq.id, "from_node": dlq.failed_node_id, "parent": parent.id }),
        )
        .await;

    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "execution_id": new_id,
            "replay_of": parent.id,
            "from_node": dlq.failed_node_id,
            "status": "REPLAYING",
        })),
    ))
}

// Keep the Connectors import meaningful for consumers of this module.
#[allow(dead_code)]
fn _connectors_type(_c: &Connectors) {}

//! Live execution trace over WebSocket: `GET /api/v1/ws/executions/:execution_id?api_key=...`
//!
//! Browsers cannot attach custom headers to a WebSocket handshake, so the API
//! key travels as a query parameter. It is verified against the *specific*
//! execution's tenant, which is what prevents cross-tenant subscription (the
//! LOCAL-05 isolation test asserts this).
//!
//! Messages are already sanitized by the scheduler before they reach the
//! broadcast channel, so this layer forwards them verbatim.

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use uuid::Uuid;

use crate::api::state::AppState;
use crate::error::{AppError, AppResult};

#[derive(Deserialize)]
pub struct WsAuth {
    pub api_key: Option<String>,
}

pub async fn ws_execution(
    State(state): State<AppState>,
    Path(execution_id): Path<Uuid>,
    Query(auth): Query<WsAuth>,
    ws: WebSocketUpgrade,
) -> AppResult<impl IntoResponse> {
    let api_key = auth
        .api_key
        .filter(|k| !k.is_empty())
        .ok_or(AppError::Unauthorized(
            "api_key query parameter is required",
        ))?;

    // Tenant-scoped authorization: a valid key for tenant B cannot subscribe to
    // tenant A's execution.
    let tenant_id = state
        .store
        .authorize_execution_read(execution_id, &api_key)
        .await?;

    tracing::debug!(%execution_id, %tenant_id, "websocket trace authorized");

    Ok(ws.on_upgrade(move |socket| handle(socket, state, execution_id, tenant_id)))
}

async fn handle(socket: WebSocket, state: AppState, execution_id: Uuid, tenant_id: Uuid) {
    let mut rx = state.events.subscribe();
    let (mut sink, mut stream) = socket.split();

    // Backfill: replay the steps that already happened so a late subscriber sees
    // history, then switch to the live stream.
    let tenant = crate::security::TenantContext {
        tenant_id,
        slug: String::new(),
        plan_tier: String::new(),
        max_concurrency: 1,
    };
    if let Ok(steps) = state.store.list_steps(&tenant, execution_id).await {
        for step in steps {
            let ev = crate::domain::ExecutionEvent {
                event_id: Uuid::now_v7().to_string(),
                tenant_id: tenant_id.to_string(),
                execution_id: execution_id.to_string(),
                workflow_version_id: String::new(),
                node_id: step.node_id,
                attempt: step.attempt.max(1) as u32,
                status: step.status,
                duration_ms: step.duration_ms.map(|d| d as u64),
                sanitized_output: Some(step.output_sanitized),
                error_code: step.error_code,
                error_detail: step.error_detail,
                timestamp: step.started_at,
            };
            if let Ok(txt) = serde_json::to_string(&ev) {
                if sink.send(Message::Text(txt.into())).await.is_err() {
                    return;
                }
            }
        }
    }

    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(20));

    loop {
        tokio::select! {
            // Live events for this execution only.
            event = rx.recv() => match event {
                Ok(ev) if ev.execution_id == execution_id.to_string() => {
                    if let Ok(txt) = serde_json::to_string(&ev) {
                        if sink.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(_) => {} // other execution, ignore
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(%execution_id, skipped = n, "ws lagged; client should resync via REST");
                }
                Err(_) => break,
            },
            // Client messages: only ping/pong and close are meaningful.
            msg = stream.next() => match msg {
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(Message::Ping(p))) => {
                    if sink.send(Message::Pong(p)).await.is_err() {
                        break;
                    }
                }
                Some(Err(_)) => break,
                _ => {}
            },
            _ = heartbeat.tick() => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

//! Router assembly with the security middleware stack.
//!
//! Layer order matters (outermost first):
//!   request-id -> trace -> CORS -> body limit -> routes
//! Auth is applied per-route so webhook ingress and the WS handshake can use
//! their own trust paths.

pub mod management;
pub mod state;
pub mod webhooks;
pub mod ws;

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
    Router,
};
use tower::ServiceBuilder;
use tower_http::{
    cors::{Any, CorsLayer},
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

use crate::api::state::AppState;
use crate::security::auth::require_api_key;

pub fn build_router(state: AppState) -> Router {
    let max_body = state.config.max_body_bytes;

    // Management routes: everything under /api/v1 except the WS handshake.
    let protected = Router::new()
        .route("/tenants/me", get(management::me))
        .route("/workflows", get(management::list_workflows))
        .route(
            "/workflows/{id}/versions",
            post(management::publish_version),
        )
        .route("/workflows/{id}/test-node", post(management::test_node))
        .route("/workflows/{id}/run", post(management::run_workflow))
        .route("/executions", get(management::list_executions))
        .route("/executions/{id}", get(management::get_execution))
        .route("/executions/{id}/steps", get(management::get_steps))
        .route("/dlq", get(management::list_dlq))
        .route("/dlq/{id}/replay", post(management::replay))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    let api = Router::new()
        .merge(protected)
        // WS does its own query-param auth against the execution's tenant.
        .route("/ws/executions/{id}", get(ws::ws_execution));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/hooks/{tenant_slug}/{hook_id}", post(webhooks::receive))
        .nest("/api/v1", api)
        .with_state(state)
        .layer(
            ServiceBuilder::new()
                .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
                .layer(PropagateRequestIdLayer::x_request_id())
                .layer(TraceLayer::new_for_http())
                .layer(
                    CorsLayer::new()
                        .allow_origin(Any)
                        .allow_methods(Any)
                        .allow_headers(Any),
                )
                // Hard cap before any handler buffers the body.
                .layer(DefaultBodyLimit::max(max_body)),
        )
}

async fn healthz() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "status": "ok", "service": "flowforge-api" }))
}

//! Shared application state injected into Axum handlers.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;

use crate::bus::Bus;
use crate::config::Config;
use crate::connectors::Connectors;
use crate::db::Store;
use crate::domain::ExecutionEvent;
use crate::security::ratelimit::{IdempotencyStore, RateLimiter};

/// Handles to every shared dependency. Cheap to clone (all Arc-backed).
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Store,
    pub bus: Bus,
    pub connectors: Connectors,
    pub rate_limiter: RateLimiter,
    pub idempotency: IdempotencyStore,
    pub events: broadcast::Sender<ExecutionEvent>,
    /// Cached API keys per execution for WS handshakes (short-lived).
    pub ws_authorized: Arc<RwLock<HashMap<Uuid, bool>>>,
}

impl AppState {
    pub fn new(
        config: Arc<Config>,
        store: Store,
        bus: Bus,
        connectors: Connectors,
        rate_limiter: RateLimiter,
        idempotency: IdempotencyStore,
        events: broadcast::Sender<ExecutionEvent>,
    ) -> Self {
        Self {
            config,
            store,
            bus,
            connectors,
            rate_limiter,
            idempotency,
            events,
            ws_authorized: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

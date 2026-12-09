//! FlowForge API engine entrypoint.
//!
//! Boot order (fail fast on any dependency):
//!   1. load .env + config
//!   2. connect Postgres (schema assumed migrated by scripts/init_local.sh)
//!   3. connect Redis
//!   4. connect NATS + ensure JetStream streams
//!   5. build connectors + scheduler + worker pool
//!   6. spawn worker pool, serve Axum

use std::sync::Arc;

use anyhow::Context;
use tokio::net::TcpListener;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use core_engine::{
    api::{build_router, state::AppState},
    bus::Bus,
    config::Config,
    connectors::Connectors,
    dag_scheduler::{EventSink, Scheduler},
    db::Store,
    domain::ExecutionEvent,
    security::ratelimit::{self, IdempotencyStore, RateLimiter},
    worker_pool::WorkerPool,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `.env` is optional: containers inject real env vars instead.
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "flowforge_api=debug,tower_http=info,sqlx=warn".into()),
        )
        .with(tracing_subscriber::fmt::layer().with_target(true))
        .init();

    let config = Arc::new(Config::from_env().context("invalid configuration")?);
    tracing::info!(
        env = %config.app_env,
        bind = %config.bind_addr,
        ssrf_allow_private = config.ssrf_allow_private,
        "starting flowforge engine"
    );

    // 2. Postgres -----------------------------------------------------------
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    tracing::info!("postgres connected");

    let store = Store::new(pool, &config.master_key);

    // 3. Redis --------------------------------------------------------------
    let redis = ratelimit::connect(&config.redis_url)
        .await
        .context("failed to connect to Redis")?;
    let rate_limiter = RateLimiter::new(redis.clone(), config.rate_limit_per_minute);
    let idempotency = IdempotencyStore::new(redis, config.idempotency_ttl_secs);
    tracing::info!("redis connected");

    // 4. NATS ---------------------------------------------------------------
    let bus = Bus::connect(&config.nats_url)
        .await
        .context("failed to connect to NATS")?;
    tracing::info!("nats connected, JetStream streams ensured");

    // 5. Connectors + scheduler + workers ----------------------------------
    let connectors =
        Connectors::build(store.clone(), config.clone()).context("failed to build connectors")?;

    let (events, _rx): (EventSink, _) = tokio::sync::broadcast::channel::<ExecutionEvent>(1024);

    let scheduler = Scheduler::new(
        store.clone(),
        connectors.clone(),
        config.clone(),
        events.clone(),
    );

    let workers = WorkerPool::new(
        scheduler,
        bus.clone(),
        store.clone(),
        config.worker_global_concurrency,
    );

    // 6. Serve --------------------------------------------------------------
    let state = AppState::new(
        config.clone(),
        store,
        bus,
        connectors,
        rate_limiter,
        idempotency,
        events,
    );

    let app = build_router(state);

    // Worker pool runs alongside the API in the same process for local dev.
    // In production these would be separate deployments sharing the JetStream.
    tokio::spawn(async move {
        if let Err(e) = workers.run().await {
            tracing::error!(error = %e, "worker pool terminated");
        }
    });

    let listener = TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("failed to bind {}", config.bind_addr))?;

    tracing::info!("api listening on http://{}", config.bind_addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}

//! FlowForge core engine library.
//!
//! Module map:
//!   `api`            -> Axum router, handlers, WebSocket hub
//!   `dag_scheduler`  -> graph execution, concurrency, retry, DLQ
//!   `worker_pool`    -> JetStream consumer driving the scheduler
//!   `connectors`     -> node implementations (http, slack, email, db, logic)
//!   `security`       -> auth, HMAC, envelope crypto, sanitizer, SSRF, limits
//!   `domain`         -> graph model, DAG validation, event envelope
//!   `db`             -> SQLx repository (tenant-scoped)
//!   `bus`            -> NATS JetStream streams/consumers

pub mod api;
pub mod bus;
pub mod config;
pub mod connectors;
pub mod dag_scheduler;
pub mod db;
pub mod domain;
pub mod error;
pub mod security;
pub mod worker_pool;

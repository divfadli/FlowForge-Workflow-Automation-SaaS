//! NATS JetStream event bus.
//!
//! Two streams:
//!   * `FLOWFORGE_JOBS` — durable work queue (`flowforge.jobs.v1`), explicit ack
//!     with AckWait. Consumers that die without acking get redelivery, which is
//!     the at-least-once guarantee the engine relies on.
//!   * `FLOWFORGE_DLQ`  — terminal failures (`flowforge.dlq.v1`), retained for
//!     audit and replay-after-fix.
//!
//! Every message carries `tenant_id`, so the bus can never be a cross-tenant
//! channel by accident.

use async_nats::jetstream::{self, consumer::AckPolicy, stream};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const STREAM_JOBS: &str = "FLOWFORGE_JOBS";
pub const STREAM_DLQ: &str = "FLOWFORGE_DLQ";
pub const SUBJECT_JOBS: &str = "flowforge.jobs.v1";
pub const SUBJECT_DLQ: &str = "flowforge.dlq.v1";

/// One unit of schedulable work: a whole execution run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobMessage {
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub plan_tier: String,
    pub max_concurrency: i32,
    pub execution_id: Uuid,
    pub workflow_id: Uuid,
    pub version_id: Uuid,
    pub trigger_payload: serde_json::Value,
    /// Replay support: skip these nodes, using `prior_outputs` as their result.
    #[serde(default)]
    pub pre_succeeded: Vec<String>,
    #[serde(default)]
    pub prior_outputs: std::collections::HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqMessage {
    pub tenant_id: Uuid,
    pub execution_id: Uuid,
    pub failed_node_id: String,
    pub error_code: String,
    pub error_detail: String,
    pub attempts: u32,
}

#[derive(Clone)]
pub struct Bus {
    pub jetstream: jetstream::Context,
}

impl Bus {
    pub async fn connect(nats_url: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url).await?;
        let jetstream = jetstream::new(client);
        let bus = Self { jetstream };
        bus.ensure_streams().await?;
        Ok(bus)
    }

    /// Idempotent stream creation — safe to run on every boot.
    async fn ensure_streams(&self) -> anyhow::Result<()> {
        let jobs_cfg = stream::Config {
            name: STREAM_JOBS.to_string(),
            subjects: vec![SUBJECT_JOBS.to_string()],
            retention: stream::RetentionPolicy::WorkQueue,
            max_age: std::time::Duration::from_secs(60 * 60 * 24),
            storage: stream::StorageType::File,
            ..Default::default()
        };
        self.jetstream.get_or_create_stream(jobs_cfg).await?;

        let dlq_cfg = stream::Config {
            name: STREAM_DLQ.to_string(),
            subjects: vec![SUBJECT_DLQ.to_string()],
            retention: stream::RetentionPolicy::Limits,
            max_age: std::time::Duration::from_secs(60 * 60 * 24 * 30),
            storage: stream::StorageType::File,
            ..Default::default()
        };
        self.jetstream.get_or_create_stream(dlq_cfg).await?;
        Ok(())
    }

    /// Publish a job. `Nats-Msg-Id` sets dedupe so a double publish within the
    /// dedupe window collapses to one message.
    pub async fn publish_job(&self, job: &JobMessage, dedupe_id: &str) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(job)?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", dedupe_id);
        self.jetstream
            .publish_with_headers(SUBJECT_JOBS.to_string(), headers, payload.into())
            .await?
            .await?;
        Ok(())
    }

    pub async fn publish_dlq(&self, msg: &DlqMessage) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(msg)?;
        self.jetstream
            .publish(SUBJECT_DLQ.to_string(), payload.into())
            .await?
            .await?;
        Ok(())
    }

    /// Durable pull consumer for the worker pool.
    pub async fn jobs_consumer(&self) -> anyhow::Result<jetstream::consumer::PullConsumer> {
        let stream = self.jetstream.get_stream(STREAM_JOBS).await?;
        let cfg = jetstream::consumer::pull::Config {
            durable_name: Some("flowforge-workers".to_string()),
            ack_policy: AckPolicy::Explicit,
            // A worker that dies mid-run releases the message after this window.
            ack_wait: std::time::Duration::from_secs(60),
            max_deliver: 5,
            ..Default::default()
        };
        Ok(stream
            .get_or_create_consumer("flowforge-workers", cfg)
            .await?)
    }
}

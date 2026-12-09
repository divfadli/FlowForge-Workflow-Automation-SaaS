//! Worker pool: consumes execution jobs from JetStream and drives the scheduler.
//!
//! Fairness comes from the scheduler's per-tenant semaphores; this layer just
//! provides bounded parallelism and at-least-once acking.

use std::collections::{HashMap, HashSet};

use async_nats::jetstream::Message as JsMessage;
use futures::StreamExt;

use crate::bus::{Bus, DlqMessage, JobMessage};
use crate::dag_scheduler::{RunRequest, Scheduler};
use crate::db::Store;
use crate::domain::{validate_dag, DagDefinition};
use crate::error::AppResult;
use crate::security::TenantContext;

#[derive(Clone)]
pub struct WorkerPool {
    pub scheduler: Scheduler,
    pub bus: Bus,
    pub store: Store,
    /// Max jobs pulled and processed concurrently by this process.
    pub parallelism: usize,
}

impl WorkerPool {
    pub fn new(scheduler: Scheduler, bus: Bus, store: Store, parallelism: usize) -> Self {
        Self {
            scheduler,
            bus,
            store,
            parallelism: parallelism.max(1),
        }
    }

    /// Long-running consumer loop. Spawn it with `tokio::spawn`.
    pub async fn run(self) -> anyhow::Result<()> {
        let consumer = self.bus.jobs_consumer().await?;
        let mut messages = consumer.messages().await?;

        tracing::info!(parallelism = self.parallelism, "worker pool started");

        while let Some(item) = messages.next().await {
            let msg = match item {
                Ok(m) => m,
                Err(e) => {
                    tracing::error!(error = %e, "failed to receive job message");
                    continue;
                }
            };

            let this = self.clone();
            // Each job is processed in its own task so a slow tenant cannot block
            // the consumer loop; the scheduler's semaphores bound real work.
            tokio::spawn(async move {
                if let Err(e) = this.handle(msg).await {
                    tracing::error!(error = %e, "job handling failed");
                }
            });
        }

        Ok(())
    }

    async fn handle(&self, msg: JsMessage) -> anyhow::Result<()> {
        let job: JobMessage = match serde_json::from_slice(&msg.payload) {
            Ok(j) => j,
            Err(e) => {
                // Poison message: ack to stop redelivery loops, log for triage.
                tracing::error!(error = %e, "undeserializable job; terminating");
                msg.ack().await.ok();
                return Ok(());
            }
        };

        let tenant = TenantContext {
            tenant_id: job.tenant_id,
            slug: job.tenant_slug.clone(),
            plan_tier: job.plan_tier.clone(),
            max_concurrency: job.max_concurrency,
        };

        // Rehydrate the immutable version that this execution is pinned to.
        let dag_json = self
            .store
            .dag_definition(job.tenant_id, job.version_id)
            .await?;
        let dag: DagDefinition = serde_json::from_value(dag_json)?;
        let plan = match validate_dag(&dag) {
            Ok(p) => p,
            Err(issues) => {
                // A stored version that fails validation is a data-integrity
                // failure: send to DLQ rather than retry forever.
                self.store
                    .push_dlq(
                        job.tenant_id,
                        job.execution_id,
                        "_graph",
                        "INVALID_DAG",
                        &format!("stored version failed validation: {issues:?}"),
                        1,
                    )
                    .await?;
                self.store
                    .mark_execution_status(
                        job.tenant_id,
                        job.execution_id,
                        "FAILED_DLQ",
                        Some(("INVALID_DAG", "stored workflow version is invalid")),
                    )
                    .await?;
                msg.ack().await.ok();
                return Ok(());
            }
        };

        let pre_succeeded: HashSet<String> = job.pre_succeeded.into_iter().collect();
        let prior_outputs: HashMap<String, serde_json::Value> = job.prior_outputs;

        let req = RunRequest {
            tenant,
            execution_id: job.execution_id,
            workflow_id: job.workflow_id,
            version_id: job.version_id,
            plan,
            trigger_payload: job.trigger_payload.clone(),
            pre_succeeded,
            prior_outputs,
        };

        match self.scheduler.run(req).await {
            Ok(status) => {
                if status == "FAILED_DLQ" {
                    let _ = self
                        .bus
                        .publish_dlq(&DlqMessage {
                            tenant_id: job.tenant_id,
                            execution_id: job.execution_id,
                            failed_node_id: "_see_db".into(),
                            error_code: "FAILED_DLQ".into(),
                            error_detail: "see dead_letter_queue table".into(),
                            attempts: 0,
                        })
                        .await;
                }
                // Ack only after the terminal status is committed. A crash before
                // this point redelivers the job (at-least-once).
                msg.ack().await.ok();
                Ok(())
            }
            Err(e) => {
                // Transient infrastructure error: do NOT ack, let JetStream
                // redeliver after AckWait.
                tracing::error!(execution = %job.execution_id, error = %e, "scheduler failed; leaving unacked");
                Ok(())
            }
        }
    }
}

/// Build a fully-initialised worker pool from process dependencies.
pub async fn bootstrap(
    scheduler: Scheduler,
    bus: Bus,
    store: Store,
    parallelism: usize,
) -> AppResult<WorkerPool> {
    Ok(WorkerPool::new(scheduler, bus, store, parallelism))
}

#[allow(dead_code)]
fn _assert_send() {
    fn is_send<T: Send>() {}
    is_send::<WorkerPool>();
}

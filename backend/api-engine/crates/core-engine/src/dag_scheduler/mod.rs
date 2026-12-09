//! DAG scheduler: turns a validated plan into per-node task dispatch.
//!
//! Concurrency model:
//!   * Independent branches run concurrently (`join_all` over ready nodes).
//!   * Each tenant has a semaphore sized by `max_concurrency` from the DB, so a
//!     noisy tenant cannot starve the worker pool (anti-starvation / fairness).
//!   * A global cap bounds total in-flight tasks regardless of tenant count.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

use crate::config::Config;
use crate::connectors::{execute_node, ConnectorError, Connectors, NodeContext};
use crate::db::Store;
use crate::domain::{status, DagPlan, ExecutionEvent, NodeType};
use crate::error::AppResult;
use crate::security::sanitize::sanitized;
use crate::security::TenantContext;

/// Broadcast handle consumed by the WebSocket hub.
pub type EventSink = tokio::sync::broadcast::Sender<ExecutionEvent>;

#[derive(Clone)]
pub struct Scheduler {
    pub store: Store,
    pub connectors: Connectors,
    pub config: Arc<Config>,
    pub events: EventSink,
    /// One semaphore per tenant, created on first use.
    tenant_semaphores: Arc<Mutex<HashMap<Uuid, Arc<Semaphore>>>>,
    global_semaphore: Arc<Semaphore>,
}

pub struct RunRequest {
    pub tenant: TenantContext,
    pub execution_id: Uuid,
    pub workflow_id: Uuid,
    pub version_id: Uuid,
    pub plan: DagPlan,
    pub trigger_payload: Value,
    /// Nodes already completed (replay resumes after these).
    pub pre_succeeded: HashSet<String>,
    /// For a replay, cached outputs of the pre-succeeded nodes.
    pub prior_outputs: HashMap<String, Value>,
}

impl Scheduler {
    pub fn new(
        store: Store,
        connectors: Connectors,
        config: Arc<Config>,
        events: EventSink,
    ) -> Self {
        let global = config.worker_global_concurrency.max(1);
        Self {
            store,
            connectors,
            config,
            events,
            tenant_semaphores: Arc::new(Mutex::new(HashMap::new())),
            global_semaphore: Arc::new(Semaphore::new(global)),
        }
    }

    async fn tenant_semaphore(&self, tenant: &TenantContext) -> Arc<Semaphore> {
        let mut map = self.tenant_semaphores.lock().await;
        map.entry(tenant.tenant_id)
            .or_insert_with(|| Arc::new(Semaphore::new(tenant.max_concurrency.max(1) as usize)))
            .clone()
    }

    fn emit(&self, ev: ExecutionEvent) {
        // Lagged receivers are fine: the WS client resyncs from REST on reconnect.
        let _ = self.events.send(ev);
    }

    /// Drive the graph to completion. Returns the terminal execution status.
    pub async fn run(&self, req: RunRequest) -> AppResult<String> {
        let RunRequest {
            tenant,
            execution_id,
            workflow_id,
            version_id,
            plan,
            trigger_payload,
            pre_succeeded,
            prior_outputs,
        } = req;

        let version_str = version_id.to_string();
        let mut succeeded: HashSet<String> = pre_succeeded;
        let mut outputs: HashMap<String, Value> = prior_outputs;
        let mut skipped: HashSet<String> = HashSet::new();
        let mut failed_node: Option<(String, String, String)> = None;

        self.store
            .mark_execution_status(tenant.tenant_id, execution_id, status::RUNNING, None)
            .await?;

        // Nodes already done in a replay are reported as SUCCEEDED up front so the
        // UI shows a fully-populated graph rather than an empty one.
        for node_id in succeeded.iter() {
            self.emit(self.event(
                &tenant,
                execution_id,
                &version_str,
                node_id,
                1,
                status::SUCCEEDED,
                None,
                None,
                None,
            ));
        }

        let tenant_sem = self.tenant_semaphore(&tenant).await;

        loop {
            // Nodes whose predecessors are all satisfied and that are not already
            // in flight. Trigger runs first, so on the very first pass this is
            // `["trigger"]`; later passes can yield several independent branches.
            let in_flight: HashSet<String> =
                succeeded.iter().chain(skipped.iter()).cloned().collect();

            let ready: Vec<String> = plan
                .ready_nodes(&in_flight, &HashSet::new())
                .into_iter()
                .filter(|n| !skipped.contains(n))
                .collect();

            if ready.is_empty() {
                break;
            }

            // Execute all ready nodes concurrently, each bounded by the tenant
            // and global semaphores.
            let mut futures = Vec::with_capacity(ready.len());
            for node_id in ready {
                let node = match plan.nodes.get(&node_id) {
                    Some(n) => n.clone(),
                    None => continue,
                };
                let node_type = match NodeType::parse(&node.node_type) {
                    Some(t) => t,
                    None => {
                        failed_node = Some((
                            node_id.clone(),
                            "UNKNOWN_NODE_TYPE".into(),
                            "unknown node type".into(),
                        ));
                        break;
                    }
                };

                // Assemble this node's input: the trigger payload merged with its
                // direct predecessors' outputs.
                let input = self.build_node_input(&plan, &outputs, &trigger_payload, &node_id);
                let safe_input = sanitized(&input);

                let tenant_sem = tenant_sem.clone();
                let global_sem = self.global_semaphore.clone();
                let connectors = self.connectors.clone();
                let store = self.store.clone();
                let config = self.config.clone();
                let tenant_c = tenant.clone();
                let safe_input_c = safe_input.clone();
                let trigger_c = trigger_payload.clone();
                let node_type_c = node_type;
                let node_id_c = node_id.clone();

                futures.push(async move {
                    // Acquire global first, then tenant, to avoid holding a
                    // scarce tenant slot during a long global wait.
                    let _g = global_sem.acquire().await.ok();
                    let _t = tenant_sem.acquire().await.ok();

                    let result = execute_with_retry(
                        &connectors,
                        &config,
                        &store,
                        &tenant_c,
                        execution_id,
                        workflow_id,
                        &node_id_c,
                        node_type_c,
                        &node.config,
                        &input,
                        &safe_input_c,
                        &trigger_c,
                    )
                    .await;

                    (node_id_c, safe_input_c, result)
                });
            }

            if failed_node.is_some() {
                break;
            }

            let results = futures::future::join_all(futures).await;

            let mut progressed = false;
            for (node_id, safe_input, result) in results {
                match result {
                    Ok(out) => {
                        self.emit(self.event(
                            &tenant,
                            execution_id,
                            &version_str,
                            &node_id,
                            1,
                            status::SUCCEEDED,
                            Some(out.clone()),
                            None,
                            None,
                        ));
                        succeeded.insert(node_id.clone());
                        outputs.insert(node_id.clone(), out);
                        progressed = true;
                    }
                    Err(NodeFailure {
                        error_code,
                        error_detail,
                        attempts,
                    }) => {
                        failed_node =
                            Some((node_id.clone(), error_code.clone(), error_detail.clone()));
                        // Persist a failed step + DLQ entry; the run pauses here.
                        let _ = self
                            .store
                            .record_step(
                                tenant.tenant_id,
                                execution_id,
                                &node_id,
                                plan.nodes.get(&node_id).map(|n| n.node_type.as_str()),
                                attempts,
                                status::FAILED_DLQ,
                                &safe_input,
                                &Value::Null,
                                Some((&error_code, &error_detail)),
                                None,
                            )
                            .await;
                        let _ = self
                            .store
                            .push_dlq(
                                tenant.tenant_id,
                                execution_id,
                                &node_id,
                                &error_code,
                                &error_detail,
                                attempts as i32,
                            )
                            .await;
                        self.emit(self.event(
                            &tenant,
                            execution_id,
                            &version_str,
                            &node_id,
                            attempts,
                            status::FAILED_DLQ,
                            None,
                            Some(error_code.clone()),
                            Some(error_detail.clone()),
                        ));
                    }
                }
            }

            // Apply conditional-branch pruning: a resolved conditional node
            // deactivates the branch that was not taken.
            self.prune_conditional_branches(&plan, &outputs, &mut skipped);

            if !progressed && failed_node.is_none() {
                // Nothing moved and nothing failed: the remaining nodes are
                // unreachable (e.g. pruned branches), so the run is complete.
                break;
            }
        }

        // Terminal status.
        let terminal = if let Some((node_id, code, detail)) = failed_node {
            self.store
                .mark_execution_status(
                    tenant.tenant_id,
                    execution_id,
                    status::FAILED_DLQ,
                    Some((&code, &detail)),
                )
                .await?;
            let _ = self
                .store
                .audit(
                    tenant.tenant_id,
                    Some(execution_id),
                    "execution.failed_dlq",
                    &serde_json::json!({ "node_id": node_id, "error_code": code }),
                )
                .await;
            status::FAILED_DLQ.to_string()
        } else {
            // Only SUCCEEDED if every non-pruned node completed.
            let all_done = plan
                .topological_order
                .iter()
                .all(|n| succeeded.contains(n) || skipped.contains(n));
            if all_done {
                self.store
                    .mark_execution_status(tenant.tenant_id, execution_id, status::SUCCEEDED, None)
                    .await?;
                let _ = self
                    .store
                    .audit(
                        tenant.tenant_id,
                        Some(execution_id),
                        "execution.succeeded",
                        &serde_json::json!({}),
                    )
                    .await;
                status::SUCCEEDED.to_string()
            } else {
                self.store
                    .mark_execution_status(
                        tenant.tenant_id,
                        execution_id,
                        status::FAILED,
                        Some(("INCOMPLETE", "not all nodes completed")),
                    )
                    .await?;
                status::FAILED.to_string()
            }
        };

        self.emit(self.event(
            &tenant,
            execution_id,
            &version_str,
            "_run",
            1,
            &terminal,
            None,
            None,
            None,
        ));

        Ok(terminal)
    }

    fn build_node_input(
        &self,
        plan: &DagPlan,
        outputs: &HashMap<String, Value>,
        trigger_payload: &Value,
        node_id: &str,
    ) -> Value {
        if node_id == plan.trigger_id {
            return trigger_payload.clone();
        }
        let preds = plan.predecessors.get(node_id).cloned().unwrap_or_default();
        // Single predecessor: pass its output straight through, which keeps the
        // common linear case readable in the inspector.
        if preds.len() == 1 {
            return outputs.get(&preds[0]).cloned().unwrap_or(Value::Null);
        }
        // Fan-in (parallel join): a map keyed by predecessor.
        let mut map = serde_json::Map::new();
        for p in preds {
            map.insert(p.clone(), outputs.get(&p).cloned().unwrap_or(Value::Null));
        }
        Value::Object(map)
    }

    /// Deactivate the untaken side of every resolved conditional.
    fn prune_conditional_branches(
        &self,
        plan: &DagPlan,
        outputs: &HashMap<String, Value>,
        skipped: &mut HashSet<String>,
    ) {
        for (node_id, out) in outputs {
            if plan.node_type(node_id) != Some(NodeType::Conditional) {
                continue;
            }
            let chosen = out.get("branch").and_then(|b| b.as_str()).unwrap_or("true");
            if let Some(edges) = plan.successors.get(node_id) {
                for e in edges {
                    let cond = e.condition.as_deref().unwrap_or("true");
                    if cond != chosen {
                        self.collect_subtree(plan, &e.target, skipped);
                    }
                }
            }
        }
    }

    fn collect_subtree(&self, plan: &DagPlan, start: &str, acc: &mut HashSet<String>) {
        let mut stack = vec![start.to_string()];
        while let Some(n) = stack.pop() {
            if !acc.insert(n.clone()) {
                continue;
            }
            if let Some(succ) = plan.successors.get(&n) {
                for e in succ {
                    stack.push(e.target.clone());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        tenant: &TenantContext,
        execution_id: Uuid,
        version_id: &str,
        node_id: &str,
        attempt: u32,
        status: &str,
        output: Option<Value>,
        error_code: Option<String>,
        error_detail: Option<String>,
    ) -> ExecutionEvent {
        ExecutionEvent {
            event_id: Uuid::now_v7().to_string(),
            tenant_id: tenant.id_str(),
            execution_id: execution_id.to_string(),
            workflow_version_id: version_id.to_string(),
            node_id: node_id.to_string(),
            attempt,
            status: status.to_string(),
            duration_ms: None,
            // Never emit raw output: sanitize at the boundary.
            sanitized_output: output.map(|o| sanitized(&o)),
            error_code,
            error_detail,
            timestamp: chrono::Utc::now(),
        }
    }
}

pub struct NodeFailure {
    pub error_code: String,
    pub error_detail: String,
    pub attempts: u32,
}

/// Execute one node with exponential backoff + jitter and per-attempt audit.
#[allow(clippy::too_many_arguments)]
async fn execute_with_retry(
    connectors: &Connectors,
    config: &Config,
    store: &Store,
    tenant: &TenantContext,
    execution_id: Uuid,
    workflow_id: Uuid,
    node_id: &str,
    node_type: NodeType,
    node_config: &Value,
    input: &Value,
    safe_input: &Value,
    trigger: &Value,
) -> Result<Value, NodeFailure> {
    // Node-level retry settings override the global policy.
    let max_attempts = node_config
        .get("retry")
        .and_then(|r| r.get("max_retries"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .unwrap_or(config.retry.max_attempts)
        .max(1);

    let mut last: Option<(String, String)> = None;

    for attempt in 1..=max_attempts {
        let started = std::time::Instant::now();
        let cx = NodeContext {
            tenant,
            execution_id,
            workflow_id,
            node_id,
            config: node_config,
            input,
            trigger,
            connectors,
        };

        let result = tokio::time::timeout(config.node_timeout, execute_node(node_type, &cx)).await;
        let elapsed = started.elapsed().as_millis() as u64;

        match result {
            Ok(Ok(out)) => {
                let safe_out = sanitized(&out.output);
                let _ = store
                    .record_step(
                        tenant.tenant_id,
                        execution_id,
                        node_id,
                        Some(node_type.as_str()),
                        attempt,
                        status::SUCCEEDED,
                        safe_input,
                        &safe_out,
                        None,
                        Some(elapsed),
                    )
                    .await;
                return Ok(safe_out);
            }
            Ok(Err(ConnectorError::Permanent(msg))) => {
                last = Some(("PERMANENT_ERROR".into(), msg));
                break; // no point retrying a deterministic failure
            }
            Ok(Err(ConnectorError::Blocked(msg))) => {
                last = Some(("EGRESS_BLOCKED".into(), msg));
                break; // security rejection is never retried
            }
            Ok(Err(ConnectorError::Transient(msg))) => {
                last = Some(("TRANSIENT_ERROR".into(), msg));
                if attempt < max_attempts {
                    let delay = config.retry.delay_for(attempt - 1);
                    let _ = store
                        .record_step(
                            tenant.tenant_id,
                            execution_id,
                            node_id,
                            Some(node_type.as_str()),
                            attempt,
                            status::RETRYING,
                            safe_input,
                            &Value::Null,
                            Some((
                                "TRANSIENT_ERROR",
                                last.as_ref().map(|l| l.1.as_str()).unwrap_or(""),
                            )),
                            Some(elapsed),
                        )
                        .await;
                    tracing::warn!(
                        node = node_id,
                        attempt,
                        ?delay,
                        "retrying node after transient error"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
            Err(_elapsed) => {
                last = Some((
                    "TIMEOUT".into(),
                    format!("node timed out after {}ms", config.node_timeout.as_millis()),
                ));
                if attempt < max_attempts {
                    let delay = config.retry.delay_for(attempt - 1);
                    let _ = store
                        .record_step(
                            tenant.tenant_id,
                            execution_id,
                            node_id,
                            Some(node_type.as_str()),
                            attempt,
                            status::RETRYING,
                            safe_input,
                            &Value::Null,
                            Some(("TIMEOUT", "node execution timed out")),
                            Some(elapsed),
                        )
                        .await;
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    let (code, detail) = last.unwrap_or_else(|| ("UNKNOWN".into(), "node failed".into()));
    Err(NodeFailure {
        error_code: code,
        error_detail: detail,
        attempts: max_attempts,
    })
}

/// Unit-testable wrapper exposing the scheduler's input-assembly logic.
#[allow(dead_code)]
pub fn build_input_for_test(
    plan: &DagPlan,
    outputs: &HashMap<String, Value>,
    trigger: &Value,
    node_id: &str,
) -> Value {
    if node_id == plan.trigger_id {
        return trigger.clone();
    }
    let preds = plan.predecessors.get(node_id).cloned().unwrap_or_default();
    if preds.len() == 1 {
        return outputs.get(&preds[0]).cloned().unwrap_or(Value::Null);
    }
    let mut map = serde_json::Map::new();
    for p in preds {
        map.insert(p.clone(), outputs.get(&p).cloned().unwrap_or(Value::Null));
    }
    Value::Object(map)
}

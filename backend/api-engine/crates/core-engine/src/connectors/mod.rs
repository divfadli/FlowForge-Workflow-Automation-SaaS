//! Outbound connector dispatch.
//!
//! Every connector receives a `NodeContext` with only what it needs: the node
//! config, the resolved input payload, the tenant context, and shared clients.
//! Egress-capable connectors (`http`, `slack`, `email`) must go through the
//! `EgressGuard` — that is enforced here, not left to each caller.

pub mod email;
pub mod http;
pub mod logger;
pub mod slack;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::Config;
use crate::db::Store;
use crate::domain::NodeType;
use crate::error::AppError;
use crate::security::ssrf::EgressGuard;
use crate::security::TenantContext;

/// Result of executing one node successfully.
#[derive(Debug, Clone)]
pub struct NodeOutput {
    pub output: Value,
}

impl NodeOutput {
    pub fn new(v: Value) -> Self {
        Self { output: v }
    }
}

/// Errors a connector can raise. `Transient` drives the retry loop; `Permanent`
/// goes straight to the DLQ.
#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("{0}")]
    Transient(String),
    #[error("{0}")]
    Permanent(String),
    #[error("{0}")]
    Blocked(String),
}

impl ConnectorError {
    pub fn transient(msg: impl Into<String>) -> Self {
        Self::Transient(msg.into())
    }
    pub fn permanent(msg: impl Into<String>) -> Self {
        Self::Permanent(msg.into())
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Transient(_) => "TRANSIENT_ERROR",
            Self::Permanent(_) => "PERMANENT_ERROR",
            Self::Blocked(_) => "EGRESS_BLOCKED",
        }
    }
}

impl From<AppError> for ConnectorError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::Forbidden(m) => ConnectorError::Blocked(m.to_string()),
            other => ConnectorError::Permanent(other.to_string()),
        }
    }
}

/// Shared, cheap-to-clone connector dependencies.
#[derive(Clone)]
pub struct Connectors {
    pub http: reqwest::Client,
    pub guard: Arc<EgressGuard>,
    pub store: Store,
    pub config: Arc<Config>,
}

impl Connectors {
    pub fn build(store: Store, config: Arc<Config>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(config.node_timeout)
            .connect_timeout(Duration::from_millis(2000))
            // Redirects are re-validated by the guard on each hop, so refuse
            // automatic following and handle it explicitly if needed.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("FlowForge-Engine/0.1")
            .build()?;

        let guard = Arc::new(EgressGuard::new(
            config.ssrf_allow_private,
            config.ssrf_allowed_hosts.clone(),
        ));

        Ok(Self {
            http,
            guard,
            store,
            config,
        })
    }
}

pub struct NodeContext<'a> {
    pub tenant: &'a TenantContext,
    pub execution_id: uuid::Uuid,
    pub workflow_id: uuid::Uuid,
    pub node_id: &'a str,
    pub config: &'a Value,
    pub input: &'a Value,
    /// Original trigger payload, always in scope for `{{trigger.*}}` templates
    /// regardless of where the node sits in the graph.
    pub trigger: &'a Value,
    pub connectors: &'a Connectors,
}

/// Execute one node by type. `validate` / `conditional` / `parallel_split` are
/// pure logic and handled by the scheduler/engine, not here.
pub async fn execute_node(
    node_type: NodeType,
    cx: &NodeContext<'_>,
) -> Result<NodeOutput, ConnectorError> {
    match node_type {
        NodeType::TriggerWebhook => Ok(NodeOutput::new(cx.input.clone())),
        NodeType::Logger => logger::run(cx),
        NodeType::DbInsert => db_insert(cx).await,
        NodeType::Validate => validate_node(cx),
        NodeType::Conditional => evaluate_conditional(cx),
        NodeType::ParallelSplit => Ok(NodeOutput::new(cx.input.clone())),
        NodeType::Http => http::run(cx).await,
        NodeType::Slack => slack::run(cx).await,
        NodeType::Email => email::run(cx).await,
    }
}

// ---------------------------------------------------------------------------
// Pure-logic nodes
// ---------------------------------------------------------------------------

fn validate_node(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let required = cx
        .config
        .get("required")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let types = cx
        .config
        .get("types")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let mut missing = Vec::new();
    let mut wrong_type = Vec::new();

    for field in &required {
        let Some(name) = field.as_str() else { continue };
        match cx.input.get(name) {
            None | Some(Value::Null) => missing.push(name.to_string()),
            Some(v) => {
                if let Some(expected) = types.get(name).and_then(|t| t.as_str()) {
                    let ok = match expected {
                        "string" => v.is_string(),
                        "number" => v.is_number(),
                        "boolean" => v.is_boolean(),
                        "object" => v.is_object(),
                        "array" => v.is_array(),
                        _ => true,
                    };
                    if !ok {
                        wrong_type.push(
                            json!({ "field": name, "expected": expected, "actual": json_type(v) }),
                        );
                    }
                }
            }
        }
    }

    if !missing.is_empty() || !wrong_type.is_empty() {
        // Schema violations are permanent: retrying identical data is pointless.
        return Err(ConnectorError::Permanent(format!(
            "VALIDATION_FAILED missing={missing:?} type_mismatch={wrong_type:?}"
        )));
    }

    Ok(NodeOutput::new(json!({
        "valid": true,
        "checked_fields": required.len(),
        "data": cx.input,
    })))
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Minimal expression evaluation: `{"field": "amount", "op": "gt", "value": 0}`.
/// Deliberately not a scripting language — no eval, no injection surface.
fn evaluate_conditional(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let field = cx
        .config
        .get("field")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let op = cx
        .config
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or("truthy");
    let rhs = cx.config.get("value").cloned().unwrap_or(Value::Null);
    let lhs = cx.input.get(field).cloned().unwrap_or(Value::Null);

    let result = match op {
        "eq" => lhs == rhs,
        "neq" => lhs != rhs,
        "gt" | "gte" | "lt" | "lte" => {
            let a = lhs.as_f64().unwrap_or(f64::NAN);
            let b = rhs.as_f64().unwrap_or(f64::NAN);
            match op {
                "gt" => a > b,
                "gte" => a >= b,
                "lt" => a < b,
                _ => a <= b,
            }
        }
        "contains" => lhs
            .as_str()
            .zip(rhs.as_str())
            .map(|(a, b)| a.contains(b))
            .unwrap_or(false),
        "truthy" => !lhs.is_null() && lhs != Value::Bool(false),
        other => {
            return Err(ConnectorError::Permanent(format!(
                "unknown conditional op '{other}'"
            )))
        }
    };

    // `branch` is what the scheduler reads to activate only one side.
    Ok(NodeOutput::new(json!({
        "result": result,
        "branch": if result { "true" } else { "false" },
        "field": field,
    })))
}

async fn db_insert(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let id = cx
        .connectors
        .store
        .insert_ingested_record(
            cx.tenant.tenant_id,
            cx.workflow_id,
            cx.execution_id,
            cx.input,
        )
        .await?;
    Ok(NodeOutput::new(json!({
        "inserted": true,
        "record_id": id,
        "table": cx.config.get("table").and_then(|v| v.as_str()).unwrap_or("ingested_records"),
    })))
}

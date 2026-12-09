//! Structured logger node — the terminal sink of the reference flow.
//! Writes through the same sanitizer used for persistence, so it can never be
//! the path that leaks a secret into stdout.

use serde_json::{json, Value};

use super::{ConnectorError, NodeContext, NodeOutput};
use crate::security::sanitize::sanitized;

pub fn run(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let level = cx
        .config
        .get("level")
        .and_then(|v| v.as_str())
        .unwrap_or("info");
    let message = cx
        .config
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("node executed");

    let safe = sanitized(cx.input);

    match level {
        "debug" => tracing::debug!(node = cx.node_id, payload = %safe, "{message}"),
        "warn" => tracing::warn!(node = cx.node_id, payload = %safe, "{message}"),
        "error" => tracing::error!(node = cx.node_id, payload = %safe, "{message}"),
        _ => tracing::info!(node = cx.node_id, payload = %safe, "{message}"),
    }

    Ok(NodeOutput::new(json!({
        "logged": true,
        "level": level,
        "message": message,
        "summary": summarize(&safe),
    })))
}

fn summarize(v: &Value) -> Value {
    match v {
        Value::Object(m) => json!({ "keys": m.keys().cloned().collect::<Vec<_>>() }),
        other => json!({ "type": if other.is_array() { "array" } else { "scalar" } }),
    }
}

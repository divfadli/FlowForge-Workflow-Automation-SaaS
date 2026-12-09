//! Slack connector. Posts to a *local* mock sink by default so the reference
//! flow never depends on a paid third-party service during local testing.

use serde_json::{json, Value};

use super::http::render_template;
use super::{ConnectorError, NodeContext, NodeOutput};

pub async fn run(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    // Config may point at a real webhook in production; local config uses the mock.
    let url = cx
        .config
        .get("webhook_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}/slack/webhook", cx.connectors.config.mock_sink_url));

    cx.connectors.guard.assert_allowed(&url).await?;

    let channel = cx
        .config
        .get("channel")
        .and_then(|v| v.as_str())
        .unwrap_or("#general");
    let text_template = cx
        .config
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("FlowForge notification");

    let text = render_template(text_template, cx.input, cx.trigger);
    let payload = json!({
        "channel": channel,
        "text": text,
        // Slack blocks give the mock sink something realistic to record.
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
    });

    let resp = cx
        .connectors
        .http
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() || e.is_connect() {
                ConnectorError::transient(format!("slack delivery failed: {e}"))
            } else {
                ConnectorError::permanent(format!("slack request invalid: {e}"))
            }
        })?;

    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .unwrap_or_else(|_| Value::String("ok".into()));

    if status.is_success() {
        return Ok(NodeOutput::new(json!({
            "channel": channel,
            "delivered": true,
            "status": status.as_u16(),
            "response": body,
        })));
    }

    let code = status.as_u16();
    let msg = format!("slack returned {code}");
    if matches!(code, 408 | 429) || (500..=504).contains(&code) {
        Err(ConnectorError::transient(msg))
    } else {
        Err(ConnectorError::permanent(msg))
    }
}

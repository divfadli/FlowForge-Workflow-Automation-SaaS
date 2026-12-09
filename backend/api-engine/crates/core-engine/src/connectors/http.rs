//! HTTP connector with egress guarding and transient/permanent classification.
//!
//! Classification drives retry vs DLQ:
//!   * connect error / timeout / 408 / 429 / 5xx  -> Transient (retry)
//!   * 4xx (except 408/429)                       -> Permanent (straight to DLQ)
//!   * egress rejection                           -> Blocked (security, no retry)

use serde_json::{json, Value};

use super::{ConnectorError, NodeContext, NodeOutput};

pub async fn run(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let url = cx
        .config
        .get("url")
        .and_then(|v| v.as_str())
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .ok_or_else(|| ConnectorError::permanent("http node requires an http(s) 'url'"))?;

    // Fail closed: any egress rejection is a security block, never retried.
    cx.connectors.guard.assert_allowed(url).await?;

    let method = cx
        .config
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("POST")
        .to_ascii_uppercase();

    let timeout_ms = cx
        .config
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(cx.connectors.config.node_timeout.as_millis() as u64);

    let body = cx
        .config
        .get("body")
        .cloned()
        .unwrap_or_else(|| cx.input.clone());

    let mut req = match method.as_str() {
        "GET" => cx.connectors.http.get(url),
        "DELETE" => cx.connectors.http.delete(url),
        "PUT" => cx.connectors.http.put(url),
        "PATCH" => cx.connectors.http.patch(url),
        _ => cx.connectors.http.post(url),
    }
    .timeout(std::time::Duration::from_millis(timeout_ms))
    .json(&body);

    if let Some(headers) = cx.config.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            if let Some(s) = v.as_str() {
                req = req.header(k, s);
            }
        }
    }

    let resp = req.send().await.map_err(classify_send_error)?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    // Cap what we retain; large bodies belong in S3, not the step log.
    let snippet: String = text.chars().take(2000).collect();

    if status.is_success() {
        return Ok(NodeOutput::new(json!({
            "status": status.as_u16(),
            "body": snippet,
        })));
    }

    let code = status.as_u16();
    let msg = format!("upstream returned {code}: {snippet}");
    if matches!(code, 408 | 429) || (500..=504).contains(&code) {
        Err(ConnectorError::transient(msg))
    } else {
        Err(ConnectorError::permanent(msg))
    }
}

fn classify_send_error(e: reqwest::Error) -> ConnectorError {
    if e.is_timeout() {
        return ConnectorError::transient(format!("request timed out: {e}"));
    }
    if e.is_connect() {
        return ConnectorError::transient(format!("connection failed: {e}"));
    }
    ConnectorError::permanent(format!("request failed: {e}"))
}

/// Render `{{ trigger.field }}` / `{{ field }}` placeholders.
///
/// `trigger` is the execution's original payload and is always available.
/// `input` is the node's upstream output, used for bare `{{ field }}` lookups.
/// Missing paths render as empty string, never panic.
pub fn render_template(template: &str, input: &Value, trigger: &Value) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(end) = template[i + 2..].find("}}") {
                let raw = template[i + 2..i + 2 + end].trim();
                let value = match raw.strip_prefix("trigger.") {
                    Some(path) => lookup_path(trigger, path),
                    None => {
                        // Resolve against upstream first, then fall back to the
                        // trigger so a bare {{order_id}} still works.
                        let v = lookup_path(input, raw);
                        if v.is_empty() {
                            lookup_path(trigger, raw)
                        } else {
                            v
                        }
                    }
                };
                out.push_str(&value);
                i = i + 2 + end + 2;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn lookup_path(input: &Value, path: &str) -> String {
    let mut cur = input;
    for seg in path.split('.') {
        match cur.get(seg) {
            Some(v) => cur = v,
            None => return String::new(),
        }
    }
    match cur {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_known_placeholders() {
        let input = json!({"order_id": "o-42", "amount": 99.5, "customer": {"email": "a@b.c"}});
        assert_eq!(
            render_template("Order {{trigger.order_id}}", &input, &input),
            "Order o-42"
        );
        assert_eq!(
            render_template("{{ trigger.customer.email }}", &input, &input),
            "a@b.c"
        );
        assert_eq!(render_template("{{amount}}", &input, &input), "99.5");
    }

    #[test]
    fn trigger_scope_beats_upstream_for_prefixed_paths() {
        let upstream = json!({"saved": true, "record_id": "r-9"});
        let trigger = json!({"order_id": "o-7", "customer_email": "buyer@local.test"});
        // Upstream has no order_id; trigger supplies it.
        assert_eq!(
            render_template("{{trigger.order_id}}", &upstream, &trigger),
            "o-7"
        );
        // Bare paths prefer upstream, then fall back to the trigger.
        assert_eq!(render_template("{{record_id}}", &upstream, &trigger), "r-9");
        assert_eq!(
            render_template("{{customer_email}}", &upstream, &trigger),
            "buyer@local.test"
        );
    }

    #[test]
    fn missing_placeholders_render_empty() {
        let input = json!({});
        assert_eq!(render_template("x={{ nope.y }}", &input, &input), "x=");
        assert_eq!(
            render_template("no placeholders", &input, &input),
            "no placeholders"
        );
    }

    #[test]
    fn tolerates_malformed_braces() {
        let input = json!({"a": 1});
        assert_eq!(
            render_template("{{ unclosed", &input, &input),
            "{{ unclosed"
        );
        assert_eq!(render_template("}{", &input, &input), "}{");
    }
}

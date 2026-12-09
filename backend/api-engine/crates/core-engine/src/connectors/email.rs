//! Minimal SMTP client (plaintext, no AUTH) — enough to deliver to Mailpit on
//! localhost without pulling in a heavyweight mail stack.
//!
//! In production this would be replaced by an authenticated TLS submission
//! client; the connector boundary is what matters here.

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::http::render_template;
use super::{ConnectorError, NodeContext, NodeOutput};

pub async fn run(cx: &NodeContext<'_>) -> Result<NodeOutput, ConnectorError> {
    let cfg = cx.connectors.config.clone();

    let to = cx
        .config
        .get("to")
        .and_then(|v| v.as_str())
        .map(|s| render_template(s, cx.input, cx.trigger))
        .filter(|s| !s.is_empty() && s.contains('@'))
        .ok_or_else(|| ConnectorError::permanent("email node requires a valid 'to' address"))?;

    let subject = render_template(
        cx.config
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("FlowForge notification"),
        cx.input,
        cx.trigger,
    );
    let body = render_template(
        cx.config
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("(empty)"),
        cx.input,
        cx.trigger,
    );

    let addr = format!("{}:{}", cfg.smtp_host, cfg.smtp_port);
    let stream = tokio::time::timeout(std::time::Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| ConnectorError::transient("smtp connect timed out"))?
        .map_err(|e| ConnectorError::transient(format!("smtp connect failed: {e}")))?;

    let mut reader = BufReader::new(stream);

    // Greeting
    expect_code(&mut reader, "220").await?;

    // EHLO
    send(&mut reader, "EHLO flowforge.local\r\n").await?;
    read_multiline(&mut reader, "250").await?;

    // Envelope
    send(&mut reader, &format!("MAIL FROM:<{}>\r\n", cfg.smtp_from)).await?;
    expect_code(&mut reader, "250").await?;
    send(&mut reader, &format!("RCPT TO:<{to}>\r\n")).await?;
    expect_code(&mut reader, "250").await?;
    send(&mut reader, "DATA\r\n").await?;
    expect_code(&mut reader, "354").await?;

    let message = format!(
        "From: FlowForge <{from}>\r\nTo: <{to}>\r\nSubject: {subject}\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
         X-FlowForge-Execution: {exec}\r\n\r\n{body}\r\n.\r\n",
        from = cfg.smtp_from,
        exec = cx.execution_id,
    );

    send(&mut reader, &message).await?;
    expect_code(&mut reader, "250").await?;
    // Best-effort QUIT; ignore errors since delivery already succeeded.
    let _ = send(&mut reader, "QUIT\r\n").await;

    Ok(NodeOutput::new(json!({
        "delivered": true,
        "to": to,
        "subject": subject,
        "transport": "smtp",
        "server": addr,
    })))
}

async fn send(reader: &mut BufReader<TcpStream>, line: &str) -> Result<(), ConnectorError> {
    reader
        .get_mut()
        .write_all(line.as_bytes())
        .await
        .map_err(|e| ConnectorError::transient(format!("smtp write failed: {e}")))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| ConnectorError::transient(format!("smtp flush failed: {e}")))?;
    Ok(())
}

async fn read_line(reader: &mut BufReader<TcpStream>) -> Result<String, ConnectorError> {
    let mut buf = String::new();
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_line(&mut buf),
    )
    .await
    .map_err(|_| ConnectorError::transient("smtp read timed out"))?
    .map_err(|e| ConnectorError::transient(format!("smtp read failed: {e}")))?;
    if n == 0 {
        return Err(ConnectorError::transient("smtp connection closed"));
    }
    Ok(buf)
}

async fn expect_code(reader: &mut BufReader<TcpStream>, code: &str) -> Result<(), ConnectorError> {
    let line = read_line(reader).await?;
    if line.starts_with(code) {
        Ok(())
    } else {
        Err(ConnectorError::transient(format!(
            "smtp expected {code}, got: {}",
            line.trim()
        )))
    }
}

/// 250- continuation lines end with `250 ` (space, not dash).
async fn read_multiline(
    reader: &mut BufReader<TcpStream>,
    code: &str,
) -> Result<(), ConnectorError> {
    loop {
        let line = read_line(reader).await?;
        if line.starts_with(&format!("{code} ")) {
            return Ok(());
        }
        if !line.starts_with(&format!("{code}-")) {
            return Err(ConnectorError::transient(format!(
                "smtp multiline failed: {}",
                line.trim()
            )));
        }
    }
}

#[allow(dead_code)]
fn _unused(_v: &Value) {}

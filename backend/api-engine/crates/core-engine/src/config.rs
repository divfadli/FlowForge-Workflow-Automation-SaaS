//! Runtime configuration, sourced from the environment (`.env` in local dev).

use std::time::Duration;

use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct Config {
    pub app_env: String,
    pub bind_addr: String,
    pub database_url: String,
    pub nats_url: String,
    pub redis_url: String,

    pub s3_endpoint: String,
    pub s3_region: String,
    pub s3_bucket: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,

    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_from: String,
    pub mock_sink_url: String,

    /// 32-byte AES-256-GCM master key (KEK) for envelope encryption.
    pub master_key: [u8; 32],

    pub webhook_timestamp_tolerance_secs: u64,
    pub max_body_bytes: usize,
    pub rate_limit_per_minute: u64,
    pub idempotency_ttl_secs: u64,
    pub node_timeout: Duration,
    pub worker_global_concurrency: usize,
    pub retry: RetryPolicy,

    pub ssrf_allow_private: bool,
    pub ssrf_allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl RetryPolicy {
    /// `delay = min(max_delay, base_delay * 2^attempt) + jitter`
    pub fn delay_for(&self, attempt: u32) -> Duration {
        let exp = self.base_delay_ms.saturating_mul(1u64 << attempt.min(10));
        let capped = exp.min(self.max_delay_ms);
        // Full jitter avoids thundering herds when many nodes fail together.
        let jitter = if capped > 0 {
            rand::Rng::gen_range(&mut rand::thread_rng(), 0..=(capped / 4).max(1))
        } else {
            0
        };
        Duration::from_millis(capped + jitter)
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    match std::env::var(key) {
        Ok(v) => v.parse().unwrap_or(default),
        Err(_) => default,
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let master_b64 = std::env::var("FF_MASTER_KEY")
            .context("FF_MASTER_KEY is required (base64, 32 bytes)")?;
        let master_raw = base64_decode(&master_b64)?;
        let master_key: [u8; 32] = master_raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("FF_MASTER_KEY must decode to exactly 32 bytes"))?;

        Ok(Self {
            app_env: env_or("APP_ENV", "local"),
            bind_addr: env_or("BIND_ADDR", "127.0.0.1:8080"),
            database_url: std::env::var("DATABASE_URL").context("DATABASE_URL is required")?,
            nats_url: env_or("NATS_URL", "nats://127.0.0.1:4222"),
            redis_url: env_or("REDIS_URL", "redis://127.0.0.1:6379"),

            s3_endpoint: env_or("S3_ENDPOINT", "http://127.0.0.1:9000"),
            s3_region: env_or("S3_REGION", "us-east-1"),
            s3_bucket: env_or("S3_BUCKET", "flowforge-payloads"),
            s3_access_key: env_or("S3_ACCESS_KEY", "minioadmin"),
            s3_secret_key: env_or("S3_SECRET_KEY", "minioadmin"),

            smtp_host: env_or("SMTP_HOST", "127.0.0.1"),
            smtp_port: env_parse("SMTP_PORT", 1025),
            smtp_from: env_or("SMTP_FROM", "flowforge@local.test"),
            mock_sink_url: env_or("MOCK_SINK_URL", "http://127.0.0.1:8090"),

            master_key,

            webhook_timestamp_tolerance_secs: env_parse("WEBHOOK_TIMESTAMP_TOLERANCE_SECS", 300),
            max_body_bytes: env_parse("MAX_BODY_BYTES", 1024 * 1024),
            rate_limit_per_minute: env_parse("RATE_LIMIT_PER_MINUTE", 300),
            idempotency_ttl_secs: env_parse("IDEMPOTENCY_TTL_SECS", 86_400),
            node_timeout: Duration::from_millis(env_parse("NODE_TIMEOUT_MS", 5_000)),
            worker_global_concurrency: env_parse("WORKER_GLOBAL_CONCURRENCY", 32),
            retry: RetryPolicy {
                max_attempts: env_parse("RETRY_MAX_ATTEMPTS", 3),
                base_delay_ms: env_parse("RETRY_BASE_DELAY_MS", 200),
                max_delay_ms: env_parse("RETRY_MAX_DELAY_MS", 5_000),
            },

            ssrf_allow_private: env_parse("SSRF_ALLOW_PRIVATE", false),
            ssrf_allowed_hosts: env_or("SSRF_ALLOWED_HOSTS", "")
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }

    pub fn is_local(&self) -> bool {
        self.app_env == "local"
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .context("FF_MASTER_KEY is not valid base64")
}

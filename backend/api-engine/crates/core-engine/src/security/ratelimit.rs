//! Redis-backed per-tenant rate limiter and idempotency store.
//!
//! Both use single round-trips and Lua scripts so they are atomic under
//! concurrency (the LOCAL-03 / LOCAL-05 tests hammer these paths).

use redis::aio::ConnectionManager;
use redis::AsyncCommands;

use crate::error::{AppError, AppResult};

/// Outcome of an idempotency claim.
#[derive(Debug, PartialEq, Eq)]
pub enum Idempotency {
    /// First time this key was seen; caller owns the work.
    Fresh,
    /// Already claimed; caller must short-circuit (return the original run).
    Duplicate,
}

#[derive(Clone)]
pub struct RateLimiter {
    redis: ConnectionManager,
    per_minute: u64,
}

impl RateLimiter {
    pub fn new(redis: ConnectionManager, per_minute: u64) -> Self {
        Self { redis, per_minute }
    }

    /// Fixed-window counter. Returns Err(RateLimited) when the tenant is over
    /// budget. Window key expires after 60s so counters self-heal.
    pub async fn check(&self, tenant_id: &str) -> AppResult<()> {
        let window = chrono::Utc::now().timestamp() / 60;
        let key = format!("ratelimit:{tenant_id}:{window}");

        let mut conn = self.redis.clone();
        let count: u64 = redis::Script::new(
            r#"
            local c = redis.call('INCR', KEYS[1])
            if c == 1 then redis.call('EXPIRE', KEYS[1], 60) end
            return c
            "#,
        )
        .key(key)
        .invoke_async(&mut conn)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("redis rate limit failed: {e}")))?;

        if count > self.per_minute {
            return Err(AppError::RateLimited);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct IdempotencyStore {
    redis: ConnectionManager,
    ttl_secs: u64,
}

impl IdempotencyStore {
    pub fn new(redis: ConnectionManager, ttl_secs: u64) -> Self {
        Self { redis, ttl_secs }
    }

    /// Atomically claim a key. `SET NX EX` is the whole mechanism: the first
    /// writer wins, everyone else sees Duplicate.
    pub async fn claim(&self, tenant_id: &str, key: &str) -> AppResult<Idempotency> {
        let redis_key = format!("idem:{tenant_id}:{key}");
        let mut conn = self.redis.clone();

        let set: Option<String> = redis::cmd("SET")
            .arg(&redis_key)
            .arg("1")
            .arg("NX")
            .arg("EX")
            .arg(self.ttl_secs)
            .query_async(&mut conn)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("redis idempotency failed: {e}")))?;

        Ok(if set.is_some() {
            Idempotency::Fresh
        } else {
            Idempotency::Duplicate
        })
    }

    /// Release a claim when the request fails *before* persisting (so the
    /// client can legitimately retry). Never call this after a successful run.
    pub async fn release(&self, tenant_id: &str, key: &str) -> AppResult<()> {
        let redis_key = format!("idem:{tenant_id}:{key}");
        let mut conn = self.redis.clone();
        let _: i64 = conn
            .del(&redis_key)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("redis del failed: {e}")))?;
        Ok(())
    }
}

/// Connect with a managed connection (auto-reconnect) rather than a bare
/// multiplexed connection, so a Redis restart does not poison the process.
pub async fn connect(redis_url: &str) -> anyhow::Result<ConnectionManager> {
    let client = redis::Client::open(redis_url)?;
    Ok(ConnectionManager::new(client).await?)
}

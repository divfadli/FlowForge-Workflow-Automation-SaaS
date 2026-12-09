//! Security module: every trust boundary lives here.
//!
//!   `auth`      -> API key middleware, TenantContext injection
//!   `signature` -> HMAC-SHA256 webhook verification + replay window
//!   `crypto`    -> envelope encryption (KEK/DEK) + hashing
//!   `sanitize`  -> recursive secret redaction
//!   `ssrf`      -> egress guard for outbound connectors
//!   `ratelimit` -> Redis rate limiting + idempotency
//!
//! `TenantContext` is defined here and injected by the auth middleware; every
//! repository function requires it so an unscoped query cannot be written by
//! accident.

pub mod auth;
pub mod crypto;
pub mod ratelimit;
pub mod sanitize;
pub mod signature;
pub mod ssrf;

use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct TenantContext {
    pub tenant_id: Uuid,
    pub slug: String,
    pub plan_tier: String,
    pub max_concurrency: i32,
}

impl TenantContext {
    /// Tenant id as the text form used in NATS subjects and log fields.
    pub fn id_str(&self) -> String {
        self.tenant_id.to_string()
    }
}

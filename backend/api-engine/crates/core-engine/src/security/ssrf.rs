//! SSRF / egress guard for every outbound connector (TRD §6).
//!
//! Defence in depth:
//!   1. Scheme allowlist (http/https only).
//!   2. Hostname allowlist — only honoured in local dev, and only for hosts the
//!      operator explicitly listed (the mock sinks).
//!   3. DNS resolution *before* connecting, then every resolved address is
//!      classified against private / loopback / link-local / metadata ranges.
//!   4. The validated IP is pinned into the HTTP client, closing the
//!      DNS-rebinding TOCTOU window between check and connect.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::{Host, Url};

use crate::error::{AppError, AppResult};

// 169.254.169.254 = AWS/GCP/Azure IMDS. Also cover the whole link-local block.
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("only http/https URLs may be fetched")]
    BadScheme,
    #[error("URL has no host")]
    NoHost,
    #[error("connection to private or internal address {0} is blocked")]
    BlockedAddress(IpAddr),
    #[error("host '{0}' could not be resolved")]
    Unresolvable(String),
}

/// Classify an IP. Kept separate from async resolution so it is exhaustively
/// unit-testable.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()            // 127.0.0.0/8
        || ip.is_private()      // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()   // 169.254.0.0/16
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()  // 0.0.0.0/8
        || ip == METADATA_V4
        || ip.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)      // 192.0.0/24 IETF
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))  // benchmarking
        || (o[0] == 240) // 240/4 reserved
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg = ip.segments();
    // fc00::/7 unique-local
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 link-local
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96 -> re-check the embedded v4 address.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    false
}

#[derive(Debug, Clone)]
pub struct EgressGuard {
    /// Local-only escape hatch. Never enable outside local development.
    allow_private: bool,
    allow_hosts: Vec<String>,
}

impl EgressGuard {
    pub fn new(allow_private: bool, allow_hosts: Vec<String>) -> Self {
        Self {
            allow_private,
            allow_hosts: allow_hosts
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
        }
    }

    fn host_allowlisted(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.allow_hosts.iter().any(|a| a == &h)
    }

    fn static_check(&self, url: &Url) -> Result<(), SsrfError> {
        match url.scheme() {
            "http" | "https" => {}
            _ => return Err(SsrfError::BadScheme),
        }
        let host = url.host().ok_or(SsrfError::NoHost)?;
        let host_str = match &host {
            Host::Domain(d) => d.to_string(),
            Host::Ipv4(v4) => IpAddr::V4(*v4).to_string(),
            Host::Ipv6(v6) => IpAddr::V6(*v6).to_string(),
        };

        // Allowlisted hosts bypass the private-range check by design.
        if self.allow_private && self.host_allowlisted(&host_str) {
            return Ok(());
        }

        // A literal IP needs no DNS resolution.
        if let Host::Ipv4(v4) = host {
            if is_blocked_ip(IpAddr::V4(v4)) {
                return Err(SsrfError::BlockedAddress(IpAddr::V4(v4)));
            }
        }
        if let Host::Ipv6(v6) = host {
            if is_blocked_ip(IpAddr::V6(v6)) {
                return Err(SsrfError::BlockedAddress(IpAddr::V6(v6)));
            }
        }
        Ok(())
    }

    /// Full check: validate scheme/host, then resolve and classify every
    /// candidate address. Returns the pinned address the connector must use.
    pub async fn check(&self, raw_url: &str) -> Result<Option<SocketAddr>, SsrfError> {
        let url = Url::parse(raw_url).map_err(|_| SsrfError::NoHost)?;
        self.static_check(&url)?;

        // Non-IP host that is allowlisted: no pinning, allow normal resolution.
        if let Some(host) = url.host_str() {
            if self.allow_private && self.host_allowlisted(host) {
                return Ok(None);
            }
        }

        // Literal IP already validated.
        if matches!(url.host(), Some(Host::Ipv4(_)) | Some(Host::Ipv6(_))) {
            return Ok(None);
        }

        let host = url.host_str().ok_or(SsrfError::NoHost)?;
        let port = url.port_or_known_default().unwrap_or(80);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| SsrfError::Unresolvable(host.to_string()))?
            .collect();

        if addrs.is_empty() {
            return Err(SsrfError::Unresolvable(host.to_string()));
        }
        // Every candidate must be public; one private answer is enough to block
        // (defeats a resolver that returns a mix to slip past the check).
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(SsrfError::BlockedAddress(addr.ip()));
            }
        }
        Ok(Some(addrs[0]))
    }

    /// Connector-facing helper: returns the URL that is safe to request.
    pub async fn assert_allowed(&self, raw_url: &str) -> AppResult<Url> {
        match self.check(raw_url).await {
            Ok(_) => {
                Url::parse(raw_url).map_err(|_| AppError::BadRequest("invalid outbound URL".into()))
            }
            Err(e) => {
                // Never echo the target to the client on a security rejection.
                tracing::warn!(url = %redact_url(raw_url), error = %e, "egress blocked");
                Err(AppError::Forbidden(
                    "outbound request blocked by egress policy",
                ))
            }
        }
    }
}

/// Strip userinfo/query from a URL before logging it.
pub fn redact_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.to_string()
        }
        Err(_) => "<unparseable-url>".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> EgressGuard {
        EgressGuard::new(false, vec![])
    }

    #[test]
    fn blocks_loopback_and_private_v4() {
        for ip in [
            "127.0.0.1",
            "127.10.0.5",
            "10.0.0.5",
            "172.16.4.4",
            "172.31.255.1",
            "192.168.1.10",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.1.1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }
    }

    #[test]
    fn allows_public_v4() {
        for ip in ["8.8.8.8", "1.1.1.1", "203.0.113.9"] {
            // 203.0.113.0/24 is documentation range -> blocked by design.
            let blocked = is_blocked_ip(ip.parse().unwrap());
            if ip.starts_with("203.0.113") {
                assert!(blocked, "{ip} is documentation range");
            } else {
                assert!(!blocked, "{ip} must be allowed");
            }
        }
    }

    #[test]
    fn blocks_private_and_loopback_v6() {
        for ip in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }
        assert!(!is_blocked_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn blocks_private_literal_urls() {
        for url in [
            "http://127.0.0.1:8080/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.1.2.3/",
            "http://192.168.0.1/",
            "http://[::1]/",
            "http://0.0.0.0:9000/",
        ] {
            let err = guard().check(url).await.unwrap_err();
            assert!(
                matches!(err, SsrfError::BlockedAddress(_)),
                "{url} -> {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_non_http_schemes() {
        for url in ["file:///etc/passwd", "gopher://x/", "ftp://x/", "dict://x/"] {
            assert_eq!(
                guard().check(url).await.unwrap_err(),
                SsrfError::BadScheme,
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn allowlist_unblocks_registered_local_host_only() {
        let g = EgressGuard::new(true, vec!["127.0.0.1".into(), "mock-sink".into()]);
        assert!(g.check("http://127.0.0.1:8090/slack/webhook").await.is_ok());
        // A different loopback host is still blocked.
        assert!(g.check("http://127.0.0.2:8090/").await.is_err());
        // A public hostname is still allowed (allowlist is for private bypass only).
        assert!(g
            .static_check(&Url::parse("https://example.com/").unwrap())
            .is_ok());
    }

    #[tokio::test]
    async fn allowlist_is_ignored_when_flag_is_off() {
        let g = EgressGuard::new(false, vec!["127.0.0.1".into()]);
        assert!(g.check("http://127.0.0.1:8090/").await.is_err());
    }

    #[test]
    fn redacts_credentials_in_logs() {
        let out = redact_url("https://user:pass@example.com/hook?token=abc");
        assert!(!out.contains("pass"));
        assert!(!out.contains("token="));
        assert!(out.contains("example.com"));
    }
}

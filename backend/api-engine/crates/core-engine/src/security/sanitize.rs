//! Recursive JSON sanitizer.
//!
//! Runs *before* anything is written to `node_execution_steps`, logged, or
//! pushed over the WebSocket, so sensitive values have exactly one choke point.
//! Masks by key name (case/format insensitive) and, defensively, by value shape
//! (e.g. bearer tokens that leak into an innocuous key like `headers.detail`).

use serde_json::{Map, Value};

pub const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "auth",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "client_secret",
    "client-secret",
    "private_key",
    "private-key",
    "cookie",
    "set-cookie",
    "signature",
    "x-hub-signature-256",
    "session",
    "credential",
    "credentials",
];

const SECRET_VALUE_PREFIXES: &[&str] = &[
    "bearer ", "basic ", "sk_live_", "sk_test_", "whsec_", "ghp_", "xoxb-",
];

fn normalized(key: &str) -> String {
    key.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

pub fn is_sensitive_key(key: &str) -> bool {
    let k = normalized(key);
    SENSITIVE_KEYS.iter().any(|s| k == *s || k.contains(s))
}

fn looks_like_secret(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    SECRET_VALUE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Redact a JSON value in place.
pub fn sanitize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String(REDACTED.into());
                    continue;
                }
                sanitize(v);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(sanitize),
        Value::String(s) if looks_like_secret(s) => {
            *s = REDACTED.into();
        }
        _ => {}
    }
}

/// Convenience: sanitize a clone, leaving the original intact.
pub fn sanitized(value: &Value) -> Value {
    let mut v = value.clone();
    sanitize(&mut v);
    v
}

/// Build an object from pairs, dropping nothing but redacting sensitive values.
pub fn sanitized_object(pairs: impl IntoIterator<Item = (String, Value)>) -> Value {
    let mut map = Map::new();
    for (k, v) in pairs {
        let redact = is_sensitive_key(&k);
        map.insert(
            k,
            if redact {
                Value::String(REDACTED.into())
            } else {
                sanitized(&v)
            },
        );
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_top_level_secret_keys() {
        let mut v = json!({
            "user": "bob",
            "password": "hunter2",
            "api_key": "abc123",
            "Authorization": "Bearer xyz"
        });
        sanitize(&mut v);
        assert_eq!(v["user"], "bob");
        assert_eq!(v["password"], REDACTED);
        assert_eq!(v["api_key"], REDACTED);
        assert_eq!(v["Authorization"], REDACTED);
    }

    #[test]
    fn redacts_nested_and_in_arrays() {
        let mut v = json!({
            "connector": { "headers": { "X-Api-Key": "k" }, "body": { "ok": 1 } },
            "batch": [ { "token": "t" }, { "note": "fine" } ]
        });
        sanitize(&mut v);
        assert_eq!(v["connector"]["headers"]["X-Api-Key"], REDACTED);
        assert_eq!(v["connector"]["body"]["ok"], 1);
        assert_eq!(v["batch"][0]["token"], REDACTED);
        assert_eq!(v["batch"][1]["note"], "fine");
    }

    #[test]
    fn redacts_secret_shaped_values_under_innocuous_keys() {
        let mut v = json!({ "detail": "Bearer eyJhbGciOi...", "note": "hello" });
        sanitize(&mut v);
        assert_eq!(v["detail"], REDACTED);
        assert_eq!(v["note"], "hello");
    }

    #[test]
    fn leaves_clean_payload_untouched() {
        let original = json!({ "order_id": "o-1", "amount": 99.5, "items": [1, 2] });
        let mut v = original.clone();
        sanitize(&mut v);
        assert_eq!(v, original);
    }

    #[test]
    fn client_secret_and_cookies_are_covered() {
        for key in [
            "client_secret",
            "Cookie",
            "set_cookie",
            "private_key",
            "refresh_token",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
        for key in ["order_id", "amount", "customer_email", "channel"] {
            assert!(!is_sensitive_key(key), "{key} should not be sensitive");
        }
    }
}

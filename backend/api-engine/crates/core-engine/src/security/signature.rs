//! HMAC-SHA256 webhook signature verification with replay-window enforcement.
//!
//! Contract (TRD §5.1):
//!   X-Hub-Signature-256: sha256=<hex hmac>
//!   X-Timestamp:         <unix seconds>
//!   signed payload:      "{timestamp}.{raw_body}"
//!
//! Signing the timestamp together with the body is what makes the ±300s window
//! meaningful: an attacker cannot re-use an old signature with a fresh header.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureError {
    MissingHeader,
    MalformedHeader,
    TimestampOutsideTolerance,
    Mismatch,
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::MissingHeader => "missing signature header",
            Self::MalformedHeader => "malformed signature header",
            Self::TimestampOutsideTolerance => "timestamp outside tolerance window",
            Self::Mismatch => "signature mismatch",
        };
        f.write_str(s)
    }
}

pub fn compute_signature(secret: &[u8], timestamp: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Verify a webhook request. Pure function -> trivially unit-testable.
pub fn verify_signature(
    secret: &[u8],
    signature_header: Option<&str>,
    timestamp_header: Option<&str>,
    body: &[u8],
    tolerance_secs: u64,
    now_unix: u64,
) -> Result<(), SignatureError> {
    let sig = signature_header.ok_or(SignatureError::MissingHeader)?;
    let ts = timestamp_header.ok_or(SignatureError::MissingHeader)?;

    // Timestamp freshness (replay defence).
    let ts_secs: i128 = ts.parse().map_err(|_| SignatureError::MalformedHeader)?;
    let skew = (now_unix as i128 - ts_secs).abs();
    if skew > tolerance_secs as i128 {
        return Err(SignatureError::TimestampOutsideTolerance);
    }

    let expected = compute_signature(secret, ts, body);
    let provided = sig.trim();
    if expected.len() != provided.len() {
        return Err(SignatureError::MalformedHeader);
    }
    // Constant-time comparison to avoid leaking the correct prefix.
    if expected.as_bytes().ct_eq(provided.as_bytes()).into() {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"whsec_test";
    const NOW: u64 = 1_800_000_000;

    fn sign(ts: u64) -> String {
        compute_signature(SECRET, &ts.to_string(), br#"{"a":1}"#)
    }

    #[test]
    fn accepts_valid_signature() {
        let ts = NOW.to_string();
        assert_eq!(
            verify_signature(SECRET, Some(&sign(NOW)), Some(&ts), br#"{"a":1}"#, 300, NOW),
            Ok(())
        );
    }

    #[test]
    fn rejects_tampered_body() {
        let ts = NOW.to_string();
        assert_eq!(
            verify_signature(SECRET, Some(&sign(NOW)), Some(&ts), br#"{"a":2}"#, 300, NOW),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn rejects_wrong_secret() {
        let ts = NOW.to_string();
        let sig = compute_signature(b"other", &ts, br#"{"a":1}"#);
        assert_eq!(
            verify_signature(SECRET, Some(&sig), Some(&ts), br#"{"a":1}"#, 300, NOW),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn rejects_stale_timestamp_even_with_valid_signature() {
        let old = NOW - 400;
        let ts = old.to_string();
        assert_eq!(
            verify_signature(SECRET, Some(&sign(old)), Some(&ts), br#"{"a":1}"#, 300, NOW),
            Err(SignatureError::TimestampOutsideTolerance)
        );
    }

    #[test]
    fn accepts_just_inside_tolerance() {
        let old = NOW - 299;
        let ts = old.to_string();
        assert_eq!(
            verify_signature(SECRET, Some(&sign(old)), Some(&ts), br#"{"a":1}"#, 300, NOW),
            Ok(())
        );
    }

    #[test]
    fn rejects_missing_headers() {
        assert_eq!(
            verify_signature(SECRET, None, Some("123"), b"x", 300, NOW),
            Err(SignatureError::MissingHeader)
        );
    }

    #[test]
    fn signature_cannot_be_replayed_with_new_timestamp() {
        // Attacker re-uses an old signature but sets a fresh X-Timestamp.
        let old_sig = sign(NOW - 1000);
        assert_eq!(
            verify_signature(
                SECRET,
                Some(&old_sig),
                Some(&NOW.to_string()),
                br#"{"a":1}"#,
                300,
                NOW
            ),
            Err(SignatureError::Mismatch)
        );
    }
}

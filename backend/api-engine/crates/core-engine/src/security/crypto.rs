//! Envelope encryption (AES-256-GCM).
//!
//! Layout on disk, per secret:
//!   DEK        = 32 random bytes (never persisted in the clear)
//!   dek_nonce  = 12 bytes
//!   dek_ct     = AES-GCM(KEK, dek_nonce, DEK, aad = tenant_id)
//!   val_nonce  = 12 bytes
//!   val_ct     = AES-GCM(DEK, val_nonce, VALUE, aad = key_name)
//!
//! Binding the tenant id into the DEK's AAD prevents a row from being copied
//! onto another tenant, and key_name AAD prevents value swapping between keys.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand::RngCore;

use crate::error::{AppError, AppResult};

pub const NONCE_LEN: usize = 12;

#[derive(Debug, Clone)]
pub struct SealedSecret {
    pub dek_nonce: Vec<u8>,
    pub dek_ct: Vec<u8>,
    pub value_nonce: Vec<u8>,
    pub value_ct: Vec<u8>,
}

pub struct Envelope {
    kek: Aes256Gcm,
}

// Aes256Gcm holds only the expanded key bytes, so cloning is cheap and safe.
impl Clone for Envelope {
    fn clone(&self) -> Self {
        Self {
            kek: self.kek.clone(),
        }
    }
}

impl Envelope {
    pub fn new(master_key: &[u8; 32]) -> Self {
        Self {
            kek: Aes256Gcm::new(master_key.into()),
        }
    }

    fn random_nonce() -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut n);
        n
    }

    pub fn seal(
        &self,
        tenant_id: &str,
        key_name: &str,
        plaintext: &[u8],
    ) -> AppResult<SealedSecret> {
        // Fresh DEK per secret: compromise of one value cannot unlock siblings.
        let mut dek_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek_bytes);

        let dek_nonce = Self::random_nonce();
        let dek_ct = self
            .kek
            .encrypt(
                Nonce::from_slice(&dek_nonce),
                Payload {
                    msg: &dek_bytes,
                    aad: tenant_id.as_bytes(),
                },
            )
            .map_err(|_| AppError::Internal(anyhow::anyhow!("dek encryption failed")))?;

        let dek = Aes256Gcm::new((&dek_bytes).into());
        let value_nonce = Self::random_nonce();
        let value_ct = dek
            .encrypt(
                Nonce::from_slice(&value_nonce),
                Payload {
                    msg: plaintext,
                    aad: key_name.as_bytes(),
                },
            )
            .map_err(|_| AppError::Internal(anyhow::anyhow!("value encryption failed")))?;

        Ok(SealedSecret {
            dek_nonce: dek_nonce.to_vec(),
            dek_ct,
            value_nonce: value_nonce.to_vec(),
            value_ct,
        })
    }

    pub fn open(
        &self,
        tenant_id: &str,
        key_name: &str,
        dek_nonce: &[u8],
        dek_ct: &[u8],
        value_nonce: &[u8],
        value_ct: &[u8],
    ) -> AppResult<Vec<u8>> {
        if dek_nonce.len() != NONCE_LEN || value_nonce.len() != NONCE_LEN {
            return Err(AppError::Internal(anyhow::anyhow!("invalid nonce length")));
        }
        let dek_bytes = self
            .kek
            .decrypt(
                Nonce::from_slice(dek_nonce),
                Payload {
                    msg: dek_ct,
                    aad: tenant_id.as_bytes(),
                },
            )
            .map_err(|_| {
                AppError::Forbidden("secret integrity check failed (wrong tenant or key)")
            })?;

        let dek = Aes256Gcm::new_from_slice(&dek_bytes)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid dek")))?;

        dek.decrypt(
            Nonce::from_slice(value_nonce),
            Payload {
                msg: value_ct,
                aad: key_name.as_bytes(),
            },
        )
        .map_err(|_| AppError::Forbidden("secret decryption failed (tampered or wrong key)"))
    }
}

/// SHA-256 hex digest, used for API key hashing (never store raw keys).
pub fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope() -> Envelope {
        Envelope::new(&[7u8; 32])
    }

    #[test]
    fn round_trips() {
        let env = envelope();
        let sealed = env
            .seal("tenant-a", "slack_secret", b"super-secret")
            .unwrap();
        let out = env
            .open(
                "tenant-a",
                "slack_secret",
                &sealed.dek_nonce,
                &sealed.dek_ct,
                &sealed.value_nonce,
                &sealed.value_ct,
            )
            .unwrap();
        assert_eq!(out, b"super-secret");
    }

    #[test]
    fn nonce_and_ciphertext_are_random_per_seal() {
        let env = envelope();
        let a = env.seal("t", "k", b"same").unwrap();
        let b = env.seal("t", "k", b"same").unwrap();
        assert_ne!(a.value_ct, b.value_ct);
        assert_ne!(a.dek_ct, b.dek_ct);
    }

    #[test]
    fn rejects_cross_tenant_move() {
        let env = envelope();
        let sealed = env.seal("tenant-a", "k", b"v").unwrap();
        // Same ciphertext, different tenant AAD -> must fail.
        assert!(env
            .open(
                "tenant-b",
                "k",
                &sealed.dek_nonce,
                &sealed.dek_ct,
                &sealed.value_nonce,
                &sealed.value_ct
            )
            .is_err());
    }

    #[test]
    fn rejects_wrong_key_name() {
        let env = envelope();
        let sealed = env.seal("t", "slack_secret", b"v").unwrap();
        assert!(env
            .open(
                "t",
                "smtp_password",
                &sealed.dek_nonce,
                &sealed.dek_ct,
                &sealed.value_nonce,
                &sealed.value_ct
            )
            .is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let env = envelope();
        let mut sealed = env.seal("t", "k", b"v").unwrap();
        sealed.value_ct[0] ^= 0xff;
        assert!(env
            .open(
                "t",
                "k",
                &sealed.dek_nonce,
                &sealed.dek_ct,
                &sealed.value_nonce,
                &sealed.value_ct
            )
            .is_err());
    }

    #[test]
    fn api_key_hash_is_stable() {
        assert_eq!(sha256_hex("abc"), sha256_hex("abc"));
        assert_ne!(sha256_hex("abc"), sha256_hex("abd"));
    }
}

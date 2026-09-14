//! Client-side UnlockBlob seal (Phase 7 / ADR-022).

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use dmc_protocol::{
    unlock_blob_aad, UnlockBlob, UNLOCK_BLOB_NONCE_LEN, UNLOCK_BLOB_VERSION, UNLOCK_MATERIAL_LEN,
};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

const BINDING_KEY_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct BindingKey([u8; BINDING_KEY_LEN]);

impl BindingKey {
    fn from_slice(key: &[u8; BINDING_KEY_LEN]) -> Self {
        Self(*key)
    }
}

pub fn seal_unlock_blob(
    session_id: &str,
    binding_key: &[u8; BINDING_KEY_LEN],
    material: &[u8; UNLOCK_MATERIAL_LEN],
) -> Result<UnlockBlob, String> {
    let key = BindingKey::from_slice(binding_key);
    let cipher = Aes256Gcm::new_from_slice(key.0.as_slice())
        .map_err(|_| "unlock cipher".to_string())?;
    let mut nonce = [0u8; UNLOCK_BLOB_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = unlock_blob_aad(UNLOCK_BLOB_VERSION, session_id);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: material,
                aad: &aad,
            },
        )
        .map_err(|_| "unlock blob seal failed".to_string())?;
    Ok(UnlockBlob {
        version: UNLOCK_BLOB_VERSION,
        session_id: session_id.into(),
        nonce,
        ciphertext,
    })
}

pub fn create_unlock_blob(
    session_id: &str,
    unlock_binding_key: &[u8; 32],
    material: &[u8; 32],
) -> Result<UnlockBlob, String> {
    seal_unlock_blob(session_id, unlock_binding_key, material)
}

pub fn parse_binding_key_hex(hex_s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_s.trim()).map_err(|e| e.to_string())?;
    raw.try_into()
        .map_err(|_| "unlock_binding_key_hex must be 32 bytes".to_string())
}

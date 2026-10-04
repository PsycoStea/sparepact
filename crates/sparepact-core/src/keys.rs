use std::fmt;

use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

const BLOCK_KEY_CONTEXT: &str = "sparepact 2026-10-04 block key v1";

/// The account's master key. Created on the user's device and never sent
/// anywhere unencrypted (DESIGN.md §2). Wiped from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn generate() -> Self {
        Self(random_bytes())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Each block gets its own key, derived from the master key and the
    /// block's random ID, so no two blocks ever share a key.
    pub(crate) fn block_key(&self, block_id: &[u8; 16]) -> chacha20poly1305::Key {
        let mut material = [0u8; 48];
        material[..32].copy_from_slice(&self.0);
        material[32..].copy_from_slice(block_id);
        let key = blake3::derive_key(BLOCK_KEY_CONTEXT, &material);
        material.zeroize();
        *chacha20poly1305::Key::from_slice(&key)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

/// Cryptographically random bytes from the OS.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

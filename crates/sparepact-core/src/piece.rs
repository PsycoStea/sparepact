//! Piece format: `payload || footer`.
//!
//! The footer goes at the end so pieces can be written in one streaming pass.
//!
//! ```text
//! off len field
//!   0   4 magic "SPPF"
//!   4   1 format version (1)
//!   5   1 algorithm suite
//!   6   1 piece index (0..16; 0..10 data, 10..16 parity)
//!   7   1 data shards (10)
//!   8   1 parity shards (6)
//!   9   1 reserved (0)
//!  10   4 stripe length (u32 LE)
//!  14  16 block ID
//!  30  19 STREAM nonce prefix
//!  49   8 sealed length (u64 LE): bytes of ciphertext before padding
//!  57   8 payload length (u64 LE)
//!  65  32 BLAKE3 of payload (storage-check root, DESIGN.md §5)
//!  97   8 first 8 bytes of BLAKE3 of footer bytes 0..97
//! ```

use std::io::{Read, Seek, SeekFrom};

use crate::{
    Error, Result,
    suite::{DATA_SHARDS, PARITY_SHARDS, SUITE_V1, TOTAL_SHARDS},
};

pub const FOOTER_MAGIC: &[u8; 4] = b"SPPF";
pub const FORMAT_VERSION: u8 = 1;
pub const FOOTER_LEN: usize = 105;
pub const NONCE_PREFIX_LEN: usize = 19;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Footer {
    pub suite: u8,
    pub index: u8,
    pub data_shards: u8,
    pub parity_shards: u8,
    pub stripe_len: u32,
    pub block_id: [u8; 16],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub sealed_len: u64,
    pub payload_len: u64,
    pub payload_hash: blake3::Hash,
}

impl Footer {
    pub fn to_bytes(&self) -> [u8; FOOTER_LEN] {
        let mut b = [0u8; FOOTER_LEN];
        b[0..4].copy_from_slice(FOOTER_MAGIC);
        b[4] = FORMAT_VERSION;
        b[5] = self.suite;
        b[6] = self.index;
        b[7] = self.data_shards;
        b[8] = self.parity_shards;
        b[10..14].copy_from_slice(&self.stripe_len.to_le_bytes());
        b[14..30].copy_from_slice(&self.block_id);
        b[30..49].copy_from_slice(&self.nonce_prefix);
        b[49..57].copy_from_slice(&self.sealed_len.to_le_bytes());
        b[57..65].copy_from_slice(&self.payload_len.to_le_bytes());
        b[65..97].copy_from_slice(self.payload_hash.as_bytes());
        let check = blake3::hash(&b[..97]);
        b[97..105].copy_from_slice(&check.as_bytes()[..8]);
        b
    }

    pub fn from_bytes(b: &[u8; FOOTER_LEN]) -> Result<Self> {
        let bad = |m: &str| Err(Error::InvalidPiece(m.into()));
        if &b[0..4] != FOOTER_MAGIC {
            return bad("not a Sparepact piece");
        }
        if b[4] != FORMAT_VERSION {
            return bad(&format!("unknown format version {}", b[4]));
        }
        if blake3::hash(&b[..97]).as_bytes()[..8] != b[97..105] {
            return bad("footer is corrupted");
        }
        let f = Self {
            suite: b[5],
            index: b[6],
            data_shards: b[7],
            parity_shards: b[8],
            stripe_len: u32::from_le_bytes(b[10..14].try_into().unwrap()),
            block_id: b[14..30].try_into().unwrap(),
            nonce_prefix: b[30..49].try_into().unwrap(),
            sealed_len: u64::from_le_bytes(b[49..57].try_into().unwrap()),
            payload_len: u64::from_le_bytes(b[57..65].try_into().unwrap()),
            payload_hash: blake3::Hash::from_bytes(b[65..97].try_into().unwrap()),
        };
        if f.suite != SUITE_V1 {
            return Err(Error::UnsupportedSuite(f.suite));
        }
        if f.data_shards as usize != DATA_SHARDS || f.parity_shards as usize != PARITY_SHARDS {
            return bad("unexpected shard counts for suite 1");
        }
        if f.index as usize >= TOTAL_SHARDS {
            return bad("piece index out of range");
        }
        if f.stripe_len == 0 || f.stripe_len % 2 != 0 {
            return bad("stripe length must be even and non-zero");
        }
        if f.payload_len != expected_payload_len(f.sealed_len, f.stripe_len) {
            return bad("payload length doesn't match sealed length");
        }
        Ok(f)
    }

    /// True if both footers describe the same block with the same parameters.
    pub fn same_block(&self, other: &Footer) -> bool {
        self.suite == other.suite
            && self.block_id == other.block_id
            && self.nonce_prefix == other.nonce_prefix
            && self.stripe_len == other.stripe_len
            && self.sealed_len == other.sealed_len
            && self.payload_len == other.payload_len
    }

    /// The fields every piece of a block has in common: everything but the
    /// index and the payload hash. Only the footer's own unkeyed check
    /// covers them, so one holder can change them in the piece it holds
    /// (security audit run 2, R2-F1): pieces are rebuilt together only
    /// when these agree, and the most common value wins.
    pub fn shared(&self) -> SharedFields {
        SharedFields {
            suite: self.suite,
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            stripe_len: self.stripe_len,
            block_id: self.block_id,
            nonce_prefix: self.nonce_prefix,
            sealed_len: self.sealed_len,
            payload_len: self.payload_len,
        }
    }
}

/// See [`Footer::shared`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SharedFields {
    pub suite: u8,
    pub data_shards: u8,
    pub parity_shards: u8,
    pub stripe_len: u32,
    pub block_id: [u8; 16],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub sealed_len: u64,
    pub payload_len: u64,
}

impl SharedFields {
    /// What the block's owner commits (roadmap P11.2), so every fetched
    /// piece's footer can be checked on its own: BLAKE3 of a context line and
    /// footer bytes 0..65 without the index byte.
    pub fn digest(&self) -> blake3::Hash {
        let mut h = blake3::Hasher::new();
        h.update(b"sparepact-v0-footer-digest\n");
        h.update(FOOTER_MAGIC);
        h.update(&[FORMAT_VERSION, self.suite, self.data_shards, self.parity_shards, 0]);
        h.update(&self.stripe_len.to_le_bytes());
        h.update(&self.block_id);
        h.update(&self.nonce_prefix);
        h.update(&self.sealed_len.to_le_bytes());
        h.update(&self.payload_len.to_le_bytes());
        h.finalize()
    }
}

/// Bytes per piece in the final, shorter stripe (0 if every stripe is full).
pub(crate) fn last_shard_len(sealed_len: u64, stripe_len: u32) -> u64 {
    let rem = sealed_len % (DATA_SHARDS as u64 * stripe_len as u64);
    if rem == 0 { 0 } else { rem.div_ceil(DATA_SHARDS as u64).next_multiple_of(2) }
}

pub(crate) fn full_stripes(sealed_len: u64, stripe_len: u32) -> u64 {
    sealed_len / (DATA_SHARDS as u64 * stripe_len as u64)
}

pub fn expected_payload_len(sealed_len: u64, stripe_len: u32) -> u64 {
    full_stripes(sealed_len, stripe_len) * stripe_len as u64 + last_shard_len(sealed_len, stripe_len)
}

/// Read buffer for each piece of a block: a stripe, but never more than
/// the payload and within 8 KiB..1 MiB. `stripe_len` is whatever the footer
/// says, and the footer comes from whoever wrote the piece (security audit
/// run 5, R5-F4: a 4 GiB stripe on a 104-byte piece).
pub(crate) fn read_buf_len(f: &Footer) -> usize {
    (f.stripe_len as u64).min(f.payload_len).clamp(8 * 1024, 1024 * 1024) as usize
}

/// Reads and checks a piece's footer, then hashes its payload to confirm the
/// piece is intact. Leaves the reader at the start of the payload.
pub fn verify_piece<R: Read + Seek>(r: &mut R) -> Result<Footer> {
    let len = r.seek(SeekFrom::End(0))?;
    if len < FOOTER_LEN as u64 {
        return Err(Error::InvalidPiece("shorter than a footer".into()));
    }
    r.seek(SeekFrom::Start(len - FOOTER_LEN as u64))?;
    let mut fb = [0u8; FOOTER_LEN];
    r.read_exact(&mut fb)?;
    let footer = Footer::from_bytes(&fb)?;
    if footer.payload_len != len - FOOTER_LEN as u64 {
        return Err(Error::InvalidPiece("piece is truncated or has extra data".into()));
    }
    r.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(r.by_ref().take(footer.payload_len))?;
    if hasher.finalize() != footer.payload_hash {
        return Err(Error::InvalidPiece(format!("piece {} payload is corrupted", footer.index)));
    }
    r.seek(SeekFrom::Start(0))?;
    Ok(footer)
}

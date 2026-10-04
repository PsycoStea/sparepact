//! Algorithm suites.
//!
//! Every piece records the suite it was written with, so the algorithms can be
//! changed later (DESIGN.md §0, principle 9: the current choices are provisional)
//! without breaking data already stored on the network.

/// Suite 1: zstd → XChaCha20-Poly1305 (STREAM, BE32) → Reed-Solomon 10+6, BLAKE3 hashing.
pub const SUITE_V1: u8 = 1;

/// Pieces needed to rebuild a block.
pub const DATA_SHARDS: usize = 10;
/// Extra pieces that may be lost.
pub const PARITY_SHARDS: usize = 6;
pub const TOTAL_SHARDS: usize = DATA_SHARDS + PARITY_SHARDS;

/// Plaintext bytes per AEAD segment.
pub const SEGMENT_LEN: usize = 64 * 1024;
/// Poly1305 tag added to each segment.
pub const TAG_LEN: usize = 16;

/// Bytes each piece receives per stripe (the last stripe may be shorter).
pub const DEFAULT_STRIPE_LEN: u32 = 64 * 1024;
/// Plaintext bytes per block (DESIGN.md §3).
pub const DEFAULT_BLOCK_LEN: u64 = 64 * 1024 * 1024;
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

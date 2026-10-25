//! The Sparepact block pipeline (DESIGN.md §3).
//!
//! ```text
//! plaintext ─► zstd ─► XChaCha20-Poly1305 STREAM ─► Reed-Solomon 10+6 ─► 16 pieces
//!             (stream)   (64 KiB segments)          (64 KiB stripes)
//! ```
//!
//! Every stage streams, so memory use is a few MB no matter how large a block is.
//! Each piece ends with a [`piece::Footer`] holding the algorithm suite, the
//! block's parameters and the BLAKE3 hash of the piece's payload (the root used
//! for storage checks, DESIGN.md §5).
//!
//! [`regenerate_pieces`] rebuilds lost pieces for repair from any 10 others,
//! byte for byte and without the key.

mod decode;
mod encode;
mod error;
pub mod keys;
pub mod piece;
mod regen;
pub mod suite;

pub use decode::{DecodeReport, decode_block, decode_prefix, decode_range, range_for};
pub use encode::{BlockInfo, BlockWriter, EncodeOptions, encode_block};
pub use error::Error;
pub use keys::MasterKey;
pub use regen::{RegenReport, regenerate_pieces};

pub type Result<T> = std::result::Result<T, Error>;

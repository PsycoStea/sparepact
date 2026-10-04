use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid piece: {0}")]
    InvalidPiece(String),
    #[error("unsupported algorithm suite {0}")]
    UnsupportedSuite(u8),
    #[error("not enough valid pieces: have {have}, need {need}")]
    NotEnoughPieces { have: usize, need: usize },
    #[error("decryption failed: wrong key or tampered data")]
    Decrypt,
    #[error("erasure coding failed: {0}")]
    Erasure(#[from] reed_solomon_simd::Error),
    #[error("invalid options: {0}")]
    Options(String),
}

/// Carried inside an `io::Error` through the streaming readers, then turned
/// back into [`Error::Decrypt`].
#[derive(Debug)]
pub(crate) struct DecryptFailed;

impl fmt::Display for DecryptFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("decryption failed")
    }
}

impl std::error::Error for DecryptFailed {}

pub(crate) fn from_io(e: std::io::Error) -> Error {
    if e.get_ref().is_some_and(|inner| inner.is::<DecryptFailed>()) { Error::Decrypt } else { Error::Io(e) }
}

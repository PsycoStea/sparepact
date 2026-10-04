use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const MANIFEST_FORMAT: u32 = 1;

/// One snapshot of a folder. Serialized as JSON, then compressed and
/// encrypted like any other block, so it is never stored in the clear.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub id: String,
    /// Unix seconds.
    pub created: i64,
    /// The folder that was backed up, as given on the backing-up device.
    pub source: String,
    pub parent: Option<String>,
    /// Sorted by path. Paths are relative and `/`-separated.
    pub files: Vec<FileEntry>,
    /// Every directory, including empty ones, so they can be recreated.
    pub dirs: Vec<String>,
    /// Entries that were not backed up, with the reason.
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    /// Unix permission bits, where the platform has them.
    pub mode: Option<u32>,
    /// BLAKE3 of the file's content (hex).
    pub hash: String,
    /// The file's bytes, in order. Empty for empty files.
    pub extents: Vec<Extent>,
}

/// A run of a file's bytes inside a block's plaintext.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Extent {
    /// Block ID (hex).
    pub block: String,
    pub offset: u64,
    pub len: u64,
}

impl Manifest {
    /// Every data block this snapshot needs.
    pub fn blocks(&self) -> BTreeSet<String> {
        self.files.iter().flat_map(|f| f.extents.iter().map(|e| e.block.clone())).collect()
    }

    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

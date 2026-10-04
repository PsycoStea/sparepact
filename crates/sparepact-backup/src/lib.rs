//! Snapshots: how a folder becomes blocks and comes back (DESIGN.md §3).
//!
//! A backup run walks a folder and writes one **snapshot**: an encrypted
//! [`Manifest`] listing every file, its fingerprint and its *extents* (which
//! block holds its bytes, at what offset). File data is **packed**
//! back-to-back into blocks, so many small files share a block and large
//! files span several. Runs are **incremental** (unchanged files are reused
//! without being read) and **deduplicated within the account** (identical
//! content is stored once).
//!
//! The manifest itself is stored as a block through the same compress →
//! encrypt → erasure-code pipeline, so donors never see file names.

pub mod backup;
pub mod manifest;
pub mod prune;
pub mod repo;
pub mod restore;
mod scan;
pub mod store;

pub use backup::{BackupOptions, BackupStats, backup};
pub use manifest::{Extent, FileEntry, Manifest};
pub use prune::{PruneStats, prune};
pub use repo::{Repo, SnapshotRef};
pub use restore::{RestoreStats, restore};
pub use store::{BlockStore, LocalStore};

/// Deleted files stay restorable this long (DESIGN.md §3).
pub const DEFAULT_RETENTION_SECS: i64 = 14 * 24 * 60 * 60;

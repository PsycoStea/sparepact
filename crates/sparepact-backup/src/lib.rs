//! Snapshots: how a folder becomes blocks and comes back (DESIGN.md §3).
//!
//! A backup run walks a folder and writes one **snapshot**: a tree with one
//! encrypted node per folder (see [`tree`]), listing each file's fingerprint
//! and *extents* (which data block holds its bytes, at what offset). File
//! data is **packed** back-to-back into blocks, so many small files share a
//! block and large files span several. Runs are **incremental** (unchanged
//! files aren't read, unchanged folders aren't rewritten) and
//! **deduplicated within the account** (identical content is stored once).
//!
//! Folder nodes are stored in tree blocks through the same compress →
//! encrypt → erasure-code pipeline, so donors never see file names.

pub mod ask;
pub mod backup;
mod beneath;
mod fsmeta;
mod history;
pub mod hold;
pub mod names;
pub mod prune;
pub mod repack;
pub mod repo;
pub mod restore;
pub mod store;
pub mod tree;
pub mod trim;

pub use backup::{BackupOptions, BackupProgress, BackupStats, backup};
pub use prune::{Known, PruneStats, UNREFERENCED_GRACE_SECS, blocks_to_restore, forget_folder, prune, prune_known, referenced_blocks};
pub use repack::{RepackOptions, RepackStats, repack};
pub use repo::{LocalIndex, NotGenuine, Repo, SnapshotGone, SnapshotIndex, SnapshotRef};
pub use restore::{Conflict, Keep, NOTES_NAME, RestoreProgress, RestoreStats, Scan, restore, restore_choosing, restore_choosing_watched, scan};
pub use store::{BlockKind, BlockListing, BlockSink, BlockStore, LocalStore};
pub use tree::{Entry, Extent, Kind, Node, NodeRef, Seek, SnapshotHeader, TreeReader, walk};

/// Deleted files stay restorable this long (DESIGN.md §3).
pub const DEFAULT_RETENTION_SECS: i64 = 14 * 24 * 60 * 60;

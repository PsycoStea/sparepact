use std::collections::{HashMap, HashSet};

use anyhow::Result;
use sparepact_core::MasterKey;

use crate::{
    repo::{Repo, SnapshotIndex, SnapshotRef},
    store::BlockStore,
    tree::{Kind, Node, NodeRef, TreeReader},
};

/// Unreferenced blocks younger than this are never deleted.
pub const UNREFERENCED_GRACE_SECS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug, Default)]
pub struct PruneStats {
    pub snapshots_kept: usize,
    pub snapshots_removed: usize,
    pub blocks_kept: usize,
    pub blocks_removed: usize,
    /// Unreferenced but younger than the grace period, so left alone.
    pub blocks_too_new: usize,
    /// Folder nodes read (folders shared between snapshots are read once).
    pub nodes_visited: usize,
    /// Unreferenced but pinned by a backup still reusing them
    /// (research/dedup-leftovers.md), so kept until a later prune.
    pub blocks_pinned: usize,
}

/// Applies retention (DESIGN.md §3: deleted files stay restorable for
/// `keep_secs`) and deletes blocks no remaining snapshot needs.
///
/// Retention runs from when a snapshot was **replaced**, not when it was
/// made: anything deleted or changed in the folder disappeared from view when
/// the next snapshot was taken, so the old snapshot is kept until `keep_secs`
/// after that. The latest snapshot of each folder is always kept, and so is
/// its latest complete one (newer ones may be checkpoints of a backup that
/// was interrupted). (Measuring
/// from creation would expire a deleted file immediately whenever backups
/// were more than `keep_secs` apart, e.g. after a machine was off for weeks.)
///
/// Every kept snapshot's tree is read before anything is deleted. An
/// unreferenced block younger than [`UNREFERENCED_GRACE_SECS`] is left alone:
/// it may belong to a backup still in progress (here or on another device of
/// the account) whose snapshot isn't recorded yet. Must not run at the same
/// time as a backup into the same repository on this device.
pub fn prune<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    keep_secs: i64,
    now: i64,
) -> Result<PruneStats> {
    let snaps = repo.snapshots()?; // oldest first
    let mut by_folder: HashMap<&str, Vec<&SnapshotRef>> = HashMap::new();
    for s in &snaps {
        by_folder.entry(&s.source_tag).or_default().push(s);
    }
    let (mut keep, mut remove) = (Vec::new(), Vec::new());
    for list in by_folder.values() {
        // The last complete snapshot is kept too: newer ones may be only
        // checkpoints of a backup that never finished.
        let last_complete = list.iter().rposition(|s| repo.load_header(key, s).is_ok_and(|h| !h.partial));
        for (i, s) in list.iter().enumerate() {
            match list.get(i + 1) {
                Some(next) if next.created < now - keep_secs && Some(i) != last_complete => remove.push(*s),
                _ => keep.push(*s),
            }
        }
    }

    let store: &dyn BlockStore = repo.store();
    let mut reader = TreeReader::new(store, key);
    let mut live: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    for s in &keep {
        live.insert(s.header.block.clone());
        let h = repo.load_header(key, s)?;
        mark_live(&mut reader, &h.root, &mut live, &mut visited)?;
    }

    let mut stats = PruneStats { snapshots_kept: keep.len(), nodes_visited: visited.len(), ..Default::default() };
    for s in remove {
        repo.delete_snapshot(s)?;
        stats.snapshots_removed += 1;
    }
    for b in store.list_blocks()? {
        if live.contains(&hex::encode(b.id)) {
            stats.blocks_kept += 1;
        } else if now - b.created < UNREFERENCED_GRACE_SECS {
            stats.blocks_too_new += 1;
        } else if store.delete_unless_pinned(&b.id)? {
            stats.blocks_removed += 1;
        } else {
            stats.blocks_pinned += 1;
        }
    }
    Ok(stats)
}

/// Deletes every snapshot of one backed-up folder: those whose header names
/// `source` and `device` (the restore pages' match: two computers backing up
/// one path keep separate histories). A header that can't be read is never
/// touched. Frees nothing by itself: the next [`prune`] deletes the blocks no
/// remaining snapshot needs (research/delete-folder-backups.md). Whether the
/// folder may be deleted at all is the caller's to check: a backup reuses
/// its own device's latest snapshot without pinning it.
pub fn forget_folder<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    source: &str,
    device: Option<&str>,
) -> Result<usize> {
    let mut n = 0;
    for s in repo.snapshots()? {
        let Ok(h) = repo.load_header(key, &s) else { continue };
        if h.source == source && h.device.as_deref() == device {
            repo.delete_snapshot(&s)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Adds every tree and data block reachable from `root` to `live`. A folder
/// already visited (identical content, e.g. via another snapshot) isn't
/// descended into again.
pub(crate) fn mark_live(
    reader: &mut TreeReader,
    root: &NodeRef,
    live: &mut HashSet<String>,
    visited: &mut HashSet<String>,
) -> Result<()> {
    let mut stack = vec![root.clone()];
    while let Some(r) = stack.pop() {
        // Mark the block before the visited check: identical folders (e.g. empty
        // ones) share a hash but each copy is stored at its own location, so
        // every copy's block must stay. Skipping the descent is still safe,
        // since identical nodes point at identical children.
        live.insert(r.block.clone());
        if !visited.insert(r.hash.clone()) {
            continue;
        }
        let node: Node = reader.read(&r)?;
        for e in node.entries {
            match e.kind {
                Kind::File => live.extend(e.extents.into_iter().map(|x| x.block)),
                Kind::Dir => stack.extend(e.subtree),
            }
        }
    }
    Ok(())
}

/// Every block `snapshot` needs to restore: its header's block and every tree
/// and data block reachable from its root. Recovery uses it to claim a
/// snapshot only once all of those blocks exist (docs/research/
/// piece-map-recovery.md); `snapshot` need not be in the index yet.
pub fn referenced_blocks<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    snapshot: &SnapshotRef,
) -> Result<HashSet<String>> {
    let mut live = HashSet::new();
    live.insert(snapshot.header.block.clone());
    let h = repo.load_header(key, snapshot)?;
    let store: &dyn BlockStore = repo.store();
    mark_live(&mut TreeReader::new(store, key), &h.root, &mut live, &mut HashSet::new())?;
    Ok(live)
}

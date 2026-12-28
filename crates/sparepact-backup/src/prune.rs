use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sparepact_core::MasterKey;

use crate::{
    history::{Item, replaced},
    repo::{Repo, SnapshotIndex, SnapshotRef},
    store::BlockStore,
    tree::{Kind, Node, NodeRef, SnapshotHeader, TreeReader},
};

/// What earlier prunes read of the account's snapshots: whose each one is and
/// what kind. A header that can't be read now can still be placed with it, so
/// one that is lost for good (more than 6 of its block's pieces) goes like any
/// old version once its own computer has replaced it, instead of holding
/// back the cleanup of the whole account for ever.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Known {
    #[serde(default)]
    snapshots: BTreeMap<String, KnownSnapshot>,
    /// Since when every prune left the stored data alone because a header it
    /// needs couldn't be read.
    #[serde(default)]
    pub stuck_since: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct KnownSnapshot {
    tag: String,
    created: i64,
    device: Option<String>,
    partial: bool,
    proven: bool,
}

impl KnownSnapshot {
    fn item(&self, lost: bool) -> Item {
        Item { created: self.created, partial: self.partial, proven: self.proven, lost }
    }
}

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
    /// Folders (paths) with a kept snapshot whose header couldn't be read
    /// now (security audit run 5, R5-F2).
    pub folders_unreadable: usize,
    /// Snapshots kept because they don't say which computer made them (an
    /// old agent's): each may be a computer's only backup (roadmap P16.8).
    pub unmarked: usize,
    /// Headers of kept snapshots that couldn't be read. When any couldn't, no block
    /// is deleted this run: what those snapshots need isn't known.
    pub headers_unreadable: usize,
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
///
/// **A folder is a path on one computer.** Two computers of the account that
/// back up the same path have the same folder tag but keep separate
/// histories, so neither's newest backup counts as replaced by the other's
/// (roadmap P16.8). A snapshot without a proof that is newer than a proven
/// one replaces nothing, and is kept until a proven backup completes after it
/// (see [`history`](crate::history)).
///
/// A snapshot that doesn't say whose it is (an old agent's) is kept, and so
/// is one whose header can't be read (donors offline, a piece refused), unless
/// an earlier prune read it ([`Known`]): it may be a computer's only backup.
/// One read earlier goes once a later backup that can be read replaced it, but
/// never replaces another itself.
/// The others of its path go by their own computer's history. If any kept
/// snapshot's header can't be read, no block is deleted this run, since what
/// that snapshot needs isn't known (security audit run 5, R5-F2). All are
/// counted in the stats; a later run, with the header readable again, carries
/// on.
pub fn prune<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    keep_secs: i64,
    now: i64,
) -> Result<PruneStats> {
    prune_known(repo, key, keep_secs, now, &mut Known::default())
}

/// [`prune`], with what earlier runs read; brought up to date.
pub fn prune_known<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    keep_secs: i64,
    now: i64,
    known: &mut Known,
) -> Result<PruneStats> {
    let snaps = repo.snapshots()?; // oldest first
    let store: &dyn BlockStore = repo.store();
    let mut reader = TreeReader::new(store, key);
    // Each header is read at most once; `None`: it couldn't be read.
    let mut headers: HashMap<&str, Option<SnapshotHeader>> = HashMap::new();
    let mut stats = PruneStats::default();
    let (mut keep, mut remove) = (Vec::new(), Vec::new());
    let mut by_path: HashMap<&str, Vec<&SnapshotRef>> = HashMap::new();
    for s in &snaps {
        by_path.entry(&s.source_tag).or_default().push(s);
    }
    for list in by_path.values() {
        // The folder tag comes from the path alone: which computer made each
        // snapshot is in its header, so every one is read.
        let mut by_device: HashMap<String, Vec<(&SnapshotRef, Item)>> = HashMap::new();
        let mut unreadable = false;
        for s in list {
            let read = header::<S, I>(&mut reader, &mut headers, s).map(|h| KnownSnapshot {
                tag: s.source_tag.clone(),
                created: s.created,
                device: h.device.clone(),
                partial: h.partial,
                proven: h.proof.is_some(),
            });
            let lost = read.is_none();
            // Known from before, if it's still listed as it was then.
            let what = read.or_else(|| known.snapshots.get(&s.id).filter(|k| k.created == s.created && k.tag == s.source_tag).cloned());
            match what {
                Some(k) => {
                    match &k.device {
                        Some(d) => by_device.entry(d.clone()).or_default().push((s, k.item(lost))),
                        None => {
                            stats.unmarked += 1;
                            unreadable |= lost;
                            keep.push(*s);
                        }
                    }
                    known.snapshots.insert(s.id.clone(), k);
                }
                None => {
                    unreadable = true;
                    keep.push(*s);
                }
            }
        }
        for list in by_device.values() {
            let since = replaced(&list.iter().map(|(_, i)| *i).collect::<Vec<_>>());
            for ((s, _), since) in list.iter().zip(since) {
                if since.is_some_and(|t| t < now - keep_secs) {
                    remove.push(*s);
                } else {
                    unreadable |= headers[s.id.as_str()].is_none();
                    keep.push(*s);
                }
            }
        }
        stats.folders_unreadable += usize::from(unreadable);
    }
    let listed: HashSet<&str> = snaps.iter().map(|s| s.id.as_str()).collect();
    known.snapshots.retain(|id, _| listed.contains(id.as_str()));
    stats.headers_unreadable = keep.iter().filter(|s| headers[s.id.as_str()].is_none()).count();
    known.stuck_since = (stats.headers_unreadable > 0).then(|| known.stuck_since.unwrap_or(now));
    let sweep = stats.headers_unreadable == 0;
    let mut live: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    if sweep {
        for s in &keep {
            live.insert(s.header.block.clone());
            let h = headers[s.id.as_str()].as_ref().context("snapshot header not read")?;
            mark_live(&mut reader, &h.root, &mut live, &mut visited)?;
        }
    }

    stats.snapshots_kept = keep.len();
    stats.nodes_visited = visited.len();
    for s in remove {
        repo.delete_snapshot(s)?;
        stats.snapshots_removed += 1;
    }
    if !sweep {
        return Ok(stats);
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

/// `s`'s header through `reader`, read at most once per prune: `None` when
/// it can't be read.
fn header<'a, 'h, S: BlockStore, I: SnapshotIndex>(
    reader: &mut TreeReader,
    headers: &'h mut HashMap<&'a str, Option<SnapshotHeader>>,
    s: &'a SnapshotRef,
) -> Option<&'h SnapshotHeader> {
    headers.entry(&s.id).or_insert_with(|| Repo::<S, I>::header_from(reader, s).ok()).as_ref()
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

/// The blocks a restore of `include` (a file or folder in the backup; none:
/// all of it) reads, so they can be pinned while it runs. The folders on the
/// way to it are included.
pub fn blocks_to_restore<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    include: Option<&str>,
) -> Result<HashSet<String>> {
    let mut reader = TreeReader::new(repo.store(), key);
    let mut live = HashSet::new();
    let mut at = header.root.clone();
    for part in include.unwrap_or("").split('/').filter(|p| !p.is_empty()) {
        live.insert(at.block.clone());
        let node: Node = reader.read(&at)?;
        let e = node.entries.into_iter().find(|e| e.name == part).with_context(|| format!("{part} is not in this backup"))?;
        match e.subtree {
            Some(sub) => at = sub,
            None => {
                live.extend(e.extents.into_iter().map(|x| x.block));
                return Ok(live);
            }
        }
    }
    mark_live(&mut reader, &at, &mut live, &mut HashSet::new())?;
    Ok(live)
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
    mark_with(reader, root, visited, &mut |b| {
        if !live.contains(b) {
            live.insert(b.to_string());
        }
    })
}

/// [`mark_live`], telling `live` of each block (more than once for most).
pub(crate) fn mark_with(
    reader: &mut TreeReader,
    root: &NodeRef,
    visited: &mut HashSet<String>,
    live: &mut dyn FnMut(&str),
) -> Result<()> {
    let mut stack = vec![root.clone()];
    while let Some(r) = stack.pop() {
        // Mark the block before the visited check: identical folders (e.g. empty
        // ones) share a hash but each copy is stored at its own location, so
        // every copy's block must stay. Skipping the descent is still safe,
        // since identical nodes point at identical children.
        live(&r.block);
        if !visited.insert(r.hash.clone()) {
            continue;
        }
        let node: Node = reader.read(&r)?;
        for e in node.entries {
            match e.kind {
                Kind::File => e.extents.iter().for_each(|x| live(&x.block)),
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

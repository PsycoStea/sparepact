use std::collections::{HashMap, HashSet};

use anyhow::Result;
use sparepact_core::MasterKey;

use crate::{
    repo::{Repo, SnapshotRef},
    store::BlockStore,
};

#[derive(Clone, Debug, Default)]
pub struct PruneStats {
    pub snapshots_kept: usize,
    pub snapshots_removed: usize,
    pub blocks_kept: usize,
    pub blocks_removed: usize,
}

/// Applies retention (DESIGN.md §3: deleted files stay restorable for
/// `keep_secs`) and deletes blocks no remaining snapshot needs.
///
/// Retention runs from when a snapshot was **replaced**, not when it was
/// made: anything deleted or changed in the folder disappeared from view when
/// the next snapshot was taken, so the old snapshot is kept until `keep_secs`
/// after that. The latest snapshot of each folder is always kept. (Measuring
/// from creation would expire a deleted file immediately whenever backups
/// were more than `keep_secs` apart, e.g. after a machine was off for weeks.)
///
/// Every kept manifest is read before anything is deleted. Must not run at
/// the same time as a backup into the same repository.
pub fn prune(repo: &Repo, key: &MasterKey, keep_secs: i64, now: i64) -> Result<PruneStats> {
    let snaps = repo.snapshots()?; // oldest first
    let mut by_folder: HashMap<&str, Vec<&SnapshotRef>> = HashMap::new();
    for s in &snaps {
        by_folder.entry(&s.source_tag).or_default().push(s);
    }
    let (mut keep, mut remove) = (Vec::new(), Vec::new());
    for list in by_folder.values() {
        for (i, s) in list.iter().enumerate() {
            match list.get(i + 1) {
                Some(next) if next.created < now - keep_secs => remove.push(*s),
                _ => keep.push(*s),
            }
        }
    }

    let mut live: HashSet<String> = HashSet::new();
    for s in &keep {
        live.insert(s.manifest_block.clone());
        live.extend(repo.load_manifest(key, s)?.blocks());
    }

    let mut stats = PruneStats { snapshots_kept: keep.len(), ..Default::default() };
    for s in remove {
        repo.delete_snapshot(s)?;
        stats.snapshots_removed += 1;
    }
    for id in repo.store().list_blocks()? {
        if live.contains(&hex::encode(id)) {
            stats.blocks_kept += 1;
        } else {
            repo.store().delete_block(&id)?;
            stats.blocks_removed += 1;
        }
    }
    Ok(stats)
}

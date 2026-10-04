use std::collections::{HashMap, HashSet};

use anyhow::Result;
use sparepact_core::MasterKey;

use crate::{repo::Repo, store::BlockStore};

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
/// A snapshot is kept if it is younger than `keep_secs`, or if it is the
/// latest snapshot of its folder (so a folder is never left with none).
/// Every kept manifest is read before anything is deleted. Must not run at
/// the same time as a backup into the same repository.
pub fn prune(repo: &Repo, key: &MasterKey, keep_secs: i64, now: i64) -> Result<PruneStats> {
    let snaps = repo.snapshots()?;
    let mut latest: HashMap<&str, &str> = HashMap::new();
    for s in &snaps {
        latest.insert(&s.source_tag, &s.id); // sorted oldest first, so the last wins
    }
    let (keep, remove): (Vec<_>, Vec<_>) = snaps
        .iter()
        .partition(|s| s.created >= now - keep_secs || latest.get(s.source_tag.as_str()) == Some(&s.id.as_str()));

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

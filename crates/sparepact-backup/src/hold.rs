//! Holding small changes back (docs/research/small-changes.md): before an
//! automatic run uploads anything, a metadata-only walk against the folder's
//! last snapshot says how much changed and since when, so a folder with a
//! few small edits can wait instead of writing two tiny blocks.
//!
//! The walk reads no file contents and keeps no state of its own: how long
//! a change has waited comes from the changed files' modified times, and
//! for removals from the last snapshot's creation. Either can only be older
//! than the real change, so a wrong time makes the folder back up sooner,
//! never later.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

use anyhow::{Result, bail};
use sparepact_core::MasterKey;

use crate::{
    backup::{BUILTIN_SKIPS, BackupOptions, Same, same_file, skip_matches, walk_against},
    fsmeta::{attrs, ino_ctime, mode, mtime, online_only},
    repo::{Repo, SnapshotIndex, SnapshotRef, source_tag},
    store::BlockStore,
    tree::{Entry, Kind, Node, NodeRef, TreeReader},
};

/// Small changes wait until they add up to this many bytes...
pub const HOLD_BYTES: u64 = 4_000_000;
/// ...or until the oldest of them has waited this long.
pub const HOLD_SECS: i64 = 4 * 3600;

/// What a backup of a folder would pick up now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pending {
    /// Never hold: there's no snapshot to compare with (a first backup, or
    /// an unreadable one), or the latest is partial (an interrupted run).
    pub must_run: bool,
    /// New or changed files and their sizes: at most what a run uploads.
    pub files: u64,
    pub bytes: u64,
    /// Entries of the last snapshot that are gone (or now left out).
    pub removed: u64,
    /// When the oldest pending change happened, as far as can be told.
    pub since: Option<i64>,
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.removed == 0
    }

    /// When a held folder backs up at the latest.
    pub fn due_by(&self) -> Option<i64> {
        self.since.map(|s| s + HOLD_SECS)
    }
}

/// Whether an automatic run should wait. Nothing pending isn't held: that
/// run writes nothing anyway, and it confirms the folder is backed up.
pub fn hold(p: &Pending, now: i64) -> bool {
    if p.must_run || p.is_empty() || p.bytes >= HOLD_BYTES {
        return false;
    }
    // A modified time in the future is wrong, so it can't say how long the
    // change has waited: back up.
    p.since.is_some_and(|s| s <= now && now - s < HOLD_SECS)
}

/// Compares `source` with its last snapshot by metadata only (the same rule
/// as a backup: size and modified time, then inode and change time).
pub fn pending<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    source: &Path,
    opts: &BackupOptions,
) -> Result<Pending> {
    let source = source.canonicalize()?;
    if !source.is_dir() {
        bail!("{} is not a folder", source.display());
    }
    let tag = source_tag(key, &source.to_string_lossy());
    let all = repo.snapshots()?;
    let mine: Vec<&SnapshotRef> = all.iter().filter(|r| r.source_tag == tag).collect();
    let mut p = Pending::default();
    let Some((r, h)) = walk_against(repo, key, &mine, &mut |_, _| {}).into_iter().next() else {
        p.must_run = true;
        return Ok(p);
    };
    if h.partial {
        p.must_run = true;
        return Ok(p);
    }
    let mut skips = opts.skip.clone();
    if opts.builtin_skips {
        skips.extend(BUILTIN_SKIPS.iter().map(|s| s.to_string()));
    }
    let mut w = Walk { reader: TreeReader::new(repo.store(), key), skips, p };
    // An unreadable last snapshot means the backup does a full run.
    if w.dir(&source, "", Some(&h.root)).is_err() {
        return Ok(Pending { must_run: true, ..Pending::default() });
    }
    let mut p = w.p;
    if p.removed > 0 {
        p.since = Some(p.since.map_or(r.created, |s| s.min(r.created)));
    }
    Ok(p)
}

struct Walk<'s> {
    reader: TreeReader<'s>,
    skips: Vec<String>,
    p: Pending,
}

impl Walk<'_> {
    fn dir(&mut self, abs: &Path, rel: &str, last: Option<&NodeRef>) -> Result<()> {
        let node: Option<Node> = last.map(|r| self.reader.read(r)).transpose()?;
        let before: HashMap<&str, &Entry> =
            node.iter().flat_map(|n| n.entries.iter().map(|e| (e.name.as_str(), e))).collect();
        let mut here: HashSet<String> = HashSet::new();
        // An unreadable folder is reported by the backup itself.
        for child in fs::read_dir(abs).into_iter().flatten().filter_map(Result::ok) {
            let os_name = child.file_name();
            let Some(name) = os_name.to_str() else { continue };
            let child_rel = if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
            if self.skips.iter().any(|s| skip_matches(s, &child_rel)) {
                continue;
            }
            let path = child.path();
            let Ok(meta) = path.symlink_metadata() else { continue };
            let prev = before.get(name).copied();
            let ft = meta.file_type();
            if ft.is_dir() {
                here.insert(name.to_string());
                let sub = prev.filter(|p| p.kind == Kind::Dir).and_then(|p| p.subtree.clone());
                self.dir(&path, &child_rel, sub.as_ref())?;
            } else if ft.is_file() {
                here.insert(name.to_string());
                let (mtime_secs, mtime_nanos) = mtime(&meta);
                let (ino, ctime_ns) = ino_ctime(&meta);
                let cur = Entry {
                    name: name.to_string(),
                    kind: Kind::File,
                    mtime_secs,
                    mtime_nanos,
                    mode: mode(&meta),
                    attrs: attrs(&meta),
                    ino,
                    ctime_ns,
                    size: meta.len(),
                    hash: String::new(),
                    extents: Vec::new(),
                    subtree: None,
                };
                let same = prev.map_or(Same::Changed, |p| same_file(p, &cur, meta.len()));
                // As in the backup: an online-only file is never read, so it
                // is either kept as it was or left out.
                if same == Same::Unchanged || online_only(&meta) {
                    continue;
                }
                self.p.files += 1;
                self.p.bytes += meta.len();
                self.p.since = Some(self.p.since.map_or(mtime_secs, |s| s.min(mtime_secs)));
            }
        }
        self.p.removed += before.keys().filter(|n| !here.contains(**n)).count() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small(since: i64) -> Pending {
        Pending { files: 1, bytes: 120, since: Some(since), ..Default::default() }
    }

    #[test]
    fn small_changes_wait_until_four_hours_or_four_mb() {
        let now = 1_000_000;
        assert!(hold(&small(now - 60), now));
        assert!(hold(&small(now - HOLD_SECS + 1), now));
        assert!(!hold(&small(now - HOLD_SECS), now));
        assert!(!hold(&Pending { bytes: HOLD_BYTES, ..small(now - 60) }, now));
        assert_eq!(small(now).due_by(), Some(now + HOLD_SECS));
    }

    #[test]
    fn nothing_pending_a_first_backup_or_a_wrong_time_never_waits() {
        let now = 1_000_000;
        assert!(!hold(&Pending::default(), now), "nothing changed: the run writes nothing");
        assert!(!hold(&Pending { must_run: true, ..small(now - 60) }, now));
        assert!(!hold(&small(now + 3600), now), "a modified time in the future");
        assert!(!hold(&Pending { since: None, ..small(now) }, now));
    }
}

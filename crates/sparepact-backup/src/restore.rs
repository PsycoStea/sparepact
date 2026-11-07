//! Restoring a snapshot by walking its tree.
//!
//! Files are collected in batches of about [`BATCH_FILES`]. For each batch,
//! every data block it needs is rebuilt once and its bytes are sent to every
//! file with an extent in it; then each file gets its timestamps and
//! permissions back and is re-hashed against the snapshot. Batches end at
//! block boundaries where possible, so a block is rarely rebuilt twice, and
//! memory stays bounded however many files the snapshot holds.
//!
//! Each folder's names are worked out before anything in it is created
//! ([`names`]): names the target can't hold are renamed, and nothing already
//! in the restore folder is overwritten unless the user chose so (a file
//! there with the backup's content is left as it is). One entry that can't
//! be created is skipped and listed in `failed`; the rest of the restore
//! carries on.
//!
//! Conflicts (a file of the backup whose name another file holds on this
//! disk) can be found first, writing nothing ([`scan`]), and answered
//! ([`restore_choosing`], [`Keep`]); [`restore`] keeps both. Renames,
//! choices, failures and warnings are written to [`NOTES_NAME`] in the
//! restore folder.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, Seek as _, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use sparepact_core::MasterKey;

use crate::{
    backup::hash_file,
    fsmeta::{as_stored, os_target},
    names::{Clash, Folder, Placed, Rules, numbered},
    repo::{Repo, SnapshotIndex},
    store::{BlockStore, parse_block_id},
    tree::{ATTRS_KEPT, Entry, Kind, Link, Node, NodeRef, Seek, SnapshotHeader, TreeReader},
};

/// About 0.45 KB of memory per queued file (measured 2026-10-24: +32 MB for
/// 70,000 files). A restore of up to this many files rebuilds each data block
/// once; with smaller batches, a block holding files from all over the folder
/// (as incremental backups make) was rebuilt once per batch, up to 2.7x
/// (research/efficiency.md).
const BATCH_FILES: usize = 65_536;

/// Written into the restore folder when a restore renamed, skipped or chose
/// anything (numbered if one is there already).
pub const NOTES_NAME: &str = "Sparepact restore notes.txt";

/// How far a running restore is, for another thread to read (the app's live
/// progress). Only read, never steering the run. At the end `files` and
/// `bytes` are [`RestoreStats::files`] and [`RestoreStats::bytes`].
#[derive(Debug, Default)]
pub struct RestoreProgress {
    /// Files written in full, or found already there with the backup's
    /// content, and their bytes; `bytes` also moves within a file.
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    /// What the restore will write, as far as its walk has gone.
    pub planned_files: AtomicU64,
    pub planned_bytes: AtomicU64,
    /// The walk is done: the planned numbers are the totals.
    pub planned: AtomicBool,
    /// Written files being read back against the backup's hashes (once per
    /// batch of about [`BATCH_FILES`]), and how many have been so far.
    pub checking: AtomicBool,
    pub checked: AtomicU64,
    /// The data block being fetched now. Its files are written only once all
    /// of it is in, so a reader can pace a bar within it: `bytes` when it
    /// started, what it will write (0 between blocks), and `mark` read then.
    pub block_base: AtomicU64,
    pub block_bytes: AtomicU64,
    pub block_mark: AtomicU64,
    /// Read into `block_mark` as each block starts (the agent: bytes
    /// downloaded so far).
    pub mark: Option<fn() -> u64>,
}

impl RestoreProgress {
    /// (files, bytes) done so far.
    pub fn get(&self) -> (u64, u64) {
        (self.files.load(Ordering::Relaxed), self.bytes.load(Ordering::Relaxed))
    }

    /// (files, bytes) planned so far.
    pub fn planned(&self) -> (u64, u64) {
        (self.planned_files.load(Ordering::Relaxed), self.planned_bytes.load(Ordering::Relaxed))
    }

    pub fn is_planned(&self) -> bool {
        self.planned.load(Ordering::Relaxed)
    }

    pub fn is_checking(&self) -> bool {
        self.checking.load(Ordering::Relaxed)
    }

    /// (base, bytes to write, mark) of the block being fetched, if any.
    pub fn block(&self) -> Option<(u64, u64, u64)> {
        // `block_bytes` is stored last and read first: a read that meets a
        // block starting gets the old one's 0, never a new size on an old base.
        match self.block_bytes.load(Ordering::Acquire) {
            0 => None,
            n => Some((self.block_base.load(Ordering::Relaxed), n, self.block_mark.load(Ordering::Relaxed))),
        }
    }

    fn add(n: &AtomicU64, by: u64) {
        n.fetch_add(by, Ordering::Relaxed);
    }

    fn start_block(&self, writes: u64) {
        self.block_base.store(self.bytes.load(Ordering::Relaxed), Ordering::Relaxed);
        self.block_mark.store(self.mark.map_or(0, |m| m()), Ordering::Relaxed);
        self.block_bytes.store(writes, Ordering::Release);
    }

    fn end_block(&self) {
        self.block_bytes.store(0, Ordering::Release);
    }
}

#[derive(Clone, Debug, Default)]
pub struct RestoreStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Files whose restored content matched the hash recorded at backup time.
    pub verified: u64,
    /// Files already in the restore folder with the backup's content, left as
    /// they are (also counted in `files` and `verified`). A restore run again
    /// into the same folder only fills in what's missing or different.
    pub unchanged: u64,
    /// Files and folders restored under another name, and why. Not a failure.
    pub renamed: Vec<String>,
    /// What was done for each conflict the user answered: a file replaced
    /// with the backup's, or a file of the backup not restored because the
    /// user kept the other one. Not a failure.
    pub choices: Vec<String>,
    /// Files of the backup not restored because the user kept the other one
    /// (not counted in `files`).
    pub not_chosen: u64,
    /// Files that didn't verify, and files and folders that couldn't be
    /// created, with the reason. Any of these makes the restore a failure.
    pub failed: Vec<String>,
    /// Non-fatal problems, e.g. a folder's timestamp couldn't be set.
    pub warnings: Vec<String>,
    /// The notes file written into the restore folder, if any.
    pub notes: Option<PathBuf>,
    /// Data blocks rebuilt (a block may be rebuilt once per batch that needs it).
    pub block_decodes: usize,
    /// Symbolic links in place as backed up, made or already there (not in
    /// `files`).
    pub links: u64,
}

impl RestoreStats {
    /// What a restore did, after its "restored N files" line, for the
    /// terminal and the app.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!("verified {} of {} files", self.verified, self.files)];
        if self.links > 0 {
            out.push(format!("{} symbolic link(s) restored as links", self.links));
        }
        if self.unchanged > 0 {
            out.push(format!("{} already there with the same content, left as they are", self.unchanged));
        }
        if self.not_chosen > 0 {
            out.push(format!("{} not restored: you kept the other file", self.not_chosen));
        }
        out.extend(self.renamed.iter().map(|r| format!("renamed {r}")));
        out.extend(self.choices.iter().cloned());
        out.extend(self.warnings.iter().map(|w| format!("warning: {w}")));
        out.extend(self.failed.iter().map(|f| format!("FAILED {f}")));
        if let Some(p) = &self.notes {
            out.push(format!("this list is also in {}", p.display()));
        }
        out
    }
}

/// A file of the backup whose name is taken on this disk by another file:
/// one already in the restore folder, or another file of the backup (`File`
/// and `file` where the disk treats them as one name). The restore can ask
/// which to keep ([`Keep`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The backup's file: its path in the snapshot, `/`-separated.
    pub path: String,
    pub size: u64,
    /// Modified time, Unix seconds.
    pub modified: i64,
    /// The other file: its full path in the restore folder, or (`in_backup`)
    /// its path in the snapshot.
    pub other: String,
    pub other_size: u64,
    pub other_modified: Option<i64>,
    /// The other file is in the backup too.
    pub in_backup: bool,
    /// The name the backup's file gets if both are kept.
    pub both_name: String,
}

impl Conflict {
    /// The two files' names for a question: `(path, other)`, each marked
    /// with its Unicode form when they'd look the same on screen (`café`
    /// with é as one character, or as e plus an accent).
    pub fn labels(&self) -> (String, String) {
        use unicode_normalization::{UnicodeNormalization, is_nfc};
        let looks_same = self.in_backup && self.path != self.other && self.path.nfc().eq(self.other.nfc());
        if !looks_same {
            return (self.path.clone(), self.other.clone());
        }
        let form = |s: &str| {
            let how = if is_nfc(s) { "NFC: accented letters as one character" } else { "NFD: accented letters as a letter plus an accent" };
            format!("{s} ({how})")
        };
        (form(&self.path), form(&self.other))
    }
}

/// The answer to a [`Conflict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// The backup's file (`path`): it replaces the one in the folder, or the
    /// other file of the backup isn't restored.
    This,
    /// The other file: the backup's file isn't restored.
    Other,
    /// Both: the backup's file is restored as `both_name`. What a restore
    /// does when there's no one to ask.
    Both,
}

/// What restoring a snapshot into a folder would meet there, found before
/// anything is written ([`scan`]). Given to [`restore_choosing`] with the answers.
#[derive(Clone, Debug)]
pub struct Scan {
    pub conflicts: Vec<Conflict>,
    rules: Rules,
    /// Files in the restore folder that hold a backup file's content, with
    /// their size and modified time when they were hashed: the restore
    /// trusts them while those haven't changed, rather than hashing again.
    same: HashMap<PathBuf, (u64, Option<SystemTime>)>,
}

/// Restores a snapshot, or just the file or folder at `include` (a relative
/// `/`-separated path), into `target`, keeping relative paths. Every
/// conflict keeps both files ([`Keep::Both`]).
pub fn restore<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
) -> Result<RestoreStats> {
    fs::create_dir_all(target)?;
    restore_with(repo, key, header, target, include, Rules::probe(target))
}

/// [`restore`] with the target's name rules given instead of probed, so tests
/// can restore as if onto Windows or a case-insensitive disk.
#[doc(hidden)]
pub fn restore_with<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    rules: Rules,
) -> Result<RestoreStats> {
    restore_batched(repo, key, header, target, include, rules, BATCH_FILES, None)
}

/// [`restore_with`] with batches of about `batch_files` files instead of
/// [`BATCH_FILES`], so tests can cross batch boundaries with few files.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn restore_batched<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    rules: Rules,
    batch_files: usize,
    progress: Option<&RestoreProgress>,
) -> Result<RestoreStats> {
    let mode = Mode::Restore { answers: HashMap::new(), known: None };
    run(repo, key, header, target, include, rules, mode, batch_files, progress).map(|(s, _)| s)
}

/// Finds the conflicts restoring into `target` would meet, writing nothing
/// (`target` needn't exist yet). Each folder is read from the backup; the
/// files of the restore folder that might hold a backup file's content are hashed.
pub fn scan<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
) -> Result<Scan> {
    // The probe needs a folder: the nearest one there is, on the same disk
    // in nearly every case. A relative target has no folder among its own
    // ancestors until it exists (the probe then assumed a folding disk).
    let abs = std::path::absolute(target).unwrap_or_else(|_| target.to_path_buf());
    let near = abs.ancestors().find(|p| p.is_dir()).unwrap_or(&abs);
    scan_with(repo, key, header, target, include, Rules::probe(near))
}

/// [`scan`] with the target's name rules given.
#[doc(hidden)]
pub fn scan_with<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    rules: Rules,
) -> Result<Scan> {
    let empty = fs::read_dir(target).map_or(true, |mut d| d.next().is_none());
    if empty && !rules.fold_case && !rules.fold_unicode {
        // Nothing there, and no two names of the backup can be one name.
        return Ok(Scan { conflicts: Vec::new(), rules, same: HashMap::new() });
    }
    let (_, check) = run(repo, key, header, target, include, rules, Mode::Check(Check::default()), BATCH_FILES, None)?;
    let check = check.expect("a check returns what it found");
    Ok(Scan { conflicts: check.conflicts, rules, same: check.same })
}

/// Restores like [`restore`], with an answer for each of `scan.conflicts`
/// (`keep[i]` for `scan.conflicts[i]`; a missing one keeps both). A file
/// replaced with the backup's is first restored beside it and verified, then
/// renamed over it: if that fails, the file there is left as it was.
pub fn restore_choosing<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    scan: &Scan,
    keep: &[Keep],
) -> Result<RestoreStats> {
    restore_choosing_watched(repo, key, header, target, include, scan, keep, None)
}

/// [`restore_choosing`], counting into `progress` as it goes.
#[allow(clippy::too_many_arguments)]
pub fn restore_choosing_watched<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    scan: &Scan,
    keep: &[Keep],
    progress: Option<&RestoreProgress>,
) -> Result<RestoreStats> {
    let answers = scan.conflicts.iter().zip(keep).map(|(c, k)| (c.path.clone(), (*k, c.clone()))).collect();
    let mode = Mode::Restore { answers, known: Some(scan.same.clone()) };
    run(repo, key, header, target, include, scan.rules, mode, BATCH_FILES, progress).map(|(s, _)| s)
}

#[derive(Default)]
struct Check {
    conflicts: Vec<Conflict>,
    same: HashMap<PathBuf, (u64, Option<SystemTime>)>,
}

enum Mode {
    /// Walk and plan only: create nothing, record conflicts.
    Check(Check),
    Restore {
        /// By the backup file's snapshot path.
        answers: HashMap<String, (Keep, Conflict)>,
        /// From a scan: files known to hold a backup file's content.
        known: Option<HashMap<PathBuf, (u64, Option<SystemTime>)>>,
    },
}

#[allow(clippy::too_many_arguments)]
fn run<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    header: &SnapshotHeader,
    target: &Path,
    include: Option<&str>,
    rules: Rules,
    mode: Mode,
    batch_files: usize,
    progress: Option<&RestoreProgress>,
) -> Result<(RestoreStats, Option<Check>)> {
    let store: &dyn BlockStore = repo.store();
    let mut reader = TreeReader::new(store, key);
    // A check writes nothing: only a restore counts.
    let progress = progress.filter(|_| matches!(mode, Mode::Restore { .. }));
    let mut r = Restorer {
        store,
        key,
        rules,
        mode,
        batch: Vec::new(),
        jobs: BTreeMap::new(),
        stats: RestoreStats::default(),
        dir_meta: Vec::new(),
        replacing: HashSet::new(),
        batch_files: batch_files.max(1),
        progress,
        left: Vec::new(),
    };
    if !r.checking() {
        fs::create_dir_all(target)?;
    }

    match include.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        None => r.visit_dir(&mut reader, &header.root, target, "")?,
        Some(inc) => {
            let parts: Vec<&str> = inc.split('/').collect();
            let (mut node_ref, mut dir) = (header.root.clone(), target.to_path_buf());
            for (i, part) in parts.iter().enumerate() {
                let node: Node = reader.read(&node_ref)?;
                let e = node
                    .entries
                    .into_iter()
                    .find(|e| e.name == *part)
                    .with_context(|| format!("{inc:?} is not in snapshot {}", header.id))?;
                let last = i == parts.len() - 1;
                if e.kind == Kind::File && !last {
                    bail!("{inc:?}: {part} is a file, not a folder");
                }
                let snap = parts[..i].join("/");
                let mut names = r.folder(&dir)?;
                let Some((path, e, replace)) = r.place(&mut names, &dir, &snap, vec![e]).pop() else { break };
                match e.kind {
                    Kind::File if e.link.is_some() => r.link_made(&path, &e),
                    Kind::File => r.add_file(path, e, replace)?,
                    Kind::Dir if last => {
                        let sub = e.subtree.clone().context("folder entry has no node")?;
                        r.visit_dir(&mut reader, &sub, &path, inc)?;
                        r.stats.dirs += 1;
                        r.dir_meta.push((path, e));
                    }
                    Kind::Dir => {
                        node_ref = e.subtree.context("folder entry has no node")?;
                        dir = path;
                    }
                }
            }
        }
    }
    if r.checking() {
        let Mode::Check(check) = std::mem::replace(&mut r.mode, Mode::Check(Check::default())) else { unreachable!() };
        return Ok((r.stats, Some(check)));
    }
    if let Some(p) = r.progress {
        p.planned.store(true, Ordering::Relaxed);
    }
    r.flush()?;
    let s = &r.stats;
    if !(s.renamed.is_empty() && s.choices.is_empty() && s.failed.is_empty() && s.warnings.is_empty()) {
        match write_notes(target, header, include, s) {
            Ok(p) => r.stats.notes = Some(p),
            Err(err) => r.stats.warnings.push(format!("couldn't write {NOTES_NAME:?} in {}: {err}", target.display())),
        }
    }
    // Folder timestamps and permissions last: writing files inside a folder
    // would change its modified time, and a read-only folder would block them.
    // Not fatal: the files themselves are fine.
    for (path, e) in &r.dir_meta {
        if let Err(err) = set_metadata(path, e) {
            r.stats.warnings.push(format!("{}: couldn't restore folder timestamp/permissions: {err}", path.display()));
        }
        if let Err(err) = set_attrs(path, e) {
            r.stats.warnings.push(format!("{}: couldn't restore its attributes: {err}", path.display()));
        }
    }
    Ok((r.stats, None))
}

/// A file restored beside the one it will replace, once it's verified.
struct Pending {
    path: PathBuf,
    entry: Entry,
    replace: Option<PathBuf>,
}

struct Restorer<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    rules: Rules,
    mode: Mode,
    batch: Vec<Pending>,
    jobs: BTreeMap<String, Vec<Job>>,
    stats: RestoreStats,
    dir_meta: Vec<(PathBuf, Entry)>,
    /// Files being replaced with the backup's: each by one file only.
    replacing: HashSet<PathBuf>,
    /// Files per batch (about): [`BATCH_FILES`] outside tests.
    batch_files: usize,
    progress: Option<&'s RestoreProgress>,
    /// Bytes still to write of each file in `batch`.
    left: Vec<u64>,
}

impl Restorer<'_> {
    fn checking(&self) -> bool {
        matches!(self.mode, Mode::Check(_))
    }

    /// The names already in `dir`. A check walks folders the restore would
    /// create: none there yet, so nothing in them.
    fn folder(&self, dir: &Path) -> Result<Folder> {
        match Folder::read(self.rules, dir) {
            Err(e) if self.checking() && e.kind() == io::ErrorKind::NotFound => Ok(Folder::new(self.rules, [])),
            r => r.with_context(|| format!("reading {}", dir.display())),
        }
    }

    /// Restores the folder node `r` into `dir`; `snap` is its path in the snapshot.
    fn visit_dir(&mut self, reader: &mut TreeReader, r: &NodeRef, dir: &Path, snap: &str) -> Result<()> {
        let node: Node = reader.read(r)?;
        let mut names = self.folder(dir)?;
        for (path, e, replace) in self.place(&mut names, dir, snap, node.entries) {
            match e.kind {
                Kind::File if e.link.is_some() => self.link_made(&path, &e),
                Kind::File => self.add_file(path, e, replace)?,
                Kind::Dir => {
                    let sub = e.subtree.clone().context("folder entry has no node")?;
                    self.visit_dir(reader, &sub, &path, &join(snap, &e.name))?;
                    self.stats.dirs += 1;
                    self.dir_meta.push((path, e));
                }
            }
        }
        Ok(())
    }

    /// Places the entries of one snapshot folder in `dir`: files already
    /// there with the backup's content are left, the user's answers applied,
    /// the rest named and created. Returns what was created (a check: what
    /// would be) with its path, and for a file that replaces another, that
    /// file's path.
    fn place(&mut self, names: &mut Folder, dir: &Path, snap: &str, entries: Vec<Entry>) -> Vec<(PathBuf, Entry, Option<PathBuf>)> {
        let mut rest = Vec::new();
        for e in entries {
            match self.already_there(names, dir, &e) {
                Some(name) => {
                    names.restored(&name);
                    if e.link.is_some() {
                        self.stats.links += 1;
                    } else {
                        self.unchanged(&e);
                    }
                }
                None => rest.push(e),
            }
        }

        // The user's answers: which files not to restore (and what was kept
        // instead), which to restore over the file there.
        let mut skip: Vec<Option<String>> = vec![None; rest.len()];
        let mut replace = vec![false; rest.len()];
        if let Mode::Restore { answers, .. } = &self.mode {
            for (i, e) in rest.iter().enumerate() {
                let Some((keep, c)) = answers.get(&join(snap, &e.name)) else { continue };
                match (keep, c.in_backup) {
                    (Keep::Both, _) => {}
                    (Keep::This, false) => replace[i] = true,
                    (Keep::Other, false) => skip[i] = Some("the one already in the folder".into()),
                    (Keep::Other, true) => skip[i] = Some(format!("{} from the backup", c.labels().1)),
                    (Keep::This, true) => {
                        let other = c.other.rsplit('/').next().unwrap_or(&c.other);
                        if let Some(j) = rest.iter().position(|o| o.kind == Kind::File && o.link.is_none() && o.name == other) {
                            skip[j] = Some(format!("{} from the backup", c.labels().0));
                        }
                    }
                }
            }
        }
        let mut wanted = Vec::new();
        for ((e, skip), replace) in rest.into_iter().zip(skip).zip(replace) {
            match skip {
                Some(kept) => {
                    self.stats.not_chosen += 1;
                    self.stats.choices.push(format!("{}: not restored; you kept {kept}", shown(dir, &e.name)));
                }
                None => wanted.push((e, replace)),
            }
        }

        let mut plan = names.plan(&wanted.iter().map(|(e, _)| (e.name.as_str(), e.kind == Kind::Dir)).collect::<Vec<_>>());
        // A link is placed as a file (never merged into a folder), but never
        // asked about or replaced: a name it meets keeps both, numbered.
        let is_link: Vec<bool> = wanted.iter().map(|(e, _)| e.link.is_some()).collect();
        for (i, p) in plan.iter_mut().enumerate() {
            if let Ok(p) = p
                && (is_link[i] || matches!(p.clash, Some(Clash::InBackup(j)) if is_link[j]))
            {
                p.clash = None;
            }
        }
        if let Mode::Check(check) = &mut self.mode {
            for (i, p) in plan.iter().enumerate() {
                if let Ok(Placed { clash: Some(clash), name, .. }) = p {
                    check.conflicts.push(conflict(dir, snap, &wanted[i].0, clash, name, &wanted));
                }
            }
        }
        let mut out = Vec::new();
        for ((e, replace), placed) in wanted.into_iter().zip(plan) {
            // Only the file the user answered about is replaced: if the
            // folder changed since, both are kept. Two files of the backup
            // that are one name here can both have been told to replace it:
            // the first does, the second is kept beside it.
            let target = match &placed {
                Ok(Placed { clash: Some(Clash::OnDisk(n)), .. }) if replace => Some(dir.join(n)),
                _ => None,
            };
            let target = target.filter(|t| {
                let first = self.replacing.insert(t.clone());
                if !first {
                    self.stats.choices.push(format!(
                        "{}: kept both: another file of the backup replaces {} already",
                        shown(dir, &e.name),
                        t.display()
                    ));
                }
                first
            });
            if let Some(path) = self.create(names, dir, &e, placed, target.is_some()) {
                out.push((path, e, target));
            }
        }
        out
    }

    /// A link just made at `path` (a check makes none): read back, then its
    /// own time set. Its permissions and attributes aren't kept: setting
    /// them would go through the link to its target.
    fn link_made(&mut self, path: &Path, e: &Entry) {
        let Some(l) = e.link.as_ref().filter(|_| !self.checking()) else { return };
        if !same_link(path, l) {
            self.stats.failed.push(format!("{}: the link made doesn't point where the backup's did", path.display()));
            return;
        }
        self.stats.links += 1;
        if let Err(err) = modified(e).and_then(|t| set_link_time(path, t)) {
            self.stats.warnings.push(format!("{}: couldn't restore the link's modified time: {err}", path.display()));
        }
    }

    /// The entry's attributes on its final file; one that can't be set is a warning.
    fn attrs_on(&mut self, path: &Path, e: &Entry) {
        if let Err(err) = set_attrs(path, e) {
            self.stats.warnings.push(format!("{}: couldn't restore its attributes: {err}", path.display()));
        }
    }

    fn unchanged(&mut self, e: &Entry) {
        self.stats.files += 1;
        self.stats.verified += 1;
        self.stats.unchanged += 1;
        self.stats.bytes += e.size;
        if let Some(p) = self.progress {
            for n in [&p.planned_files, &p.files, &p.checked] {
                RestoreProgress::add(n, 1);
            }
            RestoreProgress::add(&p.planned_bytes, e.size);
            RestoreProgress::add(&p.bytes, e.size);
        }
    }

    /// The name in `dir` of a file of the folder that holds the backup file
    /// `e`'s content: its own name on this disk, or an earlier restore's
    /// `name (2)`. Hashed, unless a scan already did and the file's size and
    /// modified time haven't changed since.
    fn already_there(&mut self, names: &Folder, dir: &Path, e: &Entry) -> Option<String> {
        if let Some(l) = &e.link {
            return names.existing_files(&e.name).into_iter().find(|n| same_link(&dir.join(n), l)).map(str::to_owned);
        }
        if e.kind != Kind::File {
            return None;
        }
        for name in names.existing_files(&e.name) {
            let path = dir.join(name);
            let Ok(m) = fs::metadata(&path) else { continue };
            // An online-only file there isn't read: that would download it.
            if !m.is_file() || m.len() != e.size || crate::fsmeta::online_only(&m) {
                continue;
            }
            let seen = (m.len(), m.modified().ok());
            let same = match &self.mode {
                Mode::Restore { known: Some(known), .. } => known.get(&path) == Some(&seen),
                _ => hash_file(&path).is_ok_and(|h| h.to_hex().as_str() == e.hash),
            };
            if same {
                if let Mode::Check(check) = &mut self.mode {
                    check.same.insert(path, seen);
                }
                return Some(name.to_owned());
            }
        }
        None
    }

    /// Creates one entry (an empty file of its size, or a folder) under its
    /// planned name, or under its `_` name if that fails. `None`: skipped, and
    /// listed in `failed`; nothing of it is queued. A check creates nothing.
    /// `replacing`: the file goes beside the one it replaces, so its number
    /// isn't a rename.
    fn create(&mut self, names: &mut Folder, dir: &Path, e: &Entry, placed: Result<Placed, &str>, replacing: bool) -> Option<PathBuf> {
        let is_dir = e.kind == Kind::Dir;
        let what = if is_dir { "folder" } else if e.link.is_some() { "symbolic link" } else { "file" };
        let mut placed = match placed {
            Ok(p) => p,
            Err(why) => {
                self.stats.failed.push(format!("{}: {what} not restored: {why}", shown(dir, &e.name)));
                return None;
            }
        };
        if self.checking() {
            return Some(dir.join(&placed.name));
        }
        if let Err(err) = make(&dir.join(&placed.name), e, placed.merge) {
            // Windows without Developer Mode makes no links for a program that
            // isn't elevated, and the service's agent never is (its token is
            // filtered like a normal sign-in's): a warning, not a failed
            // restore (decided 2026-10-28). Another name wouldn't help.
            if e.link.is_some() && cfg!(windows) && err.raw_os_error() == Some(1314) {
                // ERROR_PRIVILEGE_NOT_HELD
                self.stats.warnings.push(format!(
                    "{}: symbolic link not restored: Windows makes links only with Developer Mode on (Settings, System, For developers), or from a window run as administrator",
                    shown(dir, &e.name)
                ));
                return None;
            }
            // A name this OS allows can still be one the disk refuses (exFAT
            // or NTFS on Linux and macOS, a network share), and a disk can
            // fold names the probe didn't see folded: one more try.
            let retry = names.retry(&e.name, &placed.name, is_dir);
            match retry.filter(|p| make(&dir.join(&p.name), e, p.merge).is_ok()) {
                Some(p) => placed = p,
                None => {
                    let inside = if is_dir { "; nothing inside it was restored" } else { "" };
                    self.stats.failed.push(format!("{}: {what} not restored: {err}{inside}", shown(dir, &e.name)));
                    return None;
                }
            }
        }
        if let Some(why) = placed.reason().filter(|_| !replacing) {
            self.stats.renamed.push(format!("{}: restored as {:?} ({why})", shown(dir, &e.name), placed.name));
        }
        Some(dir.join(&placed.name))
    }

    /// Queues the byte ranges of a file already created at `path`.
    fn add_file(&mut self, path: PathBuf, e: Entry, replace: Option<PathBuf>) -> Result<()> {
        if self.checking() {
            return Ok(());
        }
        let new_block = e.extents.first().is_some_and(|x| !self.jobs.contains_key(&x.block));
        if self.batch.len() >= 4 * self.batch_files || (self.batch.len() >= self.batch_files && new_block) {
            self.flush()?;
        }
        let (fi, mut file_offset) = (self.batch.len(), 0);
        for x in &e.extents {
            self.jobs.entry(x.block.clone()).or_default().push(Job {
                offset: x.offset,
                len: x.len,
                file: fi,
                file_offset,
                seek: x.seek,
            });
            file_offset += x.len;
        }
        if let Some(p) = self.progress {
            RestoreProgress::add(&p.planned_files, 1);
            RestoreProgress::add(&p.planned_bytes, e.size);
            // Nothing to write: done already.
            if file_offset == 0 {
                RestoreProgress::add(&p.files, 1);
            }
        }
        self.left.push(file_offset);
        self.batch.push(Pending { path, entry: e, replace });
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        for (block, mut jobs) in std::mem::take(&mut self.jobs) {
            jobs.sort_by_key(|j| (j.offset, j.file));
            let needed = jobs.iter().map(Job::end).max().unwrap_or(0);
            let id = parse_block_id(&block)?;
            if let Some(p) = self.progress {
                p.start_block(jobs.iter().map(|j| j.len).sum());
            }
            match seek_of(&jobs) {
                Some(from) => {
                    let mut d = Dispatcher {
                        jobs,
                        files: &self.batch,
                        pos: from.p,
                        first: 0,
                        open: HashMap::new(),
                        left: &mut self.left,
                        progress: self.progress,
                    };
                    self.store.get_block_from(self.key, &id, from, needed, &mut d)?;
                    d.finish(&block)?;
                }
                None => {
                    let mut d = Dispatcher {
                        jobs,
                        files: &self.batch,
                        pos: 0,
                        first: 0,
                        open: HashMap::new(),
                        left: &mut self.left,
                        progress: self.progress,
                    };
                    self.store.get_block_upto(self.key, &id, needed, &mut d)?;
                    d.finish(&block)?;
                }
            }
            self.stats.block_decodes += 1;
            if let Some(p) = self.progress {
                p.end_block();
            }
        }
        self.left.clear();
        let _checking = self.progress.map(Checking::new);
        for Pending { path, entry: e, replace } in std::mem::take(&mut self.batch) {
            if let Err(err) = set_metadata(&path, &e) {
                self.stats.warnings.push(format!("{}: couldn't restore its modified time/permissions: {err}", path.display()));
            }
            self.stats.files += 1;
            self.stats.bytes += e.size;
            if let Some(p) = self.progress {
                RestoreProgress::add(&p.checked, 1);
            }
            let problem = match hash_file(&path) {
                Ok(h) if h.to_hex().as_str() == e.hash => None,
                Ok(_) => Some("content doesn't match backup".to_string()),
                Err(err) => Some(err.to_string()),
            };
            match (problem, replace) {
                (None, None) => {
                    self.stats.verified += 1;
                    self.attrs_on(&path, &e);
                }
                (Some(p), None) => self.stats.failed.push(format!("{}: {p}", path.display())),
                // The file there is only replaced by a verified copy.
                (Some(p), Some(t)) => {
                    let _ = fs::remove_file(&path);
                    self.stats.failed.push(format!("{}: not replaced, it's as it was: the backup's copy failed: {p}", t.display()));
                }
                (None, Some(t)) => {
                    self.stats.verified += 1;
                    match replace_with(&path, &t) {
                        Ok(()) => {
                            self.stats.choices.push(format!("{}: replaced with the backup's, as you chose", t.display()));
                            self.attrs_on(&t, &e);
                        }
                        Err(err) => {
                            self.attrs_on(&path, &e);
                            let hint = if cfg!(windows) && err.kind() == io::ErrorKind::PermissionDenied {
                                " (is it open in another program?)"
                            } else {
                                ""
                            };
                            self.stats.failed.push(format!(
                                "{}: not replaced with the backup's: {err}{hint}; the backup's copy is {}",
                                t.display(),
                                path.display()
                            ))
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Renames the verified copy `from` over `to`. Windows refuses to replace a
/// read-only file, which Linux and macOS don't: the user chose to replace
/// it, so the flag is cleared first, and put back if the rename still fails.
fn replace_with(from: &Path, to: &Path) -> io::Result<()> {
    let r = fs::rename(from, to);
    #[cfg(windows)]
    if r.is_err()
        && let Ok(m) = fs::metadata(to)
        && m.permissions().readonly()
    {
        let mut p = m.permissions();
        p.set_readonly(false);
        fs::set_permissions(to, p)?;
        return fs::rename(from, to).inspect_err(|_| {
            let _ = fs::set_permissions(to, m.permissions());
        });
    }
    r
}

/// `snap/name`, a path in the snapshot.
fn join(snap: &str, name: &str) -> String {
    if snap.is_empty() { name.to_owned() } else { format!("{snap}/{name}") }
}

/// The conflict of the backup file `e` in `dir`, as a check found it.
fn conflict(dir: &Path, snap: &str, e: &Entry, clash: &Clash, both_name: &str, planned: &[(Entry, bool)]) -> Conflict {
    let (other, other_size, other_modified, in_backup) = match clash {
        Clash::OnDisk(n) => {
            let path = dir.join(n);
            let m = fs::metadata(&path).ok();
            let modified = m.as_ref().and_then(|m| m.modified().ok()).map(unix_secs);
            (path.display().to_string(), m.map_or(0, |m| m.len()), modified, false)
        }
        Clash::InBackup(j) => {
            let o = &planned[*j].0;
            (join(snap, &o.name), o.size, Some(o.mtime_secs), true)
        }
    };
    Conflict {
        path: join(snap, &e.name),
        size: e.size,
        modified: e.mtime_secs,
        other,
        other_size,
        other_modified,
        in_backup,
        both_name: both_name.to_owned(),
    }
}

fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// `2026-10-17 10:45 UTC`.
pub fn utc(secs: i64) -> String {
    // Days to a civil date (Howard Hinnant's algorithm).
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

/// Writes the notes file into `target`: what was renamed, chosen, not
/// restored, and warned about. Never over another file: numbered instead.
fn write_notes(target: &Path, header: &SnapshotHeader, include: Option<&str>, s: &RestoreStats) -> io::Result<PathBuf> {
    let nl = if cfg!(windows) { "\r\n" } else { "\n" };
    let what = include.map_or("everything".to_string(), |i| format!("{i:?}"));
    let now = unix_secs(SystemTime::now());
    let mut t = format!("Sparepact restore notes{nl}{nl}");
    t += &format!(
        "Restored {what} from the backup of {} made {} (snapshot {}), on {}.{nl}",
        header.source.strip_prefix(r"\\?\").unwrap_or(&header.source),
        utc(header.created),
        header.id,
        utc(now)
    );
    t += &format!("{} files, {} of them verified", s.files, s.verified);
    if s.unchanged > 0 {
        t += &format!(" ({} already there with the same content, left as they are)", s.unchanged);
    }
    t += &format!(".{nl}");
    for (title, lines) in [
        ("Restored under new names", &s.renamed),
        ("Your choices", &s.choices),
        ("Not restored or not verified", &s.failed),
        ("Warnings", &s.warnings),
    ] {
        if !lines.is_empty() {
            t += &format!("{nl}{title} ({}):{nl}", lines.len());
            for l in lines {
                t += &format!("  {l}{nl}");
            }
        }
    }
    for n in 1.. {
        let name = if n == 1 { NOTES_NAME.to_string() } else { numbered(NOTES_NAME, n, false) };
        let path = target.join(name);
        match File::create_new(&path) {
            Ok(mut f) => return f.write_all(t.as_bytes()).map(|()| path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// A snapshot name in its restore folder, for messages. Not `dir.join`: on
/// Windows `a:b` would read as a drive and replace `dir`. Control characters
/// are shown escaped.
fn shown(dir: &Path, name: &str) -> String {
    let name: String = name.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect();
    format!("{}{}{name}", dir.display(), std::path::MAIN_SEPARATOR)
}

/// Creates a folder, or an empty file of the entry's size. Never overwrites:
/// a name that's there already is an error, so the caller tries another.
fn make(path: &Path, e: &Entry, merge: bool) -> io::Result<()> {
    match e.kind {
        Kind::Dir if merge => Ok(()),
        Kind::Dir => fs::create_dir(path),
        Kind::File => match &e.link {
            Some(l) => make_link(path, l),
            None => File::create_new(path)?.set_len(e.size),
        },
    }
}

/// Makes the link `l` at `path`. Never overwrites, like `make`.
fn make_link(path: &Path, l: &Link) -> io::Result<()> {
    let target = os_target(&l.target);
    #[cfg(unix)]
    {
        let _ = l.dir;
        std::os::unix::fs::symlink(target, path)
    }
    #[cfg(windows)]
    {
        if l.dir { std::os::windows::fs::symlink_dir(target, path) } else { std::os::windows::fs::symlink_file(target, path) }
    }
}

/// `path` is a link pointing where `l` does.
fn same_link(path: &Path, l: &Link) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
        && fs::read_link(path).is_ok_and(|t| t.to_str().is_some_and(|t| as_stored(t) == l.target))
}

/// Sets a link's own modified time, never its target's.
fn set_link_time(path: &Path, t: SystemTime) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let (sec, nsec) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
            Err(e) => {
                let d = e.duration();
                match d.subsec_nanos() {
                    0 => (-(d.as_secs() as i64), 0),
                    n => (-(d.as_secs() as i64) - 1, 1_000_000_000 - i64::from(n)),
                }
            }
        };
        let times = [
            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
            libc::timespec { tv_sec: sec as libc::time_t, tv_nsec: nsec as _ },
        ];
        // SAFETY: `c` is a NUL-terminated path and `times` two timespecs, both
        // alive for the call.
        if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_WRITE_ATTRIBUTES; FILE_FLAG_BACKUP_SEMANTICS (a folder link)
        // and FILE_FLAG_OPEN_REPARSE_POINT (the link, not its target).
        OpenOptions::new().access_mode(0x100).custom_flags(0x0200_0000 | 0x0020_0000).open(path)?.set_modified(t)
    }
}

/// Sets the modified time and, on Unix, the permissions. Permissions are set
/// even when the time can't be. Attributes are set separately
/// ([`set_attrs`]), on the final file only.
fn set_metadata(path: &Path, e: &Entry) -> io::Result<()> {
    let time = modified(e).and_then(|t| {
        set_modified(path, e.kind, t).map_err(|err| refused(err, t))?;
        held(path, t)
    });
    #[cfg(unix)]
    if let Some(mode) = e.mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    time
}

/// The Windows attributes from the backup, set once the file is where it
/// stays: after its time (a read-only file can't have its time set), after
/// verification, after a replace. On Windows they're set as they
/// were (other attributes, such as archive, left as they are); elsewhere a
/// file that was read-only on Windows becomes read-only, and hidden and
/// system have nothing to map to. A backup from Linux or macOS has none.
fn set_attrs(path: &Path, e: &Entry) -> io::Result<()> {
    let Some(want) = e.attrs.map(|a| a & ATTRS_KEPT) else { return Ok(()) };
    #[cfg(windows)]
    {
        win::set_attributes(path, want)
    }
    #[cfg(not(windows))]
    {
        // Unix permissions from a Unix backup already say it; a Windows
        // backup has none. A folder read-only on Windows only marks a
        // customised folder, so folders are left.
        if want & crate::tree::ATTR_READONLY != 0 && e.mode.is_none() && e.kind == Kind::File {
            let mut p = fs::metadata(path)?.permissions();
            p.set_readonly(true);
            fs::set_permissions(path, p)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod win {
    use std::{io, os::windows::ffi::OsStrExt, path::Path};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileAttributesW(name: *const u16) -> u32;
        fn SetFileAttributesW(name: *const u16, attrs: u32) -> i32;
    }

    /// Sets read-only, hidden and system to `want`, keeping the others.
    pub(super) fn set_attributes(path: &Path, want: u32) -> io::Result<()> {
        // The `\\?\` form: these calls get no long-path help from std.
        let full: Vec<u16> = std::path::absolute(path)?.as_os_str().encode_wide().collect();
        let starts = |p: &str| full.starts_with(&p.encode_utf16().collect::<Vec<_>>());
        let mut wide: Vec<u16> = if starts(r"\\?\") {
            full
        } else if starts(r"\\") {
            // A share, `\\server\share\...`: `\\?\UNC\server\share\...`.
            r"\\?\UNC\".encode_utf16().chain(full[2..].iter().copied()).collect()
        } else {
            r"\\?\".encode_utf16().chain(full).collect()
        };
        wide.push(0);
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives both calls.
        let now = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if now == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        let new = (now & !super::ATTRS_KEPT) | want;
        // SAFETY: as above.
        if new != now && unsafe { SetFileAttributesW(wide.as_ptr(), new) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Windows refuses a date its disk can't hold (before 1980 on exFAT and FAT)
/// with "The parameter is incorrect": say what that means. Elsewhere the
/// disk stores another date and [`held`] notices.
fn refused(err: io::Error, t: SystemTime) -> io::Error {
    if cfg!(windows) && err.raw_os_error() == Some(87) {
        let when = utc(unix_secs(t));
        return io::Error::other(format!("this disk can't hold its date, {when}; it keeps the time of the restore"));
    }
    err
}

/// A disk can store a date it can't hold as another one without an error
/// (APFS stores dates before 1677-09-21 as that day): read it back. Two
/// seconds of slack for FAT's two-second steps.
fn held(path: &Path, t: SystemTime) -> io::Result<()> {
    let got = fs::metadata(path)?.modified()?;
    let off = got.duration_since(t).unwrap_or_else(|e| e.duration());
    if off > Duration::from_secs(2) {
        return Err(io::Error::other(format!(
            "this disk can't hold its date, {}; it shows {}",
            utc(unix_secs(t)),
            utc(unix_secs(got))
        )));
    }
    Ok(())
}

/// The entry's modified time, if this OS can hold it (Windows can't go
/// before 1601).
fn modified(e: &Entry) -> io::Result<SystemTime> {
    let d = Duration::new(e.mtime_secs.unsigned_abs(), e.mtime_nanos);
    if e.mtime_secs >= 0 { UNIX_EPOCH.checked_add(d) } else { UNIX_EPOCH.checked_sub(d) }
        .ok_or_else(|| io::Error::other("this computer can't hold a date that far back or ahead"))
}

fn set_modified(path: &Path, kind: Kind, t: SystemTime) -> io::Result<()> {
    #[cfg(windows)]
    if kind == Kind::Dir {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows opens a folder only with FILE_FLAG_BACKUP_SEMANTICS;
        // FILE_WRITE_ATTRIBUTES is all setting its time needs.
        return OpenOptions::new().access_mode(0x100).custom_flags(0x0200_0000).open(path)?.set_modified(t);
    }
    let _ = kind;
    File::open(path)?
        .set_modified(t)
        .or_else(|_| OpenOptions::new().write(true).open(path)?.set_modified(t))
}

#[derive(Clone, Copy)]
struct Job {
    offset: u64,
    len: u64,
    file: usize,
    file_offset: u64,
    seek: Option<Seek>,
}

/// Where to read a block from for all of `jobs` (research/seekable-blocks.md):
/// the earliest frame start among them and the latest end. `None` when any
/// lacks one (a block written as one stream, or an entry an older agent
/// copied), or one doesn't make sense: the block is read from its start.
fn seek_of(jobs: &[Job]) -> Option<Seek> {
    let mut from: Option<Seek> = None;
    for j in jobs {
        let s = j.seek.filter(|s| s.p <= j.offset && s.z < s.end)?;
        from = Some(match from {
            None => s,
            Some(f) => Seek { z: f.z.min(s.z), p: if s.z < f.z { s.p } else { f.p }, end: f.end.max(s.end) },
        });
    }
    from
}

impl Job {
    fn end(&self) -> u64 {
        self.offset + self.len
    }
}

/// Marks a batch's read-back for the live progress while it lasts, however
/// the batch ends.
struct Checking<'a>(&'a RestoreProgress);

impl<'a> Checking<'a> {
    fn new(p: &'a RestoreProgress) -> Self {
        p.checking.store(true, Ordering::Relaxed);
        Checking(p)
    }
}

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        self.0.checking.store(false, Ordering::Relaxed);
    }
}

/// Receives a block's plaintext in order and writes each byte range to the
/// file(s) it belongs to. Ranges no file in the batch needs are skipped.
struct Dispatcher<'a> {
    jobs: Vec<Job>,
    files: &'a [Pending],
    pos: u64,
    first: usize,
    open: HashMap<usize, File>,
    /// Bytes still to write of each file in `files`, for `progress`.
    left: &'a mut [u64],
    progress: Option<&'a RestoreProgress>,
}

impl Dispatcher<'_> {
    fn finish(&mut self, block: &str) -> Result<()> {
        if let Some(max) = self.jobs.iter().map(Job::end).max()
            && self.pos < max
        {
            bail!("block {block} ended at {} but files need bytes up to {max}", self.pos);
        }
        self.open.clear();
        Ok(())
    }
}

impl Write for Dispatcher<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let start = self.pos;
        let end = start + buf.len() as u64;
        while self.first < self.jobs.len() && self.jobs[self.first].end() <= start {
            self.open.remove(&self.jobs[self.first].file);
            self.first += 1;
        }
        let mut j = self.first;
        while j < self.jobs.len() && self.jobs[j].offset < end {
            let job = self.jobs[j];
            let (s, e) = (job.offset.max(start), job.end().min(end));
            if s < e {
                let file = match self.open.get_mut(&job.file) {
                    Some(f) => f,
                    None => {
                        let f = OpenOptions::new().write(true).open(&self.files[job.file].path)?;
                        self.open.entry(job.file).or_insert(f)
                    }
                };
                file.seek(SeekFrom::Start(job.file_offset + (s - job.offset)))?;
                file.write_all(&buf[(s - start) as usize..(e - start) as usize])?;
                if let Some(p) = self.progress {
                    RestoreProgress::add(&p.bytes, e - s);
                    let left = &mut self.left[job.file];
                    if *left > 0 {
                        *left = left.saturating_sub(e - s);
                        if *left == 0 {
                            RestoreProgress::add(&p.files, 1);
                        }
                    }
                }
                // Done with this range: close the file now. A buffer can hold
                // thousands of small packed files, and macOS allows a process
                // 256 open files by default. A file with another range here
                // is opened again.
                if job.end() <= end {
                    self.open.remove(&job.file);
                }
            }
            j += 1;
        }
        self.pos = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mtime_secs: i64) -> Entry {
        Entry {
            name: "f".into(),
            kind: Kind::File,
            mtime_secs,
            mtime_nanos: 5,
            mode: None,
            attrs: None,
            ino: None,
            ctime_ns: None,
            size: 0,
            hash: String::new(),
            extents: Vec::new(),
            chunks: Vec::new(),
            link: None,
            subtree: None,
        }
    }

    #[test]
    fn small_files_are_closed_as_soon_as_they_are_written() {
        let d = tempfile::tempdir().unwrap();
        let n = 2_000;
        let files: Vec<Pending> = (0..n)
            .map(|i| {
                let path = d.path().join(format!("f{i}"));
                File::create(&path).unwrap();
                Pending { path, entry: entry(0), replace: None }
            })
            .collect();
        // Each file 4 bytes of one block; the last spans two writes.
        let jobs = (0..n).map(|i| Job { offset: 4 * i as u64, len: 4, file: i, file_offset: 0, seek: None }).collect();
        let (progress, mut left) = (RestoreProgress::default(), vec![4; n]);
        let mut dsp = Dispatcher { jobs, files: &files, pos: 0, first: 0, open: HashMap::new(), left: &mut left, progress: Some(&progress) };
        let block: Vec<u8> = (0..4 * n).map(|i| (i / 4) as u8).collect();
        dsp.write_all(&block[..4 * n - 2]).unwrap();
        assert_eq!(dsp.open.len(), 1, "only the file still being written stays open");
        // Bytes count as written; a file once its last byte is.
        assert_eq!(progress.get(), (n as u64 - 1, 4 * n as u64 - 2));
        dsp.write_all(&block[4 * n - 2..]).unwrap();
        dsp.finish("b").unwrap();
        assert!(dsp.open.is_empty());
        assert_eq!(progress.get(), (n as u64, 4 * n as u64));
        assert_eq!(fs::read(d.path().join("f7")).unwrap(), [7; 4]);
        assert_eq!(fs::read(d.path().join(format!("f{}", n - 1))).unwrap(), [((n - 1) % 256) as u8; 4]);
    }

    /// A file read-only on Windows is read-only elsewhere too; hidden and
    /// system have nothing to map to.
    #[cfg(unix)]
    #[test]
    fn windows_read_only_becomes_read_only() {
        let d = tempfile::tempdir().unwrap();
        for (name, attrs, ro) in [("ro", Some(crate::tree::ATTR_READONLY | 0x2), true), ("hidden", Some(0x2 | 0x4), false), ("plain", None, false)] {
            let p = d.path().join(name);
            File::create(&p).unwrap();
            let e = Entry { attrs, ..entry(1_700_000_000) };
            set_metadata(&p, &e).unwrap();
            set_attrs(&p, &e).unwrap();
            assert_eq!(fs::metadata(&p).unwrap().permissions().readonly(), ro, "{name}");
        }
    }

    #[test]
    fn a_date_the_disk_stored_as_another_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        File::create(&p).unwrap();
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        set_modified(&p, Kind::File, t).unwrap();
        held(&p, t).unwrap();
        held(&p, t + Duration::from_secs(1)).unwrap();
        let err = held(&p, t - Duration::from_secs(400 * 365 * 86_400)).unwrap_err().to_string();
        assert!(err.starts_with("this disk can't hold its date, 1624-") && err.ends_with("it shows 2023-11-14 22:13 UTC"), "{err}");
    }

    #[test]
    fn windows_refusing_a_date_says_why() {
        let t = UNIX_EPOCH - Duration::from_secs(315_619_200);
        let err = refused(io::Error::from_raw_os_error(87), t).to_string();
        assert_eq!(err.starts_with("this disk can't hold its date, 1960-01-01 00:00 UTC"), cfg!(windows), "{err}");
        assert_eq!(refused(io::Error::from_raw_os_error(5), t).raw_os_error(), Some(5));
    }

    #[test]
    fn dates_this_os_cant_hold_are_errors_not_panics() {
        // 1589-08-03: before 1601, where Windows' clock starts.
        let old = modified(&entry(-11_999_999_999));
        assert_eq!(old.is_err(), cfg!(windows), "{old:?}");
        assert_eq!(modified(&entry(-315_619_200)).unwrap(), UNIX_EPOCH - Duration::new(315_619_200, 5));
        assert_eq!(modified(&entry(1_700_000_000)).unwrap(), UNIX_EPOCH + Duration::new(1_700_000_000, 5));
    }
}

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
//! in the restore folder is overwritten (a file there with the backup's
//! content is left as it is). One entry that can't be created is
//! skipped and listed in `failed`; the rest of the restore carries on.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use sparepact_core::MasterKey;

use crate::{
    backup::hash_file,
    names::{Folder, Placed, Rules},
    repo::{Repo, SnapshotIndex},
    store::{BlockStore, parse_block_id},
    tree::{Entry, Kind, Node, NodeRef, SnapshotHeader, TreeReader},
};

const BATCH_FILES: usize = 2048;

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
    /// Files that didn't verify, and files and folders that couldn't be
    /// created, with the reason. Any of these makes the restore a failure.
    pub failed: Vec<String>,
    /// Files and folders restored under another name, and why. Not a failure.
    pub renamed: Vec<String>,
    /// Non-fatal problems, e.g. a folder's timestamp couldn't be set.
    pub warnings: Vec<String>,
    /// Data blocks rebuilt (a block may be rebuilt once per batch that needs it).
    pub block_decodes: usize,
}

/// Restores a snapshot, or just the file or folder at `include` (a relative
/// `/`-separated path), into `target`, keeping relative paths.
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
    let store: &dyn BlockStore = repo.store();
    let mut reader = TreeReader::new(store, key);
    let mut r = Restorer {
        store,
        key,
        rules,
        batch: Vec::new(),
        jobs: BTreeMap::new(),
        stats: RestoreStats::default(),
        dir_meta: Vec::new(),
    };
    fs::create_dir_all(target)?;

    match include.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        None => r.visit_dir(&mut reader, &header.root, target)?,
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
                let mut names = Folder::read(rules, &dir)?;
                if already_there(&names, &dir, &e) {
                    r.unchanged(&e);
                    break;
                }
                let placed = names.plan(&[(e.name.as_str(), e.kind == Kind::Dir)]).remove(0);
                let Some(path) = r.create(&mut names, &dir, &e, placed) else { break };
                match e.kind {
                    Kind::File => r.add_file(path, e)?,
                    Kind::Dir if last => {
                        let sub = e.subtree.clone().context("folder entry has no node")?;
                        r.visit_dir(&mut reader, &sub, &path)?;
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
    r.flush()?;
    // Folder timestamps and permissions last: writing files inside a folder
    // would change its modified time, and a read-only folder would block them.
    // Not fatal: the files themselves are fine.
    for (path, e) in &r.dir_meta {
        if let Err(err) = set_metadata(path, e) {
            r.stats.warnings.push(format!("{}: couldn't restore folder timestamp/permissions: {err}", path.display()));
        }
    }
    Ok(r.stats)
}

struct Restorer<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    rules: Rules,
    batch: Vec<(PathBuf, Entry)>,
    jobs: BTreeMap<String, Vec<Job>>,
    stats: RestoreStats,
    dir_meta: Vec<(PathBuf, Entry)>,
}

impl Restorer<'_> {
    /// Restores the folder node `r` into `dir`, which exists.
    fn visit_dir(&mut self, reader: &mut TreeReader, r: &NodeRef, dir: &Path) -> Result<()> {
        let node: Node = reader.read(r)?;
        let mut names = Folder::read(self.rules, dir).with_context(|| format!("reading {}", dir.display()))?;
        let same: Vec<bool> = node.entries.iter().map(|e| already_there(&names, dir, e)).collect();
        let wanted: Vec<_> =
            node.entries.iter().zip(&same).filter(|(_, s)| !**s).map(|(e, _)| (e.name.as_str(), e.kind == Kind::Dir)).collect();
        let mut plan = names.plan(&wanted).into_iter();
        for (e, same) in node.entries.into_iter().zip(same) {
            if same {
                self.unchanged(&e);
                continue;
            }
            let placed = plan.next().expect("a place for every entry");
            let Some(path) = self.create(&mut names, dir, &e, placed) else { continue };
            match e.kind {
                Kind::File => self.add_file(path, e)?,
                Kind::Dir => {
                    let sub = e.subtree.clone().context("folder entry has no node")?;
                    self.visit_dir(reader, &sub, &path)?;
                    self.stats.dirs += 1;
                    self.dir_meta.push((path, e));
                }
            }
        }
        Ok(())
    }

    fn unchanged(&mut self, e: &Entry) {
        self.stats.files += 1;
        self.stats.verified += 1;
        self.stats.unchanged += 1;
        self.stats.bytes += e.size;
    }

    /// Creates one entry (an empty file of its size, or a folder) under its
    /// planned name, or under its `_` name if that fails. `None`: skipped, and
    /// listed in `failed`; nothing of it is queued.
    fn create(&mut self, names: &mut Folder, dir: &Path, e: &Entry, placed: Result<Placed, &str>) -> Option<PathBuf> {
        let is_dir = e.kind == Kind::Dir;
        let what = if is_dir { "folder" } else { "file" };
        let mut placed = match placed {
            Ok(p) => p,
            Err(why) => {
                self.stats.failed.push(format!("{}: {what} not restored: {why}", shown(dir, &e.name)));
                return None;
            }
        };
        if let Err(err) = make(&dir.join(&placed.name), e, placed.merge) {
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
        if let Some(why) = placed.reason() {
            self.stats.renamed.push(format!("{}: restored as {:?} ({why})", shown(dir, &e.name), placed.name));
        }
        Some(dir.join(&placed.name))
    }

    /// Queues the byte ranges of a file already created at `path`.
    fn add_file(&mut self, path: PathBuf, e: Entry) -> Result<()> {
        let new_block = e.extents.first().is_some_and(|x| !self.jobs.contains_key(&x.block));
        if self.batch.len() >= 4 * BATCH_FILES || (self.batch.len() >= BATCH_FILES && new_block) {
            self.flush()?;
        }
        let (fi, mut file_offset) = (self.batch.len(), 0);
        for x in &e.extents {
            self.jobs.entry(x.block.clone()).or_default().push(Job {
                offset: x.offset,
                len: x.len,
                file: fi,
                file_offset,
            });
            file_offset += x.len;
        }
        self.batch.push((path, e));
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        for (block, mut jobs) in std::mem::take(&mut self.jobs) {
            jobs.sort_by_key(|j| (j.offset, j.file));
            let mut d = Dispatcher { jobs, files: &self.batch, pos: 0, first: 0, open: HashMap::new() };
            self.store.get_block(self.key, &parse_block_id(&block)?, &mut d)?;
            d.finish(&block)?;
            self.stats.block_decodes += 1;
        }
        for (path, e) in self.batch.drain(..) {
            if let Err(err) = set_metadata(&path, &e) {
                self.stats.warnings.push(format!("{}: couldn't restore its modified time/permissions: {err}", path.display()));
            }
            self.stats.files += 1;
            self.stats.bytes += e.size;
            match hash_file(&path) {
                Ok(h) if h.to_hex().as_str() == e.hash => self.stats.verified += 1,
                Ok(_) => self.stats.failed.push(format!("{}: content doesn't match backup", path.display())),
                Err(err) => self.stats.failed.push(format!("{}: {err}", path.display())),
            }
        }
        Ok(())
    }
}

/// A file of the snapshot is already in the restore folder with its content,
/// under its own name or as an earlier restore's `name (2)`.
fn already_there(names: &Folder, dir: &Path, e: &Entry) -> bool {
    e.kind == Kind::File
        && names.existing_files(&e.name).into_iter().any(|name| {
            let path = dir.join(name);
            fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() == e.size)
                && hash_file(&path).is_ok_and(|h| h.to_hex().as_str() == e.hash)
        })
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
        Kind::File => File::create_new(path)?.set_len(e.size),
    }
}

/// Sets the modified time and, on Unix, the permissions. Permissions are set
/// even when the time can't be.
fn set_metadata(path: &Path, e: &Entry) -> io::Result<()> {
    let time = modified(e).and_then(|t| set_modified(path, e.kind, t));
    #[cfg(unix)]
    if let Some(mode) = e.mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    time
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
}

impl Job {
    fn end(&self) -> u64 {
        self.offset + self.len
    }
}

/// Receives a block's plaintext in order and writes each byte range to the
/// file(s) it belongs to. Ranges no file in the batch needs are skipped.
struct Dispatcher<'a> {
    jobs: Vec<Job>,
    files: &'a [(PathBuf, Entry)],
    pos: u64,
    first: usize,
    open: HashMap<usize, File>,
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
                        let f = OpenOptions::new().write(true).open(&self.files[job.file].0)?;
                        self.open.entry(job.file).or_insert(f)
                    }
                };
                file.seek(SeekFrom::Start(job.file_offset + (s - job.offset)))?;
                file.write_all(&buf[(s - start) as usize..(e - start) as usize])?;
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
            size: 0,
            hash: String::new(),
            extents: Vec::new(),
            subtree: None,
        }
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

//! Restoring a snapshot by walking its tree.
//!
//! Files are collected in batches of about [`BATCH_FILES`]. For each batch,
//! every data block it needs is rebuilt once and its bytes are sent to every
//! file with an extent in it; then each file gets its timestamps and
//! permissions back and is re-hashed against the snapshot. Batches end at
//! block boundaries where possible, so a block is rarely rebuilt twice, and
//! memory stays bounded however many files the snapshot holds.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use sparepact_core::MasterKey;

use crate::{
    backup::hash_file,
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
    /// Files that didn't verify, with the reason.
    pub failed: Vec<String>,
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
    let store: &dyn BlockStore = repo.store();
    let mut reader = TreeReader::new(store, key);
    let mut r = Restorer {
        store,
        key,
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
                check_name(part)?;
                let node: Node = reader.read(&node_ref)?;
                let e = node
                    .entries
                    .into_iter()
                    .find(|e| e.name == *part)
                    .with_context(|| format!("{inc:?} is not in snapshot {}", header.id))?;
                let path = dir.join(part);
                let last = i == parts.len() - 1;
                match (e.kind, last) {
                    (Kind::File, true) => {
                        fs::create_dir_all(&dir)?;
                        r.add_file(path, e)?;
                    }
                    (Kind::Dir, true) => {
                        let sub = e.subtree.clone().context("folder entry has no node")?;
                        r.visit_dir(&mut reader, &sub, &path)?;
                        r.stats.dirs += 1;
                        r.dir_meta.push((path, e));
                    }
                    (Kind::Dir, false) => {
                        node_ref = e.subtree.context("folder entry has no node")?;
                        dir = path;
                    }
                    (Kind::File, false) => bail!("{inc:?}: {part} is a file, not a folder"),
                }
            }
        }
    }
    r.flush()?;
    // Folder timestamps and permissions last: writing files inside a folder
    // would change its modified time, and a read-only folder would block them.
    // Not fatal: some platforms can't set a folder's timestamp (e.g. opening a
    // folder as a file fails on Windows), and the files themselves are fine.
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
    batch: Vec<(PathBuf, Entry)>,
    jobs: BTreeMap<String, Vec<Job>>,
    stats: RestoreStats,
    dir_meta: Vec<(PathBuf, Entry)>,
}

impl Restorer<'_> {
    fn visit_dir(&mut self, reader: &mut TreeReader, r: &NodeRef, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let node: Node = reader.read(r)?;
        for e in node.entries {
            check_name(&e.name)?;
            let path = dir.join(&e.name);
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

    fn add_file(&mut self, path: PathBuf, e: Entry) -> Result<()> {
        let new_block = e.extents.first().is_some_and(|x| !self.jobs.contains_key(&x.block));
        if self.batch.len() >= 4 * BATCH_FILES || (self.batch.len() >= BATCH_FILES && new_block) {
            self.flush()?;
        }
        File::create(&path)?.set_len(e.size)?;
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
            set_metadata(&path, &e)?;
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

/// Refuses names that could escape the restore folder.
fn check_name(name: &str) -> Result<()> {
    let mut parts = Path::new(name).components();
    let ok = matches!(parts.next(), Some(Component::Normal(_)))
        && parts.next().is_none()
        && !name.contains(['/', '\\', '\0']);
    if !ok {
        bail!("refusing unsafe name in snapshot: {name:?}");
    }
    Ok(())
}

fn set_metadata(path: &Path, e: &Entry) -> io::Result<()> {
    let mtime = if e.mtime_secs >= 0 {
        UNIX_EPOCH + Duration::new(e.mtime_secs as u64, e.mtime_nanos)
    } else {
        UNIX_EPOCH - Duration::new(e.mtime_secs.unsigned_abs(), e.mtime_nanos)
    };
    File::open(path)?
        .set_modified(mtime)
        .or_else(|_| OpenOptions::new().write(true).open(path)?.set_modified(mtime))?;
    #[cfg(unix)]
    if let Some(mode) = e.mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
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

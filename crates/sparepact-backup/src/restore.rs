use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use sparepact_core::MasterKey;

use crate::{
    backup::hash_file,
    manifest::{FileEntry, Manifest},
    repo::Repo,
    store::{BlockStore, parse_block_id},
};

#[derive(Clone, Debug, Default)]
pub struct RestoreStats {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
    /// Files whose restored content matched the hash recorded at backup time.
    pub verified: usize,
    /// Files that didn't verify, with the reason.
    pub failed: Vec<String>,
    pub blocks_read: usize,
}

/// Restores a snapshot (or just the files under `include`, a relative path)
/// into `target`. Each needed block is rebuilt once and its bytes are
/// dispatched to every file that has an extent in it. Every file is then
/// re-hashed and checked against the manifest.
pub fn restore(
    repo: &Repo,
    key: &MasterKey,
    m: &Manifest,
    target: &Path,
    include: Option<&str>,
) -> Result<RestoreStats> {
    let include = include.map(|s| s.trim_matches('/')).filter(|s| !s.is_empty());
    let wanted = |p: &str| include.is_none_or(|inc| p == inc || p.starts_with(&format!("{inc}/")));

    let files: Vec<&FileEntry> = m.files.iter().filter(|f| wanted(&f.path)).collect();
    let dirs: Vec<&String> = m.dirs.iter().filter(|d| wanted(d)).collect();
    if files.is_empty() && dirs.is_empty() {
        bail!("nothing in snapshot {} matches {:?}", m.id, include.unwrap_or(""));
    }

    let mut stats = RestoreStats::default();
    fs::create_dir_all(target)?;
    for d in &dirs {
        fs::create_dir_all(safe_join(target, d)?)?;
        stats.dirs += 1;
    }

    // Create every file at its final size, and work out which bytes of which
    // block go where.
    let mut paths = Vec::with_capacity(files.len());
    let mut jobs: BTreeMap<&str, Vec<Job>> = BTreeMap::new();
    for (fi, f) in files.iter().enumerate() {
        let path = safe_join(target, &f.path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        File::create(&path)?.set_len(f.size)?;
        let mut file_offset = 0;
        for e in &f.extents {
            jobs.entry(e.block.as_str()).or_default().push(Job { offset: e.offset, len: e.len, file: fi, file_offset });
            file_offset += e.len;
        }
        paths.push(path);
    }

    for (block, mut block_jobs) in jobs {
        block_jobs.sort_by_key(|j| (j.offset, j.file));
        let mut d = Dispatcher { jobs: block_jobs, paths: &paths, pos: 0, first: 0, open: HashMap::new() };
        repo.store().get_block(key, &parse_block_id(block)?, &mut d)?;
        d.finish(block)?;
        stats.blocks_read += 1;
    }

    for (f, path) in files.iter().zip(&paths) {
        set_metadata(path, f)?;
        stats.files += 1;
        stats.bytes += f.size;
        match hash_file(path) {
            Ok(h) if h == f.hash => stats.verified += 1,
            Ok(_) => stats.failed.push(format!("{}: content doesn't match backup", f.path)),
            Err(e) => stats.failed.push(format!("{}: {e}", f.path)),
        }
    }
    Ok(stats)
}

/// Joins a manifest path onto `target`, refusing anything that could escape it.
fn safe_join(target: &Path, rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!("refusing unsafe path in manifest: {rel:?}");
    }
    Ok(target.join(p))
}

fn set_metadata(path: &Path, f: &FileEntry) -> io::Result<()> {
    let mtime = if f.mtime_secs >= 0 {
        UNIX_EPOCH + Duration::new(f.mtime_secs as u64, f.mtime_nanos)
    } else {
        UNIX_EPOCH - Duration::new(f.mtime_secs.unsigned_abs(), f.mtime_nanos)
    };
    OpenOptions::new().write(true).open(path)?.set_modified(mtime)?;
    #[cfg(unix)]
    if let Some(mode) = f.mode {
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
/// file(s) it belongs to. Ranges no selected file needs are skipped.
struct Dispatcher<'a> {
    jobs: Vec<Job>,
    paths: &'a [PathBuf],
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
                        let f = OpenOptions::new().write(true).open(&self.paths[job.file])?;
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

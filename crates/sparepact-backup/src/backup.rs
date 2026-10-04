use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, Read},
    path::Path,
};

use anyhow::{Context, Result};
use sparepact_core::{EncodeOptions, MasterKey, keys::random_bytes, suite::DEFAULT_BLOCK_LEN};

use crate::{
    manifest::{Extent, FileEntry, MANIFEST_FORMAT, Manifest},
    repo::{Repo, SnapshotRef, source_tag},
    scan::{ScannedFile, scan},
    store::BlockStore,
};

#[derive(Clone, Debug)]
pub struct BackupOptions {
    /// Plaintext bytes per block.
    pub block_len: u64,
    pub encode: EncodeOptions,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self { block_len: DEFAULT_BLOCK_LEN, encode: EncodeOptions::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BackupStats {
    pub files: usize,
    pub dirs: usize,
    pub skipped: usize,
    /// Same size and modified time as the parent snapshot: not read at all.
    pub unchanged: usize,
    /// Content already stored (parent snapshot or earlier in this run).
    pub deduplicated: usize,
    /// Files whose bytes went into new blocks.
    pub packed_files: usize,
    pub packed_bytes: u64,
    pub new_blocks: usize,
    /// False when nothing changed since the parent snapshot: no new snapshot
    /// is written and the parent's ref and manifest are returned.
    pub new_snapshot: bool,
    /// Problems that didn't stop the backup (e.g. an unreadable parent snapshot).
    pub warnings: Vec<String>,
}

enum Plan {
    /// Entry is complete (reused, deduplicated or empty).
    Done,
    /// Needs packing; hash known if it was computed for dedup.
    Pack {
        hash: Option<String>,
    },
    /// Same content as another file in this run.
    Alias(usize),
    Skip,
}

/// Backs up `source` into `repo` as a new snapshot. `now` is Unix seconds.
pub fn backup(
    repo: &Repo,
    key: &MasterKey,
    source: &Path,
    opts: &BackupOptions,
    now: i64,
) -> Result<(SnapshotRef, Manifest, BackupStats)> {
    let source = source.canonicalize().with_context(|| format!("opening {}", source.display()))?;
    let source_str = source.to_string_lossy().into_owned();
    let tag = source_tag(key, &source_str);

    let parent_ref = repo.snapshots()?.into_iter().rfind(|r| r.source_tag == tag);
    let mut warnings = Vec::new();
    // An unreadable parent (e.g. its manifest's pieces were lost) must never
    // block backups: fall back to a full backup without it.
    let (parent_ref, parent) = match parent_ref {
        Some(r) => match repo.load_manifest(key, &r) {
            Ok(m) => (Some(r), Some(m)),
            Err(e) => {
                warnings.push(format!("previous snapshot {} unreadable ({e:#}); doing a full backup", r.id));
                (None, None)
            }
        },
        None => (None, None),
    };
    let parent_files: &[FileEntry] = parent.as_ref().map_or(&[], |m| &m.files);
    let by_path: HashMap<&str, &FileEntry> = parent_files.iter().map(|f| (f.path.as_str(), f)).collect();
    let known: HashMap<&str, (u64, &[Extent])> =
        parent_files.iter().map(|f| (f.hash.as_str(), (f.size, f.extents.as_slice()))).collect();
    let known_sizes: HashSet<u64> = parent_files.iter().map(|f| f.size).collect();

    let scanned = scan(&source);
    let files = &scanned.files;
    let mut skipped = scanned.skipped.clone();
    let mut stats = BackupStats { warnings, ..Default::default() };
    let mut entries: Vec<FileEntry> = files.iter().map(entry_for).collect();
    let mut plans = Vec::with_capacity(files.len());

    // 1. Reuse unchanged files; deduplicate against the parent where sizes match.
    for (i, f) in files.iter().enumerate() {
        if let Some(p) = by_path.get(f.rel.as_str())
            && p.size == f.size
            && p.mtime_secs == f.mtime_secs
            && p.mtime_nanos == f.mtime_nanos
        {
            entries[i].hash = p.hash.clone();
            entries[i].extents = p.extents.clone();
            stats.unchanged += 1;
            plans.push(Plan::Done);
        } else if f.size == 0 {
            entries[i].hash = blake3::hash(b"").to_hex().to_string();
            plans.push(Plan::Done);
        } else if known_sizes.contains(&f.size) {
            match hash_file(&f.abs) {
                Ok(h) => match known.get(h.as_str()).filter(|(size, _)| *size == f.size).map(|(_, e)| *e) {
                    Some(extents) => {
                        entries[i].hash = h;
                        entries[i].extents = extents.to_vec();
                        stats.deduplicated += 1;
                        plans.push(Plan::Done);
                    }
                    None => plans.push(Plan::Pack { hash: Some(h) }),
                },
                Err(e) => {
                    skipped.push(format!("{}: {e}", f.rel));
                    plans.push(Plan::Skip);
                }
            }
        } else {
            plans.push(Plan::Pack { hash: None });
        }
    }

    // 2. Deduplicate within this run: only files sharing a size can match,
    //    so only those get hashed before packing.
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, p) in plans.iter().enumerate() {
        if matches!(p, Plan::Pack { .. }) {
            by_size.entry(files[i].size).or_default().push(i);
        }
    }
    for idxs in by_size.values().filter(|v| v.len() > 1) {
        let mut first: HashMap<String, usize> = HashMap::new();
        for &i in idxs {
            let hash = match &plans[i] {
                Plan::Pack { hash: Some(h) } => h.clone(),
                _ => match hash_file(&files[i].abs) {
                    Ok(h) => h,
                    Err(e) => {
                        skipped.push(format!("{}: {e}", files[i].rel));
                        plans[i] = Plan::Skip;
                        continue;
                    }
                },
            };
            match first.get(&hash) {
                Some(&j) => {
                    plans[i] = Plan::Alias(j);
                    stats.deduplicated += 1;
                }
                None => {
                    first.insert(hash.clone(), i);
                    plans[i] = Plan::Pack { hash: Some(hash) };
                }
            }
        }
    }

    // 3. Pack new content back-to-back into blocks.
    let queue: Vec<usize> = (0..files.len()).filter(|&i| matches!(plans[i], Plan::Pack { .. })).collect();
    let mut packer = Packer::new(files, queue);
    while !packer.done() {
        let info = repo.store().put_block(key, &mut packer.block_reader(opts.block_len), &opts.encode)?;
        let extents = packer.take_extents();
        if info.plain_len == 0 {
            // Every remaining file vanished before it could be read.
            repo.store().delete_block(&info.block_id)?;
            continue;
        }
        let block = hex::encode(info.block_id);
        for (fi, offset, len) in extents {
            entries[fi].extents.push(Extent { block: block.clone(), offset, len });
        }
        stats.new_blocks += 1;
    }
    for (fi, result) in std::mem::take(&mut packer.finished) {
        match result {
            Ok((hash, size)) => {
                entries[fi].hash = hash;
                entries[fi].size = size;
                stats.packed_files += 1;
            }
            Err(e) => {
                skipped.push(format!("{}: {e}", files[fi].rel));
                plans[fi] = Plan::Skip;
            }
        }
    }
    stats.packed_bytes = packer.packed_bytes;

    // 4. Aliases point at the extents of the file they duplicate.
    for i in 0..files.len() {
        if let Plan::Alias(j) = plans[i] {
            if matches!(plans[j], Plan::Skip) {
                skipped.push(format!("{}: changed during backup", files[i].rel));
                plans[i] = Plan::Skip;
            } else {
                entries[i].hash = entries[j].hash.clone();
                entries[i].size = entries[j].size;
                entries[i].extents = entries[j].extents.clone();
            }
        }
    }

    let files_out: Vec<FileEntry> =
        entries.into_iter().zip(&plans).filter(|(_, p)| !matches!(p, Plan::Skip)).map(|(e, _)| e).collect();
    stats.files = files_out.len();
    stats.dirs = scanned.dirs.len();
    stats.skipped = skipped.len();

    // Nothing changed: don't store another full file listing.
    if let (Some(pr), Some(pm)) = (&parent_ref, &parent)
        && stats.new_blocks == 0
        && pm.files == files_out
        && pm.dirs == scanned.dirs
        && pm.skipped == skipped
    {
        return Ok((pr.clone(), pm.clone(), stats));
    }

    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        id: hex::encode(random_bytes::<8>()),
        created: now,
        source: source_str,
        parent: parent_ref.map(|r| r.id),
        files: files_out,
        dirs: scanned.dirs,
        skipped,
    };
    let r = repo.save_snapshot(key, &manifest, tag)?;
    stats.new_snapshot = true;
    Ok((r, manifest, stats))
}

fn entry_for(f: &ScannedFile) -> FileEntry {
    FileEntry {
        path: f.rel.clone(),
        size: f.size,
        mtime_secs: f.mtime_secs,
        mtime_nanos: f.mtime_nanos,
        mode: f.mode,
        hash: String::new(),
        extents: Vec::new(),
    }
}

pub(crate) fn hash_file(path: &Path) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    h.update_reader(File::open(path)?)?;
    Ok(h.finalize().to_hex().to_string())
}

/// Streams a queue of files as one continuous byte stream, cut into blocks by
/// [`Packer::block_reader`]. Hashes each file as it goes (the stored hash is
/// always of the bytes actually packed) and records where each file's bytes
/// land in each block.
struct Packer<'a> {
    files: &'a [ScannedFile],
    queue: Vec<usize>,
    next: usize,
    cur: Option<Current>,
    /// (file index, offset in block, length) for the block being written.
    extents: Vec<(usize, u64, u64)>,
    /// Per file: Ok((hash, bytes read)) or the error that stopped it.
    finished: Vec<(usize, io::Result<(String, u64)>)>,
    packed_bytes: u64,
}

struct Current {
    fi: usize,
    reader: BufReader<File>,
    hasher: blake3::Hasher,
    read: u64,
}

impl<'a> Packer<'a> {
    fn new(files: &'a [ScannedFile], queue: Vec<usize>) -> Self {
        Self { files, queue, next: 0, cur: None, extents: Vec::new(), finished: Vec::new(), packed_bytes: 0 }
    }

    fn done(&self) -> bool {
        self.cur.is_none() && self.next >= self.queue.len()
    }

    fn block_reader(&mut self, limit: u64) -> BlockReader<'_, 'a> {
        BlockReader { packer: self, remaining: limit, offset: 0 }
    }

    fn take_extents(&mut self) -> Vec<(usize, u64, u64)> {
        std::mem::take(&mut self.extents)
    }

    fn open_next(&mut self) -> bool {
        while self.next < self.queue.len() {
            let fi = self.queue[self.next];
            self.next += 1;
            match File::open(&self.files[fi].abs) {
                Ok(f) => {
                    let reader = BufReader::with_capacity(256 * 1024, f);
                    self.cur = Some(Current { fi, reader, hasher: blake3::Hasher::new(), read: 0 });
                    return true;
                }
                Err(e) => self.finished.push((fi, Err(e))),
            }
        }
        false
    }

    fn finish_current(&mut self) {
        if let Some(c) = self.cur.take() {
            self.finished.push((c.fi, Ok((c.hasher.finalize().to_hex().to_string(), c.read))));
        }
    }

    fn record(&mut self, fi: usize, offset: u64, len: u64) {
        match self.extents.last_mut() {
            Some((last_fi, last_off, last_len)) if *last_fi == fi && *last_off + *last_len == offset => {
                *last_len += len
            }
            _ => self.extents.push((fi, offset, len)),
        }
        self.packed_bytes += len;
    }
}

struct BlockReader<'p, 'a> {
    packer: &'p mut Packer<'a>,
    remaining: u64,
    offset: u64,
}

impl Read for BlockReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.remaining == 0 || buf.is_empty() {
                return Ok(0);
            }
            if self.packer.cur.is_none() && !self.packer.open_next() {
                return Ok(0);
            }
            let want = buf.len().min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
            let (fi, result) = {
                let cur = self.packer.cur.as_mut().unwrap();
                let r = cur.reader.read(&mut buf[..want]);
                if let Ok(n) = r {
                    cur.hasher.update(&buf[..n]);
                    cur.read += n as u64;
                }
                (cur.fi, r)
            };
            match result {
                Ok(0) => self.packer.finish_current(),
                Ok(n) => {
                    self.packer.record(fi, self.offset, n as u64);
                    self.offset += n as u64;
                    self.remaining -= n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    // The file became unreadable part-way: drop it from this
                    // snapshot. Its bytes already packed are simply unused.
                    let c = self.packer.cur.take().unwrap();
                    self.packer.extents.retain(|(f, _, _)| *f != c.fi);
                    self.packer.finished.push((c.fi, Err(e)));
                }
            }
        }
    }
}

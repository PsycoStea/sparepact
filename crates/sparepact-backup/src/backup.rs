//! Backing up a folder as a streaming, depth-first walk.
//!
//! Each folder is finished before its parent: its files are packed (or
//! reused, or deduplicated), its node is built, and if that node is identical
//! to the previous snapshot's, the old pointer is reused and nothing is
//! written. Memory is bounded by the current path and the largest single
//! folder, not by the number of files in the tree.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

use anyhow::{Context, Result, bail};
use sparepact_core::{EncodeOptions, MasterKey, keys::random_bytes, suite::DEFAULT_BLOCK_LEN};

use crate::{
    fsmeta::{mode, mtime},
    repo::SnapshotIndex,
    repo::{Repo, SnapshotRef, source_tag},
    store::{BlockKind, BlockSink, BlockStore},
    tree::{Entry, Extent, Kind, Node, NodeRef, SnapshotHeader, TREE_FORMAT, TreeReader, TreeWriter},
};

#[derive(Clone, Debug)]
pub struct BackupOptions {
    /// Plaintext bytes per data block.
    pub block_len: u64,
    /// Plaintext bytes per tree block (folder nodes).
    pub tree_block_len: u64,
    /// Files smaller than this are not tracked for deduplication: storing a
    /// small duplicate twice costs less than remembering every small file.
    pub dedup_min_size: u64,
    pub encode: EncodeOptions,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            block_len: DEFAULT_BLOCK_LEN,
            tree_block_len: 4 * 1024 * 1024,
            dedup_min_size: 16 * 1024,
            encode: EncodeOptions::default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BackupStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: usize,
    /// Same size and modified time as the parent snapshot: not read at all.
    pub unchanged: u64,
    /// Content already stored (parent snapshot or earlier in this run).
    pub deduplicated: u64,
    /// Files whose bytes went into new data blocks.
    pub packed_files: u64,
    pub packed_bytes: u64,
    pub new_data_blocks: usize,
    /// Folders identical to the previous snapshot, reused without rewriting.
    pub dirs_reused: u64,
    /// Bytes of folder nodes written (the incremental cost of the tree).
    pub tree_bytes_written: u64,
    pub new_tree_blocks: usize,
    /// False when nothing changed since the parent snapshot: nothing is written
    /// and the parent's ref and header are returned.
    pub new_snapshot: bool,
    /// Problems that didn't stop the backup (e.g. an unreadable parent snapshot).
    pub warnings: Vec<String>,
}

/// Backs up `source` into `repo` as a new snapshot. `now` is Unix seconds.
pub fn backup<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    source: &Path,
    opts: &BackupOptions,
    now: i64,
) -> Result<(SnapshotRef, SnapshotHeader, BackupStats)> {
    let source = source.canonicalize().with_context(|| format!("opening {}", source.display()))?;
    if !source.is_dir() {
        bail!("{} is not a folder", source.display());
    }
    let source_str = source.to_string_lossy().into_owned();
    let tag = source_tag(key, &source_str);
    let store: &dyn BlockStore = repo.store();
    let mut stats = BackupStats::default();

    // An unreadable parent (e.g. its tree block's pieces were lost) must never
    // block backups: fall back to a full backup without it.
    let mut reader = TreeReader::new(store, key);
    let mut parent = None;
    if let Some(r) = repo.snapshots()?.into_iter().rfind(|r| r.source_tag == tag) {
        match repo.load_header(key, &r) {
            Ok(h) => parent = Some((r, h)),
            Err(e) => {
                stats.warnings.push(format!("previous snapshot {} unreadable ({e:#}); doing a full backup", r.id))
            }
        }
    }
    let mut index = DedupIndex::default();
    if let Some((_, h)) = &parent
        && let Err(e) = index.load_parent(&mut reader, &h.root, opts.dedup_min_size)
    {
        stats.warnings.push(format!("previous snapshot's file list unreadable ({e:#}); doing a full backup"));
        index = DedupIndex::default();
        parent = None;
    }

    let mut w = Walker {
        opts,
        reader,
        index,
        tree: TreeWriter::new(store, key, opts.encode.clone(), opts.tree_block_len),
        data: DataPacker::new(store, key, opts.encode.clone(), opts.block_len),
        stats,
        skipped: Vec::new(),
    };
    let parent_root = parent.as_ref().map(|(_, h)| h.root.clone());
    let root = w.walk_dir(&source, "", parent_root.as_ref())?;
    w.data.finish_block()?;

    let Walker { mut tree, data, mut stats, skipped, .. } = w;
    stats.new_data_blocks = data.blocks_written;
    stats.skipped = skipped.len();

    // Nothing changed: write nothing at all.
    if let Some((pr, ph)) = &parent
        && ph.root == root
        && ph.skipped == skipped
    {
        tree.flush()?;
        stats.tree_bytes_written = tree.bytes_written;
        stats.new_tree_blocks = tree.blocks_written;
        return Ok((pr.clone(), ph.clone(), stats));
    }

    let header = SnapshotHeader {
        format: TREE_FORMAT,
        id: hex::encode(random_bytes::<8>()),
        created: now,
        source: source_str,
        parent: parent.map(|(r, _)| r.id),
        root,
        files: stats.files,
        dirs: stats.dirs,
        bytes: stats.bytes,
        skipped,
    };
    let header_ref = tree.write(&header)?;
    tree.flush()?;
    stats.tree_bytes_written = tree.bytes_written;
    stats.new_tree_blocks = tree.blocks_written;

    let r = SnapshotRef { id: header.id.clone(), created: now, source_tag: tag, header: header_ref };
    repo.save_ref(&r)?;
    stats.new_snapshot = true;
    Ok((r, header, stats))
}

struct Walker<'s> {
    opts: &'s BackupOptions,
    reader: TreeReader<'s>,
    index: DedupIndex,
    tree: TreeWriter<'s>,
    data: DataPacker<'s>,
    stats: BackupStats,
    skipped: Vec<String>,
}

impl Walker<'_> {
    /// Backs up one folder (and, recursively, everything under it) and
    /// returns the pointer to its node.
    fn walk_dir(&mut self, abs: &Path, rel: &str, parent: Option<&NodeRef>) -> Result<NodeRef> {
        let parent_node: Option<Node> = match parent {
            Some(r) => match self.reader.read(r) {
                Ok(n) => Some(n),
                Err(e) => {
                    self.stats.warnings.push(format!("{}: previous version unreadable ({e:#})", display(rel)));
                    None
                }
            },
            None => None,
        };
        let previous: HashMap<&str, &Entry> =
            parent_node.iter().flat_map(|n| &n.entries).map(|e| (e.name.as_str(), e)).collect();

        let mut children = match fs::read_dir(abs) {
            Ok(rd) => rd.filter_map(Result::ok).collect::<Vec<_>>(),
            Err(e) => {
                self.skipped.push(format!("{}: {e}", display(rel)));
                Vec::new()
            }
        };
        children.sort_by_key(|c| c.file_name());

        let mut entries = Vec::with_capacity(children.len());
        for child in children {
            let os_name = child.file_name();
            let Some(name) = os_name.to_str() else {
                self.skipped.push(format!("{}/{}: name is not valid UTF-8", display(rel), os_name.to_string_lossy()));
                continue;
            };
            let child_rel = if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
            let path = child.path();
            let meta = match path.symlink_metadata() {
                Ok(m) => m,
                Err(e) => {
                    self.skipped.push(format!("{child_rel}: {e}"));
                    continue;
                }
            };
            let (mtime_secs, mtime_nanos) = mtime(&meta);
            let base = Entry {
                name: name.to_string(),
                kind: Kind::File,
                mtime_secs,
                mtime_nanos,
                mode: mode(&meta),
                size: 0,
                hash: String::new(),
                extents: Vec::new(),
                subtree: None,
            };
            let prev = previous.get(name).copied();
            let ft = meta.file_type();

            if ft.is_dir() {
                let prev_sub = prev.filter(|p| p.kind == Kind::Dir).and_then(|p| p.subtree.as_ref());
                let sub = self.walk_dir(&path, &child_rel, prev_sub)?;
                self.stats.dirs += 1;
                entries.push(Entry { kind: Kind::Dir, subtree: Some(sub), ..base });
            } else if ft.is_file() {
                if let Some(p) = prev
                    && p.kind == Kind::File
                    && p.size == meta.len()
                    && (p.mtime_secs, p.mtime_nanos) == (mtime_secs, mtime_nanos)
                {
                    self.stats.unchanged += 1;
                    self.count_file(p.size);
                    entries.push(Entry { hash: p.hash.clone(), size: p.size, extents: p.extents.clone(), ..base });
                    continue;
                }
                match self.store_file(&path, meta.len()) {
                    Ok((hash, size, extents)) => {
                        self.count_file(size);
                        entries.push(Entry { hash, size, extents, ..base });
                    }
                    Err(e) => self.skipped.push(format!("{child_rel}: {e:#}")),
                }
            } else if ft.is_symlink() {
                self.skipped.push(format!("{child_rel}: symlinks are not backed up yet"));
            } else {
                self.skipped.push(format!("{child_rel}: not a regular file"));
            }
        }

        let bytes = serde_json::to_vec(&Node { entries })?;
        let hash = blake3::hash(&bytes).to_hex().to_string();
        if let Some(p) = parent
            && p.hash == hash
        {
            self.stats.dirs_reused += 1;
            return Ok(p.clone());
        }
        self.tree.write_bytes(&bytes, hash)
    }

    fn count_file(&mut self, size: u64) {
        self.stats.files += 1;
        self.stats.bytes += size;
    }

    /// Returns (hash, size, extents) for a new or changed file, packing its
    /// bytes unless the same content is already stored.
    fn store_file(&mut self, path: &Path, size: u64) -> Result<(String, u64, Vec<Extent>)> {
        if size == 0 {
            return Ok((blake3::hash(b"").to_hex().to_string(), 0, Vec::new()));
        }
        let min = self.opts.dedup_min_size;
        if size >= min && self.index.sizes.contains(&size) {
            let hash = hash_file(path)?;
            if let Some(extents) = self.index.lookup(&hash, size, &mut self.reader)? {
                self.stats.deduplicated += 1;
                return Ok((hash.to_hex().to_string(), size, extents));
            }
        }
        let (hash, read, extents) = self.data.pack_file(path)?;
        self.stats.packed_files += 1;
        self.stats.packed_bytes += read;
        if read >= min && read > 0 {
            self.index.add_run(hash, read, extents.clone());
        }
        Ok((hash.to_hex().to_string(), read, extents))
    }
}

fn display(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}

pub(crate) fn hash_file(path: &Path) -> io::Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    h.update_reader(File::open(path)?)?;
    Ok(h.finalize())
}

/// Content seen before, keyed by the first 16 bytes of its hash. Only files
/// of at least `dedup_min_size` are tracked, keeping this small.
#[derive(Default)]
struct DedupIndex {
    sizes: HashSet<u64>,
    by_hash: HashMap<[u8; 16], Seen>,
    parent_nodes: Vec<NodeRef>,
}

enum Seen {
    /// Entry `entry` of parent node `node`: read lazily on a hit.
    Parent { node: u32, entry: u32 },
    /// Packed earlier in this run.
    Run { size: u64, hash: blake3::Hash, extents: Vec<Extent> },
}

impl DedupIndex {
    fn load_parent(&mut self, reader: &mut TreeReader, root: &NodeRef, min: u64) -> Result<()> {
        let mut visited = HashSet::new();
        let mut stack = vec![root.clone()];
        while let Some(r) = stack.pop() {
            if !visited.insert(r.hash.clone()) {
                continue;
            }
            let node: Node = reader.read(&r)?;
            let idx = self.parent_nodes.len() as u32;
            self.parent_nodes.push(r);
            for (i, e) in node.entries.iter().enumerate() {
                match e.kind {
                    Kind::Dir => stack.extend(e.subtree.clone()),
                    Kind::File if e.size >= min && e.size > 0 => {
                        if let Some(p) = prefix(&e.hash) {
                            self.sizes.insert(e.size);
                            self.by_hash.insert(p, Seen::Parent { node: idx, entry: i as u32 });
                        }
                    }
                    Kind::File => {}
                }
            }
        }
        Ok(())
    }

    fn add_run(&mut self, hash: blake3::Hash, size: u64, extents: Vec<Extent>) {
        let mut p = [0u8; 16];
        p.copy_from_slice(&hash.as_bytes()[..16]);
        self.sizes.insert(size);
        self.by_hash.insert(p, Seen::Run { size, hash, extents });
    }

    fn lookup(&self, hash: &blake3::Hash, size: u64, reader: &mut TreeReader) -> Result<Option<Vec<Extent>>> {
        let mut p = [0u8; 16];
        p.copy_from_slice(&hash.as_bytes()[..16]);
        match self.by_hash.get(&p) {
            Some(Seen::Run { size: s, hash: h, extents }) if *s == size && h == hash => Ok(Some(extents.clone())),
            Some(Seen::Parent { node, entry }) => {
                let n: Node = reader.read(&self.parent_nodes[*node as usize])?;
                Ok(n.entries
                    .get(*entry as usize)
                    .filter(|e| e.size == size && e.hash == hash.to_hex().as_str())
                    .map(|e| e.extents.clone()))
            }
            _ => Ok(None),
        }
    }
}

fn prefix(hex_hash: &str) -> Option<[u8; 16]> {
    hex::decode(hex_hash.get(..32)?).ok()?.try_into().ok()
}

/// Streams file contents back-to-back into data blocks of `cap` bytes,
/// starting a new block whenever one fills. Large files span blocks.
struct DataPacker<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    opts: EncodeOptions,
    cap: u64,
    sink: Option<Box<dyn BlockSink + 's>>,
    buf: Vec<u8>,
    blocks_written: usize,
}

impl<'s> DataPacker<'s> {
    fn new(store: &'s dyn BlockStore, key: &'s MasterKey, opts: EncodeOptions, cap: u64) -> Self {
        Self { store, key, opts, cap, sink: None, buf: vec![0; 256 * 1024], blocks_written: 0 }
    }

    /// Returns the hash of the bytes actually read, how many, and where they went.
    fn pack_file(&mut self, path: &Path) -> Result<(blake3::Hash, u64, Vec<Extent>)> {
        let mut file = File::open(path)?;
        let mut buf = std::mem::take(&mut self.buf);
        let result = self.pack_from(&mut file, &mut buf);
        self.buf = buf;
        result
    }

    fn pack_from(&mut self, file: &mut File, buf: &mut [u8]) -> Result<(blake3::Hash, u64, Vec<Extent>)> {
        let mut hasher = blake3::Hasher::new();
        let mut extents: Vec<Extent> = Vec::new();
        let mut read = 0u64;
        loop {
            let n = match file.read(buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            hasher.update(&buf[..n]);
            read += n as u64;
            let mut chunk = &buf[..n];
            while !chunk.is_empty() {
                if self.sink.is_none() {
                    self.sink = Some(self.store.begin_block(self.key, &self.opts, BlockKind::Data)?);
                }
                let sink = self.sink.as_mut().unwrap();
                let offset = sink.plain_len();
                let room = usize::try_from(self.cap.saturating_sub(offset)).unwrap_or(usize::MAX).max(1);
                let take = chunk.len().min(room);
                sink.write_all(&chunk[..take])?;
                let block = hex::encode(sink.block_id());
                let full = sink.plain_len() >= self.cap;
                match extents.last_mut() {
                    Some(last) if last.block == block && last.offset + last.len == offset => last.len += take as u64,
                    _ => extents.push(Extent { block, offset, len: take as u64 }),
                }
                chunk = &chunk[take..];
                if full {
                    self.finish_block()?;
                }
            }
        }
        Ok((hasher.finalize(), read, extents))
    }

    fn finish_block(&mut self) -> Result<()> {
        if let Some(sink) = self.sink.take() {
            sink.finish()?;
            self.blocks_written += 1;
        }
        Ok(())
    }
}

//! Backing up a folder as a streaming, depth-first walk.
//!
//! Each folder is finished before its parent: its files are packed (or
//! reused, or deduplicated), its node is built, and if that node is identical
//! to the previous snapshot's, the old pointer is reused and nothing is
//! written. Memory is bounded by the current path and the largest single
//! folder, not by the number of files in the tree.
//!
//! **Skip patterns** leave junk out (docs/research/automatic-backups.md §1).
//! **Checkpoints** (§3): during a long run, the folders still open on the
//! walk's path are written out with what they hold so far, as a snapshot
//! marked `partial`. A run that follows an interrupted one walks against both
//! the partial snapshot and the last complete one, so nothing finished is
//! uploaded again.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, bail};
use sparepact_core::{EncodeOptions, MasterKey, keys::random_bytes, suite::DEFAULT_BLOCK_LEN};

use crate::{
    fsmeta::{attrs, dir_ids, ino_ctime, mode, mtime, online_only},
    repo::SnapshotIndex,
    repo::{Repo, SnapshotRef, source_tag},
    store::{BlockKind, BlockSink, BlockStore},
    tree::{Entry, Extent, Kind, Node, NodeRef, Seek, SnapshotHeader, TREE_FORMAT, TreeReader, TreeWriter},
};

#[derive(Clone, Debug)]
pub struct BackupOptions {
    /// Plaintext bytes per data block.
    pub block_len: u64,
    /// Plaintext bytes per tree block (folder nodes).
    pub tree_block_len: u64,
    /// A data block's zstd frame ends at the first file boundary after this
    /// many bytes (and inside bigger files), so a restore can read one
    /// frame alone (research/seekable-blocks.md).
    pub frame_len: u64,
    /// Files smaller than this are not tracked for deduplication: storing a
    /// small duplicate twice costs less than remembering every small file.
    pub dedup_min_size: u64,
    pub encode: EncodeOptions,
    /// Glob patterns left out of the backup (see [`skip_matches`]).
    pub skip: Vec<String>,
    /// Also leave out [`BUILTIN_SKIPS`].
    pub builtin_skips: bool,
    /// Save a partial snapshot after this many new bytes (0: never)...
    pub checkpoint_bytes: u64,
    /// ...or after this many seconds with new bytes (0: never).
    pub checkpoint_secs: u64,
    /// Other folders whose latest snapshot is searched for content too
    /// (research/account-dedup.md): this device's other backed-up folders.
    /// Only folders nobody else snapshots belong here, so their latest
    /// snapshot, which prune always keeps, can't be replaced mid-run.
    pub dedup_also: Vec<PathBuf>,
    /// This device, recorded in each snapshot (research/repack.md).
    pub device: Option<String>,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            block_len: DEFAULT_BLOCK_LEN,
            tree_block_len: 4 * 1024 * 1024,
            frame_len: 1024 * 1024,
            dedup_min_size: 16 * 1024,
            encode: EncodeOptions::default(),
            skip: Vec::new(),
            builtin_skips: false,
            checkpoint_bytes: 0,
            checkpoint_secs: 0,
            dedup_also: Vec::new(),
            device: None,
        }
    }
}

/// Junk left out when [`BackupOptions::builtin_skips`] is on: OS files,
/// caches and temp files, build output.
pub const BUILTIN_SKIPS: &[&str] = &[
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "$RECYCLE.BIN",
    ".Trash*",
    "System Volume Information",
    "*.tmp",
    "~$*",
    ".cache",
    "__pycache__",
    "node_modules",
    "target",
    ".venv",
];

/// Whether a glob `pattern` matches an entry at `rel` (its path inside the
/// backed-up folder, `/`-separated). A pattern without `/` matches the
/// entry's name at any depth; one with `/` matches the whole path. `*` and
/// `?` stay within one name; `**` matches across folders.
pub fn skip_matches(pattern: &str, rel: &str) -> bool {
    let p = pattern.trim().trim_start_matches('/').trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    if p.contains('/') {
        glob(p.as_bytes(), rel.as_bytes())
    } else {
        glob(p.as_bytes(), rel.rsplit('/').next().unwrap_or(rel).as_bytes())
    }
}

fn glob(p: &[u8], t: &[u8]) -> bool {
    match p {
        [] => t.is_empty(),
        [b'*', b'*', rest @ ..] => {
            let rest = rest.strip_prefix(b"/").unwrap_or(rest);
            (0..=t.len()).any(|i| glob(rest, &t[i..]))
        }
        [b'*', rest @ ..] => {
            for i in 0..=t.len() {
                if glob(rest, &t[i..]) {
                    return true;
                }
                if i < t.len() && t[i] == b'/' {
                    break;
                }
            }
            false
        }
        [b'?', rest @ ..] => !t.is_empty() && t[0] != b'/' && glob(rest, &t[1..]),
        [c, rest @ ..] => !t.is_empty() && t[0] == *c && glob(rest, &t[1..]),
    }
}

#[derive(Clone, Debug, Default)]
pub struct BackupStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: usize,
    /// Of `skipped`: files whose content is only in a cloud service.
    pub online_only: usize,
    /// Same size, modified time, inode and change time as the parent
    /// snapshot (size and modified time where those aren't recorded): not
    /// read at all.
    pub unchanged: u64,
    /// Same size and modified time but another inode or change time: read
    /// again to compare content.
    pub rechecked: u64,
    /// Of `rechecked`: same content after all, the parent's bytes reused.
    pub rechecked_same: u64,
    /// Folders whose files' IDs and change times couldn't be listed
    /// (Windows): their files are compared by size and modified time only.
    pub no_file_ids: u64,
    /// Content already stored (parent snapshot or earlier in this run).
    pub deduplicated: u64,
    /// Of `deduplicated`: found in another folder's latest snapshot
    /// ([`BackupOptions::dedup_also`]), and the bytes not uploaded again.
    pub deduplicated_other: u64,
    pub deduplicated_other_bytes: u64,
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
    /// Entries left out by skip patterns (not counted as skipped).
    pub excluded: u64,
    /// Partial snapshots saved during this run.
    pub checkpoints: usize,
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
    let all = repo.snapshots()?;
    let mine: Vec<&SnapshotRef> = all.iter().filter(|r| r.source_tag == tag).collect();
    let me = opts.device.as_deref();
    let mut parents = walk_against(repo, key, &mine, me, &mut |r, e| {
        stats.warnings.push(format!("previous snapshot {} unreadable ({e:#}); doing a full backup", r.id))
    });
    let mut index = DedupIndex::default();
    parents.retain(|(_, h)| match index.load_parent(&mut reader, &h.root, opts.dedup_min_size, false) {
        Ok(()) => true,
        Err(e) => {
            stats.warnings.push(format!("previous snapshot's file list unreadable ({e:#}); not using it"));
            false
        }
    });
    // Content in this device's other folders (research/account-dedup.md).
    // Their own folder's entries win on the same content, so a hit counts
    // as from another folder only when it is.
    index.others_from = Some(index.parent_nodes.len() as u32);
    for other in &opts.dedup_also {
        let t = source_tag(key, &other.to_string_lossy());
        if t == tag {
            continue;
        }
        let theirs: Vec<&SnapshotRef> = all.iter().filter(|r| r.source_tag == t).collect();
        let found = walk_against(repo, key, &theirs, me, &mut |r, e| {
            stats.warnings.push(format!("{}: snapshot {} unreadable ({e:#}); not looking for copies in it", other.display(), r.id))
        });
        for (r, h) in found {
            if let Err(e) = index.load_parent(&mut reader, &h.root, opts.dedup_min_size, true) {
                stats.warnings.push(format!(
                    "{}: snapshot {}'s file list unreadable ({e:#}); not looking for copies in it",
                    other.display(),
                    r.id
                ));
            }
        }
    }
    let created = std::cell::Cell::new(parents.first().map_or(now, |(r, _)| now.max(r.created + 1)));

    let mut skips: Vec<String> = opts.skip.clone();
    if opts.builtin_skips {
        skips.extend(BUILTIN_SKIPS.iter().map(|s| s.to_string()));
    }
    let mut w = Walker {
        opts,
        reader,
        index,
        tree: TreeWriter::new(store, key, opts.encode.clone(), opts.tree_block_len),
        data: DataPacker::new(store, key, opts.encode.clone(), opts.block_len, opts.frame_len),
        stats,
        skipped: Vec::new(),
        skips,
        frames: Vec::new(),
        ckpt: Checkpointing {
            since_bytes: 0,
            since: Instant::now(),
            source: source_str.clone(),
            tag: tag.clone(),
            parent: parents.first().map(|(r, _)| r.id.clone()),
            created: &created,
            save: &|r: &SnapshotRef| repo.save_ref(r),
        },
    };
    let parent_roots: Vec<NodeRef> = parents.iter().map(|(_, h)| h.root.clone()).collect();
    let root = w.walk_dir(&source, "", &parent_roots, None)?;
    w.data.finish_block()?;

    let Walker { mut tree, data, mut stats, skipped, .. } = w;
    let created = created.get();
    stats.new_data_blocks = data.blocks_written;
    stats.skipped = skipped.len();
    let parent = parents.into_iter().next();

    // Nothing changed: write nothing at all.
    if let Some((pr, ph)) = &parent
        && !ph.partial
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
        created,
        source: source_str,
        parent: parent.map(|(r, _)| r.id),
        root,
        files: stats.files,
        dirs: stats.dirs,
        bytes: stats.bytes,
        skipped,
        partial: false,
        device: opts.device.clone(),
    };
    let header_ref = tree.write(&header)?;
    tree.flush()?;
    stats.tree_bytes_written = tree.bytes_written;
    stats.new_tree_blocks = tree.blocks_written;

    let r = SnapshotRef { id: header.id.clone(), created, source_tag: tag, header: header_ref };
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
    skips: Vec<String>,
    /// Folders open on the walk's path, outermost first, with the entries
    /// finished so far: what a checkpoint writes out.
    frames: Vec<Frame>,
    ckpt: Checkpointing<'s>,
}

struct Frame {
    /// The folder's own entry in its parent (`None` for the root).
    meta: Option<Entry>,
    entries: Vec<Entry>,
}

struct Checkpointing<'s> {
    since_bytes: u64,
    since: Instant,
    source: String,
    tag: String,
    parent: Option<String>,
    /// Creation time of the next snapshot: each checkpoint takes one and
    /// moves it on, so snapshots of a run are strictly ordered.
    created: &'s std::cell::Cell<i64>,
    save: &'s dyn Fn(&SnapshotRef) -> Result<()>,
}

impl Walker<'_> {
    /// Backs up one folder (and, recursively, everything under it) and
    /// returns the pointer to its node.
    /// `parents`: this folder in earlier snapshots, the most recent first.
    fn walk_dir(&mut self, abs: &Path, rel: &str, parents: &[NodeRef], meta: Option<Entry>) -> Result<NodeRef> {
        let mut parent_nodes: Vec<Node> = Vec::new();
        for r in parents {
            match self.reader.read(r) {
                Ok(n) => parent_nodes.push(n),
                Err(e) => self.stats.warnings.push(format!("{}: previous version unreadable ({e:#})", display(rel))),
            }
        }
        let mut previous: HashMap<&str, &Entry> = HashMap::new();
        let mut previous_dirs: HashMap<&str, Vec<NodeRef>> = HashMap::new();
        for n in &parent_nodes {
            for e in &n.entries {
                previous.entry(e.name.as_str()).or_insert(e);
                if e.kind == Kind::Dir
                    && let Some(sub) = &e.subtree
                {
                    previous_dirs.entry(e.name.as_str()).or_default().push(sub.clone());
                }
            }
        }

        let mut children = match fs::read_dir(abs) {
            Ok(rd) => rd.filter_map(Result::ok).collect::<Vec<_>>(),
            Err(e) => {
                self.skipped.push(format!("{}: {e}", display(rel)));
                Vec::new()
            }
        };
        children.sort_by_key(|c| c.file_name());
        let ids = dir_ids(abs);
        if ids.failed {
            self.stats.no_file_ids += 1;
        }

        self.frames.push(Frame { meta, entries: Vec::with_capacity(children.len()) });
        for child in children {
            let os_name = child.file_name();
            let Some(name) = os_name.to_str() else {
                self.skipped.push(format!("{}/{}: name is not valid UTF-8", display(rel), os_name.to_string_lossy()));
                continue;
            };
            let child_rel = if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
            if self.skips.iter().any(|p| skip_matches(p, &child_rel)) {
                self.stats.excluded += 1;
                continue;
            }
            let path = child.path();
            let meta = match path.symlink_metadata() {
                Ok(m) => m,
                Err(e) => {
                    self.skipped.push(format!("{child_rel}: {e}"));
                    continue;
                }
            };
            let (mtime_secs, mtime_nanos) = mtime(&meta);
            let (ino, ctime_ns) = ino_ctime(&meta, &ids, name);
            let base = Entry {
                name: name.to_string(),
                kind: Kind::File,
                mtime_secs,
                mtime_nanos,
                mode: mode(&meta),
                attrs: attrs(&meta),
                ino,
                ctime_ns,
                size: 0,
                hash: String::new(),
                extents: Vec::new(),
                subtree: None,
            };
            let prev = previous.get(name).copied();
            let ft = meta.file_type();

            if ft.is_dir() {
                let prev_subs = previous_dirs.get(name).cloned().unwrap_or_default();
                // Folders keep neither: their change time moves with every
                // file added or removed, and their node is compared anyway.
                let dir_meta = Entry { kind: Kind::Dir, ino: None, ctime_ns: None, ..base.clone() };
                let sub = self.walk_dir(&path, &child_rel, &prev_subs, Some(dir_meta.clone()))?;
                self.stats.dirs += 1;
                self.push(Entry { subtree: Some(sub), ..dir_meta });
            } else if ft.is_file() {
                let mut same = prev.map_or(Same::Changed, |p| same_file(p, &base, meta.len()));
                // Checking an online-only file would download it, and a cloud
                // service evicting one moves its change time (macOS flags):
                // size and modified time decide, as before.
                if same == Same::Recheck && online_only(&meta) {
                    same = Same::Unchanged;
                }
                if same == Same::Unchanged
                    && let Some(p) = prev
                {
                    self.stats.unchanged += 1;
                    self.count_file(p.size);
                    self.push(Entry { hash: p.hash.clone(), size: p.size, extents: p.extents.clone(), ..base });
                    continue;
                }
                // Read it again; the same content keeps the parent's bytes
                // (small files aren't deduplicated, so `store_file` would
                // pack them again).
                if same == Same::Recheck
                    && let Some(p) = prev
                {
                    self.stats.rechecked += 1;
                    match hash_file(&path) {
                        Ok(h) if h.to_hex().as_str() == p.hash => {
                            self.stats.rechecked_same += 1;
                            self.count_file(p.size);
                            self.push(Entry { hash: p.hash.clone(), size: p.size, extents: p.extents.clone(), ..base });
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            self.skipped.push(format!("{child_rel}: {e}"));
                            continue;
                        }
                        // Unreadable now (e.g. a `chmod 000`, the change that
                        // moved its change time): 0.2.20 kept it without
                        // reading, so keep the previous version, with the
                        // parent's inode and change time so the next backup
                        // checks again.
                        Err(e) => {
                            self.stats.warnings.push(format!(
                                "{child_rel}: couldn't read it to check for changes ({e}); kept the previous version"
                            ));
                            self.count_file(p.size);
                            self.push(Entry {
                                hash: p.hash.clone(),
                                size: p.size,
                                extents: p.extents.clone(),
                                ino: p.ino,
                                ctime_ns: p.ctime_ns,
                                ..base
                            });
                            continue;
                        }
                    }
                }
                // Reading it would download it (the user's choice, 2026-10-17:
                // skip and say so). Unchanged since the last backup, it was
                // kept above without being read.
                if online_only(&meta) {
                    self.stats.online_only += 1;
                    self.skipped.push(format!(
                        "{child_rel}: online-only (its content is in OneDrive, iCloud or another cloud service, not on this computer); keep it on this device to back it up"
                    ));
                    continue;
                }
                match self.store_file(&path, meta.len()) {
                    Ok((hash, size, extents)) => {
                        self.count_file(size);
                        self.push(Entry { hash, size, extents, ..base });
                        self.maybe_checkpoint()?;
                    }
                    // Earlier files point into the block: the run can't go on.
                    Err(e) if e.downcast_ref::<BlockFailed>().is_some() => return Err(e),
                    Err(e) => self.skipped.push(format!("{child_rel}: {e:#}")),
                }
            } else if ft.is_symlink() {
                self.skipped.push(format!("{child_rel}: symlinks are not backed up yet"));
            } else {
                self.skipped.push(format!("{child_rel}: not a regular file"));
            }
        }

        let entries = self.frames.pop().map(|f| f.entries).unwrap_or_default();
        let bytes = serde_json::to_vec(&Node { entries })?;
        let hash = blake3::hash(&bytes).to_hex().to_string();
        if let Some(p) = parents.iter().find(|p| p.hash == hash) {
            self.stats.dirs_reused += 1;
            return Ok(p.clone());
        }
        self.tree.write_bytes(&bytes, hash)
    }

    fn push(&mut self, e: Entry) {
        if let Some(f) = self.frames.last_mut() {
            f.entries.push(e);
        }
    }

    fn maybe_checkpoint(&mut self) -> Result<()> {
        let (by_bytes, by_secs) = (self.opts.checkpoint_bytes, self.opts.checkpoint_secs);
        let due = (by_bytes > 0 && self.ckpt.since_bytes >= by_bytes)
            || (by_secs > 0 && self.ckpt.since_bytes > 0 && self.ckpt.since.elapsed().as_secs() >= by_secs);
        if due { self.checkpoint() } else { Ok(()) }
    }

    /// Saves what's done so far as a partial snapshot: the data block in
    /// progress is closed, then the open folders are written innermost first,
    /// each holding the folders finished inside it.
    fn checkpoint(&mut self) -> Result<()> {
        self.data.finish_block()?;
        let mut child: Option<Entry> = None;
        let mut root = None;
        for i in (0..self.frames.len()).rev() {
            let mut entries = self.frames[i].entries.clone();
            entries.extend(child.take());
            let bytes = serde_json::to_vec(&Node { entries })?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let r = self.tree.write_bytes(&bytes, hash)?;
            match &self.frames[i].meta {
                Some(m) => child = Some(Entry { subtree: Some(r), ..m.clone() }),
                None => root = Some(r),
            }
        }
        let Some(root) = root else { return Ok(()) };
        let created = self.ckpt.created.get();
        let header = SnapshotHeader {
            format: TREE_FORMAT,
            id: hex::encode(random_bytes::<8>()),
            created,
            source: self.ckpt.source.clone(),
            parent: self.ckpt.parent.clone(),
            root,
            files: self.stats.files,
            dirs: self.stats.dirs,
            bytes: self.stats.bytes,
            skipped: self.skipped.clone(),
            partial: true,
            device: self.opts.device.clone(),
        };
        let header_ref = self.tree.write(&header)?;
        self.tree.flush()?;
        (self.ckpt.save)(&SnapshotRef { id: header.id, created, source_tag: self.ckpt.tag.clone(), header: header_ref })?;
        self.ckpt.created.set(created + 1);
        self.stats.checkpoints += 1;
        self.ckpt.since_bytes = 0;
        self.ckpt.since = Instant::now();
        Ok(())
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
            if let Some((extents, other)) = self.index.lookup(&hash, size, &mut self.reader)? {
                self.stats.deduplicated += 1;
                if other {
                    self.stats.deduplicated_other += 1;
                    self.stats.deduplicated_other_bytes += size;
                }
                return Ok((hash.to_hex().to_string(), size, extents));
            }
        }
        let (hash, read, extents) = self.data.pack_file(path)?;
        self.stats.packed_files += 1;
        self.stats.packed_bytes += read;
        self.ckpt.since_bytes += read;
        if read >= min && read > 0 {
            self.index.add_run(hash, read, extents.clone());
        }
        Ok((hash.to_hex().to_string(), read, extents))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Same {
    /// Not read: the parent's entry is kept.
    Unchanged,
    /// Size and modified time match, but the inode or change time doesn't:
    /// read and compare with the parent's hash.
    Recheck,
    Changed,
}

/// How a file on disk (`cur`, `size`) compares with the same name in the
/// parent snapshot (research/change-detection.md). A parent entry without an
/// inode and change time (made before they were recorded, or on Windows)
/// keeps the old rule: size and modified time.
pub(crate) fn same_file(prev: &Entry, cur: &Entry, size: u64) -> Same {
    if prev.kind != Kind::File || prev.size != size || (prev.mtime_secs, prev.mtime_nanos) != (cur.mtime_secs, cur.mtime_nanos) {
        return Same::Changed;
    }
    if prev.ino.is_none() && prev.ctime_ns.is_none() {
        return Same::Unchanged;
    }
    if (prev.ino, prev.ctime_ns) == (cur.ino, cur.ctime_ns) { Same::Unchanged } else { Same::Recheck }
}

fn display(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}

pub(crate) fn hash_file(path: &Path) -> io::Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    h.update_reader(File::open(path)?)?;
    Ok(h.finalize())
}

/// The snapshots a folder's next run walks against, given that folder's
/// snapshots oldest first: the newest, and if it's partial (an interrupted
/// run) the last complete one too. Prune always keeps both. Headers that
/// can't be read go to `unreadable`.
///
/// Snapshots another device wrote (the same path backed up there) are
/// passed over when this device is known: its repack may delete their
/// blocks while this run copies from them (research/repack.md).
pub(crate) fn walk_against<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    refs: &[&SnapshotRef],
    me: Option<&str>,
    unreadable: &mut dyn FnMut(&SnapshotRef, anyhow::Error),
) -> Vec<(SnapshotRef, SnapshotHeader)> {
    let mut found: Vec<(SnapshotRef, SnapshotHeader)> = Vec::new();
    for r in refs.iter().rev().take(50) {
        match repo.load_header(key, r) {
            Ok(h) if me.is_some() && h.device.is_some() && h.device.as_deref() != me => {}
            Ok(h) => {
                let partial = h.partial;
                if found.is_empty() || !partial {
                    found.push(((*r).clone(), h));
                }
                if !partial {
                    break;
                }
            }
            Err(e) => unreadable(r, e),
        }
    }
    found
}

/// Content seen before, keyed by the first 16 bytes of its hash. Only files
/// of at least `dedup_min_size` are tracked, keeping this small.
#[derive(Default)]
struct DedupIndex {
    sizes: HashSet<u64>,
    by_hash: HashMap<[u8; 16], Seen>,
    parent_nodes: Vec<NodeRef>,
    /// Nodes from this one on belong to other folders.
    others_from: Option<u32>,
}

enum Seen {
    /// Entry `entry` of parent node `node`: read lazily on a hit.
    Parent { node: u32, entry: u32 },
    /// Packed earlier in this run (boxed: most entries are `Parent`).
    Run(Box<RunSeen>),
}

struct RunSeen {
    size: u64,
    hash: blake3::Hash,
    extents: Vec<Extent>,
}

impl DedupIndex {
    /// Adds the files under `root`. `other`: another folder's snapshot,
    /// whose entries never replace one already known.
    fn load_parent(&mut self, reader: &mut TreeReader, root: &NodeRef, min: u64, other: bool) -> Result<()> {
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
                            let seen = Seen::Parent { node: idx, entry: i as u32 };
                            if other {
                                self.by_hash.entry(p).or_insert(seen);
                            } else {
                                self.by_hash.insert(p, seen);
                            }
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
        self.by_hash.insert(p, Seen::Run(Box::new(RunSeen { size, hash, extents })));
    }

    /// The extents of stored content with this hash and size, and whether
    /// they were found in another folder.
    fn lookup(&self, hash: &blake3::Hash, size: u64, reader: &mut TreeReader) -> Result<Option<(Vec<Extent>, bool)>> {
        let mut p = [0u8; 16];
        p.copy_from_slice(&hash.as_bytes()[..16]);
        match self.by_hash.get(&p) {
            Some(Seen::Run(r)) if r.size == size && r.hash == *hash => Ok(Some((r.extents.clone(), false))),
            Some(Seen::Parent { node, entry }) => {
                let n: Node = reader.read(&self.parent_nodes[*node as usize])?;
                let other = self.others_from.is_some_and(|f| *node >= f);
                Ok(n.entries
                    .get(*entry as usize)
                    .filter(|e| e.size == size && e.hash == hash.to_hex().as_str())
                    .map(|e| (e.extents.clone(), other)))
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
///
/// Blocks are seekable (research/seekable-blocks.md): a zstd frame ends at
/// the first file boundary after `frame_len` bytes, or inside a bigger
/// file, and each file ends with a flush point, so its extent records
/// where its frame starts and where its bytes are all in.
pub(crate) struct DataPacker<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    opts: EncodeOptions,
    cap: u64,
    frame_len: u64,
    sink: Option<Box<dyn BlockSink + 's>>,
    /// The open block's current frame: compressed and plaintext start.
    /// `None` when its sink can't seek.
    frame: Option<(u64, u64)>,
    buf: Vec<u8>,
    blocks_written: usize,
}

impl<'s> DataPacker<'s> {
    pub(crate) fn new(store: &'s dyn BlockStore, key: &'s MasterKey, opts: EncodeOptions, cap: u64, frame_len: u64) -> Self {
        Self { store, key, opts, cap, frame_len, sink: None, frame: None, buf: vec![0; 256 * 1024], blocks_written: 0 }
    }

    /// Packs bytes from memory as one file's: their extents.
    pub(crate) fn pack_bytes(&mut self, mut bytes: &[u8]) -> Result<Vec<Extent>> {
        let mut buf = std::mem::take(&mut self.buf);
        let result = self.pack_from(&mut bytes, &mut buf);
        self.buf = buf;
        Ok(result?.2)
    }

    /// Compressed bytes of the open block so far (everything written is
    /// flushed into them), if its sink can tell.
    pub(crate) fn compressed_len(&mut self) -> Result<Option<u64>> {
        match self.sink.as_mut() {
            Some(sink) => sink.flush_point(),
            None => Ok(Some(0)),
        }
    }

    /// Drops the open block unfinished: nothing of it is stored.
    pub(crate) fn abandon(&mut self) {
        self.frame = None;
        self.sink = None;
    }

    /// Returns the hash of the bytes actually read, how many, and where they went.
    fn pack_file(&mut self, path: &Path) -> Result<(blake3::Hash, u64, Vec<Extent>)> {
        let mut file = File::open(path)?;
        let mut buf = std::mem::take(&mut self.buf);
        let result = self.pack_from(&mut file, &mut buf);
        self.buf = buf;
        result
    }

    fn pack_from(&mut self, file: &mut dyn Read, buf: &mut [u8]) -> Result<(blake3::Hash, u64, Vec<Extent>)> {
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
                    self.sink = Some(self.store.begin_block(self.key, &self.opts, BlockKind::Data).context(BlockFailed)?);
                    self.frame = Some((0, 0));
                }
                let sink = self.sink.as_mut().unwrap();
                let offset = sink.plain_len();
                if let Some((_, p)) = self.frame
                    && offset - p >= self.frame_len.max(1)
                {
                    self.frame = sink.cut_frame().context(BlockFailed)?.map(|z| (z, offset));
                }
                let room = usize::try_from(self.cap.saturating_sub(offset)).unwrap_or(usize::MAX).max(1);
                let take = chunk.len().min(room);
                sink.write_all(&chunk[..take]).context(BlockFailed)?;
                let block = hex::encode(sink.block_id());
                let full = sink.plain_len() >= self.cap;
                match extents.last_mut() {
                    Some(last) if last.block == block && last.offset + last.len == offset => last.len += take as u64,
                    _ => {
                        let seek = self.frame.map(|(z, p)| Seek { z, p, end: 0 });
                        extents.push(Extent { block, offset, len: take as u64, seek });
                    }
                }
                chunk = &chunk[take..];
                if full {
                    end_extent(&mut extents, sink.as_mut()).context(BlockFailed)?;
                    self.finish_block().context(BlockFailed)?;
                }
            }
        }
        if let Some(sink) = self.sink.as_mut()
            && extents.last().is_some_and(|x| x.block == hex::encode(sink.block_id()))
        {
            end_extent(&mut extents, sink.as_mut()).context(BlockFailed)?;
        }
        Ok((hasher.finalize(), read, extents))
    }

    pub(crate) fn finish_block(&mut self) -> Result<()> {
        self.frame = None;
        if let Some(sink) = self.sink.take() {
            sink.finish()?;
            self.blocks_written += 1;
        }
        Ok(())
    }
}

/// Writing the open data block failed. Files already packed point into it,
/// so the run stops rather than skipping this file and carrying on.
#[derive(Debug)]
struct BlockFailed;

impl std::fmt::Display for BlockFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("writing a data block failed")
    }
}

/// Records where the last extent's bytes are all in: a flush point.
fn end_extent(extents: &mut [Extent], sink: &mut dyn BlockSink) -> Result<()> {
    if let Some(last) = extents.last_mut()
        && last.seek.is_some()
    {
        match sink.flush_point()? {
            Some(end) => last.seek.as_mut().unwrap().end = end,
            None => last.seek = None,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(size: u64, mtime: i64, ino: Option<u64>, ctime_ns: Option<i64>) -> Entry {
        Entry {
            name: "f".into(),
            kind: Kind::File,
            mtime_secs: mtime,
            mtime_nanos: 7,
            mode: None,
            attrs: None,
            ino,
            ctime_ns,
            size,
            hash: String::new(),
            extents: Vec::new(),
            subtree: None,
        }
    }

    #[test]
    fn same_file_decisions() {
        let now = file(10, 100, Some(5), Some(900));
        // All four match: not read.
        assert_eq!(same_file(&now, &now, 10), Same::Unchanged);
        // Size or modified time differ: changed, whatever the rest says.
        assert_eq!(same_file(&now, &now, 11), Same::Changed);
        assert_eq!(same_file(&file(10, 99, Some(5), Some(900)), &now, 10), Same::Changed);
        // Only the change time or the inode moved: read again.
        assert_eq!(same_file(&file(10, 100, Some(5), Some(800)), &now, 10), Same::Recheck);
        assert_eq!(same_file(&file(10, 100, Some(6), Some(900)), &now, 10), Same::Recheck);
        // A parent from before this version (or a filesystem without them): the old rule, so the
        // first backup after the update reads nothing extra.
        assert_eq!(same_file(&file(10, 100, None, None), &now, 10), Same::Unchanged);
        // Recorded in the parent but not available now: read again.
        assert_eq!(same_file(&now, &file(10, 100, None, None), 10), Same::Recheck);
        // A folder in the parent under a file's name: changed.
        assert_eq!(same_file(&Entry { kind: Kind::Dir, ..now.clone() }, &now, 10), Same::Changed);
    }
}

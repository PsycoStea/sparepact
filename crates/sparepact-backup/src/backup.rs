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
    io::{self, Read, Seek as _, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result, bail};
use sparepact_core::{EncodeOptions, MasterKey, keys::random_bytes, suite::DEFAULT_BLOCK_LEN};

use crate::{
    beneath::{Beneath, is_swapped, renumbers},
    fsmeta::{DirIds, LinkOf, attrs, dir_ids, ino_ctime, ino_ctime_open, link_of, mode, mtime, online_only, windows_own},
    repo::SnapshotIndex,
    repo::{Repo, SnapshotRef, read_header, source_tag},
    store::{BlockId, BlockKind, BlockSink, BlockStore, parse_block_id},
    tree::{CHUNK_MIN_FILE, Chunk, Entry, Extent, Kind, Node, NodeRef, Seek, SnapshotHeader, TREE_FORMAT, TreeReader, TreeWriter},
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
    /// Also search every older snapshot this folder and `dedup_also` still
    /// keep, loaded when the run first meets a file the latest ones don't
    /// have, pinning what it reuses (research/dedup-leftovers.md). Needs a
    /// store that can pin; on by default.
    pub dedup_history: bool,
    /// With `dedup_history`: also search every other snapshot of the
    /// account, the account's other devices' included, loaded and pinned
    /// the same way (research/cross-device-dedup.md). This device's own
    /// content wins. On by default.
    pub dedup_devices: bool,
    /// This device, recorded in each snapshot (research/repack.md).
    pub device: Option<String>,
    /// Counters another thread can read while the run goes (the app's live
    /// progress). Only read, never steering the run.
    pub progress: Option<Arc<BackupProgress>>,
}

/// The files and bytes a running backup has counted so far: the same
/// numbers [`BackupStats::files`] and [`BackupStats::bytes`] end with, so the
/// last run's totals tell how far this one is.
#[derive(Debug, Default)]
pub struct BackupProgress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    /// The walk is done and every data block is handed to the store: what
    /// is left is uploading and saving the snapshot.
    pub checked: AtomicBool,
}

impl BackupProgress {
    /// (files, bytes) counted so far.
    pub fn get(&self) -> (u64, u64) {
        (self.files.load(Ordering::Relaxed), self.bytes.load(Ordering::Relaxed))
    }

    pub fn is_checked(&self) -> bool {
        self.checked.load(Ordering::Relaxed)
    }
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
            dedup_history: true,
            dedup_devices: true,
            device: None,
            progress: None,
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
    /// Of `deduplicated`: found only in an older snapshot (a file put back
    /// to an earlier version, restored, or moved out of a folder that ran
    /// first), its blocks pinned, and the bytes not uploaded again.
    pub deduplicated_history: u64,
    pub deduplicated_history_bytes: u64,
    /// Of `deduplicated`: found only in a snapshot another device of the
    /// account wrote, its blocks pinned, and the bytes not uploaded again.
    pub deduplicated_device: u64,
    pub deduplicated_device_bytes: u64,
    /// Files whose bytes went into new data blocks.
    pub packed_files: u64,
    /// Bytes that went into new data blocks.
    pub packed_bytes: u64,
    /// Of `packed_files`: changed files that kept unchanged parts of their
    /// previous version (research/content-defined-chunking.md), and the bytes
    /// kept, not uploaded again.
    pub reused_files: u64,
    pub reused_bytes: u64,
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
    /// Symbolic links kept as links (research/symlinks.md); not in `files`.
    pub links: u64,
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
    // Snapshots tried already, readable or not: the older ones searched
    // later (`earlier`) are the rest.
    let mut tried: HashSet<String> = HashSet::new();
    let Against { snapshots: mut parents, passed } = walk_against(repo, key, &mine, me, &mut |r, e| {
        tried.insert(r.id.clone());
        stats.warnings.push(format!("previous snapshot {} unreadable ({e:#}); doing a full backup", r.id))
    });
    tried.extend(parents.iter().map(|(r, _)| r.id.clone()));
    let mut proven = FirstProven::new();
    parents.iter().for_each(|(r, h)| note_proven(&mut proven, r, h));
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
    let mut tags: HashSet<String> = HashSet::from([tag.clone()]);
    for other in &opts.dedup_also {
        let t = source_tag(key, &other.to_string_lossy());
        if t == tag {
            continue;
        }
        tags.insert(t.clone());
        let theirs: Vec<&SnapshotRef> = all.iter().filter(|r| r.source_tag == t).collect();
        let found = walk_against(repo, key, &theirs, me, &mut |r, e| {
            tried.insert(r.id.clone());
            stats.warnings.push(format!("{}: snapshot {} unreadable ({e:#}); not looking for copies in it", other.display(), r.id))
        })
        .snapshots;
        for (r, h) in found {
            tried.insert(r.id.clone());
            note_proven(&mut proven, &r, &h);
            if let Err(e) = index.load_parent(&mut reader, &h.root, opts.dedup_min_size, true) {
                stats.warnings.push(format!(
                    "{}: snapshot {}'s file list unreadable ({e:#}); not looking for copies in it",
                    other.display(),
                    r.id
                ));
            }
        }
    }
    // Every older snapshot of those folders (and with `dedup_devices` every
    // other snapshot of the account), newest first: read only if the run
    // meets a file the latest ones don't have.
    let earlier: Vec<SnapshotRef> = match opts.dedup_history {
        true => all
            .iter()
            .rev()
            .filter(|r| (opts.dedup_devices || tags.contains(&r.source_tag)) && !tried.contains(&r.id))
            .cloned()
            .collect(),
        false => Vec::new(),
    };
    // After a doubtful snapshot this one says how the folder really is, even
    // if nothing changed since the last proven one. (One from the future
    // can't be followed: it would ask for a new snapshot at every run.)
    let doubted = passed.into_iter().filter(|&c| c <= now).max();
    let after = parents.first().map(|(r, _)| r.created).max(doubted);
    let created = std::cell::Cell::new(after.map_or(now, |c| now.max(c + 1)));

    let mut skips: Vec<String> = opts.skip.clone();
    if opts.builtin_skips {
        skips.extend(BUILTIN_SKIPS.iter().map(|s| s.to_string()));
    }
    let disk = Beneath::new(&source).map_err(|e| anyhow::anyhow!("{UNREADABLE_FOLDER} ({e})"))?;
    // A last backup that doesn't say which computer made it, or without a
    // proof (made by 0.2.50 or before): every file is read once.
    let recheck = me.is_some() && parents.iter().any(|(_, h)| h.device.is_none() || h.proof.is_none());
    let mut w = Walker {
        opts,
        recheck,
        disk,
        store,
        reader,
        index,
        history: History { earlier, proven, ..History::default() },
        tree: TreeWriter::new(store, key, opts.encode.clone(), opts.tree_block_len),
        data: DataPacker::new(store, key, opts.encode.clone(), opts.block_len, opts.frame_len),
        stats,
        skipped: Vec::new(),
        skips,
        frames: Vec::new(),
        ckpt: Checkpointing {
            since_bytes: 0,
            borrowed: false,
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
    if let Some(p) = &opts.progress {
        p.checked.store(true, Ordering::Relaxed);
    }

    let Walker { mut tree, data, mut stats, skipped, .. } = w;
    let created = created.get();
    stats.new_data_blocks = data.blocks_written;
    stats.skipped = skipped.len();
    let parent = parents.into_iter().next();

    // Nothing changed: write nothing at all. But every file was just read
    // because of a parent that doesn't say whose it is, or has no proof: noted
    // in a snapshot that does, or each run would read them all again, and a
    // folder that never changes could never be confirmed.
    if let Some((pr, ph)) = &parent
        && doubted.is_none()
        && !recheck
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
        proof: None,
    }
    .proven(key)?;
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
    /// The last backup doesn't say which computer made it: it may be another
    /// one's, whose file of the same name, size and time isn't this one. Every
    /// file is read once to check.
    recheck: bool,
    /// The backed-up folder. Someone else may be able to rename things in
    /// it: files are read, and folders listed, only through this.
    disk: Beneath,
    store: &'s dyn BlockStore,
    reader: TreeReader<'s>,
    index: DedupIndex,
    history: History,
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

/// Older snapshots as a source of content (research/dedup-leftovers.md).
#[derive(Default)]
struct History {
    /// Not read yet.
    earlier: Vec<SnapshotRef>,
    loaded: bool,
    /// The oldest proven snapshot known of each folder and computer, among
    /// those this run looked at already.
    proven: FirstProven,
    /// The store can't pin (an older coordinator), or pinning failed.
    off: bool,
    /// Blocks pinned this run, and blocks found gone.
    pinned: HashSet<String>,
    gone: HashSet<String>,
}

/// Folder tag and computer -> the time and ID of its oldest proven snapshot.
type FirstProven = HashMap<(String, Option<String>), (i64, String)>;

fn note_proven(first: &mut FirstProven, r: &SnapshotRef, h: &SnapshotHeader) {
    if h.proof.is_none() {
        return;
    }
    let at = (r.created, r.id.clone());
    let old = first.entry((r.source_tag.clone(), h.device.clone())).or_insert_with(|| at.clone());
    if at < *old {
        *old = at;
    }
}

/// How long a backup's pins last: past the longest run, checkpoints
/// included. After the snapshot is saved, its own tree keeps the blocks.
pub const PIN_SECS: i64 = 48 * 3600;

/// Tree blocks a backup keeps decoded: as [`TreeReader::new`], and more
/// while it reads older snapshots (at most 4 MB each).
const TREE_CACHE: usize = 4;
const HISTORY_TREE_CACHE: usize = 16;

struct Frame {
    /// The folder's own entry in its parent (`None` for the root).
    meta: Option<Entry>,
    entries: Vec<Entry>,
}

struct Checkpointing<'s> {
    since_bytes: u64,
    /// Content reused from pinned blocks since the last checkpoint. Their
    /// pins end after [`PIN_SECS`]; a checkpoint's snapshot keeps them live
    /// for prune from then on, so a run that borrows but packs nothing
    /// checkpoints too.
    borrowed: bool,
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

        let mut children = match self.disk.list(abs) {
            Ok(names) => names,
            // The folder itself: saved as empty, its backup would look like
            // everything was deleted (a permission taken away, such as a Mac
            // asking again after an update). A failed run says so instead.
            Err(e) if rel.is_empty() => bail!("{UNREADABLE_FOLDER} ({e})"),
            Err(e) => {
                self.skipped.push(format!("{}: {e}", display(rel)));
                Vec::new()
            }
        };
        children.sort();
        let ids = dir_ids(abs);
        if ids.failed {
            self.stats.no_file_ids += 1;
        }

        self.frames.push(Frame { meta, entries: Vec::with_capacity(children.len()) });
        for (os_name, _) in children {
            let Some(name) = os_name.to_str() else {
                self.skipped.push(format!("{}/{}: name is not valid UTF-8", display(rel), os_name.to_string_lossy()));
                continue;
            };
            let child_rel = if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
            if self.skips.iter().any(|p| skip_matches(p, &child_rel)) {
                self.stats.excluded += 1;
                continue;
            }
            let path = abs.join(name);
            let prev = previous.get(name).copied();
            let prev_subs = previous_dirs.get(name).cloned().unwrap_or_default();
            // Changed between being looked at and being opened (saved anew,
            // or swapped for a link): looked at again.
            let mut anew = None;
            for last in [false, false, true] {
                if self.child(&path, &child_rel, name, anew.as_ref().unwrap_or(&ids), prev, &prev_subs, last)? {
                    break;
                }
                anew = Some(dir_ids(abs));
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

    /// Backs up one entry of the folder being walked. `false`: it isn't what
    /// it was a moment ago, and wasn't saved; look again (never on the `last`
    /// try, which saves what it opened, or skips).
    #[allow(clippy::too_many_arguments)]
    fn child(&mut self, path: &Path, child_rel: &str, name: &str, ids: &DirIds, prev: Option<&Entry>, prev_subs: &[NodeRef], last: bool) -> Result<bool> {
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) => {
                self.skipped.push(format!("{child_rel}: {e}"));
                return Ok(true);
            }
        };
        #[cfg(test)]
        tests::looked_at(path);
        let entry = |meta: &fs::Metadata| {
            let (mtime_secs, mtime_nanos) = mtime(meta);
            let (ino, ctime_ns) = ino_ctime(meta, ids, name);
            Entry {
                name: name.to_string(),
                kind: Kind::File,
                mtime_secs,
                mtime_nanos,
                mode: mode(meta),
                attrs: attrs(meta),
                ino,
                ctime_ns,
                size: 0,
                hash: String::new(),
                extents: Vec::new(),
                chunks: Vec::new(),
                link: None,
                subtree: None,
            }
        };
        let kept = |p: &Entry, base: Entry| Entry { hash: p.hash.clone(), size: p.size, extents: p.extents.clone(), chunks: p.chunks.clone(), ..base };
        let mut base = entry(&meta);
        let ft = meta.file_type();

        if ft.is_dir() {
            // The folder that's listed is the one whose permissions are
            // kept. One that can't be opened is saved empty, and said so.
            match self.disk.dir(path).and_then(|d| d.metadata()) {
                Ok(m) => base = entry(&m),
                Err(e) if is_swapped(&e) && !last => return Ok(false),
                Err(_) => {}
            }
            // Folders keep neither: their change time moves with every
            // file added or removed, and their node is compared anyway.
            let dir_meta = Entry { kind: Kind::Dir, ino: None, ctime_ns: None, ..base };
            let sub = self.walk_dir(path, child_rel, prev_subs, Some(dir_meta.clone()))?;
            self.disk.forget(path);
            self.stats.dirs += 1;
            self.push(Entry { subtree: Some(sub), ..dir_meta });
        } else if ft.is_file() {
            let mut same = prev.map_or(Same::Changed, |p| same_file(p, &base, meta.len()));
            // Checking an online-only file would download it, and a cloud
            // service evicting one moves its change time (macOS flags):
            // size and modified time decide, as before.
            if same == Same::Unchanged && self.recheck {
                same = Same::Recheck;
            }
            if same == Same::Recheck && online_only(&meta) {
                same = Same::Unchanged;
            }
            if same == Same::Unchanged
                && let Some(p) = prev
            {
                self.stats.unchanged += 1;
                self.count_file(p.size);
                self.push(kept(p, base));
                return Ok(true);
            }
            // Reading it would download it (the user's choice, 2026-10-17:
            // skip and say so). Unchanged since the last backup, it was
            // kept above without being read.
            if online_only(&meta) {
                self.stats.online_only += 1;
                self.skipped.push(format!(
                    "{child_rel}: online-only (its content is in OneDrive, iCloud or another cloud service, not on this computer); keep it on this device to back it up"
                ));
                return Ok(true);
            }
            // Nothing to read: one this user can't read is saved too.
            if same == Same::Changed && meta.len() == 0 {
                self.count_file(0);
                self.push(Entry { hash: blake3::hash(b"").to_hex().to_string(), ..base });
                self.maybe_checkpoint()?;
                return Ok(true);
            }
            let unread = |r: &mut Self, base: Entry, same: Same, e: io::Error| {
                match prev.filter(|_| same == Same::Recheck && e.kind() != io::ErrorKind::NotFound) {
                    // Unreadable now (e.g. a `chmod 000`, the change that
                    // moved its change time): 0.2.20 kept it without
                    // reading, so keep the previous version, with the
                    // parent's inode and change time so the next backup
                    // checks again.
                    Some(p) => {
                        r.stats.warnings.push(format!("{child_rel}: couldn't read it to check for changes ({e}); kept the previous version"));
                        r.count_file(p.size);
                        r.push(Entry { ino: p.ino, ctime_ns: p.ctime_ns, ..kept(p, base) });
                    }
                    None => r.skipped.push(format!("{child_rel}: {e}")),
                }
            };
            // Opened once: what's read, and the permissions and times saved
            // with it, are the same file's (security audit run 5, R5-F5).
            let (mut file, now) = match self.disk.file(path, false).and_then(|f| f.metadata().map(|m| (f, m))) {
                Ok(o) => o,
                Err(e) if is_swapped(&e) => {
                    if last {
                        self.skipped.push(format!("{child_rel}: {e}"));
                    }
                    return Ok(last);
                }
                Err(e) => {
                    self.stats.rechecked += u64::from(same == Same::Recheck);
                    unread(self, base, same, e);
                    return Ok(true);
                }
            };
            let listed = (base.ino, base.ctime_ns);
            let (ino, ctime_ns) = ino_ctime_open(&file, &now, listed);
            base = Entry { ino, ctime_ns, ..entry(&now) };
            if (ino != listed.0 && !renumbers(&file)) || (now.len(), mtime(&now)) != (meta.len(), mtime(&meta)) {
                if !last {
                    return Ok(false);
                }
                // Never kept unread: it's a file that won't hold still.
                same = match prev.map_or(Same::Changed, |p| same_file(p, &base, now.len())) {
                    Same::Unchanged => Same::Recheck,
                    s => s,
                };
            }
            // Read it again; the same content keeps the parent's bytes
            // (small files aren't deduplicated, so `store_file` would
            // pack them again).
            if same == Same::Recheck
                && let Some(p) = prev
            {
                self.stats.rechecked += 1;
                match hash_open(&mut file, now.len()) {
                    Ok(h) if h.to_hex().as_str() == p.hash => {
                        self.stats.rechecked_same += 1;
                        self.count_file(p.size);
                        self.push(kept(p, base));
                        return Ok(true);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        unread(self, base, same, e);
                        return Ok(true);
                    }
                }
            }
            match self.store_file(&mut file, now.len(), prev) {
                Ok(Stored { hash, size, extents, chunks }) => {
                    self.count_file(size);
                    self.push(Entry { hash, size, extents, chunks, ..base });
                    self.maybe_checkpoint()?;
                }
                // Earlier files point into the block: the run can't go on.
                Err(e) if e.downcast_ref::<BlockFailed>().is_some() => return Err(e),
                Err(e) => self.skipped.push(format!("{child_rel}: {e:#}")),
            }
        } else if ft.is_symlink() {
            // The link itself, never what it points at. Its own
            // permissions, attributes and IDs aren't kept: restoring them
            // would go through the link to its target.
            let depth = child_rel.split('/').count() - 1;
            match link_of(|| self.disk.read_link(path), path, &meta, depth) {
                Ok(LinkOf::Link(link)) => {
                    self.stats.links += 1;
                    self.push(Entry { mode: None, attrs: None, ino: None, ctime_ns: None, link: Some(link), ..base });
                }
                Ok(LinkOf::Junction) if windows_own(&meta) => self.stats.excluded += 1,
                Ok(LinkOf::Junction) => {
                    self.skipped.push(format!("{child_rel}: a junction (a Windows folder link); junctions are not backed up"))
                }
                Err(e) => self.skipped.push(format!("{child_rel}: a link: {e}")),
            }
        } else {
            self.skipped.push(format!("{child_rel}: not a regular file"));
        }
        Ok(true)
    }

    fn push(&mut self, e: Entry) {
        if let Some(f) = self.frames.last_mut() {
            f.entries.push(e);
        }
    }

    fn maybe_checkpoint(&mut self) -> Result<()> {
        let (by_bytes, by_secs) = (self.opts.checkpoint_bytes, self.opts.checkpoint_secs);
        let due = (by_bytes > 0 && self.ckpt.since_bytes >= by_bytes)
            || (by_secs > 0
                && (self.ckpt.since_bytes > 0 || self.ckpt.borrowed)
                && self.ckpt.since.elapsed().as_secs() >= by_secs);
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
            proof: None,
        }
        .proven(self.reader.key())?;
        let header_ref = self.tree.write(&header)?;
        self.tree.flush()?;
        (self.ckpt.save)(&SnapshotRef { id: header.id, created, source_tag: self.ckpt.tag.clone(), header: header_ref })?;
        self.ckpt.created.set(created + 1);
        self.stats.checkpoints += 1;
        self.ckpt.since_bytes = 0;
        self.ckpt.borrowed = false;
        self.ckpt.since = Instant::now();
        Ok(())
    }

    fn count_file(&mut self, size: u64) {
        self.stats.files += 1;
        self.stats.bytes += size;
        if let Some(p) = &self.opts.progress {
            p.files.store(self.stats.files, Ordering::Relaxed);
            p.bytes.store(self.stats.bytes, Ordering::Relaxed);
        }
    }

    /// Reads the older snapshots into the index, once, when the run first
    /// meets a file of the dedup size that it has to look up. Only if the
    /// store can pin: their blocks can go at any prune.
    fn load_history(&mut self) {
        let h = &mut self.history;
        if std::mem::replace(&mut h.loaded, true) || h.earlier.is_empty() {
            return;
        }
        match self.store.pin(&[], PIN_SECS) {
            Ok(Some(_)) => {}
            Ok(None) => {
                h.off = true;
                return;
            }
            Err(e) => {
                self.stats.warnings.push(format!("couldn't check that earlier backups can be reused ({e:#})"));
                h.off = true;
                return;
            }
        }
        self.index.history_from = Some(self.index.parent_nodes.len() as u32);
        // Each older snapshot adds its own tree blocks: keep more decoded
        // while reading them (measured: research/dedup-leftovers.md).
        self.reader.set_cache(HISTORY_TREE_CACHE);
        // This device's own (or unmarked) snapshots first, so its content
        // wins; then those another device wrote, the same path included
        // (research/cross-device-dedup.md). Pinning before reuse is what
        // makes the latter safe: that device's prune and repack run under
        // its own lock, and a pinned block is kept by every agent's.
        let me = self.opts.device.as_deref();
        let mut theirs: Vec<(String, NodeRef)> = Vec::new();
        let mut mine: Vec<(String, NodeRef)> = Vec::new();
        // Not the doubtful ones: without a proof, though an older snapshot of
        // the same folder and computer has one.
        let read: Vec<_> = std::mem::take(&mut h.earlier).into_iter().map(|r| (read_header(&mut self.reader, &r), r)).collect();
        let mut first = std::mem::take(&mut h.proven);
        for (x, r) in read.iter().filter_map(|(x, r)| Some((x.as_ref().ok()?, r))) {
            note_proven(&mut first, r, x);
        }
        for (header, r) in read {
            match header {
                Ok(x) if x.proof.is_none() && first.get(&(r.source_tag.clone(), x.device.clone())).is_some_and(|p| *p < (r.created, r.id.clone())) => {}
                Ok(header) if me.is_some() && header.device.is_some() && header.device.as_deref() != me => {
                    if self.opts.dedup_devices {
                        theirs.push((r.id, header.root));
                    }
                }
                Ok(header) => mine.push((r.id, header.root)),
                Err(e) => {
                    self.stats.warnings.push(format!("earlier snapshot {} unreadable ({e:#}); not looking for files in it", r.id))
                }
            }
        }
        self.load_earlier(mine);
        if !theirs.is_empty() {
            self.index.devices_from = Some(self.index.parent_nodes.len() as u32);
            self.load_earlier(theirs);
        }
        self.reader.set_cache(TREE_CACHE);
    }

    fn load_earlier(&mut self, snapshots: Vec<(String, NodeRef)>) {
        for (id, root) in snapshots {
            if let Err(e) = self.index.load_parent(&mut self.reader, &root, self.opts.dedup_min_size, true) {
                self.stats.warnings.push(format!("earlier snapshot {id}'s file list unreadable ({e:#}); not using it"));
            }
        }
    }

    /// Pins the blocks of content found only in an older snapshot or one
    /// another device wrote. `false` when one is gone or can't be pinned:
    /// the file is packed again.
    fn pin_all(&mut self, extents: &[Extent]) -> bool {
        let h = &mut self.history;
        if h.off || extents.iter().any(|x| h.gone.contains(&x.block)) {
            return false;
        }
        let mut need: Vec<BlockId> = Vec::new();
        for x in extents.iter().filter(|x| !h.pinned.contains(&x.block)) {
            match parse_block_id(&x.block) {
                Ok(id) if !need.contains(&id) => need.push(id),
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        if need.is_empty() {
            return true;
        }
        match self.store.pin(&need, PIN_SECS) {
            Ok(Some(ok)) => {
                let mut all = true;
                for id in need {
                    if ok.contains(&id) {
                        h.pinned.insert(hex::encode(id));
                    } else {
                        h.gone.insert(hex::encode(id));
                        all = false;
                    }
                }
                all
            }
            Ok(None) => {
                h.off = true;
                false
            }
            Err(e) => {
                self.stats.warnings.push(format!(
                    "couldn't keep an earlier backup's blocks for reuse ({e:#}); uploading those files again"
                ));
                h.off = true;
                false
            }
        }
    }

    /// A new or changed file: its bytes are packed unless the same content
    /// is already stored. A changed file (`prev` is its previous version) of
    /// [`CHUNK_MIN_FILE`] or more is chunked, keeping the parts unchanged
    /// since `prev` when [`worth_reusing`] says so. Every pass reads the same
    /// open file, and no more than the `size` it had when it was opened (it
    /// may be growing, or never end).
    fn store_file(&mut self, file: &mut File, size: u64, prev: Option<&Entry>) -> Result<Stored> {
        if size == 0 {
            return Ok(Stored { hash: blake3::hash(b"").to_hex().to_string(), size: 0, extents: Vec::new(), chunks: Vec::new() });
        }
        let min = self.opts.dedup_min_size;
        // Only a file that changed is chunked (decided 2026-10-28): files that
        // never change (photos, videos) keep a plain entry and cost their
        // folder's index nothing more.
        let chunked = size >= CHUNK_MIN_FILE && prev.is_some_and(|p| p.kind == Kind::File && p.link.is_none());
        let plan = if chunked { prev.and_then(ReusePlan::of) } else { None };
        // With a previous chunk list, a first pass decides whether reuse is
        // worth it, and gives the hash for the dedup check too.
        let first = match &plan {
            Some(_) => Some(chunk_file(file, size)?),
            None => None,
        };
        if size >= min {
            self.load_history();
        }
        if size >= min && self.index.sizes.contains(&size) {
            let hash = match &first {
                Some((_, h)) => *h,
                None => hash_open(file, size)?,
            };
            if let Some((extents, chunks, from)) = self.index.lookup(&hash, size, &mut self.reader)?
                && (!from.needs_pin() || self.pin_all(&extents))
            {
                self.stats.deduplicated += 1;
                self.ckpt.borrowed |= from.needs_pin();
                match from {
                    Source::Own => {}
                    Source::Other => {
                        self.stats.deduplicated_other += 1;
                        self.stats.deduplicated_other_bytes += size;
                    }
                    Source::History => {
                        self.stats.deduplicated_history += 1;
                        self.stats.deduplicated_history_bytes += size;
                    }
                    Source::Device => {
                        self.stats.deduplicated_device += 1;
                        self.stats.deduplicated_device_bytes += size;
                    }
                }
                return Ok(Stored { hash: hash.to_hex().to_string(), size, extents, chunks });
            }
        }
        let packed = if chunked {
            let reuse = match (plan, &first) {
                (Some(plan), Some((chunks, _))) if worth_reusing(&plan, chunks, self.opts.block_len) => Some(plan),
                _ => None,
            };
            self.data.pack_chunked(file, size, reuse.as_ref())?
        } else {
            let (hash, read, extents) = self.data.pack_file(file, size)?;
            Packed { hash, read, reused: 0, extents, chunks: Vec::new() }
        };
        let (hash, read, extents, chunks) = (packed.hash, packed.read, packed.extents, packed.chunks);
        self.stats.packed_files += 1;
        self.stats.packed_bytes += read - packed.reused;
        if packed.reused > 0 {
            self.stats.reused_files += 1;
            self.stats.reused_bytes += packed.reused;
        }
        self.ckpt.since_bytes += read - packed.reused;
        if read >= min && read > 0 {
            self.index.add_run(hash, read, extents.clone(), chunks.clone());
        }
        Ok(Stored { hash: hash.to_hex().to_string(), size: read, extents, chunks })
    }
}

/// What [`Walker::store_file`] recorded for a file.
struct Stored {
    hash: String,
    size: u64,
    extents: Vec<Extent>,
    chunks: Vec<Chunk>,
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
    if prev.kind != Kind::File || prev.link.is_some() || prev.size != size || (prev.mtime_secs, prev.mtime_nanos) != (cur.mtime_secs, cur.mtime_nanos) {
        return Same::Changed;
    }
    if prev.ino.is_none() && prev.ctime_ns.is_none() {
        return Same::Unchanged;
    }
    if (prev.ino, prev.ctime_ns) == (cur.ino, cur.ctime_ns) { Same::Unchanged } else { Same::Recheck }
}

/// The error when the backed-up folder itself can't be listed.
pub const UNREADABLE_FOLDER: &str = "can't read the folder itself";

fn display(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}

/// The hash of an open file's first `len` bytes, or of all it has.
pub(crate) fn hash_open(f: &mut File, len: u64) -> io::Result<blake3::Hash> {
    f.seek(SeekFrom::Start(0))?;
    let mut h = blake3::Hasher::new();
    h.update_reader(f.take(len))?;
    Ok(h.finalize())
}

/// The snapshots a folder's next run walks against, given that folder's
/// snapshots oldest first: the newest, and if it's partial (an interrupted
/// run) the last complete one too. Prune always keeps both. Headers that
/// can't be read go to `unreadable`.
///
/// Snapshots another device wrote (the same path backed up there) are
/// passed over when this device is known: its repack may delete their
/// blocks while this run copies from them (research/repack.md). They don't
/// count towards the 50 looked at either: a busy computer's snapshots must
/// not hide this one's own last backup (roadmap P16.8).
///
/// Once there is a proven snapshot, newer ones without a proof are passed
/// over too: files they list as stored would not be read again, whoever wrote
/// them (roadmap P16.2, [`history`](crate::history)).
pub(crate) fn walk_against<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    refs: &[&SnapshotRef],
    me: Option<&str>,
    unreadable: &mut dyn FnMut(&SnapshotRef, anyhow::Error),
) -> Against {
    let mut found: Vec<(SnapshotRef, SnapshotHeader)> = Vec::new();
    // Without a proof, and none older with one seen yet.
    let mut unproven: Vec<(SnapshotRef, SnapshotHeader)> = Vec::new();
    let (mut without, mut passed) = (Vec::new(), Vec::new());
    let mut looked_at = 0;
    // One reader: headers sit close together, and another computer's busy
    // folder can have hundreds.
    let mut reader = TreeReader::new(repo.store(), key);
    for r in refs.iter().rev() {
        if looked_at == 50 {
            break;
        }
        let h = read_header(&mut reader, r);
        if h.as_ref().is_ok_and(|h| me.is_some() && h.device.is_some() && h.device.as_deref() != me) {
            continue;
        }
        if let Ok(h) = &h
            && h.proof.is_none()
        {
            without.push(r.created);
            let complete = unproven.last().is_some_and(|(_, h)| !h.partial);
            if !complete && (!h.partial || (found.is_empty() && unproven.is_empty())) {
                unproven.push(((*r).clone(), h.clone()));
            }
            continue;
        }
        looked_at += 1;
        match h {
            Ok(h) => {
                unproven.clear();
                passed.append(&mut without);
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
    found.extend(unproven);
    Against { snapshots: found, passed }
}

/// What [`walk_against`] found.
pub(crate) struct Against {
    pub snapshots: Vec<(SnapshotRef, SnapshotHeader)>,
    /// When the doubtful ones were made that are newer than those.
    pub passed: Vec<i64>,
}

/// Stored content found by [`DedupIndex::lookup`]: its extents and chunks,
/// and whether it's in another folder.
type Found = (Vec<Extent>, Vec<Chunk>, Source);

/// Content seen before, keyed by the first 16 bytes of its hash. Only files
/// of at least `dedup_min_size` are tracked, keeping this small.
#[derive(Default)]
struct DedupIndex {
    sizes: HashSet<u64>,
    by_hash: HashMap<[u8; 16], Seen>,
    parent_nodes: Vec<NodeRef>,
    /// Nodes from this one on belong to other folders.
    others_from: Option<u32>,
    /// Nodes from this one on belong to older snapshots: their blocks are
    /// pinned before reuse.
    history_from: Option<u32>,
    /// Nodes from this one on belong to snapshots another device wrote:
    /// pinned before reuse too.
    devices_from: Option<u32>,
    /// Folder nodes read already, by hash: every snapshot shares most.
    visited: HashSet<String>,
}

/// Where the index found content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// The folder's own latest snapshot (or this run).
    Own,
    /// Another folder's latest snapshot.
    Other,
    /// An older snapshot: its blocks must be pinned.
    History,
    /// A snapshot another device wrote: its blocks must be pinned.
    Device,
}

impl Source {
    /// Its blocks can disappear during the run unless pinned: prune or
    /// repack on another device, or retention, may remove them.
    fn needs_pin(self) -> bool {
        matches!(self, Source::History | Source::Device)
    }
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
    chunks: Vec<Chunk>,
}

impl DedupIndex {
    /// Adds the files under `root`. `other`: another folder's snapshot,
    /// whose entries never replace one already known.
    fn load_parent(&mut self, reader: &mut TreeReader, root: &NodeRef, min: u64, other: bool) -> Result<()> {
        let mut stack = vec![root.clone()];
        while let Some(r) = stack.pop() {
            if !self.visited.insert(r.hash.clone()) {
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

    fn add_run(&mut self, hash: blake3::Hash, size: u64, extents: Vec<Extent>, chunks: Vec<Chunk>) {
        let mut p = [0u8; 16];
        p.copy_from_slice(&hash.as_bytes()[..16]);
        self.sizes.insert(size);
        self.by_hash.insert(p, Seen::Run(Box::new(RunSeen { size, hash, extents, chunks })));
    }

    /// The extents and chunks of stored content with this hash and size, and
    /// whether they were found in another folder.
    fn lookup(&self, hash: &blake3::Hash, size: u64, reader: &mut TreeReader) -> Result<Option<Found>> {
        let mut p = [0u8; 16];
        p.copy_from_slice(&hash.as_bytes()[..16]);
        match self.by_hash.get(&p) {
            Some(Seen::Run(r)) if r.size == size && r.hash == *hash => {
                Ok(Some((r.extents.clone(), r.chunks.clone(), Source::Own)))
            }
            Some(Seen::Parent { node, entry }) => {
                let from = match (self.devices_from, self.history_from, self.others_from) {
                    (Some(f), _, _) if *node >= f => Source::Device,
                    (_, Some(f), _) if *node >= f => Source::History,
                    (_, _, Some(f)) if *node >= f => Source::Other,
                    _ => Source::Own,
                };
                let n: Node = match reader.read(&self.parent_nodes[*node as usize]) {
                    Ok(n) => n,
                    // An older or another device's snapshot can be pruned or
                    // repacked mid-run, its file list with it: not found.
                    Err(_) if from.needs_pin() => return Ok(None),
                    Err(e) => return Err(e),
                };
                Ok(n.entries
                    .get(*entry as usize)
                    .filter(|e| e.size == size && e.hash == hash.to_hex().as_str())
                    .map(|e| (e.extents.clone(), e.chunks.clone(), from)))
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
    fn pack_file(&mut self, file: &mut File, size: u64) -> Result<(blake3::Hash, u64, Vec<Extent>)> {
        file.seek(SeekFrom::Start(0))?;
        let mut buf = std::mem::take(&mut self.buf);
        let result = self.pack_from(&mut file.take(size), &mut buf);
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
            self.push_bytes(&buf[..n], &mut extents, false)?;
        }
        self.close_run(&mut extents)?;
        Ok((hasher.finalize(), read, extents))
    }

    /// Packs a file in content-defined chunks (research/content-defined-chunking.md),
    /// reading it once. With `reuse`, a chunk whose length and hash match a
    /// chunk of the previous version becomes a slice of that version's
    /// extents instead of being packed again.
    fn pack_chunked(&mut self, file: &mut File, size: u64, reuse: Option<&ReusePlan>) -> Result<Packed> {
        let mut hasher = blake3::Hasher::new();
        let (mut extents, mut chunks) = (Vec::new(), Vec::new());
        let (mut read, mut reused) = (0u64, 0u64);
        file.seek(SeekFrom::Start(0))?;
        for c in chunker(file.take(size)) {
            let c = c.map_err(io::Error::from)?;
            let len = c.data.len() as u64;
            hasher.update(&c.data);
            read += len;
            let chunk = Chunk(len, hex::encode(&blake3::hash(&c.data).as_bytes()[..16]));
            match reuse.and_then(|r| r.slices(&chunk)) {
                Some(slices) => {
                    self.close_run(&mut extents)?;
                    for x in slices {
                        push_extent(&mut extents, x);
                    }
                    reused += len;
                }
                None => {
                    for part in c.data.chunks(256 * 1024) {
                        self.push_bytes(part, &mut extents, true)?;
                    }
                }
            }
            chunks.push(chunk);
        }
        self.close_run(&mut extents)?;
        Ok(Packed { hash: hasher.finalize(), read, reused, extents, chunks })
    }

    /// Writes one file's next bytes into the open block (starting blocks as
    /// they fill), extending `extents`. `split`: start a new extent at each
    /// frame cut, so every extent's seek is within a frame of its bytes.
    fn push_bytes(&mut self, mut bytes: &[u8], extents: &mut Vec<Extent>, split: bool) -> Result<()> {
        while !bytes.is_empty() {
            if self.sink.is_none() {
                self.sink = Some(self.store.begin_block(self.key, &self.opts, BlockKind::Data).context(BlockFailed)?);
                self.frame = Some((0, 0));
            }
            let sink = self.sink.as_mut().unwrap();
            let offset = sink.plain_len();
            let mut cut = false;
            if let Some((_, p)) = self.frame
                && offset - p >= self.frame_len.max(1)
            {
                self.frame = sink.cut_frame().context(BlockFailed)?.map(|z| (z, offset));
                cut = split && self.frame.is_some();
            }
            let room = usize::try_from(self.cap.saturating_sub(offset)).unwrap_or(usize::MAX).max(1);
            let take = bytes.len().min(room);
            sink.write_all(&bytes[..take]).context(BlockFailed)?;
            let block = hex::encode(sink.block_id());
            let full = sink.plain_len() >= self.cap;
            match extents.last_mut() {
                Some(last) if last.block == block && last.offset + last.len == offset && !cut => last.len += take as u64,
                last => {
                    // Everything before a new frame is in the compressed
                    // bytes before it.
                    if cut
                        && let Some(last) = last
                        && last.block == block
                        && let (Some(seek), Some((z, _))) = (last.seek.as_mut(), self.frame)
                        && seek.end == 0
                    {
                        seek.end = z;
                    }
                    let seek = self.frame.map(|(z, p)| Seek { z, p, end: 0 });
                    extents.push(Extent { block, offset, len: take as u64, seek });
                }
            }
            bytes = &bytes[take..];
            if full {
                end_extent(extents, sink.as_mut()).context(BlockFailed)?;
                self.finish_block().context(BlockFailed)?;
            }
        }
        Ok(())
    }

    /// Ends a run of bytes written by [`Self::push_bytes`]: records where
    /// the last extent's bytes are all in, if it's in the open block.
    fn close_run(&mut self, extents: &mut [Extent]) -> Result<()> {
        if let Some(sink) = self.sink.as_mut()
            && extents.last().is_some_and(|x| x.block == hex::encode(sink.block_id()) && x.seek.is_some_and(|s| s.end == 0))
        {
            end_extent(extents, sink.as_mut()).context(BlockFailed)?;
        }
        Ok(())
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

/// A file packed by [`DataPacker::pack_chunked`]: `reused` of the `read`
/// bytes are slices of the previous version.
struct Packed {
    hash: blake3::Hash,
    read: u64,
    reused: u64,
    extents: Vec<Extent>,
    chunks: Vec<Chunk>,
}

/// The content-defined chunker, with its parameters pinned: other
/// boundaries would stop every file's next change from reusing anything.
fn chunker<R: Read>(r: R) -> fastcdc::v2020::StreamCDC<R> {
    fastcdc::v2020::StreamCDC::new(r, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024)
}

/// A file's chunks and hash, without packing it.
fn chunk_file(file: &mut File, size: u64) -> Result<(Vec<Chunk>, blake3::Hash)> {
    let mut hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    for c in chunker(file.take(size)) {
        let c = c.map_err(io::Error::from)?;
        hasher.update(&c.data);
        chunks.push(Chunk(c.data.len() as u64, hex::encode(&blake3::hash(&c.data).as_bytes()[..16])));
    }
    Ok((chunks, hasher.finalize()))
}

/// Where a previous version's chunks are, for reusing them.
pub(crate) struct ReusePlan<'e> {
    extents: &'e [Extent],
    /// Where each extent starts in the file.
    starts: Vec<u64>,
    /// (length, hash) -> offset in the file.
    at: HashMap<(u64, &'e str), u64>,
}

impl<'e> ReusePlan<'e> {
    /// `None` when `prev` has no chunk list, or one that doesn't add up.
    pub(crate) fn of(prev: &'e Entry) -> Option<Self> {
        if prev.kind != Kind::File || prev.chunks.is_empty() {
            return None;
        }
        let chunked = prev.chunks.iter().try_fold(0u64, |t, c| t.checked_add(c.0));
        let stored = prev.extents.iter().try_fold(0u64, |t, x| t.checked_add(x.len));
        if chunked != Some(prev.size) || stored != Some(prev.size) {
            return None;
        }
        let mut at = HashMap::new();
        let mut offset = 0;
        for c in &prev.chunks {
            at.entry((c.0, c.1.as_str())).or_insert(offset);
            offset += c.0;
        }
        Some(Self { extents: &prev.extents, starts: starts(&prev.extents), at })
    }

    /// The previous version's extents holding `chunk`, if it had it.
    pub(crate) fn slices(&self, chunk: &Chunk) -> Option<Vec<Extent>> {
        let from = *self.at.get(&(chunk.0, chunk.1.as_str()))?;
        slice_extents(self.extents, &self.starts, from, chunk.0)
    }
}

/// Where each extent starts in the file.
fn starts(extents: &[Extent]) -> Vec<u64> {
    extents
        .iter()
        .scan(0u64, |at, x| {
            let start = *at;
            *at += x.len;
            Some(start)
        })
        .collect()
}

/// The extents overlapping bytes `from..end`, with where each starts in the
/// file: found by binary search, so a file of many extents isn't walked
/// from its start for every chunk.
fn overlapping<'a>(extents: &'a [Extent], starts: &'a [u64], from: u64, end: u64) -> impl Iterator<Item = (u64, &'a Extent)> {
    let first = starts.partition_point(|&s| s <= from).saturating_sub(1);
    starts[first..].iter().copied().zip(&extents[first..]).take_while(move |(s, _)| *s < end).filter(move |(s, x)| s + x.len > from)
}

/// Whether a changed file should keep parts of its previous version
/// (decided 2026-10-28): at least half of it unchanged, and the blocks it
/// would point into no more than 4× the blocks it fills on its own (a block
/// shared with other files counts whole: the rule errs towards uploading
/// whole, whose old blocks then age out with retention).
pub(crate) fn worth_reusing(plan: &ReusePlan, chunks: &[Chunk], block_len: u64) -> bool {
    let size: u64 = chunks.iter().map(|c| c.0).sum();
    let mut kept = 0u64;
    let mut blocks: HashSet<&str> = HashSet::new();
    for c in chunks {
        if let Some(&from) = plan.at.get(&(c.0, c.1.as_str())) {
            kept += c.0;
            for (_, x) in overlapping(plan.extents, &plan.starts, from, from + c.0) {
                blocks.insert(&x.block);
            }
        }
    }
    let new_blocks = (size - kept).div_ceil(block_len.max(1));
    kept * 2 >= size && blocks.len() as u64 + new_blocks <= 4 * size.div_ceil(block_len.max(1))
}

/// The extents holding bytes `from..from + len` of a file stored as
/// `extents` (starting at `starts`, from [`starts`]).
pub(crate) fn slice_extents(extents: &[Extent], starts: &[u64], from: u64, len: u64) -> Option<Vec<Extent>> {
    let end = from.checked_add(len)?;
    let mut out: Vec<Extent> = Vec::new();
    for (at, x) in overlapping(extents, starts, from, end) {
        let (lo, hi) = (from.max(at), end.min(at + x.len));
        push_extent(&mut out, Extent { block: x.block.clone(), offset: x.offset + (lo - at), len: hi - lo, seek: x.seek });
    }
    (len > 0 && out.iter().map(|x| x.len).sum::<u64>() == len).then_some(out)
}

/// Appends `x`, merging it into the last extent when it carries on right
/// after it in the same block. The merged extent decodes from the earlier
/// frame, and needs the compressed bytes up to the later end.
fn push_extent(extents: &mut Vec<Extent>, x: Extent) {
    if let Some(last) = extents.last_mut()
        && last.block == x.block
        && last.offset + last.len == x.offset
    {
        last.len += x.len;
        last.seek = match (last.seek, x.seek) {
            (Some(a), Some(b)) if a.end > 0 && b.end > 0 => Some(Seek { end: a.end.max(b.end), ..a }),
            _ => None,
        };
        return;
    }
    extents.push(x);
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

    type Hook = Box<dyn FnMut(&Path)>;
    thread_local! {
        static LOOKED_AT: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
    }

    /// Called between looking at an entry and opening it.
    pub(super) fn looked_at(p: &Path) {
        // Taken out while it runs, so it may do anything.
        let hook = LOOKED_AT.take();
        if let Some(mut h) = hook {
            h(p);
            LOOKED_AT.set(Some(h));
        }
    }

    /// Security audit run 5, R5-F5: what's opened can be another thing than
    /// what was looked at. The swap is made at that very moment, each time.
    #[cfg(unix)]
    #[test]
    fn a_file_swapped_as_it_is_opened_is_never_read_through_a_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (shared, out) = (root.join("shared"), root.join("out"));
        fs::create_dir_all(shared.join("dir")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        fs::write(root.join("home/key"), b"OWNER KEY").unwrap();
        fs::write(shared.join("dir/key"), b"decoy").unwrap();
        for n in ["link", "saved", "busy", "calm"] {
            fs::write(shared.join(n), n).unwrap();
        }
        let (r, key) = (root.clone(), MasterKey::generate());
        let (mut saves, mut saved) = (0, false);
        LOOKED_AT.set(Some(Box::new(move |p| {
            let home = r.join("home");
            let anew = |text: String, mode| {
                fs::write(r.join("new"), text).unwrap();
                fs::set_permissions(r.join("new"), fs::Permissions::from_mode(mode)).unwrap();
                fs::rename(r.join("new"), p).unwrap();
            };
            match p.file_name().unwrap().to_str().unwrap() {
                "link" if !p.is_symlink() => {
                    fs::remove_file(p).unwrap();
                    symlink(home.join("key"), p).unwrap();
                }
                "dir" if !p.is_symlink() => {
                    fs::rename(p, r.join("moved")).unwrap();
                    symlink(&home, p).unwrap();
                }
                // As an editor saves: once, and over and over.
                "saved" if !saved => {
                    saved = true;
                    anew("saved anew".into(), 0o600);
                }
                "busy" => {
                    saves += 1;
                    anew(format!("busy {saves}"), 0o600 + saves);
                }
                _ => {}
            }
        })));
        let repo = Repo::open(root.join("repo")).unwrap();
        let (_, h, st) = backup(&repo, &key, &shared, &BackupOptions::default(), 1_790_000_000).unwrap();
        LOOKED_AT.set(None);
        crate::restore(&repo, &key, &h, &out, None).unwrap();
        assert_eq!(fs::read_link(out.join("link")).unwrap(), root.join("home/key"), "backed up as the link it is now");
        assert_eq!(fs::read_link(out.join("dir")).unwrap(), root.join("home"));
        let got = |n: &str| (fs::read_to_string(out.join(n)).unwrap(), fs::metadata(out.join(n)).unwrap().permissions().mode() & 0o777);
        assert_eq!(got("saved"), ("saved anew".into(), 0o600));
        let (text, mode) = got("busy");
        assert_eq!(text, format!("busy {}", mode - 0o600), "always changing: the content and permissions of one version");
        assert_ne!(text, "busy 0");
        assert_eq!(got("calm").0, "calm");
        assert_eq!((st.skipped, st.links), (0, 2), "{h:?}");
    }

    /// The same on Windows, with a junction.
    #[cfg(windows)]
    #[test]
    fn a_folder_or_file_swapped_as_it_is_opened_is_never_read_through_a_link() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let (shared, home) = (root.join("shared"), root.join("home"));
        fs::create_dir_all(shared.join("dir")).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(home.join("key"), "OWNER KEY").unwrap();
        fs::write(shared.join("dir").join("key"), "decoy").unwrap();
        for n in ["link", "calm"] {
            fs::write(shared.join(n), n).unwrap();
        }
        let (r, h2) = (root.clone(), home.clone());
        let swaps = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = swaps.clone();
        LOOKED_AT.set(Some(Box::new(move |p| {
            let name = p.file_name().unwrap().to_str().unwrap();
            if p.is_symlink() || !matches!(name, "dir" | "link") {
                return;
            }
            fs::rename(p, r.join(format!("moved {name}"))).unwrap();
            match name {
                "dir" => crate::beneath::junction(&h2, p),
                _ => std::os::windows::fs::symlink_file(h2.join("key"), p).unwrap(),
            }
            count.set(count.get() + 1);
        })));
        let (repo, key) = (Repo::open(root.join("repo")).unwrap(), MasterKey::generate());
        let (_, h, st) = backup(&repo, &key, &shared, &BackupOptions::default(), 1_790_000_000).unwrap();
        LOOKED_AT.set(None);
        assert_eq!(swaps.get(), 2, "both swaps happened");
        let out = root.join("out");
        crate::restore(&repo, &key, &h, &out, None).unwrap();
        assert!(!out.join("dir").exists(), "a junction isn't backed up");
        assert!(out.join("link").is_symlink(), "backed up as the link it is now");
        assert_eq!(fs::read_to_string(out.join("calm")).unwrap(), "calm");
        assert_eq!((st.files, st.links), (1, 1), "{st:?}");
    }

    /// A file that's another one each time it's opened, with the same size
    /// and time (as on disks that number files anew), is read and compared:
    /// neither packed again nor kept unread.
    #[cfg(unix)]
    #[test]
    fn a_file_that_never_holds_still_is_compared_not_packed_again() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        fs::create_dir(&src).unwrap();
        for n in ["same", "other"] {
            fs::write(src.join(n), "text 1").unwrap();
        }
        let (repo, key) = (Repo::open(t.path().join("repo")).unwrap(), MasterKey::generate());
        backup(&repo, &key, &src, &BackupOptions::default(), 1_790_000_000).unwrap();
        // Moves their change time, so they're looked at again at all. The
        // clock behind it only moves every few milliseconds.
        for n in ["same", "other"] {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let changed = || fs::metadata(src.join(n)).map(|m| (m.ctime(), m.ctime_nsec())).unwrap();
            let (was, start) = (changed(), std::time::Instant::now());
            while changed() == was {
                assert!(start.elapsed().as_secs() < 5, "chmod moves no change time on this disk (exFAT?)");
                fs::set_permissions(src.join(n), fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let new = t.path().join("new");
        LOOKED_AT.set(Some(Box::new(move |p| {
            let time = fs::metadata(p).unwrap().modified().unwrap();
            fs::write(&new, if p.ends_with("same") { "text 1" } else { "text 2" }).unwrap();
            File::options().write(true).open(&new).unwrap().set_modified(time).unwrap();
            fs::rename(&new, p).unwrap();
        })));
        let (_, h, st) = backup(&repo, &key, &src, &BackupOptions::default(), 1_790_000_100).unwrap();
        LOOKED_AT.set(None);
        assert_eq!((st.rechecked, st.rechecked_same, st.unchanged, st.skipped), (2, 1, 0, 0));
        let out = t.path().join("out");
        crate::restore(&repo, &key, &h, &out, None).unwrap();
        assert_eq!(fs::read_to_string(out.join("other")).unwrap(), "text 2");
    }

    /// A file that grows while it's read, or never ends, is saved at the
    /// size it had when it was opened.
    #[test]
    fn a_growing_file_is_read_to_the_size_it_had() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("log");
        fs::write(&p, b"0123456789").unwrap();
        let mut f = File::open(&p).unwrap();
        io::Write::write_all(&mut fs::OpenOptions::new().append(true).open(&p).unwrap(), b"more").unwrap();
        assert_eq!(hash_open(&mut f, 10).unwrap(), blake3::hash(b"0123456789"));
        assert_eq!(chunk_file(&mut f, 10).unwrap().1, blake3::hash(b"0123456789"));
        assert_eq!(hash_open(&mut f, u64::MAX).unwrap(), blake3::hash(b"0123456789more"));
    }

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
            chunks: Vec::new(),
            link: None,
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

    fn xs(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// Slices of random extent lists, against a model of the blocks' bytes:
    /// the slices hold exactly the file's bytes in that range.
    #[test]
    fn slices_hold_exactly_the_bytes_of_their_range() {
        let mut r = 7u64;
        for _ in 0..300 {
            // Blocks of distinct byte patterns; a file of extents from them.
            let blocks: Vec<Vec<u8>> = (0..4).map(|b| (0..4000u32).map(|i| (i * 31 + b * 7) as u8 ^ (i / 251) as u8).collect()).collect();
            let mut extents = Vec::new();
            let mut file = Vec::new();
            for _ in 0..1 + xs(&mut r) % 6 {
                let b = (xs(&mut r) % 4) as usize;
                let offset = xs(&mut r) % 3000;
                let len = 1 + xs(&mut r) % (4000 - offset).min(900);
                file.extend_from_slice(&blocks[b][offset as usize..(offset + len) as usize]);
                let seek = (xs(&mut r) % 2 == 0).then_some(Seek { z: 1, p: 0, end: 9 });
                push_extent(&mut extents, Extent { block: b.to_string(), offset, len, seek });
            }
            let size = file.len() as u64;
            for _ in 0..20 {
                let from = xs(&mut r) % size;
                let len = 1 + xs(&mut r) % (size - from);
                let got: Vec<u8> = slice_extents(&extents, &starts(&extents), from, len)
                    .unwrap()
                    .iter()
                    .flat_map(|x| blocks[x.block.parse::<usize>().unwrap()][x.offset as usize..(x.offset + x.len) as usize].to_vec())
                    .collect();
                assert_eq!(got, file[from as usize..(from + len) as usize]);
            }
            assert!(slice_extents(&extents, &starts(&extents), size - 1, 2).is_none(), "past the end");
            assert!(slice_extents(&extents, &starts(&extents), 0, 0).is_none());
        }
    }

    #[test]
    fn merged_extents_keep_the_earlier_frame_and_the_later_end() {
        let x = |offset, len, seek| Extent { block: "b".into(), offset, len, seek };
        let mut v = vec![x(0, 10, Some(Seek { z: 0, p: 0, end: 5 }))];
        push_extent(&mut v, x(10, 10, Some(Seek { z: 4, p: 8, end: 9 })));
        assert_eq!(v, vec![x(0, 20, Some(Seek { z: 0, p: 0, end: 9 }))]);
        // Not right after it, or another block: a new extent.
        push_extent(&mut v, x(30, 5, None));
        push_extent(&mut v, Extent { block: "c".into(), ..x(35, 5, None) });
        assert_eq!(v.len(), 3);
        // Merging with one that can't seek: the merged one can't either.
        push_extent(&mut v, Extent { block: "c".into(), ..x(40, 5, Some(Seek { z: 0, p: 0, end: 3 })) });
        assert_eq!((v.len(), v[2].seek), (3, None));
    }

    fn chunked(chunks: &[(u64, &str)], extents: Vec<Extent>) -> Entry {
        Entry {
            size: chunks.iter().map(|c| c.0).sum(),
            chunks: chunks.iter().map(|&(l, h)| Chunk(l, h.into())).collect(),
            extents,
            ..file(0, 0, None, None)
        }
    }

    #[test]
    fn a_previous_version_is_reused_only_when_its_chunk_list_adds_up() {
        let x = |block: &str, len| Extent { block: block.into(), offset: 0, len, seek: None };
        let ok = chunked(&[(4, "a"), (6, "b")], vec![x("1", 7), x("2", 3)]);
        let plan = ReusePlan::of(&ok).unwrap();
        assert_eq!(plan.slices(&Chunk(6, "b".into())).unwrap(), vec![Extent { offset: 4, len: 3, ..x("1", 0) }, x("2", 3)]);
        assert!(plan.slices(&Chunk(5, "b".into())).is_none(), "same hash, other length");
        assert!(ReusePlan::of(&Entry { chunks: Vec::new(), ..ok.clone() }).is_none(), "no chunk list (an older agent's copy)");
        assert!(ReusePlan::of(&Entry { size: 11, ..ok.clone() }).is_none());
        assert!(ReusePlan::of(&Entry { extents: vec![x("1", 7)], ..ok.clone() }).is_none());
    }

    #[test]
    fn reuse_needs_half_unchanged_and_few_blocks() {
        // A 10-unit file in blocks of 4: 3 blocks on its own, 12 at most.
        let x = |block: &str, len| Extent { block: block.into(), offset: 0, len, seek: None };
        let prev = chunked(&[(5, "a"), (5, "b")], vec![x("1", 5), x("2", 5)]);
        let plan = ReusePlan::of(&prev).unwrap();
        let new = |hs: &[&str]| -> Vec<Chunk> { hs.iter().map(|h| Chunk(5, (*h).into())).collect() };
        assert!(worth_reusing(&plan, &new(&["a", "c"]), 4), "half unchanged");
        assert!(!worth_reusing(&plan, &new(&["c", "d", "a"]), 4), "a third unchanged");
        // Unchanged parts spread over many blocks: upload whole.
        let spread: Vec<Extent> = (0..13).map(|i| x(&i.to_string(), 1)).collect();
        let hs: Vec<String> = (0..13).map(|i| format!("h{i}")).collect();
        let prev = Entry { size: 13, chunks: hs.iter().map(|h| Chunk(1, h.clone())).collect(), extents: spread, ..prev };
        let plan = ReusePlan::of(&prev).unwrap();
        let same: Vec<Chunk> = hs.iter().map(|h| Chunk(1, h.clone())).collect();
        assert!(worth_reusing(&plan, &same, 4), "13 blocks for a file that fills 4: within 16");
        assert!(!worth_reusing(&plan, &same, 13), "13 blocks for a file that fills one: more than 4");
    }

    /// A 100 GB file in 1 MiB extents and chunks, all unchanged: deciding
    /// and slicing touch each extent a few times, not once per chunk.
    #[test]
    fn a_file_of_many_extents_is_planned_in_linear_time() {
        let n = 100_000u64;
        let extents: Vec<Extent> =
            (0..n).map(|i| Extent { block: (i / 64).to_string(), offset: (i % 64) << 20, len: 1 << 20, seek: None }).collect();
        let chunks: Vec<(u64, String)> = (0..n).map(|i| (1u64 << 20, format!("{i:032x}"))).collect();
        let prev = Entry {
            size: n << 20,
            chunks: chunks.iter().map(|(l, h)| Chunk(*l, h.clone())).collect(),
            extents,
            ..file(0, 0, None, None)
        };
        let t = std::time::Instant::now();
        let plan = ReusePlan::of(&prev).unwrap();
        assert!(worth_reusing(&plan, &prev.chunks, 64 << 20));
        let sliced: usize = prev.chunks.iter().map(|c| plan.slices(c).unwrap().len()).sum();
        assert_eq!(sliced, n as usize);
        assert!(t.elapsed().as_secs_f64() < 5.0, "{:?}", t.elapsed());
    }
}

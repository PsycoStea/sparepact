//! Repack (research/repack.md): gives back the space of data blocks whose
//! files were mostly deleted.
//!
//! Run after [`prune`](crate::prune), under the same lock as backups. A run
//! copies the files still used in mostly-empty data blocks into one new
//! block, rewrites the whole folder index of every snapshot of the folders
//! that use them, points each snapshot at its new index in place (same id,
//! time and folder), and only then deletes the old blocks that a fresh walk
//! of every snapshot no longer reaches.
//!
//! Only this device's folders are touched, and only folders whose every
//! snapshot this device wrote: nothing else can be backing up against those
//! blocks while the lock is held. A run goes ahead only when what it frees,
//! less what it uploads, is at least `gain` times what it uploads.
//!
//! When no block is mostly empty, the same run merges small blocks instead
//! (research/merge-small-blocks.md): data blocks under `small_block`, and a
//! folder's one-per-snapshot tree blocks, are folded together when that
//! removes at least `min_blocks_saved` blocks. It frees few bytes; the gain
//! is fewer blocks, each 16 pieces on the network.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{self, Write},
};

use anyhow::{Context, Result, bail};
use sparepact_core::{EncodeOptions, MasterKey, suite::DATA_SHARDS};

use crate::{
    backup::{BackupOptions, DataPacker},
    prune::{UNREFERENCED_GRACE_SECS, mark_live},
    repo::{Repo, SnapshotGone, SnapshotIndex, SnapshotRef},
    store::{BlockStore, parse_block_id},
    tree::{Extent, Kind, Node, NodeRef, Seek, SnapshotHeader, TreeReader, TreeWriter},
};

/// Live extents of one block further apart than this (compressed) are read
/// with separate requests rather than one span.
const SPAN_GAP: u64 = 4 << 20;
/// Tree blocks kept decoded while walking: a folder's snapshots share most
/// of their nodes, spread over the tree blocks of every run. A run walks them
/// several times, so a folder of many small one-per-snapshot blocks is kept
/// whole, within the memory 16 full 4 MB blocks would take.
pub(crate) const TREE_CACHE_BLOCKS: usize = 1024;
pub(crate) const TREE_CACHE_BYTES: usize = 64 << 20;

#[derive(Clone, Debug)]
pub struct RepackOptions {
    /// This device, as recorded in the snapshots it writes.
    pub device: String,
    /// Folder tags of the folders this device backs up.
    pub tags: HashSet<String>,
    /// Plaintext bytes of the one new data block a run may write.
    pub block_len: u64,
    pub tree_block_len: u64,
    pub frame_len: u64,
    pub encode: EncodeOptions,
    /// Freed less uploaded must be at least this many times what's uploaded.
    pub gain: u64,
    /// A file bigger than this that also has bytes in blocks not being
    /// repacked keeps its blocks (checking it means reading all of it).
    pub max_mixed_file: u64,
    /// What the account may still store, its repack allowance included
    /// (`None`: unknown, not checked). A run that would upload more is
    /// skipped rather than refused halfway.
    pub headroom: Option<u64>,
    /// Data blocks stored smaller than this are merged when nothing is
    /// mostly empty.
    pub small_block: u64,
    /// A merge must remove at least this many blocks, data and tree, net of
    /// the ones it writes.
    pub min_blocks_saved: usize,
}

impl RepackOptions {
    pub fn new(device: String, tags: HashSet<String>) -> Self {
        let b = BackupOptions::default();
        Self {
            device,
            tags,
            block_len: b.block_len,
            tree_block_len: b.tree_block_len,
            frame_len: b.frame_len,
            encode: b.encode,
            gain: 2,
            max_mixed_file: b.block_len,
            headroom: None,
            small_block: b.block_len / 4,
            min_blocks_saved: 4,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RepackStats {
    /// Why nothing was repacked; `None` when something was.
    pub skipped: Option<String>,
    /// Old data blocks emptied into the new one.
    pub blocks_repacked: usize,
    /// File bytes moved (plaintext).
    pub moved_bytes: u64,
    /// Stored size (10 pieces) of the old blocks deleted, data and tree.
    pub stored_freed: u64,
    /// Stored size of the blocks written, data and tree.
    pub stored_written: u64,
    pub snapshots_swapped: usize,
    pub blocks_deleted: usize,
    /// Small blocks were merged rather than mostly-empty ones repacked.
    pub merged: bool,
    /// Blocks written, data and tree.
    pub blocks_written: usize,
    /// Problems after the swaps started that left work for a later run.
    pub warnings: Vec<String>,
}

impl RepackStats {
    fn skip(why: impl Into<String>) -> Self {
        Self { skipped: Some(why.into()), ..Self::default() }
    }
}

/// What the walk of every snapshot found.
#[derive(Default)]
struct Survey {
    /// Data block -> folder tags whose snapshots use it.
    data_reach: HashMap<String, HashSet<String>>,
    /// Tree block -> folder tags whose snapshots use it.
    tree_reach: HashMap<String, HashSet<String>>,
    /// Data block -> live extents by offset: (len, seek).
    live: HashMap<String, BTreeMap<u64, (u64, Option<Seek>)>>,
    /// Data blocks repack must leave alone (see [`Survey::file`]).
    pinned: HashSet<String>,
    /// Folder tag -> plaintext of its nodes and headers: what rewriting its
    /// index uploads at most.
    index_bytes: HashMap<String, u64>,
}

impl Survey {
    fn file(&mut self, tag: &str, size: u64, hash: &str, extents: &[Extent], max_mixed: u64) {
        let blocks: HashSet<&str> = extents.iter().map(|x| x.block.as_str()).collect();
        // Content that can't be checked, or a big file that a repack would
        // have to read whole: its blocks stay.
        let pin = hash.is_empty() || (blocks.len() > 1 && size > max_mixed);
        for x in extents {
            self.data_reach.entry(x.block.clone()).or_default().insert(tag.to_string());
            if pin {
                self.pinned.insert(x.block.clone());
            }
            let live = self.live.entry(x.block.clone()).or_default();
            match live.get(&x.offset) {
                Some((len, _)) if *len != x.len => {
                    self.pinned.insert(x.block.clone());
                }
                _ => {
                    live.insert(x.offset, (x.len, x.seek));
                }
            }
        }
    }

    /// Blocks whose live extents overlap: left alone.
    fn pin_overlaps(&mut self) {
        for (block, live) in &self.live {
            let mut end = 0;
            for (&off, &(len, _)) in live {
                if off < end {
                    self.pinned.insert(block.clone());
                    break;
                }
                end = off + len;
            }
        }
    }
}

/// Repacks at most one new data block's worth. Errors before the first swap
/// change nothing that matters (blocks written are deleted by prune once
/// they're past the grace period); after it, problems become warnings.
pub fn repack<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    opts: &RepackOptions,
    now: i64,
) -> Result<RepackStats> {
    if opts.tags.is_empty() {
        return Ok(RepackStats::skip("this device backs up no folders"));
    }
    let store: &dyn BlockStore = repo.store();
    let listed = store.list_blocks()?;
    if listed.iter().any(|b| b.piece_len.is_none()) {
        return Ok(RepackStats::skip("the coordinator doesn't list block sizes yet"));
    }
    let piece_len: HashMap<String, (u64, i64)> =
        listed.iter().map(|b| (hex::encode(b.id), (b.piece_len.unwrap_or(0), b.created))).collect();
    let stored = |id: &str| piece_len.get(id).map_or(0, |(p, _)| p * 10);
    let old_enough = |id: &str| piece_len.get(id).is_some_and(|(_, c)| now - c >= UNREFERENCED_GRACE_SECS);

    // Every snapshot is read: a block's users must all be known, so an
    // unreadable one anywhere stops the run.
    let snaps = repo.snapshots()?;
    let mut reader = TreeReader::new(store, key).with_cache(TREE_CACHE_BLOCKS).with_cache_budget(TREE_CACHE_BYTES);
    let mut headers: Vec<(SnapshotRef, SnapshotHeader)> = Vec::with_capacity(snaps.len());
    for r in snaps {
        let h = Repo::<S, I>::header_from(&mut reader, &r).with_context(|| format!("reading snapshot {}", r.id))?;
        headers.push((r, h));
    }
    let mut eligible: HashSet<&str> = opts.tags.iter().map(String::as_str).collect();
    for (r, h) in &headers {
        if h.device.as_deref() != Some(opts.device.as_str()) {
            eligible.remove(r.source_tag.as_str());
        }
    }
    if eligible.is_empty() {
        return Ok(RepackStats::skip("no folder has only this device's snapshots yet"));
    }

    let mut survey = Survey::default();
    let mut visited: HashSet<(String, String)> = HashSet::new();
    for (r, h) in &headers {
        let tag = &r.source_tag;
        survey.tree_reach.entry(r.header.block.clone()).or_default().insert(tag.clone());
        *survey.index_bytes.entry(tag.clone()).or_default() += r.header.len;
        let mut stack = vec![h.root.clone()];
        while let Some(n) = stack.pop() {
            survey.tree_reach.entry(n.block.clone()).or_default().insert(tag.clone());
            if !visited.insert((tag.clone(), n.hash.clone())) {
                continue;
            }
            *survey.index_bytes.entry(tag.clone()).or_default() += n.len;
            let node: Node = reader.read(&n).with_context(|| format!("reading snapshot {}", r.id))?;
            for e in node.entries {
                match e.kind {
                    Kind::File => survey.file(tag, e.size, &e.hash, &e.extents, opts.max_mixed_file),
                    Kind::Dir => stack.extend(e.subtree),
                }
            }
        }
    }
    survey.pin_overlaps();

    // Data blocks only this device's folders use, past the grace and not
    // held back by a file that can't be moved.
    let movable = |b: &str, tags: &HashSet<String>| {
        !survey.pinned.contains(b) && old_enough(b) && tags.iter().all(|t| eligible.contains(t.as_str()))
    };
    let live_of = |b: &str| -> u64 { survey.live.get(b).map_or(0, |l| l.values().map(|(len, _)| len).sum()) };

    // Mostly-empty blocks, emptiest first.
    let share_cap = 1.0 / (opts.gain + 1) as f64;
    let mut candidates: Vec<(f64, String, u64)> = survey
        .data_reach
        .iter()
        .filter(|(b, tags)| movable(b, tags))
        .filter_map(|(b, _)| {
            let live = live_of(b);
            // No compression assumed: a block looks at most as empty as it is.
            let share = live as f64 / stored(b).max(1) as f64;
            (share <= share_cap).then(|| (share, b.clone(), live))
        })
        .collect();
    candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // What a choice frees and uploads at most, for the folders it touches:
    // the old data blocks and those folders' old tree blocks, against the
    // moved bytes (no compression), a stripe row of padding and the
    // folders' whole index.
    let row = u64::from(opts.encode.stripe_len) * DATA_SHARDS as u64;
    let index_of = |affected: &HashSet<String>| -> u64 {
        affected.iter().map(|t| survey.index_bytes.get(t).copied().unwrap_or(0)).sum()
    };
    let cost = |picked: &[String], moved: u64, affected: &HashSet<String>| -> (u64, u64, Vec<String>) {
        let old_tree: Vec<String> = survey
            .tree_reach
            .iter()
            .filter(|(b, tags)| old_enough(b) && tags.iter().all(|t| affected.contains(t)))
            .map(|(b, _)| b.clone())
            .collect();
        let freed = picked.iter().chain(&old_tree).map(|b| stored(b)).sum();
        let data = if picked.is_empty() { 0 } else { moved + moved / 4096 + row };
        (freed, data + index_of(affected), old_tree)
    };
    let reach = |picked: &[String]| -> HashSet<String> {
        picked.iter().flat_map(|b| survey.data_reach[b].iter().cloned()).collect()
    };
    // Blocks used by the same folders are taken together (they share the
    // index cost), up to one new data block per group.
    let group = |blocks: Vec<(String, u64)>| {
        let mut groups: HashMap<Vec<String>, (Vec<String>, u64)> = HashMap::new();
        for (b, live) in blocks {
            let mut tags: Vec<String> = survey.data_reach[&b].iter().cloned().collect();
            tags.sort();
            let g = groups.entry(tags).or_default();
            if g.1 + live <= opts.block_len {
                g.1 += live;
                g.0.push(b);
            }
        }
        groups
    };
    let affordable = |upload: u64| opts.headroom.is_none_or(|h| upload <= h);
    let mut too_big = false;

    // The group that frees the most net of its upload wins, so a folder
    // with a huge index can't hold back another folder's blocks.
    let repack_why = if candidates.is_empty() {
        "no block is mostly empty"
    } else {
        "repacking now would free too little for what it uploads"
    };
    let mut best: Option<(u64, Vec<String>, u64)> = None;
    for (picked, moved) in group(candidates.into_iter().map(|(_, b, live)| (b, live)).collect()).into_values() {
        let (freed, upload, _) = cost(&picked, moved, &reach(&picked));
        if !pays(freed, upload, opts.gain) {
            continue;
        }
        if !affordable(upload) {
            too_big = true;
            continue;
        }
        if best.as_ref().is_none_or(|(net, _, _)| freed - upload > *net) {
            best = Some((freed - upload, picked, moved));
        }
    }

    // Nothing mostly empty: merge small blocks instead. The gain is in
    // blocks, not bytes, so the rule counts blocks.
    let mut merged = false;
    let choice = match best {
        Some((_, picked, moved)) => {
            let affected = reach(&picked);
            Some((picked, moved, affected))
        }
        None => {
            let mut small: Vec<(u64, String, u64)> = survey
                .data_reach
                .iter()
                .filter(|(b, tags)| movable(b, tags) && stored(b) < opts.small_block)
                .map(|(b, _)| (stored(b), b.clone(), live_of(b)))
                .collect();
            small.sort();
            let mut groups = group(small.into_iter().map(|(_, b, live)| (b, live)).collect());
            // A folder's tree blocks on their own: its index is rewritten
            // with no data moved.
            for t in &eligible {
                groups.entry(vec![t.to_string()]).or_default();
            }
            let mut pick: Option<Merge> = None;
            for (tags, (picked, moved)) in groups {
                let affected: HashSet<String> = tags.into_iter().collect();
                let (_, upload, old_tree) = cost(&picked, moved, &affected);
                let written = usize::from(!picked.is_empty())
                    + index_of(&affected).div_ceil(opts.tree_block_len.max(1)).max(1) as usize;
                let saved = (picked.len() + old_tree.len()).saturating_sub(written);
                if saved < opts.min_blocks_saved.max(1) {
                    continue;
                }
                if !affordable(upload) {
                    too_big = true;
                    continue;
                }
                if pick.as_ref().is_none_or(|m| saved > m.saved || (saved == m.saved && upload < m.upload)) {
                    pick = Some(Merge { saved, upload, picked, moved, affected });
                }
            }
            pick.map(|m| {
                merged = true;
                (m.picked, m.moved, m.affected)
            })
        }
    };
    let Some((picked, moved, affected)) = choice else {
        return Ok(RepackStats::skip(if too_big { "it would go over the storage allowance" } else { repack_why }));
    };
    let (freed, _, old_tree) = cost(&picked, moved, &affected);
    let index_upload = index_of(&affected);
    let picked_set: HashSet<&str> = picked.iter().map(String::as_str).collect();

    // A coordinator without the swap call answers this no-op swap with an
    // error before anything is uploaded.
    let probe = headers.iter().find(|(r, _)| affected.contains(&r.source_tag)).map(|(r, _)| r.clone());
    if let Some(r) = probe
        && let Err(e) = repo.swap_header(&r, &r.header)
    {
        return Ok(RepackStats::skip(format!("the coordinator can't swap snapshots yet ({e:#})")));
    }

    // Read the live bytes of the picked blocks.
    let mut bytes: HashMap<(String, u64), Vec<u8>> = HashMap::new();
    for b in &picked {
        let live = &survey.live[b];
        for ((off, _), buf) in read_live(store, key, b, live)? {
            bytes.insert((b.clone(), off), buf);
        }
    }

    // Check every file with bytes in them against its fingerprint before
    // anything is written: a wrong offset must never reach a snapshot.
    // Keyed by where the bytes are: two copies of the same content are two
    // reads to check.
    let mut checked: HashSet<Vec<(String, u64, u64)>> = HashSet::new();
    let mut seen_nodes: HashSet<String> = HashSet::new();
    for (r, h) in headers.iter().filter(|(r, _)| !picked.is_empty() && affected.contains(&r.source_tag)) {
        let mut stack = vec![h.root.clone()];
        while let Some(n) = stack.pop() {
            if !seen_nodes.insert(n.hash.clone()) {
                continue;
            }
            let node: Node = reader.read(&n).with_context(|| format!("reading snapshot {}", r.id))?;
            for e in node.entries {
                match e.kind {
                    Kind::Dir => stack.extend(e.subtree),
                    Kind::File if e.extents.iter().any(|x| picked_set.contains(x.block.as_str())) => {
                        if !checked.insert(e.extents.iter().map(|x| (x.block.clone(), x.offset, x.len)).collect()) {
                            continue;
                        }
                        let mut hasher = blake3::Hasher::new();
                        for x in &e.extents {
                            match bytes.get(&(x.block.clone(), x.offset)) {
                                Some(buf) if picked_set.contains(x.block.as_str()) => {
                                    hasher.update(buf);
                                }
                                _ => {
                                    let one = BTreeMap::from([(x.offset, (x.len, x.seek))]);
                                    for (_, buf) in read_live(store, key, &x.block, &one)? {
                                        hasher.update(&buf);
                                    }
                                }
                            }
                        }
                        if hasher.finalize().to_hex().as_str() != e.hash {
                            bail!("a file in block {} doesn't match its fingerprint; nothing was repacked", e.extents[0].block);
                        }
                    }
                    Kind::File => {}
                }
            }
        }
    }

    // Pack into one new block, then check what it really costs before
    // finishing it: an unfinished block is never stored. A merge of tree
    // blocks alone writes no data block.
    let _repacking = Repacking::on(store);
    let mut moved_to: HashMap<(String, u64, u64), Vec<Extent>> = HashMap::new();
    let mut data_block = None;
    if !picked.is_empty() {
        let mut packer =
            DataPacker::new(store, key, opts.encode.clone(), opts.block_len.saturating_add(1), opts.frame_len);
        for b in &picked {
            for (&off, &(len, _)) in &survey.live[b] {
                let new = packer.pack_bytes(&bytes[&(b.clone(), off)])?;
                moved_to.insert((b.clone(), off, len), new);
            }
        }
        drop(bytes);
        data_block = moved_to.values().flatten().next().map(|x| x.block.clone());
        if let Some(z) = packer.compressed_len()? {
            let exact = z + z / 4096 + row + index_upload;
            // A merge frees few bytes by design: only the allowance applies.
            if (!merged && !pays(freed, exact, opts.gain)) || !affordable(exact) {
                packer.abandon();
                return Ok(RepackStats::skip(if merged {
                    "it would go over the storage allowance"
                } else {
                    "repacking now would free too little for what it uploads"
                }));
            }
        }
        packer.finish_block()?;
    }

    // Every snapshot of the affected folders gets a whole new index.
    let mut tree = TreeWriter::new(store, key, opts.encode.clone(), opts.tree_block_len);
    let mut memo: HashMap<String, NodeRef> = HashMap::new();
    let mut swaps: Vec<(SnapshotRef, NodeRef)> = Vec::new();
    for (r, h) in headers.iter().filter(|(r, _)| affected.contains(&r.source_tag)) {
        let root = rewrite(&mut reader, &mut tree, &mut memo, &moved_to, &h.root)?;
        // One without a proof stays without: nobody has shown it is real.
        let new = SnapshotHeader { root, ..h.clone() };
        let header = tree.write(&if h.proof.is_some() { new.proven(key)? } else { new })?;
        swaps.push((r.clone(), header));
    }
    tree.flush()?;
    let mut written: HashSet<String> = memo.values().map(|n| n.block.clone()).collect();
    written.extend(swaps.iter().map(|(_, n)| n.block.clone()));
    written.extend(data_block);
    drop(_repacking);

    let mut stats = RepackStats { moved_bytes: moved, merged, ..RepackStats::default() };
    for (r, header) in &swaps {
        match repo.swap_header(r, header) {
            Ok(()) => stats.snapshots_swapped += 1,
            // Retention on another device removed it meanwhile.
            Err(e) if e.downcast_ref::<SnapshotGone>().is_some() => {}
            Err(e) => {
                stats.warnings.push(format!("stopped swapping snapshots: {e:#}"));
                break;
            }
        }
    }
    if stats.snapshots_swapped == 0 {
        stats.skipped = Some("no snapshot could be pointed at its new index".into());
        return Ok(stats);
    }

    // Delete only what a fresh walk of every snapshot no longer reaches,
    // and only while every snapshot of these folders is still this device's.
    let after = repo.snapshots()?;
    let mut live: HashSet<String> = HashSet::new();
    let mut fresh = TreeReader::new(store, key).with_cache(TREE_CACHE_BLOCKS).with_cache_budget(TREE_CACHE_BYTES);
    let mut visited: HashSet<String> = HashSet::new();
    for r in &after {
        let h = Repo::<S, I>::header_from(&mut fresh, r).with_context(|| format!("reading snapshot {}", r.id))?;
        if affected.contains(&r.source_tag) && h.device.as_deref() != Some(opts.device.as_str()) {
            stats.skipped = Some("another device wrote a snapshot of a repacked folder: old blocks kept for now".into());
            return Ok(stats);
        }
        live.insert(r.header.block.clone());
        mark_live(&mut fresh, &h.root, &mut live, &mut visited)?;
    }
    // Everything written must be stored before anything is deleted.
    let sizes: HashMap<String, u64> =
        store.list_blocks()?.into_iter().map(|b| (hex::encode(b.id), b.piece_len.unwrap_or(0) * 10)).collect();
    if let Some(missing) = written.iter().find(|b| !sizes.contains_key(*b)) {
        stats.skipped = Some(format!("new block {missing} isn't stored: old blocks kept"));
        return Ok(stats);
    }
    stats.stored_written = written.iter().filter_map(|b| sizes.get(b)).sum();
    stats.blocks_written = written.len();
    for b in picked.iter().chain(&old_tree) {
        if live.contains(b) {
            continue;
        }
        // A backup reusing it from an older snapshot pinned it: a later
        // prune deletes it once nothing needs it.
        if !store.delete_unless_pinned(&parse_block_id(b)?)? {
            continue;
        }
        stats.blocks_deleted += 1;
        stats.stored_freed += stored(b);
        if picked_set.contains(b.as_str()) {
            stats.blocks_repacked += 1;
        }
    }
    Ok(stats)
}

/// A merge candidate: blocks removed net, upload, the data blocks moved,
/// their live bytes, and the folders whose index is rewritten.
struct Merge {
    saved: usize,
    upload: u64,
    picked: Vec<String>,
    moved: u64,
    affected: HashSet<String>,
}

/// Freed less uploaded is at least `gain` times uploaded.
fn pays(freed: u64, upload: u64, gain: u64) -> bool {
    freed >= upload.saturating_mul(gain + 1)
}

/// Rewrites the folder index under `r` into new tree blocks, with moved
/// extents pointing at their new block. Identical folders are written once.
fn rewrite(
    reader: &mut TreeReader,
    tree: &mut TreeWriter,
    memo: &mut HashMap<String, NodeRef>,
    moved_to: &HashMap<(String, u64, u64), Vec<Extent>>,
    r: &NodeRef,
) -> Result<NodeRef> {
    if let Some(done) = memo.get(&r.hash) {
        return Ok(done.clone());
    }
    let mut node: Node = reader.read(r)?;
    for e in &mut node.entries {
        match e.kind {
            Kind::File => {
                e.extents = e
                    .extents
                    .iter()
                    .flat_map(|x| match moved_to.get(&(x.block.clone(), x.offset, x.len)) {
                        Some(new) => new.clone(),
                        None => vec![x.clone()],
                    })
                    .collect();
            }
            Kind::Dir => {
                if let Some(sub) = &e.subtree {
                    e.subtree = Some(rewrite(reader, tree, memo, moved_to, sub)?);
                }
            }
        }
    }
    let new = tree.write(&node)?;
    memo.insert(r.hash.clone(), new.clone());
    Ok(new)
}

/// File bytes read from a block, by `(offset, len)`.
type FileBytes = Vec<((u64, u64), Vec<u8>)>;

/// Consecutive extents read with one request: from the frame at `from`, up
/// to plaintext `plain_end`.
struct Span {
    from: Seek,
    plain_end: u64,
    members: Vec<(u64, u64)>,
}

/// Reads the extents `live` of block `b`: with frame records, in spans of
/// frames close together; otherwise from the block's start.
fn read_live(
    store: &dyn BlockStore,
    key: &MasterKey,
    b: &str,
    live: &BTreeMap<u64, (u64, Option<Seek>)>,
) -> Result<FileBytes> {
    let id = parse_block_id(b)?;
    let wanted: Vec<(u64, u64)> = live.iter().map(|(&o, &(l, _))| (o, l)).collect();
    let mut out = Vec::with_capacity(wanted.len());
    let Some(end) = wanted.iter().map(|(o, l)| o + l).max() else { return Ok(out) };
    if live.values().any(|(_, s)| s.is_none_or(|s| s.end == 0)) {
        let mut picker = Picker::new(0, &wanted);
        store.get_block_upto(key, &id, end, &mut picker)?;
        out.extend(picker.done(b)?);
        return Ok(out);
    }
    // Spans: consecutive extents whose frames are near each other.
    let mut spans: Vec<Span> = Vec::new();
    for (&off, &(len, seek)) in live {
        let s = seek.expect("checked above");
        match spans.last_mut() {
            Some(span) if s.z <= span.from.end + SPAN_GAP && s.z >= span.from.z => {
                span.from.end = span.from.end.max(s.end);
                span.plain_end = span.plain_end.max(off + len);
                span.members.push((off, len));
            }
            _ => spans.push(Span { from: s, plain_end: off + len, members: vec![(off, len)] }),
        }
    }
    for span in spans {
        let mut picker = Picker::new(span.from.p, &span.members);
        store.get_block_from(key, &id, span.from, span.plain_end, &mut picker)?;
        out.extend(picker.done(b)?);
    }
    Ok(out)
}

/// Keeps the wanted `(offset, len)` ranges of a block's plaintext streamed
/// to it from offset `pos` on.
struct Picker {
    pos: u64,
    wanted: Vec<((u64, u64), Vec<u8>)>,
}

impl Picker {
    fn new(pos: u64, wanted: &[(u64, u64)]) -> Self {
        Self { pos, wanted: wanted.iter().map(|&w| (w, Vec::with_capacity(w.1 as usize))).collect() }
    }

    fn done(self, b: &str) -> Result<FileBytes> {
        if let Some(((off, len), _)) = self.wanted.iter().find(|((_, len), buf)| buf.len() as u64 != *len) {
            bail!("block {b} ended before the file bytes at {off}+{len}");
        }
        Ok(self.wanted)
    }
}

impl Write for Picker {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (start, end) = (self.pos, self.pos + buf.len() as u64);
        for ((off, len), got) in &mut self.wanted {
            let (from, to) = ((*off).max(start), (*off + *len).min(end));
            if from < to {
                got.extend_from_slice(&buf[(from - start) as usize..(to - start) as usize]);
            }
        }
        self.pos = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Keeps blocks begun while it lives marked as repack's.
struct Repacking<'a>(&'a dyn BlockStore);

impl<'a> Repacking<'a> {
    fn on(store: &'a dyn BlockStore) -> Self {
        store.repacking(true);
        Self(store)
    }
}

impl Drop for Repacking<'_> {
    fn drop(&mut self) {
        self.0.repacking(false);
    }
}

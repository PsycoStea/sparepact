//! Repack at prune (research/repack.md).

use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use anyhow::Result;
use sparepact_backup::{
    BackupOptions, BlockKind, BlockListing, BlockSink, BlockStore, LocalIndex, LocalStore, NodeRef, RepackOptions, Repo,
    Seek, SnapshotGone, SnapshotIndex, SnapshotRef, TreeReader, backup, prune, repack, repo::source_tag, restore,
    store::BlockId, walk,
};
use sparepact_core::{DecodeReport, EncodeOptions, MasterKey};

const DAY: i64 = 86_400;
const DEV: &str = "dev-one";

fn t0() -> i64 {
    std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn opts(device: Option<&str>) -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: 8 * 1024,
        frame_len: 4 * 1024,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        device: device.map(str::to_string),
        ..Default::default()
    }
}

fn repack_opts(key: &MasterKey, src: &Path) -> RepackOptions {
    let tag = source_tag(key, &src.canonicalize().unwrap().to_string_lossy());
    let o = opts(None);
    RepackOptions {
        block_len: o.block_len,
        tree_block_len: o.tree_block_len,
        frame_len: o.frame_len,
        encode: o.encode,
        small_block: o.block_len / 4,
        ..RepackOptions::new(DEV.into(), HashSet::from([tag]))
    }
}

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

/// 40 incompressible files of 8 KiB: five 64 KiB data blocks.
fn make(src: &Path) {
    for i in 0..40u64 {
        let p = src.join(format!("d{}/f{i:02}.bin", i % 3));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, random(8 * 1024, i + 1)).unwrap();
    }
    fs::write(src.join("empty.txt"), b"").unwrap();
}

fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn go(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                go(root, &p, out);
            } else {
                out.insert(p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    go(root, root, &mut out);
    out
}

/// Keeps one file in ten.
fn delete_most(src: &Path) {
    for i in 0..40u64 {
        if i % 10 != 0 {
            fs::remove_file(src.join(format!("d{}/f{i:02}.bin", i % 3))).unwrap();
        }
    }
}

struct Env {
    tmp: tempfile::TempDir,
    src: PathBuf,
    key: MasterKey,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    make(&src);
    Env { src, key: MasterKey::generate(), tmp }
}

impl Env {
    fn repo(&self) -> Repo {
        Repo::open(self.tmp.path().join("repo")).unwrap()
    }

    /// Backs up, deletes 90 %, backs up a day later, prunes after retention:
    /// the old blocks are now about 1/8 used.
    fn heavy_delete<S: BlockStore, I: SnapshotIndex>(&self, repo: &Repo<S, I>, device: Option<&str>, t: i64) {
        backup(repo, &self.key, &self.src, &opts(device), t).unwrap();
        delete_most(&self.src);
        backup(repo, &self.key, &self.src, &opts(device), t + DAY).unwrap();
        let p = prune(repo, &self.key, 14 * DAY, t + 16 * DAY).unwrap();
        assert_eq!(p.snapshots_removed, 1);
    }

    fn restore_all<S: BlockStore, I: SnapshotIndex>(&self, repo: &Repo<S, I>, to: &Path) {
        for r in repo.snapshots().unwrap() {
            let h = repo.load_header(&self.key, &r).unwrap();
            let out = to.join(&r.id);
            let rs = restore(repo, &self.key, &h, &out, None).unwrap();
            assert!(rs.failed.is_empty(), "{:?}", rs.failed);
        }
    }
}

fn blocks(repo: &Repo) -> HashSet<String> {
    repo.store().list_blocks().unwrap().iter().map(|b| hex::encode(b.id)).collect()
}

#[test]
fn mostly_deleted_blocks_are_repacked_and_everything_restores() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    e.heavy_delete(&repo, Some(DEV), t);
    let before = repo.snapshots().unwrap();
    let blocks_before = blocks(&repo);

    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert_eq!(s.skipped, None, "{s:?}");
    assert!(s.blocks_repacked >= 2, "{s:?}");
    assert_eq!(s.snapshots_swapped, 1);
    assert_eq!(s.moved_bytes, 4 * 8 * 1024);
    assert!(s.stored_written * 3 < s.stored_freed, "{s:?}");
    assert!(s.warnings.is_empty(), "{s:?}");

    // Same snapshot, same id and time, a new index.
    let after = repo.snapshots().unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!((&after[0].id, after[0].created), (&before[0].id, before[0].created));
    assert_ne!(after[0].header, before[0].header);
    // Every old block went: the data blocks emptied, and the old index.
    let blocks_after = blocks(&repo);
    assert!(blocks_after.is_disjoint(&blocks_before), "{blocks_after:?}");
    assert_eq!(s.blocks_deleted, blocks_before.len());
    assert_eq!(blocks_after.len(), 2, "one data block and one tree block written");

    // Every moved extent records its frame.
    let h = repo.load_header(&e.key, &after[0]).unwrap();
    assert_eq!(h.device.as_deref(), Some(DEV), "the device mark is kept");
    let mut extents = 0;
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |_, en| {
        for x in &en.extents {
            let seek: Seek = x.seek.expect("repacked extents are seekable");
            assert!(seek.end > seek.z, "{x:?}");
            extents += 1;
        }
    })
    .unwrap();
    assert_eq!(extents, 4);

    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(files(&out.join(&after[0].id)), files(&e.src));

    // The next backup finds nothing changed and stores nothing.
    let (_, _, st) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + 17 * DAY).unwrap();
    assert!(!st.new_snapshot && st.new_data_blocks == 0 && st.new_tree_blocks == 0, "{st:?}");
    // Nothing is left to do, and prune keeps everything still used.
    let again = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 17 * DAY).unwrap();
    assert!(again.skipped.is_some(), "{again:?}");
    let p = prune(&repo, &e.key, 14 * DAY, t + 18 * DAY).unwrap();
    assert_eq!(p.blocks_removed, 0, "repack already deleted the old blocks");
}

/// The same path backed up by another device (or by an agent that doesn't
/// mark snapshots): another backup may be copying from those blocks.
#[test]
fn a_folder_with_a_snapshot_this_device_didnt_write_is_left_alone() {
    for other in [Some("dev-two"), None] {
        let e = env();
        let repo = e.repo();
        let t = t0();
        backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
        delete_most(&e.src);
        backup(&repo, &e.key, &e.src, &opts(other), t + DAY).unwrap();
        prune(&repo, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
        let before = blocks(&repo);
        let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
        assert_eq!(s.skipped.as_deref(), Some("no folder has only this device's snapshots yet"), "{other:?}");
        assert_eq!(blocks(&repo), before);
    }
}

#[test]
fn a_folder_that_changed_a_little_is_left_alone() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    for i in [3u64, 17, 31] {
        fs::remove_file(e.src.join(format!("d{}/f{i:02}.bin", i % 3))).unwrap();
    }
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    prune(&repo, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert_eq!(s.skipped.as_deref(), Some("no block is mostly empty"));
}

/// A snapshot list that can't swap (an older coordinator): nothing is
/// uploaded, and the run says why.
struct NoSwap(LocalIndex);

impl SnapshotIndex for NoSwap {
    fn list(&self) -> Result<Vec<SnapshotRef>> {
        self.0.list()
    }
    fn save(&self, r: &SnapshotRef) -> Result<()> {
        self.0.save(r)
    }
    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        self.0.delete(r)
    }
}

#[test]
fn without_the_swap_call_nothing_is_uploaded() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let repo = Repo::new(LocalStore::open(root.join("blocks")).unwrap(), NoSwap(LocalIndex::open(root.join("snapshots")).unwrap()));
    let t = t0();
    e.heavy_delete(&repo, Some(DEV), t);
    let blocks = repo.store().list_blocks().unwrap().len();
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert!(s.skipped.as_deref().unwrap().contains("can't swap"), "{s:?}");
    assert_eq!(repo.store().list_blocks().unwrap().len(), blocks);
}

/// Swaps report one snapshot gone, as when another device's prune removed
/// it mid-run: the others are swapped, and its blocks stay.
struct OneGone {
    inner: LocalIndex,
    gone: String,
    probed: Cell<bool>,
}

impl SnapshotIndex for OneGone {
    fn list(&self) -> Result<Vec<SnapshotRef>> {
        self.inner.list()
    }
    fn save(&self, r: &SnapshotRef) -> Result<()> {
        self.inner.save(r)
    }
    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        self.inner.delete(r)
    }
    fn swap(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        if r.id == self.gone && self.probed.replace(true) {
            return Err(SnapshotGone.into());
        }
        self.inner.swap(r, header)
    }
}

#[test]
fn a_snapshot_gone_mid_run_is_skipped_and_nothing_is_lost() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let t = t0();
    // Two snapshots kept: the one before the delete is still in retention.
    let plain = Repo::open(&root).unwrap();
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    delete_most(&e.src);
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    fs::write(e.src.join("d0/new.bin"), random(1000, 99)).unwrap();
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t + 20 * DAY).unwrap();
    prune(&plain, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
    let snaps = plain.snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    let gone = snaps[0].id.clone();
    let repo = Repo::new(
        LocalStore::open(root.join("blocks")).unwrap(),
        OneGone { inner: LocalIndex::open(root.join("snapshots")).unwrap(), gone, probed: Cell::new(false) },
    );
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 20 * DAY).unwrap();
    assert_eq!(s.skipped, None, "{s:?}");
    assert_eq!(s.snapshots_swapped, 1);
    assert_eq!(s.blocks_repacked, 0, "the unswapped snapshot still uses the old data blocks: {s:?}");
    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(files(&out.join(&snaps[1].id)), files(&e.src));
}

/// Reads that hand back wrong bytes for file data: repack must notice
/// before it writes anything.
struct Corrupting(LocalStore);

impl Corrupting {
    fn flip(out: &mut dyn Write) -> impl Write + '_ {
        struct Flip<'a>(&'a mut dyn Write);
        impl Write for Flip<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let b: Vec<u8> = buf.iter().map(|x| x ^ 1).collect();
                self.0.write_all(&b)?;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.flush()
            }
        }
        Flip(out)
    }
}

impl BlockStore for Corrupting {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        self.0.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport> {
        self.0.get_block(key, id, out)
    }
    fn get_block_upto(&self, key: &MasterKey, id: &BlockId, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        self.0.get_block_upto(key, id, plain_end, &mut Self::flip(out))
    }
    fn get_block_from(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        self.0.get_block_from(key, id, from, plain_end, &mut Self::flip(out))
    }
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.0.delete_block(id)
    }
    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        self.0.list_blocks()
    }
}

#[test]
fn a_file_that_doesnt_match_its_fingerprint_stops_the_run_before_any_upload() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let t = t0();
    e.heavy_delete(&e.repo(), Some(DEV), t);
    let repo = Repo::new(Corrupting(LocalStore::open(root.join("blocks")).unwrap()), LocalIndex::open(root.join("snapshots")).unwrap());
    let blocks = repo.store().list_blocks().unwrap().len();
    let before = repo.snapshots().unwrap();
    let err = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap_err();
    assert!(format!("{err:#}").contains("fingerprint"), "{err:#}");
    assert_eq!(repo.store().list_blocks().unwrap().len(), blocks, "nothing written");
    assert_eq!(repo.snapshots().unwrap(), before);
}

/// Blocks written before frame records (0.2.23 and older): sinks that can't
/// say where frames are.
struct OneStream<'a>(Box<dyn BlockSink + 'a>);

impl Write for OneStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl BlockSink for OneStream<'_> {
    fn block_id(&self) -> BlockId {
        self.0.block_id()
    }
    fn plain_len(&self) -> u64 {
        self.0.plain_len()
    }
    fn finish(self: Box<Self>) -> Result<sparepact_core::BlockInfo> {
        self.0.finish()
    }
}

struct OldWriter(LocalStore);

impl BlockStore for OldWriter {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        Ok(Box::new(OneStream(self.0.begin_block(key, opts, kind)?)))
    }
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport> {
        self.0.get_block(key, id, out)
    }
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.0.delete_block(id)
    }
    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        self.0.list_blocks()
    }
}

#[test]
fn blocks_without_frame_records_are_read_from_their_start_and_repacked_with_them() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let t = t0();
    let old = Repo::new(OldWriter(LocalStore::open(root.join("blocks")).unwrap()), LocalIndex::open(root.join("snapshots")).unwrap());
    e.heavy_delete(&old, Some(DEV), t);
    let repo = e.repo();
    let h = repo.load_header(&e.key, &repo.snapshots().unwrap()[0]).unwrap();
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |_, en| {
        assert!(en.extents.iter().all(|x| x.seek.is_none()), "written without frame records");
    })
    .unwrap();

    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert_eq!(s.skipped, None, "{s:?}");
    assert!(s.blocks_repacked >= 2, "{s:?}");
    let r = repo.snapshots().unwrap().remove(0);
    let h = repo.load_header(&e.key, &r).unwrap();
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |_, en| {
        assert!(en.extents.iter().all(|x| x.seek.is_some_and(|s| s.end > 0)), "{en:?}");
    })
    .unwrap();
    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(files(&out.join(&r.id)), files(&e.src));
}

fn blocks_of<S: BlockStore, I: SnapshotIndex>(repo: &Repo<S, I>, key: &MasterKey, root: &NodeRef) -> HashSet<String> {
    let mut out = HashSet::new();
    walk(&mut TreeReader::new(repo.store(), key), root, &mut |_, en| {
        out.extend(en.extents.iter().map(|x| x.block.clone()));
    })
    .unwrap();
    out
}

/// The same path backed up on two devices: another device's snapshot is
/// never a parent (its repack may delete the blocks mid-run). With
/// `dedup_devices` off nothing is copied from it; on, its content is
/// borrowed with the blocks pinned first (research/cross-device-dedup.md).
#[test]
fn another_devices_snapshots_are_borrowed_only_pinned() {
    for devices in [false, true] {
        let e = env();
        let repo = e.repo();
        let t = t0();
        let (_, ha, _) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
        let two = BackupOptions { dedup_devices: devices, ..opts(Some("dev-two")) };
        let (_, hb, sb) = backup(&repo, &e.key, &e.src, &two, t + 1).unwrap();
        assert!(sb.new_snapshot, "{sb:?}");
        let (a, b) = (blocks_of(&repo, &e.key, &ha.root), blocks_of(&repo, &e.key, &hb.root));
        match devices {
            false => {
                assert!(sb.new_data_blocks > 0 && sb.deduplicated_device == 0, "uploaded again: {sb:?}");
                assert!(a.is_disjoint(&b));
            }
            true => {
                assert_eq!((sb.packed_bytes, sb.new_data_blocks, sb.deduplicated_device), (0, 0, 40), "{sb:?}");
                assert_eq!(sb.deduplicated_device_bytes, 40 * 8 * 1024);
                assert_eq!(a, b);
                let pins = e.tmp.path().join("repo/blocks/.pins");
                assert_eq!(fs::read_dir(pins).unwrap().count(), a.len(), "every borrowed block pinned");
            }
        }
        // An unmarked snapshot (an older agent) is still a parent: no device
        // there repacks it.
        let (_, _, sc) = backup(&repo, &e.key, &e.src, &opts(None), t + 2).unwrap();
        assert!(!sc.new_snapshot, "{sc:?}");
    }
}

/// Copies of the files `heavy_delete` keeps, in a folder of their own.
fn copy_survivors(e: &Env) -> PathBuf {
    let b = e.tmp.path().join("b");
    fs::create_dir_all(&b).unwrap();
    for (rel, data) in files(&e.src) {
        if !data.is_empty() {
            fs::write(b.join(rel.replace(['/', '\\'], "-")), data).unwrap();
        }
    }
    b.canonicalize().unwrap()
}

/// Ends every pin in a local repository (written as already over).
fn end_pins(root: &Path) {
    let pins = root.join("blocks/.pins");
    for p in fs::read_dir(&pins).into_iter().flatten() {
        fs::write(p.unwrap().path(), "1").unwrap();
    }
}

/// Device one's repack, run from a second handle when device two's backup
/// first pins a borrowed block: just before the pin reaches the store
/// (`before`), or just after.
struct RepackAtPin<'a> {
    inner: &'a dyn BlockStore,
    root: PathBuf,
    key: &'a MasterKey,
    opts: RepackOptions,
    now: i64,
    before: bool,
    ran: Cell<Option<sparepact_backup::RepackStats>>,
}

impl RepackAtPin<'_> {
    fn repack_once(&self) {
        let ran = self.ran.take();
        let ran = ran.or_else(|| Some(repack(&Repo::open(&self.root).unwrap(), self.key, &self.opts, self.now).unwrap()));
        self.ran.set(ran);
    }
}

impl BlockStore for RepackAtPin<'_> {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        self.inner.list_blocks()
    }
    fn pin(&self, ids: &[BlockId], secs: i64) -> Result<Option<HashSet<BlockId>>> {
        // The first call (no blocks) only asks whether pins work.
        if !ids.is_empty() && self.before {
            self.repack_once();
        }
        let r = self.inner.pin(ids, secs);
        if !ids.is_empty() && !self.before {
            self.repack_once();
        }
        r
    }
}

/// Device two borrows from device one's latest snapshot while device one's
/// repack rewrites it under its own lock (research/cross-device-dedup.md).
/// Repacked first, the old blocks are gone: reported missing, the files
/// uploaded again. Pinned first, the repack keeps the pinned block and
/// device two's snapshot uses it. Either way every snapshot restores, also
/// after a later prune with the pins over.
#[test]
fn a_repack_on_another_device_racing_the_pin_never_loses_a_file() {
    for before in [true, false] {
        let e = env();
        let root = e.tmp.path().join("repo");
        let repo = e.repo();
        let t = t0();
        e.heavy_delete(&repo, Some(DEV), t);
        let b = copy_survivors(&e);
        let blocks_before = blocks(&repo);

        let racing = RepackAtPin {
            inner: repo.store(),
            root: root.clone(),
            key: &e.key,
            opts: repack_opts(&e.key, &e.src),
            now: t + 16 * DAY,
            before,
            ran: Cell::new(None),
        };
        let index = LocalIndex::open(root.join("snapshots")).unwrap();
        let racing_repo = Repo::new(racing, index);
        let (_, hb, s) = backup(&racing_repo, &e.key, &b, &opts(Some("dev-two")), t + 16 * DAY).unwrap();
        let r = racing_repo.store().ran.take().expect("the repack ran");
        assert!(r.snapshots_swapped == 1 && r.blocks_repacked > 0, "{r:?}");
        match before {
            true => assert_eq!((s.deduplicated_device, s.packed_bytes), (0, 4 * 8 * 1024), "{s:?}"),
            false => {
                assert!(s.deduplicated_device >= 1, "{s:?}");
                assert_eq!(s.packed_bytes, (4 - s.deduplicated_device) * 8 * 1024, "{s:?}");
                let kept = blocks_of(&repo, &e.key, &hb.root);
                assert!(kept.iter().any(|k| blocks_before.contains(k)), "the pinned old block was kept and used");
            }
        }
        let check = |label: &str| {
            let out = e.tmp.path().join(label);
            e.restore_all(&repo, &out);
            let b_snap = repo.snapshots().unwrap().into_iter().find(|r| r.id == hb.id).unwrap();
            assert_eq!(files(&out.join(&b_snap.id)), files(&b));
        };
        check("out");
        end_pins(&root);
        let p = prune(&repo, &e.key, 14 * DAY, t + 18 * DAY).unwrap();
        assert_eq!(p.blocks_pinned, 0, "{p:?}");
        check("out-after-prune");
    }
}

/// The accepted catch (research/cross-device-dedup.md, decision 3): once
/// another device's folder reaches a block, neither device repacks it.
#[test]
fn a_block_another_device_borrows_is_not_repacked() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    // Device two keeps a copy of every file, borrowed from device one.
    let b = e.tmp.path().join("b");
    fs::create_dir_all(&b).unwrap();
    for (rel, data) in files(&e.src) {
        fs::write(b.join(rel.replace(['/', '\\'], "-")), data).unwrap();
    }
    let (_, _, sb) = backup(&repo, &e.key, &b, &opts(Some("dev-two")), t + 60).unwrap();
    assert_eq!((sb.packed_bytes, sb.deduplicated_device), (0, 40), "{sb:?}");
    // Device one deletes 90 %; its old snapshot ages out.
    delete_most(&e.src);
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    end_pins(&root);
    let p = prune(&repo, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
    assert_eq!(p.snapshots_removed, 1);
    let before = blocks(&repo);
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert_eq!(s.skipped.as_deref(), Some("no block is mostly empty"), "{s:?}");
    assert_eq!((s.snapshots_swapped, s.blocks_deleted), (0, 0));
    assert_eq!(blocks(&repo), before);
    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
}

#[test]
fn a_run_that_would_go_over_the_allowance_is_skipped() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    e.heavy_delete(&repo, Some(DEV), t);
    let before = blocks(&repo);
    let o = RepackOptions { headroom: Some(1000), ..repack_opts(&e.key, &e.src) };
    let s = repack(&repo, &e.key, &o, t + 16 * DAY).unwrap();
    assert_eq!(s.skipped.as_deref(), Some("it would go over the storage allowance"));
    assert_eq!(blocks(&repo), before);
}

/// A file whose head is in a mostly-empty block and whose tail is in a full
/// one: the head moves, the tail stays, and the whole file is checked.
#[test]
fn a_file_across_a_repacked_and_a_kept_block_moves_its_part() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.bin"), random(60 * 1024, 1)).unwrap();
    fs::write(src.join("b.bin"), random(20 * 1024, 2)).unwrap();
    fs::write(src.join("c.bin"), random(100 * 1024, 3)).unwrap();
    let e = Env { src, key: MasterKey::generate(), tmp };
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    fs::remove_file(e.src.join("a.bin")).unwrap();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    prune(&repo, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
    let r = repo.snapshots().unwrap().remove(0);
    let h = repo.load_header(&e.key, &r).unwrap();
    let mut b_blocks = Vec::new();
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |p, en| {
        if p == "b.bin" {
            b_blocks = en.extents.iter().map(|x| x.block.clone()).collect();
        }
    })
    .unwrap();
    assert_eq!(b_blocks.len(), 2, "b.bin spans two blocks");

    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 16 * DAY).unwrap();
    assert_eq!((s.skipped.as_deref(), s.blocks_repacked), (None, 1), "{s:?}");
    let h = repo.load_header(&e.key, &repo.snapshots().unwrap()[0]).unwrap();
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |p, en| {
        if p == "b.bin" {
            assert_ne!(en.extents[0].block, b_blocks[0], "the head moved");
            assert_eq!(en.extents.last().unwrap().block, b_blocks[1], "the tail stayed");
        }
    })
    .unwrap();
    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(files(&out.join(&r.id)), files(&e.src));
}

/// Swaps that fail for another reason than a gone snapshot: the run stops
/// there, and blocks still used are kept.
struct FailSecond {
    inner: LocalIndex,
    swaps: Cell<u32>,
}

impl SnapshotIndex for FailSecond {
    fn list(&self) -> Result<Vec<SnapshotRef>> {
        self.inner.list()
    }
    fn save(&self, r: &SnapshotRef) -> Result<()> {
        self.inner.save(r)
    }
    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        self.inner.delete(r)
    }
    fn swap(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        let n = self.swaps.get() + 1;
        self.swaps.set(n);
        // The probe, then one real swap; the next one fails.
        if n == 3 {
            anyhow::bail!("409 the snapshot points at another header now");
        }
        self.inner.swap(r, header)
    }
}

#[test]
fn a_swap_that_fails_stops_the_run_and_keeps_what_is_used() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let t = t0();
    let plain = Repo::open(&root).unwrap();
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    delete_most(&e.src);
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    fs::write(e.src.join("d0/new.bin"), random(1000, 99)).unwrap();
    backup(&plain, &e.key, &e.src, &opts(Some(DEV)), t + 20 * DAY).unwrap();
    prune(&plain, &e.key, 14 * DAY, t + 16 * DAY).unwrap();
    let snaps = plain.snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    let repo = Repo::new(
        LocalStore::open(root.join("blocks")).unwrap(),
        FailSecond { inner: LocalIndex::open(root.join("snapshots")).unwrap(), swaps: Cell::new(0) },
    );
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 20 * DAY).unwrap();
    assert_eq!(s.snapshots_swapped, 1, "{s:?}");
    assert_eq!(s.warnings.len(), 1, "{s:?}");
    assert_eq!(s.blocks_repacked, 0, "the unswapped snapshot still uses the old data blocks: {s:?}");
    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(files(&out.join(&snaps[1].id)), files(&e.src));
}

/// A chunked file whose changed version keeps slices of the old one
/// (research/content-defined-chunking.md). Once the old snapshot is pruned,
/// blocks holding a few live slices are repacked (the big-file limit is
/// lifted here so they're candidates at all), and every version still
/// restores exactly.
#[test]
fn slices_of_a_chunked_file_are_repacked_and_everything_restores() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    // The first change records the chunk list.
    let mut v1 = random(8 * 1024 * 1024, 99);
    fs::write(e.src.join("big.bin"), &v1).unwrap();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t - 60).unwrap();
    v1[0] ^= 0xff;
    fs::write(e.src.join("big.bin"), &v1).unwrap();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();

    // Two small overwrites: each kills the chunk around it (about 1 MiB of
    // 8), leaving the 64 KiB blocks at those chunks' edges partly used.
    let mut v2 = v1.clone();
    for at in [2_000_000, 6_000_000] {
        v2[at..at + 20_000].copy_from_slice(&random(20_000, at as u64));
    }
    fs::write(e.src.join("big.bin"), &v2).unwrap();
    delete_most(&e.src);
    let (r2, _, s2) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + DAY).unwrap();
    assert_eq!(s2.reused_files, 1, "{s2:?}");
    assert!(s2.reused_bytes > 3 * 1024 * 1024, "{s2:?}");
    prune(&repo, &e.key, 14 * DAY, t + 16 * DAY).unwrap();

    let extents_of = |r: &SnapshotRef| {
        let h = repo.load_header(&e.key, r).unwrap();
        let mut out = Vec::new();
        walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |p, en| {
            if p == "big.bin" {
                out = en.extents.clone();
                assert!(!en.chunks.is_empty(), "repack keeps the chunk list");
            }
        })
        .unwrap();
        out
    };
    let before = extents_of(&r2);
    let o = RepackOptions { max_mixed_file: u64::MAX, ..repack_opts(&e.key, &e.src) };
    let mut repacked = 0;
    for day in 16..22 {
        let s = repack(&repo, &e.key, &o, t + day * DAY).unwrap();
        assert!(s.warnings.is_empty(), "{s:?}");
        repacked += s.blocks_repacked;
    }
    let after_ref = repo.snapshots().unwrap().into_iter().find(|r| r.id == r2.id).unwrap();
    let after = extents_of(&after_ref);
    assert!(repacked >= 1, "nothing repacked");
    assert_ne!(before, after, "slices of the chunked file moved");

    let out = e.tmp.path().join("out");
    e.restore_all(&repo, &out);
    assert_eq!(fs::read(out.join(&r2.id).join("big.bin")).unwrap(), v2);
    assert_eq!(files(&out.join(&r2.id)), files(&e.src));

    // The next change still reuses parts, now from the repacked blocks.
    let mut v3 = v2.clone();
    v3[4_000_000..4_010_000].copy_from_slice(&random(10_000, 3));
    fs::write(e.src.join("big.bin"), &v3).unwrap();
    let (r3, _, s3) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + 23 * DAY).unwrap();
    assert_eq!(s3.reused_files, 1, "{s3:?}");
    let h3 = repo.load_header(&e.key, &r3).unwrap();
    let rs = restore(&repo, &e.key, &h3, &out.join("v3"), Some("big.bin")).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(fs::read(out.join("v3/big.bin")).unwrap(), v3);
}

/// One small new file per hourly backup: a small data block and a tree
/// block each (research/merge-small-blocks.md).
fn small_changes<S: BlockStore, I: SnapshotIndex>(e: &Env, repo: &Repo<S, I>, n: u64, t: i64) {
    for i in 0..n {
        fs::write(e.src.join(format!("new{t}-{i}.bin")), random(2 * 1024, (t as u64) * 1000 + 2 * i + 1)).unwrap();
        let (_, _, s) = backup(repo, &e.key, &e.src, &opts(Some(DEV)), t + i as i64 * 3600).unwrap();
        assert!(s.new_snapshot && s.new_data_blocks == 1, "{s:?}");
    }
}

/// Every snapshot restored: id -> its files.
fn restored<S: BlockStore, I: SnapshotIndex>(
    e: &Env,
    repo: &Repo<S, I>,
    label: &str,
) -> BTreeMap<String, BTreeMap<String, Vec<u8>>> {
    let out = e.tmp.path().join(label);
    e.restore_all(repo, &out);
    repo.snapshots().unwrap().into_iter().map(|r| (r.id.clone(), files(&out.join(&r.id)))).collect()
}

/// Data blocks some snapshot reaches, with their piece size.
fn data_blocks(e: &Env, repo: &Repo) -> HashMap<String, u64> {
    let sizes: HashMap<String, u64> =
        repo.store().list_blocks().unwrap().into_iter().map(|b| (hex::encode(b.id), b.piece_len.unwrap_or(0))).collect();
    let mut out = HashMap::new();
    for r in repo.snapshots().unwrap() {
        let h = repo.load_header(&e.key, &r).unwrap();
        for b in blocks_of(repo, &e.key, &h.root) {
            out.insert(b.clone(), sizes[&b]);
        }
    }
    out
}

#[test]
fn small_blocks_are_merged_and_every_snapshot_restores_the_same() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    let full = data_blocks(&e, &repo);
    small_changes(&e, &repo, 6, t + 3600);
    let before = restored(&e, &repo, "before");
    let blocks_before = blocks(&repo);
    assert_eq!(before.len(), 7);

    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 2 * DAY).unwrap();
    assert_eq!(s.skipped, None, "{s:?}");
    assert!(s.merged, "{s:?}");
    assert_eq!(s.blocks_repacked, 6, "the six small data blocks: {s:?}");
    assert_eq!(s.moved_bytes, 6 * 2 * 1024);
    assert_eq!(s.snapshots_swapped, 7);
    assert!(s.warnings.is_empty(), "{s:?}");
    let blocks_after = blocks(&repo);
    assert!(blocks_before.len() >= blocks_after.len() + 4, "{} -> {}", blocks_before.len(), blocks_after.len());
    assert_eq!(s.blocks_deleted + blocks_after.len(), blocks_before.len() + s.blocks_written, "{s:?}");
    // The full blocks stay; one merged block replaces the six small ones.
    let after = data_blocks(&e, &repo);
    assert!(full.keys().all(|b| after.contains_key(b)));
    assert_eq!(after.len(), full.len() + 1);

    // Same ids, same files, and the merged extents record their frames.
    assert_eq!(restored(&e, &repo, "after"), before);
    let latest = repo.snapshots().unwrap().into_iter().max_by_key(|r| r.created).unwrap();
    let h = repo.load_header(&e.key, &latest).unwrap();
    let mut merged_extents = 0;
    walk(&mut TreeReader::new(repo.store(), &e.key), &h.root, &mut |_, en| {
        for x in en.extents.iter().filter(|x| !full.contains_key(&x.block)) {
            assert!(x.seek.is_some_and(|s| s.end > s.z), "{x:?}");
            merged_extents += 1;
        }
    })
    .unwrap();
    assert_eq!(merged_extents, 6);

    // The next backup stores nothing; nothing is left to merge, now or later
    // (the merged block isn't small, and too few tree blocks remain).
    let (_, _, st) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + 2 * DAY).unwrap();
    assert!(!st.new_snapshot, "{st:?}");
    for later in [2 * DAY, 4 * DAY] {
        let again = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + later).unwrap();
        assert_eq!(again.skipped.as_deref(), Some("no block is mostly empty"), "{again:?}");
    }
    assert_eq!(restored(&e, &repo, "later"), before);
}

/// Snapshots that only removed files: one tree block each, no data. Their
/// index is folded with no data block written.
#[test]
fn a_folder_of_many_tree_blocks_has_its_index_merged_alone() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    for (n, i) in [1u64, 5, 9, 13, 21, 25].into_iter().enumerate() {
        fs::remove_file(e.src.join(format!("d{}/f{i:02}.bin", i % 3))).unwrap();
        let (_, _, s) = backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t + (n as i64 + 1) * 3600).unwrap();
        assert!(s.new_snapshot && s.new_data_blocks == 0 && s.new_tree_blocks > 0, "{s:?}");
    }
    let before = restored(&e, &repo, "before");
    let (data_before, all_before) = (data_blocks(&e, &repo), blocks(&repo));

    // With the backups' 8 KiB tree blocks, the whole index needs about as
    // many blocks as it frees: nothing pays.
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 2 * DAY).unwrap();
    assert_eq!(s.skipped.as_deref(), Some("no block is mostly empty"), "{s:?}");
    assert_eq!(blocks(&repo), all_before);
    // Live tree blocks are 4 MB against a few KB per snapshot: the index
    // fits in one.
    let o = RepackOptions { tree_block_len: 1 << 20, ..repack_opts(&e.key, &e.src) };
    let s = repack(&repo, &e.key, &o, t + 2 * DAY).unwrap();
    assert_eq!(s.skipped, None, "{s:?}");
    assert!(s.merged && s.blocks_repacked == 0 && s.moved_bytes == 0, "{s:?}");
    assert_eq!(s.snapshots_swapped, 7);
    assert_eq!(data_blocks(&e, &repo), data_before, "no data block written or removed");
    assert!(all_before.len() >= blocks(&repo).len() + 4);
    assert_eq!(restored(&e, &repo, "after"), before);
}

#[test]
fn fewer_than_four_blocks_to_remove_is_left_alone() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    small_changes(&e, &repo, 1, t + 3600);
    let before = blocks(&repo);
    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 2 * DAY).unwrap();
    assert_eq!(s.skipped.as_deref(), Some("no block is mostly empty"), "{s:?}");
    assert_eq!(blocks(&repo), before);
    // Off entirely: never merges.
    small_changes(&e, &repo, 6, t + 2 * DAY);
    let o = RepackOptions { min_blocks_saved: usize::MAX, ..repack_opts(&e.key, &e.src) };
    let s = repack(&repo, &e.key, &o, t + 4 * DAY).unwrap();
    assert!(s.skipped.is_some() && !s.merged, "{s:?}");
}

/// A mostly-deleted block comes first: it gives back space the account is
/// charged for. The small blocks are merged on a later day.
#[test]
fn a_mostly_empty_block_is_repacked_before_small_blocks_are_merged() {
    let e = env();
    let repo = e.repo();
    let t = t0();
    e.heavy_delete(&repo, Some(DEV), t);
    small_changes(&e, &repo, 6, t + 16 * DAY);
    let before = restored(&e, &repo, "before");

    let first = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 18 * DAY).unwrap();
    assert_eq!(first.skipped, None, "{first:?}");
    assert!(!first.merged && first.blocks_repacked >= 2, "repack, not merge: {first:?}");
    assert_eq!(restored(&e, &repo, "mid"), before);

    let second = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 20 * DAY).unwrap();
    assert_eq!(second.skipped, None, "{second:?}");
    assert!(second.merged && second.blocks_repacked == 6, "{second:?}");
    assert_eq!(restored(&e, &repo, "after"), before);
}

/// Small blocks another device's snapshot reaches (it borrowed them,
/// research/cross-device-dedup.md) are never merged; only this device's
/// index may be.
#[test]
fn small_blocks_another_device_borrowed_are_not_merged() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    small_changes(&e, &repo, 6, t + 3600);
    let small: HashSet<String> = data_blocks(&e, &repo).into_iter().filter(|(_, p)| p * 10 < 16 * 1024).map(|(b, _)| b).collect();
    assert_eq!(small.len(), 6);
    let b = e.tmp.path().join("b");
    fs::create_dir_all(&b).unwrap();
    for (rel, data) in files(&e.src) {
        fs::write(b.join(rel.replace(['/', '\\'], "-")), data).unwrap();
    }
    let (_, _, sb) = backup(&repo, &e.key, &b, &opts(Some("dev-two")), t + 7 * 3600).unwrap();
    assert_eq!(sb.packed_bytes, 0, "{sb:?}");
    end_pins(&root);
    let before = restored(&e, &repo, "before");

    let s = repack(&repo, &e.key, &repack_opts(&e.key, &e.src), t + 2 * DAY).unwrap();
    assert_eq!(s.blocks_repacked, 0, "{s:?}");
    assert_eq!(s.moved_bytes, 0, "{s:?}");
    let left = data_blocks(&e, &repo);
    assert!(small.iter().all(|b| left.contains_key(b)), "every borrowed small block kept");
    assert_eq!(restored(&e, &repo, "after"), before);
}

/// Counts block reads, as a device with a cold tree cache would fetch them.
struct Counting<'a> {
    inner: &'a dyn BlockStore,
    reads: Cell<usize>,
}

impl BlockStore for Counting<'_> {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport> {
        self.reads.set(self.reads.get() + 1);
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        self.inner.list_blocks()
    }
    fn pin(&self, ids: &[BlockId], secs: i64) -> Result<Option<HashSet<BlockId>>> {
        self.inner.pin(ids, secs)
    }
}

/// A merge walks every snapshot several times (survey, fingerprints,
/// rewrite, the check before deleting). On a device with a cold tree cache
/// every read is a fetch from donors, so a folder of more than 16 tree
/// blocks must not be fetched again on every walk.
#[test]
fn a_merge_over_many_tree_blocks_reads_each_block_about_once() {
    let e = env();
    let root = e.tmp.path().join("repo");
    let repo = e.repo();
    let t = t0();
    backup(&repo, &e.key, &e.src, &opts(Some(DEV)), t).unwrap();
    small_changes(&e, &repo, 24, t + 3600);
    let stored = blocks(&repo).len();
    let before = restored(&e, &repo, "before");

    let counting = Counting { inner: repo.store(), reads: Cell::new(0) };
    let index = LocalIndex::open(root.join("snapshots")).unwrap();
    let counted = Repo::new(counting, index);
    let o = RepackOptions { tree_block_len: 1 << 20, ..repack_opts(&e.key, &e.src) };
    let s = repack(&counted, &e.key, &o, t + 3 * DAY).unwrap();
    assert!(s.merged && s.skipped.is_none(), "{s:?}");
    let reads = counted.store().reads.get();
    eprintln!("blocks stored before: {stored}, reads during the merge: {reads}, {s:?}");
    // Each block about once: the cache holds the folder's small tree blocks
    // across the walks, and headers are read through it (was 153 reads).
    assert!(reads <= stored + s.blocks_written, "{reads} reads for {stored} blocks");
    assert_eq!(restored(&e, &repo, "after"), before);
}

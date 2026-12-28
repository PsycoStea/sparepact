//! Prune when a snapshot header can't be read (security audit run 5, R5-F2;
//! roadmap P9.3). The run-5 verifier's repro (v5_prune.rs), inverted: a
//! folder's last complete backup and its blocks must survive a header that
//! can't be read at prune time, and an honest prune still prunes.

use std::{cell::Cell, collections::HashSet, fs, path::Path, time::UNIX_EPOCH};

use sparepact_backup::{
    BackupOptions, BlockKind, BlockListing, BlockSink, BlockStore, DEFAULT_RETENTION_SECS, Kind, Known, LocalIndex, Node,
    PruneStats, Repo, SnapshotIndex, SnapshotRef, TreeReader, backup, prune, prune_known, referenced_blocks,
    store::{BlockId, parse_block_id},
};
use sparepact_core::{DecodeReport, EncodeOptions, MasterKey};

const DAY: i64 = 86_400;
const TREE_BLOCK: u64 = 4 * 1024 * 1024;

fn now0() -> i64 {
    std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn opts() -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: TREE_BLOCK,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        device: Some("pc".into()),
        ..Default::default()
    }
}

fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    (0..n)
        .map(|_| {
            s ^= s << 7;
            s ^= s >> 9;
            (s >> 24) as u8
        })
        .collect()
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// Data blocks fail after `max_data` have been begun (network lost mid-run);
/// tree blocks always succeed, so checkpoints get saved.
struct DiesMidRun<'a> {
    inner: &'a dyn BlockStore,
    max_data: usize,
    data: Cell<usize>,
}

impl BlockStore for DiesMidRun<'_> {
    fn begin_block(&self, k: &MasterKey, o: &EncodeOptions, kind: BlockKind) -> anyhow::Result<Box<dyn BlockSink + '_>> {
        if !matches!(kind, BlockKind::Tree) {
            self.data.set(self.data.get() + 1);
            if self.data.get() > self.max_data {
                anyhow::bail!("connection lost (simulated)");
            }
        }
        self.inner.begin_block(k, o, kind)
    }
    fn get_block(&self, k: &MasterKey, id: &BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<DecodeReport> {
        self.inner.get_block(k, id, out)
    }
    fn delete_block(&self, id: &BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<BlockListing>> {
        self.inner.list_blocks()
    }
}

/// `get_block` fails for one block only, every time (as NetworkStore's does
/// while too few of its pieces can be fetched); the block is still listed.
struct Unreachable<'a> {
    inner: &'a dyn BlockStore,
    bad: BlockId,
    hits: Cell<usize>,
}

impl BlockStore for Unreachable<'_> {
    fn begin_block(&self, k: &MasterKey, o: &EncodeOptions, kind: BlockKind) -> anyhow::Result<Box<dyn BlockSink + '_>> {
        self.inner.begin_block(k, o, kind)
    }
    fn get_block(&self, k: &MasterKey, id: &BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<DecodeReport> {
        if *id == self.bad {
            self.hits.set(self.hits.get() + 1);
            anyhow::bail!("could not rebuild block (simulated)");
        }
        self.inner.get_block(k, id, out)
    }
    fn delete_block(&self, id: &BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn delete_unless_pinned(&self, id: &BlockId) -> anyhow::Result<bool> {
        self.inner.delete_unless_pinned(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<BlockListing>> {
        self.inner.list_blocks()
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    repo: Repo,
    key: MasterKey,
    /// The folder's complete snapshot (C), followed by checkpoints of a run
    /// that died part-way.
    complete: SnapshotRef,
    /// Data blocks of zz/thesis.bin: unchanged on disk, never reached by the
    /// interrupted run, so only C has it.
    thesis_blocks: Vec<String>,
}

impl Fx {
    fn src(&self) -> std::path::PathBuf {
        self.tmp.path().join("Documents")
    }
}

fn root_names(repo: &Repo, key: &MasterKey, r: &SnapshotRef) -> Vec<String> {
    let h = repo.load_header(key, r).unwrap();
    let n: Node = TreeReader::new(repo.store(), key).read(&h.root).unwrap();
    n.entries.into_iter().map(|e| e.name).collect()
}

/// The run-5 fixture: C at `t`, then 2+ checkpoints from `t + 3600` that
/// never reach zz/. `reuse_first`: aa/ is unchanged, so the checkpoints reuse
/// its node from C's tree block (which is also C's header block).
fn fixture(t: i64, reuse_first: bool) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("Documents");
    put(&src, "aa/keep.txt", b"unchanged small file");
    for i in 0..6 {
        put(&src, &format!("mm/old{i}.bin"), &bytes(30_000, 500 + i));
    }
    put(&src, "zz/thesis.bin", &bytes(150_000, 9001));
    let repo = Repo::open(tmp.path().join("repo")).unwrap();
    let key = MasterKey::generate();
    let (complete, h, _) = backup(&repo, &key, &src, &opts(), t).unwrap();
    assert!(!h.partial);

    let mut rd = TreeReader::new(repo.store(), &key);
    let root: Node = rd.read(&h.root).unwrap();
    let zz = root.entries.iter().find(|e| e.name == "zz").unwrap();
    let zzn: Node = rd.read(zz.subtree.as_ref().unwrap()).unwrap();
    let thesis = zzn.entries.iter().find(|e| e.name == "thesis.bin").unwrap();
    assert_eq!(thesis.kind, Kind::File);
    let thesis_blocks: Vec<String> = thesis.extents.iter().map(|x| x.block.clone()).collect();
    drop(rd);

    if !reuse_first {
        fs::remove_file(src.join("aa/keep.txt")).unwrap();
        put(&src, "aa/keep.txt", b"changed small file!");
    }
    fs::remove_dir_all(src.join("mm")).unwrap();
    for i in 0..30 {
        put(&src, &format!("mm/new{i:02}.bin"), &bytes(30_000, 2000 + i));
    }
    let o = BackupOptions { checkpoint_bytes: 90_000, ..opts() };
    let idx = LocalIndex::open(tmp.path().join("repo").join("snapshots")).unwrap();
    let dying = Repo::new(DiesMidRun { inner: repo.store(), max_data: 8, data: Cell::new(0) }, idx);
    let e = backup(&dying, &key, &src, &o, t + 3600).unwrap_err();
    assert!(format!("{e:#}").contains("connection lost"), "{e:#}");
    drop(dying);

    let snaps = repo.snapshots().unwrap();
    println!("snapshots (id, created, partial, root names):");
    for r in &snaps {
        let p = repo.load_header(&key, r).unwrap().partial;
        println!("  {} {} partial={p} {:?}", r.id, r.created, root_names(&repo, &key, r));
    }
    assert_eq!(snaps[0].id, complete.id);
    assert!(snaps.len() >= 4, "need 3+ checkpoints after the complete run");
    for r in &snaps[1..] {
        assert!(repo.load_header(&key, r).unwrap().partial);
        assert!(!root_names(&repo, &key, r).contains(&"zz".to_string()), "checkpoints never reach zz");
    }
    Fx { tmp, repo, key, complete, thesis_blocks }
}

fn stored(repo: &Repo) -> HashSet<String> {
    repo.store().list_blocks().unwrap().into_iter().map(|b| hex::encode(b.id)).collect()
}

fn ids(repo: &Repo) -> Vec<String> {
    repo.snapshots().unwrap().into_iter().map(|r| r.id).collect()
}

/// Does any snapshot other than `r` need `r`'s header block?
fn reached_by_others(f: &Fx, r: &SnapshotRef) -> bool {
    f.repo
        .snapshots()
        .unwrap()
        .iter()
        .filter(|o| o.id != r.id)
        .any(|o| referenced_blocks(&f.repo, &f.key, o).unwrap().contains(&r.header.block))
}

fn thesis_left(f: &Fx) -> usize {
    let have = stored(&f.repo);
    f.thesis_blocks.iter().filter(|b| have.contains(*b)).count()
}

fn report(tag: &str, f: &Fx, p: &anyhow::Result<PruneStats>) {
    let left = ids(&f.repo);
    println!(
        "{tag}: {p:?}\n  C {} kept={}; thesis data blocks stored {}/{}; C header block stored={}; remaining={left:?}",
        f.complete.id,
        left.contains(&f.complete.id),
        thesis_left(f),
        f.thesis_blocks.len(),
        stored(&f.repo).contains(&f.complete.header.block),
    );
}

/// Prune with `bad` unreadable; the store and index are the fixture's own,
/// so what prune deleted is seen once the fault has cleared.
fn faulty_prune(f: &Fx, bad: &str, keep: i64, at: i64) -> (anyhow::Result<PruneStats>, usize) {
    let idx = LocalIndex::open(f.tmp.path().join("repo").join("snapshots")).unwrap();
    let r = Repo::new(Unreachable { inner: f.repo.store(), bad: parse_block_id(bad).unwrap(), hits: Cell::new(0) }, idx);
    let p = prune(&r, &f.key, keep, at);
    (p, r.store().hits.get())
}

/// A checkpoint, not the newest, whose header block no other snapshot needs.
fn lone_checkpoint(f: &Fx, snaps: &[SnapshotRef]) -> SnapshotRef {
    snaps[1..snaps.len() - 1]
        .iter()
        .rev()
        .find(|r| !reached_by_others(f, r))
        .cloned()
        .expect("a checkpoint whose header block no other snapshot reaches")
}

#[test]
fn an_honest_prune_keeps_the_last_complete_backup_and_removes_the_rest() {
    let t = now0();
    let f = fixture(t, false);
    let n = ids(&f.repo).len();
    let p = prune(&f.repo, &f.key, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report("CONTROL", &f, &p);
    let p = p.unwrap();
    assert_eq!(ids(&f.repo), vec![f.complete.id.clone(), ids(&f.repo)[1].clone()], "C and the newest checkpoint");
    assert_eq!(p.snapshots_removed, n - 2);
    assert!(p.blocks_removed > 0, "the removed checkpoints' own blocks are freed");
    assert_eq!(thesis_left(&f), f.thesis_blocks.len());
    assert_eq!((p.folders_unreadable, p.headers_unreadable), (0, 0));
}

#[test]
fn an_unreadable_last_complete_header_keeps_it_and_its_blocks() {
    let t = now0();
    let f = fixture(t, false);
    assert!(!reached_by_others(&f, &f.complete), "the checkpoints never read C's header block");
    let before = ids(&f.repo);
    let blocks = stored(&f.repo);
    let (p, hits) = faulty_prune(&f, &f.complete.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report("FAULT-14d (after the fault cleared)", &f, &p);
    println!("  refused reads of C's header block: {hits}");
    let p = p.unwrap();
    assert!(ids(&f.repo).contains(&f.complete.id), "C was removed");
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "C's blocks were deleted");
    assert_eq!(ids(&f.repo), [before[0].clone(), before.last().unwrap().clone()], "C, which nobody can place now, and the newest");
    assert_eq!(stored(&f.repo), blocks, "no block is deleted this run");
    assert_eq!(p.blocks_removed, 0);
    assert_eq!((p.folders_unreadable, p.headers_unreadable), (1, 1));
}

#[test]
fn trimming_with_an_unreadable_last_complete_header_keeps_it_and_its_blocks() {
    // Over the allowance past the grace period: keep 0 days, so only the
    // 24 h block grace has to pass.
    let t = now0();
    let f = fixture(t, false);
    assert!(!reached_by_others(&f, &f.complete));
    let before = ids(&f.repo);
    let (p, _) = faulty_prune(&f, &f.complete.header.block, 0, t + 2 * DAY);
    report("FAULT-TRIM (after the fault cleared)", &f, &p);
    let p = p.unwrap();
    assert!(ids(&f.repo).contains(&f.complete.id), "C was removed");
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "C's blocks were deleted");
    assert!(stored(&f.repo).contains(&f.complete.header.block));
    assert_eq!(ids(&f.repo), [before[0].clone(), before.last().unwrap().clone()]);
    assert_eq!(p.folders_unreadable, 1);
}

#[test]
fn an_unreadable_checkpoint_between_is_kept_and_so_is_the_complete_backup() {
    // [C, .., P unreadable, .., newest]: P might be the latest complete
    // backup for all prune can tell. Reading it as complete (map_or(true))
    // would keep P and remove C; reading it as partial removes P.
    let t = now0();
    let f = fixture(t, false);
    let snaps = f.repo.snapshots().unwrap();
    let lone = lone_checkpoint(&f, &snaps);
    let needs = referenced_blocks(&f.repo, &f.key, &lone).unwrap();
    let before = ids(&f.repo);
    let (p, hits) = faulty_prune(&f, &lone.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report(&format!("FAULT-MIDDLE ({} unreadable)", lone.id), &f, &p);
    println!("  refused reads: {hits}");
    let p = p.unwrap();
    assert!(ids(&f.repo).contains(&f.complete.id), "C was removed");
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "C's blocks were deleted");
    assert!(ids(&f.repo).contains(&lone.id), "the unreadable checkpoint was removed");
    let have = stored(&f.repo);
    assert!(needs.iter().all(|b| have.contains(b)), "the unreadable checkpoint's blocks were deleted");
    assert_eq!(ids(&f.repo), [before[0].clone(), lone.id.clone(), before.last().unwrap().clone()], "the checkpoints others replaced go");
    assert_eq!((p.blocks_removed, p.folders_unreadable), (0, 1));
}

#[test]
fn a_checkpoint_reusing_the_unreadable_header_block_deletes_nothing() {
    // The run-5 boundary case: the checkpoints reuse aa's node from C's
    // header block. It used to fail the whole prune; now that folder is
    // kept whole and counted.
    let t = now0();
    let f = fixture(t, true);
    assert!(reached_by_others(&f, &f.complete), "the checkpoints reach C's header block");
    let before = ids(&f.repo);
    let blocks = stored(&f.repo);
    let (p, _) = faulty_prune(&f, &f.complete.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report("BOUNDARY", &f, &p);
    assert!(ids(&f.repo).contains(&f.complete.id) && ids(&f.repo).contains(before.last().unwrap()));
    assert_eq!(stored(&f.repo), blocks);
    assert_eq!(p.unwrap().folders_unreadable, 1);
}

#[test]
fn an_unreadable_header_nobody_can_place_is_kept() {
    // It doesn't say which computer made it, and it may be another one's
    // only backup of this path (roadmap P16.8). The rest goes as usual; it
    // goes itself once it reads again.
    let t = now0();
    let f = fixture(t, false);
    let (newest, h, _) = backup(&f.repo, &f.key, &f.src(), &opts(), t + 7200).unwrap();
    assert!(!h.partial);
    let snaps = f.repo.snapshots().unwrap();
    let lone = lone_checkpoint(&f, &snaps);
    let needs = referenced_blocks(&f.repo, &f.key, &lone).unwrap();
    let (p, hits) = faulty_prune(&f, &lone.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report(&format!("FAULT-OLD ({} unreadable, newest complete {})", lone.id, newest.id), &f, &p);
    println!("  refused reads: {hits}");
    let p = p.unwrap();
    assert_eq!(ids(&f.repo), [lone.id.clone(), newest.id.clone()]);
    let have = stored(&f.repo);
    assert!(needs.iter().all(|b| have.contains(b)));
    assert_eq!((p.blocks_removed, p.folders_unreadable, p.headers_unreadable), (0, 1, 1));
    let p = prune(&f.repo, &f.key, DEFAULT_RETENTION_SECS, t + 16 * DAY).unwrap();
    assert_eq!(ids(&f.repo), vec![newest.id.clone()], "readable again: pruned as usual");
    assert!(p.blocks_removed > 0);
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "the newest backup has thesis.bin too");
}

/// Prune with `bad` lost for good, and what earlier prunes read.
fn prune_without(f: &Fx, bad: &str, at: i64, known: &mut Known) -> PruneStats {
    let idx = LocalIndex::open(f.tmp.path().join("repo").join("snapshots")).unwrap();
    let r = Repo::new(Unreachable { inner: f.repo.store(), bad: parse_block_id(bad).unwrap(), hits: Cell::new(0) }, idx);
    prune_known(&r, &f.key, DEFAULT_RETENTION_SECS, at, known).unwrap()
}

/// A header that is lost for good, but was read before: it goes when its own
/// computer has replaced it, and the cleanup of the account goes on. While
/// it is the newest it stays, and since when the cleanup is held back is
/// known.
#[test]
fn a_lost_header_that_was_read_before_doesnt_stop_the_cleanup_for_ever() {
    let t = now0();
    let f = fixture(t, false);
    let mut known = Known::default();
    prune_known(&f.repo, &f.key, DEFAULT_RETENTION_SECS, t + DAY, &mut known).unwrap();
    // C is the last complete one: kept, whatever happens to its header.
    let p = prune_without(&f, &f.complete.header.block, t + 20 * DAY, &mut known);
    assert!(ids(&f.repo).contains(&f.complete.id) && thesis_left(&f) == f.thesis_blocks.len());
    assert_eq!((p.blocks_removed, known.stuck_since), (0, Some(t + 20 * DAY)));
    prune_without(&f, &f.complete.header.block, t + 25 * DAY, &mut known);
    assert_eq!(known.stuck_since, Some(t + 20 * DAY), "since the first time");
    // A new complete backup replaces it.
    let idx = LocalIndex::open(f.tmp.path().join("repo").join("snapshots")).unwrap();
    let lost = Repo::new(Unreachable { inner: f.repo.store(), bad: parse_block_id(&f.complete.header.block).unwrap(), hits: Cell::new(0) }, idx);
    let (newest, _, _) = backup(&lost, &f.key, &f.src(), &opts(), t + 26 * DAY).unwrap();
    let p = prune_without(&f, &f.complete.header.block, t + 41 * DAY, &mut known);
    assert_eq!(ids(&f.repo), vec![newest.id.clone()]);
    assert_eq!((p.headers_unreadable, known.stuck_since), (0, None));
    assert!(p.blocks_removed > 0, "and the cleanup deletes stored data again");
}

/// The same loss, but it is another computer's: known, and never replaced by
/// this one's. And a list that names another time for it isn't believed.
#[test]
fn a_lost_header_of_another_computer_is_never_replaced_by_this_ones() {
    let t = now0();
    let f = fixture(t, false);
    let theirs = BackupOptions { device: Some("laptop".into()), ..opts() };
    put(&f.src(), "laptop.txt", b"only the laptop has this");
    let (other, _, _) = backup(&f.repo, &f.key, &f.src(), &theirs, t + 7200).unwrap();
    let mut known = Known::default();
    prune_known(&f.repo, &f.key, DEFAULT_RETENTION_SECS, t + DAY, &mut known).unwrap();
    fs::remove_file(f.src().join("laptop.txt")).unwrap();
    backup(&f.repo, &f.key, &f.src(), &opts(), t + 2 * DAY).unwrap();
    for day in [20, 60, 400] {
        let p = prune_without(&f, &other.header.block, t + day * DAY, &mut known);
        assert!(ids(&f.repo).contains(&other.id), "day {day}");
        assert_eq!(p.blocks_removed, 0);
    }
    // The newest complete one, listed as if it were older than the one it
    // replaced: out of place, it would count as replaced itself.
    let f = fixture(t, false);
    let (newest, _, _) = backup(&f.repo, &f.key, &f.src(), &opts(), t + 7200).unwrap();
    assert_ne!(newest.header.block, f.complete.header.block);
    let mut known = Known::default();
    prune_known(&f.repo, &f.key, 1000 * DAY, t + 2 * DAY, &mut known).unwrap();
    f.repo.delete_snapshot(&newest).unwrap();
    let moved = SnapshotRef { created: f.complete.created - 5, ..newest.clone() };
    LocalIndex::open(f.tmp.path().join("repo").join("snapshots")).unwrap().save(&moved).unwrap();
    prune_without(&f, &newest.header.block, t + 400 * DAY, &mut known);
    assert!(ids(&f.repo).contains(&newest.id), "not listed as it was read: kept");
}

/// A second folder, Pictures: a complete backup at `t` with a.bin and
/// b.bin, then one at `t + 3600` without b.bin. Returns both snapshots and
/// the data blocks only b.bin uses.
fn pictures(f: &Fx, t: i64) -> (SnapshotRef, SnapshotRef, Vec<String>) {
    let src = f.tmp.path().join("Pictures");
    put(&src, "a.bin", &bytes(100_000, 77));
    put(&src, "b.bin", &bytes(200_000, 78));
    let (first, h, _) = backup(&f.repo, &f.key, &src, &opts(), t).unwrap();
    fs::remove_file(src.join("b.bin")).unwrap();
    let (second, _, _) = backup(&f.repo, &f.key, &src, &opts(), t + 3600).unwrap();
    let root: Node = TreeReader::new(f.repo.store(), &f.key).read(&h.root).unwrap();
    let blocks = |name: &str| -> HashSet<String> {
        root.entries.iter().find(|e| e.name == name).unwrap().extents.iter().map(|x| x.block.clone()).collect()
    };
    let a = blocks("a.bin");
    let only_b: Vec<String> = blocks("b.bin").into_iter().filter(|b| !a.contains(b)).collect();
    assert!(!only_b.is_empty());
    (first, second, only_b)
}

/// The newest backup's header is lost for good, though earlier prunes read
/// it: the older one that can still be read is the last usable one. It stays
/// as long as no readable backup completes after it, whatever the retention.
#[test]
fn a_lost_newer_backup_never_replaces_one_that_can_be_read() {
    for keep in [DEFAULT_RETENTION_SECS, 0] {
        let t = now0();
        let f = fixture(t, false);
        let (first, second, only_b) = pictures(&f, t);
        let mut known = Known::default();
        prune_known(&f.repo, &f.key, 1000 * DAY, t + DAY, &mut known).unwrap();
        let idx = || LocalIndex::open(f.tmp.path().join("repo").join("snapshots")).unwrap();
        let bad = parse_block_id(&second.header.block).unwrap();
        let lost = Repo::new(Unreachable { inner: f.repo.store(), bad, hits: Cell::new(0) }, idx());
        for day in [20, 60, 400] {
            prune_known(&lost, &f.key, keep, t + day * DAY, &mut known).unwrap();
            let left = ids(&f.repo);
            assert!(left.contains(&first.id) && left.contains(&second.id), "keep {keep}, day {day}");
        }
        // No plan either while it can't be read.
        assert!(sparepact_backup::trim::Survey::read(&lost, &f.key).is_err());
        let have = stored(&f.repo);
        assert!(only_b.iter().all(|b| have.contains(b)));
        let out = f.tmp.path().join("out");
        let h = f.repo.load_header(&f.key, &first).unwrap();
        let s = sparepact_backup::restore(&lost, &f.key, &h, &out, None).unwrap();
        assert!(s.failed.is_empty() && out.join("b.bin").exists(), "it can still be restored");

        // A new complete backup, readable: both go in their time.
        let src = f.tmp.path().join("Pictures");
        put(&src, "c.bin", b"new");
        let (third, _, _) = backup(&lost, &f.key, &src, &opts(), t + 401 * DAY).unwrap();
        prune_known(&lost, &f.key, keep, t + 500 * DAY, &mut known).unwrap();
        let left = ids(&f.repo);
        assert!(left.contains(&third.id) && !left.contains(&first.id) && !left.contains(&second.id), "keep {keep}: {left:?}");
    }
}

#[test]
fn another_folder_still_prunes_beside_an_unreadable_one_but_no_block_is_deleted() {
    let t = now0();
    let f = fixture(t, false);
    let (old, newer, only_b) = pictures(&f, t);
    let (p, _) = faulty_prune(&f, &f.complete.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report("FAULT-TWO-FOLDERS", &f, &p);
    let p = p.unwrap();
    assert!(ids(&f.repo).contains(&f.complete.id), "C was removed");
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "C's blocks were deleted");
    let have = stored(&f.repo);
    assert!(only_b.iter().all(|b| have.contains(b)), "blocks were swept with a header unread");
    let left = ids(&f.repo);
    assert!(!left.contains(&old.id) && left.contains(&newer.id), "Pictures' replaced version is removed as usual");
    assert_eq!((p.blocks_removed, p.folders_unreadable), (0, 1));
}

#[test]
fn an_unreadable_kept_older_version_holds_back_the_block_sweep() {
    // Pictures' first version is still within 30 days' retention.
    // Its blocks, past the 24 h grace, must not be swept while its tree
    // can't be read.
    let t = now0();
    let f = fixture(t, false);
    let (old, newer, only_b) = pictures(&f, t);
    assert!(!reached_by_others(&f, &old));
    let (p, hits) = faulty_prune(&f, &old.header.block, 30 * DAY, t + 16 * DAY);
    report("FAULT-KEPT-OLDER", &f, &p);
    println!("  refused reads: {hits}");
    let p = p.unwrap();
    let have = stored(&f.repo);
    assert!(only_b.iter().all(|b| have.contains(b)), "the unread version's blocks were swept");
    let left = ids(&f.repo);
    assert!(left.contains(&old.id) && left.contains(&newer.id));
    assert_eq!((p.blocks_removed, p.folders_unreadable, p.headers_unreadable), (0, 1, 1));
}

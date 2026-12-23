//! Prune when a snapshot header can't be read (security audit run 5, R5-F2;
//! roadmap P9.3). The run-5 verifier's repro (v5_prune.rs), inverted: a
//! folder's last complete backup and its blocks must survive a header that
//! can't be read at prune time, and an honest prune still prunes.

use std::{cell::Cell, collections::HashSet, fs, path::Path, time::UNIX_EPOCH};

use sparepact_backup::{
    BackupOptions, BlockKind, BlockListing, BlockSink, BlockStore, DEFAULT_RETENTION_SECS, Kind, LocalIndex, Node,
    PruneStats, Repo, SnapshotRef, TreeReader, backup, prune, referenced_blocks,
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
    assert_eq!(ids(&f.repo), before, "nothing of the folder is removed this run");
    assert_eq!(stored(&f.repo), blocks, "no block is deleted this run");
    assert_eq!((p.snapshots_removed, p.blocks_removed), (0, 0));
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
    assert_eq!(ids(&f.repo), before);
    assert_eq!(p.folders_unreadable, 1);
}

#[test]
fn an_unreadable_checkpoint_between_keeps_the_whole_folder() {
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
    assert_eq!(ids(&f.repo), before);
    assert_eq!((p.snapshots_removed, p.blocks_removed, p.folders_unreadable), (0, 0, 1));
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
    assert_eq!(ids(&f.repo), before);
    assert_eq!(stored(&f.repo), blocks);
    assert_eq!(p.unwrap().folders_unreadable, 1);
}

#[test]
fn an_unreadable_header_older_than_a_newer_complete_backup_doesnt_hold_the_folder() {
    // Only the headers down to the newest complete backup decide what is
    // kept, so one that stays unreadable for good (all its pieces lost)
    // stops holding its folder once a newer backup completes.
    let t = now0();
    let f = fixture(t, false);
    let (newest, h, _) = backup(&f.repo, &f.key, &f.src(), &opts(), t + 7200).unwrap();
    assert!(!h.partial);
    let snaps = f.repo.snapshots().unwrap();
    let lone = lone_checkpoint(&f, &snaps);
    let n = snaps.len();
    let (p, hits) = faulty_prune(&f, &lone.header.block, DEFAULT_RETENTION_SECS, t + 16 * DAY);
    report(&format!("FAULT-OLD ({} unreadable, newest complete {})", lone.id, newest.id), &f, &p);
    println!("  refused reads: {hits}");
    let p = p.unwrap();
    assert_eq!(ids(&f.repo), vec![newest.id.clone()], "the folder pruned as usual");
    assert_eq!(p.snapshots_removed, n - 1);
    assert_eq!((p.folders_unreadable, p.headers_unreadable), (0, 0));
    assert_eq!(thesis_left(&f), f.thesis_blocks.len(), "the newest backup has thesis.bin too");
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
    assert_eq!((p.snapshots_removed, p.blocks_removed, p.folders_unreadable), (1, 0, 1));
}

#[test]
fn an_unreadable_kept_older_version_holds_back_the_block_sweep() {
    // Pictures' first version is still within 30 days' retention, so it is
    // kept, and the newer complete one means its header decides nothing.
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
    assert_eq!((p.blocks_removed, p.folders_unreadable, p.headers_unreadable), (0, 0, 1));
}

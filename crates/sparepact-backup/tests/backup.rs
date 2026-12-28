use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

use sparepact_backup::{
    BackupOptions, BlockStore, DEFAULT_RETENTION_SECS, Entry, Repo, SnapshotHeader, TreeReader, backup,
    backup::skip_matches, prune, referenced_blocks, restore, store::parse_block_id, walk,
};
use sparepact_core::{EncodeOptions, MasterKey, suite::PARITY_SHARDS};
use sparepact_backup::{names::Rules, restore::restore_batched, scan};

/// "Now" for each test. Real time, because prune compares block ages (from
/// the block store) against the `now` it is given.
fn t0() -> i64 {
    std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}
const DAY: i64 = 86_400;

/// Small blocks so a modest test tree spans many of them; dedup everything.
fn opts() -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: 8 * 1024,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        device: Some("pc".into()),
        ..Default::default()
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

fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn make_tree(root: &Path) {
    write(root, "docs/a.txt", b"the quick brown fox jumps over the lazy dog\n");
    write(root, "docs/a-copy.txt", b"the quick brown fox jumps over the lazy dog\n");
    write(root, "docs/notes.md", &b"# Notes\nSparepact secret plans\n".repeat(500));
    write(root, "photos/big.bin", &random(300_000, 1));
    write(root, "empty.txt", b"");
    write(root, "x/y/z/deep.txt", b"deep");
    for i in 0..100 {
        write(root, &format!("small/f{i:03}.txt"), format!("small file {i}").as_bytes());
    }
    fs::create_dir_all(root.join("emptydir")).unwrap();
}

/// Relative path -> Some(content) for files, None for directories.
fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn go(root: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                go(root, &p, out);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    go(root, root, &mut out);
    out
}

fn listing(e: &Env, h: &SnapshotHeader) -> BTreeMap<String, Entry> {
    let mut out = BTreeMap::new();
    walk(&mut TreeReader::new(e.repo.store(), &e.key), &h.root, &mut |p, en| {
        out.insert(p.to_string(), en.clone());
    })
    .unwrap();
    out
}

fn touch(path: &Path, secs: u64) {
    File::options().write(true).open(path).unwrap().set_modified(UNIX_EPOCH + Duration::from_secs(secs)).unwrap();
}

struct Env {
    _tmp: tempfile::TempDir,
    src: PathBuf,
    out: PathBuf,
    repo: Repo,
    key: MasterKey,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let out = tmp.path().join("out");
    make_tree(&src);
    let repo = Repo::open(tmp.path().join("repo")).unwrap();
    Env { src, out, repo, key: MasterKey::generate(), _tmp: tmp }
}

fn restore_latest(e: &Env, to: &Path) {
    let r = e.repo.find("latest").unwrap();
    let h = e.repo.load_header(&e.key, &r).unwrap();
    let rs = restore(&e.repo, &e.key, &h, to, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
}

#[test]
fn full_backup_and_restore_roundtrip() {
    let e = env();
    let (r, h, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert_eq!((s.files, s.dirs), (106, 7));
    assert_eq!((h.files, h.dirs), (106, 7));
    assert!(s.deduplicated >= 1, "a-copy.txt should be deduplicated");
    assert!(s.new_data_blocks < 20, "106 files should pack into a few blocks, got {}", s.new_data_blocks);
    assert!(s.packed_bytes < h.bytes, "duplicate content must not be packed twice");

    assert_eq!(e.repo.load_header(&e.key, &r).unwrap(), h);
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!((rs.files, rs.verified, rs.dirs), (106, 106, 7));
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn unchanged_second_run_stores_nothing_at_all() {
    let e = env();
    let (r1, _, s1) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert!(s1.new_snapshot);
    let blocks = e.repo.store().list_blocks().unwrap().len();

    let (r2, _, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!(s2.unchanged, 106);
    assert_eq!((s2.new_data_blocks, s2.packed_bytes, s2.tree_bytes_written), (0, 0, 0));
    assert!(!s2.new_snapshot);
    assert_eq!(r2, r1);
    assert_eq!(e.repo.snapshots().unwrap().len(), 1);
    assert_eq!(e.repo.store().list_blocks().unwrap().len(), blocks);
}

#[test]
fn one_changed_file_rewrites_only_its_folder_path() {
    let e = env();
    let (_, _, s1) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.src, "x/y/z/deep.txt", b"DEEP");
    touch(&e.src.join("x/y/z/deep.txt"), 2_000_000_000);

    let (_, _, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!(s2.packed_files, 1);
    // x/y/z, x/y, x and the root are rewritten (plus the header); docs, photos,
    // small and emptydir are reused untouched.
    assert_eq!(s2.dirs_reused, 4);
    assert!(
        s2.tree_bytes_written * 10 < s1.tree_bytes_written,
        "tree rewrite {} should be a small fraction of the first {}",
        s2.tree_bytes_written,
        s1.tree_bytes_written
    );
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn changes_are_incremental_and_old_versions_stay_restorable() {
    let e = env();
    let before = tree(&e.src);
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();

    write(&e.src, "docs/a.txt", b"changed!");
    touch(&e.src.join("docs/a.txt"), 2_000_000_000);
    write(&e.src, "new/file.txt", &random(5_000, 9));
    fs::remove_file(e.src.join("photos/big.bin")).unwrap();

    let (_, _, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 3600).unwrap();
    assert_eq!(s2.packed_files, 2);
    assert_eq!(s2.packed_bytes, 8 + 5_000);
    restore_latest(&e, &e.out.join("latest"));
    assert_eq!(tree(&e.src), tree(&e.out.join("latest")));

    let h1 = e.repo.load_header(&e.key, &r1).unwrap();
    restore(&e.repo, &e.key, &h1, &e.out.join("first"), None).unwrap();
    assert_eq!(before, tree(&e.out.join("first")));
}

#[test]
fn moved_file_is_not_uploaded_again() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    fs::create_dir_all(e.src.join("archive")).unwrap();
    fs::rename(e.src.join("photos/big.bin"), e.src.join("archive/big.bin")).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!(s.packed_bytes, 0);
    assert_eq!(s.deduplicated, 1);
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn small_duplicates_are_stored_twice_large_ones_once() {
    let e = env();
    write(&e.src, "media/clip.bin", &random(40_000, 7));
    write(&e.src, "media/clip-copy.bin", &random(40_000, 7));
    let defaults = BackupOptions { block_len: 64 * 1024, tree_block_len: 8 * 1024, ..Default::default() };
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &defaults, t0()).unwrap();
    // The 40 KB copy is deduplicated; the 44-byte a-copy.txt is below the
    // 16 KB threshold and simply stored again.
    assert_eq!(s.deduplicated, 1);
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn prune_keeps_recent_snapshots_and_removes_old_data() {
    let e = env();
    // One clock reading: on a slow machine, seconds between calls would push
    // the day-15 prune past the expiry it checks.
    let t0 = t0();
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0).unwrap();
    fs::remove_file(e.src.join("photos/big.bin")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0 + DAY).unwrap();
    let blocks_before = e.repo.store().list_blocks().unwrap().len();

    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0 + 7 * DAY).unwrap();
    assert_eq!((p.snapshots_removed, p.blocks_removed), (0, 0));

    // The first snapshot was replaced on day 1, so it expires after day 15.
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0 + 15 * DAY).unwrap();
    assert_eq!(p.snapshots_removed, 0);
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0 + 16 * DAY).unwrap();
    assert_eq!(p.snapshots_removed, 1);
    // big.bin shares its first block with docs/ and its last with small/; the
    // 3 blocks in between hold nothing else and are freed.
    assert!(p.blocks_removed >= 3, "big.bin fully owns 3 blocks, removed {}", p.blocks_removed);
    assert_eq!(e.repo.store().list_blocks().unwrap().len(), blocks_before - p.blocks_removed);
    assert!(e.repo.find(&r1.id).is_err());

    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0 + 365 * DAY).unwrap();
    assert_eq!(p.snapshots_kept, 1);
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

/// A block nothing references yet (e.g. another device's backup in progress)
/// survives prune until it is older than the grace period.
#[test]
fn prune_spares_new_unreferenced_blocks() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let orphan = e.repo.store().put_block(&e.key, &mut &b"in-flight"[..], &opts().encode).unwrap();
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0()).unwrap();
    assert_eq!((p.blocks_removed, p.blocks_too_new), (0, 1));
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0() + 2 * DAY).unwrap();
    assert_eq!(p.blocks_removed, 1);
    assert!(!e.repo.store().block_dir(&orphan.block_id).exists());
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn deleted_file_survives_14_days_even_when_backups_are_far_apart() {
    let e = env();
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let original = fs::read(e.src.join("photos/big.bin")).unwrap();
    fs::remove_file(e.src.join("photos/big.bin")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 20 * DAY).unwrap();

    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0() + 20 * DAY + DAY / 2).unwrap();
    assert_eq!(p.snapshots_removed, 0);
    let h1 = e.repo.load_header(&e.key, &r1).unwrap();
    restore(&e.repo, &e.key, &h1, &e.out, Some("photos/big.bin")).unwrap();
    assert_eq!(fs::read(e.out.join("photos/big.bin")).unwrap(), original);

    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0() + 34 * DAY + DAY / 2).unwrap();
    assert_eq!(p.snapshots_removed, 1);
}

/// `referenced_blocks` names exactly the blocks prune keeps for a lone
/// snapshot, and fails once its header's block is gone.
#[test]
fn referenced_blocks_are_what_the_snapshot_needs() {
    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let want = referenced_blocks(&e.repo, &e.key, &r).unwrap();
    let all: std::collections::HashSet<String> =
        e.repo.store().list_blocks().unwrap().iter().map(|b| hex::encode(b.id)).collect();
    assert!(want.contains(&r.header.block));
    assert_eq!(want, all, "a lone snapshot uses every block of the repository");
    // Without its header block the snapshot can't be read at all.
    e.repo.store().delete_block(&parse_block_id(&r.header.block).unwrap()).unwrap();
    assert!(referenced_blocks(&e.repo, &e.key, &r).is_err());
}

#[test]
fn prune_reads_shared_folders_once() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.src, "docs/a.txt", b"v2");
    touch(&e.src.join("docs/a.txt"), 2_000_000_000);
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0() + 120).unwrap();
    // 8 folder nodes in the first snapshot; the second adds only new docs + root.
    assert_eq!(p.snapshots_kept, 2);
    assert_eq!(p.nodes_visited, 8 + 2);
}

/// Identical folders (here: empty ones) have the same node hash but each copy
/// is stored separately. With one node per tree block, prune must keep every
/// copy's block, not just the first one it visits.
#[test]
fn prune_keeps_blocks_of_identical_folders() {
    let e = env();
    for name in ["a", "b", "c", "d"] {
        fs::create_dir_all(e.src.join("same").join(name).join("cache")).unwrap();
    }
    let one_node_per_block = BackupOptions { tree_block_len: 1, ..opts() };
    backup(&e.repo, &e.key, &e.src, &one_node_per_block, t0()).unwrap();
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0() + 60).unwrap();
    assert_eq!(p.blocks_removed, 0, "prune deleted blocks a kept snapshot needs");
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn restores_with_six_pieces_missing_from_every_block() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    for b in e.repo.store().list_blocks().unwrap() {
        let dir = e.repo.store().block_dir(&b.id);
        for i in 0..PARITY_SHARDS {
            fs::remove_file(dir.join(format!("p{:02}.piece", i * 2))).unwrap();
        }
    }
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn partial_restore_of_a_folder_and_a_file() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore(&e.repo, &e.key, &h, &e.out, Some("docs")).unwrap();
    assert_eq!(rs.files, 3);
    let got = tree(&e.out);
    assert!(got.keys().all(|k| k == "docs" || k.starts_with("docs/")), "{:?}", got.keys());
    assert_eq!(got.get("docs/notes.md"), tree(&e.src).get("docs/notes.md"));

    let one = e.out.join("one");
    let rs = restore(&e.repo, &e.key, &h, &one, Some("x/y/z/deep.txt")).unwrap();
    assert_eq!(rs.files, 1);
    assert_eq!(fs::read(one.join("x/y/z/deep.txt")).unwrap(), b"deep");
    assert!(restore(&e.repo, &e.key, &h, &one, Some("nope/missing.txt")).is_err());
}

#[test]
fn listing_shows_every_entry() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let l = listing(&e, &h);
    assert_eq!(l.len(), 106 + 7);
    assert_eq!(l["photos/big.bin"].size, 300_000);
    assert!(l.contains_key("emptydir"));
}

#[test]
fn another_key_cannot_read_the_repository() {
    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert!(e.repo.load_header(&MasterKey::generate(), &r).is_err());
}

#[test]
fn repository_contains_no_readable_names_or_content() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let needles: [&[u8]; 5] = [b"docs", b"notes.md", b"Sparepact secret plans", b"quick brown fox", b"small file 42"];
    let mut stack = vec![e.repo.root().to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let bytes = fs::read(&p).unwrap();
            for n in needles {
                assert!(
                    !bytes.windows(n.len()).any(|w| w == n),
                    "{} contains {:?}",
                    p.display(),
                    String::from_utf8_lossy(n)
                );
            }
        }
    }
}

#[test]
fn unreadable_previous_snapshot_falls_back_to_a_full_backup() {
    let e = env();
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // Lose 7 of 16 pieces of the block holding the snapshot header.
    let dir = e.repo.store().block_dir(&parse_block_id(&r1.header.block).unwrap());
    for i in 0..7 {
        fs::remove_file(dir.join(format!("p{i:02}.piece"))).unwrap();
    }
    write(&e.src, "after.txt", b"written after the first backup");

    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!(s2.warnings.len(), 1, "{:?}", s2.warnings);
    assert!(s2.warnings[0].contains("unreadable"));
    assert!(s2.new_snapshot && h2.parent.is_none());
    assert_eq!(s2.unchanged, 0);
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

/// Rewrites `rel` with `data` (same size) and puts its modified time back,
/// as `rsync -t`, `cp -p`, `touch -r` or `robocopy` would.
#[cfg(any(unix, windows))]
fn rewrite_keeping_mtime(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    let before = fs::metadata(&p).unwrap();
    assert_eq!(before.len(), data.len() as u64);
    fs::write(&p, data).unwrap();
    File::options().write(true).open(&p).unwrap().set_modified(before.modified().unwrap()).unwrap();
    assert_eq!(fs::metadata(&p).unwrap().modified().unwrap(), before.modified().unwrap());
}

#[cfg(any(unix, windows))]
#[test]
fn same_size_rewrite_with_the_old_modified_time_is_backed_up() {
    let e = env();
    let (_, h1, s1) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert_eq!(s1.no_file_ids, 0);
    let a = &listing(&e, &h1)["docs/a.txt"];
    assert!(a.ino.is_some() && a.ctime_ns.is_some(), "file ID and change time recorded: {a:?}");
    rewrite_keeping_mtime(&e.src, "docs/a.txt", b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG\n");
    rewrite_keeping_mtime(&e.src, "photos/big.bin", &random(300_000, 2));

    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!((s.rechecked, s.rechecked_same), (2, 0));
    assert_eq!(s.packed_files, 2);
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

/// Changes only a file's metadata: `chmod 600`, or on Windows the
/// read-only attribute.
#[cfg(any(unix, windows))]
fn change_metadata(path: &Path, on: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(if on { 0o600 } else { 0o644 })).unwrap();
    }
    #[cfg(windows)]
    {
        let mut p = fs::metadata(path).unwrap().permissions();
        p.set_readonly(on);
        fs::set_permissions(path, p).unwrap();
    }
}

/// Only the change time moves (a `chmod`, a read-only attribute): every file
/// is read again, but nothing is stored again, small files included (they
/// aren't deduplicated).
#[cfg(any(unix, windows))]
#[test]
fn chmod_reads_files_again_but_stores_nothing() {
    let e = env();
    let o = BackupOptions { dedup_min_size: 16 * 1024, ..opts() };
    backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    let blocks = e.repo.store().list_blocks().unwrap().len();
    for i in 0..100 {
        change_metadata(&e.src.join(format!("small/f{i:03}.txt")), true);
    }

    let (_, _, s2) = backup(&e.repo, &e.key, &e.src, &o, t0() + 60).unwrap();
    assert_eq!((s2.rechecked, s2.rechecked_same), (100, 100));
    assert_eq!((s2.packed_files, s2.packed_bytes, s2.new_data_blocks), (0, 0, 0));
    assert_eq!(s2.unchanged, 6);
    let tree_blocks = e.repo.store().list_blocks().unwrap().len() - blocks;
    assert!(tree_blocks > 0, "the small/ folder node changes (modes and change times)");

    // The new change times were recorded: the next run reads nothing.
    let (_, _, s3) = backup(&e.repo, &e.key, &e.src, &o, t0() + 120).unwrap();
    assert_eq!((s3.rechecked, s3.unchanged, s3.tree_bytes_written), (0, 106, 0));
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
    // Read-only files would be left behind in the temp folder on Windows.
    for root in [&e.src, &e.out] {
        for i in 0..100 {
            change_metadata(&root.join(format!("small/f{i:03}.txt")), false);
        }
    }
}

/// A `chmod 000` moves the change time and makes the file unreadable: it
/// stays in the snapshot as before (0.2.20 kept it without reading), with a
/// warning, and is checked again once readable.
#[cfg(unix)]
#[test]
fn unreadable_file_on_recheck_keeps_the_previous_version() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let p = e.src.join("docs/notes.md");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&p).is_ok() {
        return; // running as root: permissions don't stop the read
    }

    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert_eq!((s2.rechecked, s2.rechecked_same, s2.packed_files, s2.skipped), (1, 0, 0, 0));
    assert_eq!(s2.warnings.len(), 1, "{:?}", s2.warnings);
    assert!(s2.warnings[0].starts_with("docs/notes.md: couldn't read it to check for changes"));
    let kept = &listing(&e, &h2)["docs/notes.md"];
    assert_eq!(kept.size, fs::metadata(&p).unwrap().len());
    assert_eq!(kept.mode, Some(0o000));

    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let (_, _, s3) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!((s3.rechecked, s3.rechecked_same, s3.packed_files), (1, 1, 0));
    assert!(s3.warnings.is_empty());
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
}

// Symbolic links (research/symlinks.md).

/// Makes a link the way this OS can; `false` when Windows doesn't allow it
/// (no Developer Mode, not an administrator): the test then has nothing to do.
fn link(target: &str, at: &Path, dir: bool) -> bool {
    #[cfg(unix)]
    {
        let _ = dir;
        std::os::unix::fs::symlink(target, at).unwrap();
        true
    }
    #[cfg(windows)]
    {
        let t = target.replace('/', "\\");
        let r = if dir { std::os::windows::fs::symlink_dir(t, at) } else { std::os::windows::fs::symlink_file(t, at) };
        match r {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(1314) => {
                eprintln!("skipped: this Windows doesn't let programs make links");
                false
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn target_of(p: &Path) -> String {
    assert!(fs::symlink_metadata(p).unwrap().file_type().is_symlink(), "{} is not a link", p.display());
    fs::read_link(p).unwrap().to_string_lossy().replace('\\', "/")
}

/// Relative, folder, nowhere and outside links in `e.src`, with `outside` a
/// folder beside it holding `secret.txt`. `false`: links can't be made here.
fn with_links(e: &Env) -> bool {
    let outside = e.src.parent().unwrap().join("outside");
    write(&outside, "secret.txt", b"not part of the backup");
    let outside_file = outside.join("secret.txt").to_string_lossy().replace('\\', "/");
    link("a.txt", &e.src.join("docs/to-a"), false)
        && link("../x/y", &e.src.join("docs/to-y"), true)
        && link("nowhere/at/all", &e.src.join("docs/dangling"), false)
        && link(&outside_file, &e.src.join("docs/outside"), false)
}

#[test]
fn links_are_backed_up_and_restored_as_links() {
    let e = env();
    if !with_links(&e) {
        return;
    }
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert_eq!((s.links, s.skipped, s.files), (4, 0, 106), "{:?}", h.skipped);
    let l = listing(&e, &h);
    let to_y = l["docs/to-y"].link.clone().unwrap();
    assert_eq!((to_y.target.as_str(), to_y.dir), ("../x/y", true));
    assert!(!l["docs/dangling"].link.as_ref().unwrap().dir);
    // Nothing of the link's own metadata, no content.
    let d = &l["docs/to-a"];
    assert_eq!((d.size, d.hash.as_str(), d.extents.len(), d.mode, d.attrs, d.ino), (0, "", 0, None, None, None));

    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!((rs.links, rs.files, rs.verified), (4, 106, 106));
    for name in ["to-a", "to-y", "dangling", "outside"] {
        assert_eq!(target_of(&e.out.join("docs").join(name)), target_of(&e.src.join("docs").join(name)), "{name}");
    }
    assert_eq!(fs::read(e.out.join("docs/to-a")).unwrap(), fs::read(e.src.join("docs/a.txt")).unwrap(), "followed after restore");
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(e.out.join("docs/to-a")).unwrap().modified().unwrap(),
        fs::symlink_metadata(e.src.join("docs/to-a")).unwrap().modified().unwrap(),
        "the link's own time"
    );

    // One link alone, as the app's "restore this" does.
    let one = e.out.parent().unwrap().join("one");
    let rs = restore(&e.repo, &e.key, &h, &one, Some("docs/to-y")).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!((rs.links, rs.files), (1, 0));
    assert_eq!(target_of(&one.join("docs/to-y")), "../x/y");
}

#[test]
fn restoring_a_link_never_touches_what_it_points_at() {
    let e = env();
    if !with_links(&e) {
        return;
    }
    let secret = e.src.parent().unwrap().join("outside/secret.txt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    }
    touch(&secret, 1_000_000_000);
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let before = fs::metadata(&secret).unwrap();
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    let after = fs::metadata(&secret).unwrap();
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    assert_eq!(after.permissions(), before.permissions());
    assert_eq!(fs::read(&secret).unwrap(), b"not part of the backup");
}

#[test]
fn unchanged_links_reuse_their_folder_and_a_changed_one_is_stored_again() {
    let e = env();
    if !with_links(&e) {
        return;
    }
    let (_, h1, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    assert!(!s.new_snapshot, "nothing changed");
    fs::remove_file(e.src.join("docs/to-a")).unwrap();
    link("notes.md", &e.src.join("docs/to-a"), false);
    let (_, h2, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert!(s.new_snapshot);
    assert_eq!(listing(&e, &h2)["docs/to-a"].link.as_ref().unwrap().target, "notes.md");
    assert_eq!(listing(&e, &h1)["docs/to-a"].link.as_ref().unwrap().target, "a.txt");
}

#[test]
fn a_link_and_a_file_in_its_place_are_never_taken_for_each_other() {
    let e = env();
    if !link("a.txt", &e.src.join("docs/swap"), false) {
        return;
    }
    let (_, h1, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // An empty file where the link was, with the link's time: size 0 and the
    // same modified time, yet not the link.
    let t = fs::symlink_metadata(e.src.join("docs/swap")).unwrap().modified().unwrap();
    fs::remove_file(e.src.join("docs/swap")).unwrap();
    File::create(e.src.join("docs/swap")).unwrap().set_modified(t).unwrap();
    let (_, h2, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    let f = &listing(&e, &h2)["docs/swap"];
    assert!(f.link.is_none());
    assert_eq!(f.hash, blake3::hash(b"").to_hex().as_str());
    // And back: a link where the file was.
    fs::remove_file(e.src.join("docs/swap")).unwrap();
    link("a.txt", &e.src.join("docs/swap"), false);
    let (_, h3, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!(listing(&e, &h3)["docs/swap"].link, listing(&e, &h1)["docs/swap"].link);
}

#[test]
fn unchanged_links_are_no_pending_change() {
    use sparepact_backup::hold::pending;
    let e = env();
    if !with_links(&e) {
        return;
    }
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.is_empty(), "{p:?}");
    fs::remove_file(e.src.join("docs/to-a")).unwrap();
    link("notes.md", &e.src.join("docs/to-a"), false);
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert_eq!((p.files, p.bytes, p.removed), (1, 0, 0), "{p:?}");
}

#[test]
fn links_already_in_the_restore_folder_are_left_and_names_they_meet_kept() {
    let e = env();
    if !with_links(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // A file of mine where a link of the backup goes, and a link of mine
    // pointing outside where a folder of the backup goes.
    write(&e.out, "docs/to-a", b"mine");
    let elsewhere = e.out.parent().unwrap().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    link(&elsewhere.to_string_lossy().replace('\\', "/"), &e.out.join("x"), true);
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(s.conflicts.is_empty(), "no question about a link: {:?}", s.conflicts);
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(fs::read(e.out.join("docs/to-a")).unwrap(), b"mine");
    assert_eq!(target_of(&e.out.join("docs/to-a (2)")), "a.txt");
    assert_eq!(fs::read(e.out.join("x (2)/y/z/deep.txt")).unwrap(), b"deep");
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0, "nothing written through my link");
    // Again: every link is there already. (The folder meeting my link is
    // numbered again, `x (3)`, as a folder meeting a file always has been.)
    let again = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(again.failed.is_empty(), "{:?}", again.failed);
    let x = format!("{}x:", std::path::MAIN_SEPARATOR);
    assert!(again.renamed.iter().all(|r| r.contains(&x)), "{:?}", again.renamed);
    assert_eq!(again.links, 4);
    assert!(!e.out.join("docs/to-a (3)").exists());
}

#[cfg(windows)]
#[test]
fn junctions_are_reported_not_followed() {
    let e = env();
    let st = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(e.src.join("junction"))
        .arg(e.src.join("x"))
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert_eq!((s.links, s.skipped), (0, 1));
    assert!(h.skipped[0].starts_with("junction: a junction"), "{:?}", h.skipped);
    assert!(!listing(&e, &h).contains_key("junction"));
}

#[cfg(windows)]
#[test]
fn windows_own_junctions_are_left_out_quietly() {
    // Like Documents' My Music, My Pictures and My Videos: hidden and system.
    let e = env();
    let run = |args: &[&std::ffi::OsStr]| {
        let st = std::process::Command::new("cmd").arg("/C").args(args).output().unwrap();
        assert!(st.status.success(), "{st:?}");
    };
    let link = e.src.join("My Music");
    run(&["mklink".as_ref(), "/J".as_ref(), link.as_os_str(), e.src.join("x").as_os_str()]);
    // /L: the link's own attributes, not its target's.
    run(&["attrib".as_ref(), "+H".as_ref(), "+S".as_ref(), "/L".as_ref(), link.as_os_str()]);
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert_eq!((s.links, s.skipped, s.excluded), (0, 0, 1), "{:?}", h.skipped);
    assert!(h.skipped.is_empty(), "{:?}", h.skipped);
    assert!(!listing(&e, &h).contains_key("My Music"));
    // Nothing for the small-change check to send either.
    let p = sparepact_backup::hold::pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.is_empty(), "{p:?}");
}

#[test]
fn many_files_restore_in_batches() {
    let e = env();
    for i in 0..5_000 {
        write(&e.src, &format!("many/d{:02}/f{i:05}.txt", i % 50), format!("{i}").as_bytes());
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // Small batches, so the restore crosses batch boundaries.
    fs::create_dir_all(&e.out).unwrap();
    let rs = restore_batched(&e.repo, &e.key, &h, &e.out, None, Rules::probe(&e.out), 2048, None).unwrap();
    assert!(rs.failed.is_empty());
    assert_eq!(rs.verified, 5_106);
    assert_eq!(tree(&e.src), tree(&e.out));
}

/// After incremental backups, a block holds files from all over the folder:
/// a full restore must still rebuild each data block once (it rebuilt them
/// once per batch, up to 2.7x, with batches of ~2,000 files).
#[test]
fn a_full_restore_rebuilds_each_block_once_after_incremental_backups() {
    let e = env();
    for i in 0..3_000 {
        write(&e.src, &format!("many/d{:02}/f{i:05}.txt", i % 30), format!("file {i}").as_bytes());
    }
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // Ten hourly runs, each changing 100 files spread over every folder.
    let mut h = None;
    for run in 1..=10 {
        for i in (run..3_000).step_by(30) {
            write(&e.src, &format!("many/d{:02}/f{i:05}.txt", i % 30), format!("file {i} run {run}").as_bytes());
        }
        h = Some(backup(&e.repo, &e.key, &e.src, &opts(), t0() + run as i64 * 3600).unwrap().1);
    }
    let h = h.unwrap();
    let blocks: std::collections::HashSet<String> =
        listing(&e, &h).values().flat_map(|en| en.extents.iter().map(|x| x.block.clone())).collect();
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(rs.block_decodes, blocks.len(), "each of {} data blocks once", blocks.len());
    assert_eq!(tree(&e.src), tree(&e.out));

    // With small batches the same restore rebuilds blocks again: the case
    // this guards against.
    let again = e.out.join("../out-small");
    fs::create_dir_all(&again).unwrap();
    let rs = restore_batched(&e.repo, &e.key, &h, &again, None, Rules::probe(&again), 512, None).unwrap();
    assert!(rs.block_decodes > blocks.len(), "{} decodes for {} blocks", rs.block_decodes, blocks.len());
}

// ---- Automatic backups: skip list and checkpoints (docs/research/automatic-backups.md) ----

#[test]
fn skip_patterns_match_names_and_paths() {
    assert!(skip_matches(".DS_Store", "photos/.DS_Store"));
    assert!(skip_matches("*.tmp", "a/b/c.tmp") && !skip_matches("*.tmp", "a/b/c.tmp.keep"));
    assert!(skip_matches("node_modules", "web/node_modules"));
    assert!(skip_matches("~$*", "docs/~$report.docx"));
    assert!(skip_matches("build/*.o", "build/x.o") && !skip_matches("build/*.o", "src/build/x.o"));
    assert!(skip_matches("**/cache", "a/b/cache") && skip_matches("logs/**", "logs/2026/x.log"));
    assert!(skip_matches("*", "anything") && !skip_matches("", "x"), "an empty pattern skips nothing");
    assert!(!skip_matches("target", "targets") && !skip_matches("tar?et", "tar/et"));
}

#[test]
fn skipped_by_pattern_is_left_out_and_counted() {
    let e = env();
    write(&e.src, "keep/a.txt", b"keep me");
    write(&e.src, "keep/.DS_Store", b"junk");
    write(&e.src, "web/node_modules/lib.js", b"junk");
    write(&e.src, "notes.tmp", b"junk");
    write(&e.src, "secret/key.pem", b"mine");
    let o = BackupOptions { builtin_skips: true, skip: vec!["secret".into()], ..opts() };
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    assert_eq!(s.excluded, 4, "{s:?}");
    assert_eq!(s.skipped, 0);
    let names: Vec<String> = listing(&e, &h).keys().cloned().collect();
    assert!(names.iter().any(|n| n.ends_with("a.txt")));
    assert!(!names.iter().any(|n| n.contains("node_modules") || n.contains("DS_Store") || n.contains("secret") || n.ends_with(".tmp")), "{names:?}");
}

/// The live counters end where the run's totals end, so the last run's
/// totals tell how far a run is: a first backup, an unchanged one (nothing
/// read, every folder reused), and one with skipped junk and a link.
#[test]
fn progress_counts_what_the_stats_count() {
    let e = env();
    write(&e.src, "docs/a.txt", &random(70_000, 1));
    write(&e.src, "docs/deep/b.bin", &random(3_000, 2));
    write(&e.src, "c.txt", b"small");
    write(&e.src, "web/node_modules/lib.js", b"junk");
    #[cfg(unix)]
    std::os::unix::fs::symlink("c.txt", e.src.join("link")).unwrap();
    let progress = std::sync::Arc::new(sparepact_backup::BackupProgress::default());
    let o = BackupOptions { builtin_skips: true, progress: Some(progress.clone()), ..opts() };
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    let first = (s.files, s.bytes);
    assert_eq!(progress.get(), first, "{s:?}");
    assert!(progress.is_checked(), "the walk is done when the run returns");
    assert!(s.excluded >= 1 && first.1 >= 73_005, "{s:?}");
    // Unchanged: nothing is read, yet every file is still counted.
    let again = std::sync::Arc::new(sparepact_backup::BackupProgress::default());
    let o = BackupOptions { progress: Some(again.clone()), ..o };
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &o, t0() + 60).unwrap();
    assert_eq!((s.unchanged, s.packed_files), (s.files, 0), "{s:?}");
    assert_eq!(again.get(), first);
    assert!(again.is_checked(), "an unchanged run is checked too");
}

#[test]
fn restore_progress_counts_what_the_stats_count() {
    let e = env();
    write(&e.src, "big.bin", &random(3 * opts().block_len as usize, 3));
    write(&e.src, "empty.txt", b"");
    #[cfg(unix)]
    std::os::unix::fs::symlink("big.bin", e.src.join("link")).unwrap();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // Small batches: the counts carry across them, and each batch is read back.
    static MARKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn mark() -> u64 {
        MARKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }
    let p = sparepact_backup::RestoreProgress { mark: Some(mark), ..Default::default() };
    fs::create_dir_all(&e.out).unwrap();
    let rs = restore_batched(&e.repo, &e.key, &h, &e.out, None, Rules::probe(&e.out), 2, Some(&p)).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    let first = (rs.files, rs.bytes);
    assert!(first.1 >= 3 * opts().block_len, "{rs:?}");
    assert_eq!(p.get(), first);
    assert_eq!(p.planned(), first);
    assert_eq!(p.checked.load(std::sync::atomic::Ordering::Relaxed), rs.files);
    assert!(p.is_planned() && !p.is_checking());
    assert_eq!(p.block(), None, "no block left in flight");
    // The mark is read as each data block starts.
    let marks = MARKS.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(marks, rs.block_decodes as u64, "{rs:?}");
    assert_eq!(p.block_mark.load(std::sync::atomic::Ordering::Relaxed), marks);

    // Into the same folder again: every file is already there, and counted.
    let again = sparepact_backup::RestoreProgress::default();
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    let rs = sparepact_backup::restore_choosing_watched(&e.repo, &e.key, &h, &e.out, None, &s, &[], Some(&again)).unwrap();
    assert_eq!((rs.unchanged, rs.files, rs.bytes), (first.0, first.0, first.1), "{rs:?}");
    assert_eq!(again.get(), first);
    assert_eq!(again.planned(), first);
    assert!(again.is_planned());

    // Without a counter a restore is the same.
    assert_eq!(restore(&e.repo, &e.key, &h, &e.out.join("../out3"), None).unwrap().files, first.0);
}

/// Fails every block after the first `limit`: an interrupted backup.
struct Flaky<'a> {
    inner: &'a dyn BlockStore,
    limit: usize,
    used: std::cell::Cell<usize>,
}

impl BlockStore for Flaky<'_> {
    fn begin_block(
        &self,
        key: &MasterKey,
        opts: &EncodeOptions,
        kind: sparepact_backup::BlockKind,
    ) -> anyhow::Result<Box<dyn sparepact_backup::BlockSink + '_>> {
        self.used.set(self.used.get() + 1);
        if self.used.get() > self.limit {
            anyhow::bail!("network gone");
        }
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<sparepact_core::DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &sparepact_backup::store::BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<sparepact_backup::BlockListing>> {
        self.inner.list_blocks()
    }
}

#[test]
fn an_interrupted_backup_resumes_from_its_checkpoint() {
    let e = env();
    fs::remove_dir_all(&e.src).unwrap();
    for i in 0..40 {
        write(&e.src, &format!("d{}/f{i:02}.bin", i % 4), &random(30_000, i + 10));
    }
    let o = BackupOptions { checkpoint_bytes: 100_000, ..opts() };
    // First run dies part-way, after a few checkpoints.
    let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
    let flaky_repo = Repo::new(Flaky { inner: e.repo.store(), limit: 12, used: Default::default() }, index);
    let err = backup(&flaky_repo, &e.key, &e.src, &o, t0()).unwrap_err();
    assert!(format!("{err:#}").contains("network gone"));
    let snaps = e.repo.snapshots().unwrap();
    assert!(!snaps.is_empty(), "checkpoints were saved");
    let last = e.repo.load_header(&e.key, snaps.last().unwrap()).unwrap();
    assert!(last.partial && last.files > 0 && last.files < 40, "{} files", last.files);

    // The next run finishes, uploading only what wasn't done.
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    assert!(!h.partial && h.files == 40);
    assert!(s.unchanged >= last.files, "finished files reused: {} of {}", s.unchanged, last.files);
    assert_eq!(s.packed_files + s.unchanged + s.deduplicated, 40);
    let snaps = e.repo.snapshots().unwrap();
    assert!(snaps.windows(2).all(|w| w[0].created < w[1].created), "strictly ordered");
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));

    // A run with nothing changed writes nothing.
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    assert!(!s.new_snapshot);

    // Prune always keeps the last complete snapshot.
    prune(&e.repo, &e.key, 0, t0() + 10 * DAY).unwrap();
    let left = e.repo.snapshots().unwrap();
    assert!(left.iter().any(|r| !e.repo.load_header(&e.key, r).unwrap().partial));
}

// Restore on every OS (docs/research/restore-every-os.md). The "as if onto"
// tests give the restore another disk's name rules; the real Windows and
// macOS runs are in the lab.

#[cfg(unix)]
use sparepact_backup::restore::restore_with;

#[cfg(unix)]
const ONTO_WINDOWS: Rules = Rules { windows: true, fold_case: true, fold_unicode: false, drops_trailing_dots: true };
#[cfg(unix)]
const ONTO_MAC: Rules = Rules { windows: false, fold_case: true, fold_unicode: true, drops_trailing_dots: false };
#[cfg(unix)]
const NFC: &str = "caf\u{e9}.txt";
#[cfg(unix)]
const NFD: &str = "cafe\u{301}.txt";

#[cfg(unix)]
/// Names Linux can create and other disks can't all hold. False where the
/// source disk itself folds names (a Mac): the test can't make its backup
/// there, and the lab restores one made on Linux instead.
#[must_use]
fn awkward(e: &Env) -> bool {
    for (i, name) in [r"a\b", "a:b", "aux.txt", "x.", "File", "file", NFC, NFD, "plain.txt"].iter().enumerate() {
        write(&e.src, &format!("awk/{name}"), format!("content {i} of {name}").as_bytes());
    }
    if fs::read_dir(e.src.join("awk")).unwrap().count() < 9 {
        eprintln!("this disk folds names, so it can't hold the fixture: skipping");
        return false;
    }
    // 1960-01-01: before 1970, stored as negative seconds.
    File::options()
        .write(true)
        .open(e.src.join("awk/plain.txt"))
        .unwrap()
        .set_modified(UNIX_EPOCH - Duration::from_secs(315_619_200))
        .unwrap();
    true
}

#[cfg(unix)]
fn content(dir: &Path, name: &str) -> String {
    String::from_utf8(fs::read(dir.join(name)).unwrap()).unwrap()
}

#[cfg(unix)]
#[test]
fn awkward_names_restore_unchanged_on_linux() {
    let e = env();
    if !awkward(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty() && rs.renamed.is_empty() && rs.warnings.is_empty(), "{rs:?}");
    assert_eq!(tree(&e.src), tree(&e.out));
    let t = fs::metadata(e.out.join("awk/plain.txt")).unwrap().modified().unwrap();
    assert_eq!(t, UNIX_EPOCH - Duration::from_secs(315_619_200));
}

#[cfg(unix)]
#[test]
fn awkward_names_as_if_onto_windows() {
    let e = env();
    if !awkward(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore_with(&e.repo, &e.key, &h, &e.out, Some("awk"), ONTO_WINDOWS).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!((rs.files, rs.verified), (9, 9));
    let awk = e.out.join("awk");
    let mut got: Vec<_> = fs::read_dir(&awk).unwrap().map(|d| d.unwrap().file_name().into_string().unwrap()).collect();
    got.sort();
    let mut want = ["a_b", "a_b (2)", "aux_.txt", "x_", "File", "file (2)", NFC, NFD, "plain.txt"].map(String::from);
    want.sort();
    assert_eq!(got, want);
    // Each file's content is the one from its own original name.
    assert_eq!(content(&awk, "aux_.txt"), "content 2 of aux.txt");
    assert_eq!(content(&awk, "x_"), "content 3 of x.");
    assert_eq!(content(&awk, "file (2)"), "content 5 of file");
    let ab = [content(&awk, "a_b"), content(&awk, "a_b (2)")];
    assert!(ab.contains(&r"content 0 of a\b".to_string()) && ab.contains(&"content 1 of a:b".to_string()), "{ab:?}");
    // Five renames, each listed with why.
    assert_eq!(rs.renamed.len(), 5, "{:#?}", rs.renamed);
    assert!(rs.renamed.iter().any(|r| r.contains("aux.txt") && r.contains("\"aux_.txt\"") && r.contains("can't use")));
    assert!(rs.renamed.iter().any(|r| r.ends_with("file: restored as \"file (2)\" (another file or folder has the same name on this disk)")));
}

#[cfg(unix)]
#[test]
fn unicode_forms_as_if_onto_a_mac() {
    let e = env();
    if !awkward(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore_with(&e.repo, &e.key, &h, &e.out, None, ONTO_MAC).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    let awk = e.out.join("awk");
    // Both kept: one under its own name, the other numbered.
    let (a, b) = ("caf\u{e9} (2).txt", "cafe\u{301} (2).txt");
    assert!(awk.join(NFC).exists() || awk.join(NFD).exists());
    assert!(awk.join(a).exists() || awk.join(b).exists(), "{:?}", rs.renamed);
    // `\` and `:` stay as they are; only names that clash change.
    assert!(awk.join(r"a\b").exists() && awk.join("a:b").exists() && awk.join("aux.txt").exists());
    assert_eq!(rs.renamed.len(), 2, "{:#?}", rs.renamed); // file (2), and the second café
}

#[test]
fn files_already_in_the_restore_folder_are_kept() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.out, "docs/a.txt", b"mine");
    write(&e.out, "photos/other.bin", b"also mine");
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(fs::read(e.out.join("docs/a.txt")).unwrap(), b"mine");
    assert_eq!(fs::read(e.out.join("docs/a (2).txt")).unwrap(), fs::read(e.src.join("docs/a.txt")).unwrap());
    assert_eq!(fs::read(e.out.join("photos/other.bin")).unwrap(), b"also mine");
    assert_eq!(fs::read(e.out.join("photos/big.bin")).unwrap(), fs::read(e.src.join("photos/big.bin")).unwrap());
    assert_eq!(rs.renamed.len(), 1, "{:?}", rs.renamed);
    assert_eq!(rs.verified, rs.files);

    // The single-item loop follows the same rule: `a (2).txt` holds the
    // backup's content now, so nothing new is made.
    let rs = restore(&e.repo, &e.key, &h, &e.out, Some("docs/a.txt")).unwrap();
    assert_eq!(fs::read(e.out.join("docs/a.txt")).unwrap(), b"mine");
    assert!(!e.out.join("docs/a (3).txt").exists());
    assert_eq!((rs.unchanged, rs.renamed.len()), (1, 0));
}

#[test]
fn restoring_again_into_the_same_folder_only_fills_in_what_differs() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let first = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(first.unchanged, 0);
    // Then one file is lost and one changed.
    fs::remove_file(e.out.join("x/y/z/deep.txt")).unwrap();
    fs::write(e.out.join("docs/a.txt"), b"edited since").unwrap();
    let again = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(again.failed.is_empty(), "{:?}", again.failed);
    assert_eq!((again.files, again.verified, again.unchanged), (106, 106, 104));
    assert_eq!(fs::read(e.out.join("x/y/z/deep.txt")).unwrap(), b"deep");
    assert_eq!(fs::read(e.out.join("docs/a.txt")).unwrap(), b"edited since");
    assert_eq!(fs::read(e.out.join("docs/a (2).txt")).unwrap(), fs::read(e.src.join("docs/a.txt")).unwrap());
    assert_eq!(again.renamed.len(), 1, "{:?}", again.renamed);
    // A third run finds everything there, the edited file's copy included.
    let third = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!((third.unchanged, third.renamed.len()), (106, 0), "{:?}", third.renamed);
    assert!(!e.out.join("docs/a (3).txt").exists());
    // The single-item loop too.
    let one = restore(&e.repo, &e.key, &h, &e.out, Some("x/y/z/deep.txt")).unwrap();
    assert_eq!((one.files, one.unchanged), (1, 1));
}

#[cfg(unix)]
#[test]
fn one_entry_that_cant_be_created_doesnt_stop_the_restore() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let locked = e.out.join("docs");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    if File::create(locked.join("probe")).is_ok() {
        eprintln!("running as root: a read-only folder doesn't block, skipping");
        return;
    }
    let rs = restore(&e.repo, &e.key, &h, &e.out, None);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let rs = rs.unwrap();
    // docs holds 3 files: each listed once, and everything else restored.
    assert_eq!(rs.failed.len(), 3, "{:#?}", rs.failed);
    assert!(rs.failed.iter().all(|f| f.contains("/docs/") && f.contains("file not restored")), "{:#?}", rs.failed);
    assert_eq!((rs.files, rs.verified), (103, 103));
    assert_eq!(fs::read(e.out.join("x/y/z/deep.txt")).unwrap(), b"deep");
    assert!(rs.renamed.is_empty(), "{:?}", rs.renamed);
}

#[cfg(unix)]
#[test]
fn a_folder_that_cant_be_created_skips_only_what_is_inside_it() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let x = e.out.join("x");
    fs::create_dir_all(&x).unwrap();
    fs::set_permissions(&x, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::create_dir(x.join("probe")).is_ok() {
        eprintln!("running as root, skipping");
        return;
    }
    let rs = restore(&e.repo, &e.key, &h, &e.out, None);
    fs::set_permissions(&x, fs::Permissions::from_mode(0o700)).unwrap();
    let rs = rs.unwrap();
    assert_eq!(rs.failed.len(), 1, "{:#?}", rs.failed);
    assert!(rs.failed[0].contains("/x/y: folder not restored") && rs.failed[0].contains("nothing inside it"), "{}", rs.failed[0]);
    assert_eq!(rs.files, 105);
}

#[test]
fn folder_times_come_back() {
    let e = env();
    touch(&e.src.join("x/y/z/deep.txt"), 1_500_000_000);
    for (dir, secs) in [("x/y/z", 1_400_000_000), ("x", 1_300_000_000), ("emptydir", 1_200_000_000)] {
        set_dir_time(&e.src.join(dir), secs);
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.warnings.is_empty(), "{:?}", rs.warnings);
    for (dir, secs) in [("x/y/z", 1_400_000_000), ("x", 1_300_000_000), ("emptydir", 1_200_000_000)] {
        let t = fs::metadata(e.out.join(dir)).unwrap().modified().unwrap();
        assert_eq!(t, UNIX_EPOCH + Duration::from_secs(secs), "{dir}");
    }
}

fn set_dir_time(dir: &Path, secs: u64) {
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        File::options().access_mode(0x100).custom_flags(0x0200_0000).open(dir).unwrap().set_modified(t).unwrap();
    }
    #[cfg(not(windows))]
    File::open(dir).unwrap().set_modified(t).unwrap();
}

// Conflicts: found first, then answered (restore-every-os.md, decision 2).

use sparepact_backup::{Keep, NOTES_NAME, restore_choosing};

#[test]
fn conflicts_are_found_before_anything_is_written() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // Into a folder that isn't there: nothing found, nothing made.
    let s = scan(&e.repo, &e.key, &h, &e.out.join("new"), None).unwrap();
    assert!(s.conflicts.is_empty() && !e.out.join("new").exists());

    write(&e.out, "docs/a.txt", b"mine");
    write(&e.out, "docs/notes.md", fs::read(e.src.join("docs/notes.md")).unwrap().as_slice());
    let before = tree(&e.out);
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(tree(&e.out), before, "a scan writes nothing");
    assert_eq!(s.conflicts.len(), 1, "{:#?}", s.conflicts);
    let c = &s.conflicts[0];
    assert_eq!((c.path.as_str(), c.size, c.other_size, c.in_backup), ("docs/a.txt", 44, 4, false));
    assert_eq!((Path::new(&c.other), c.both_name.as_str()), (e.out.join("docs/a.txt").as_path(), "a (2).txt"));
    assert!(c.other_modified.is_some());
    // The same for one file.
    let s = scan(&e.repo, &e.key, &h, &e.out, Some("docs/a.txt")).unwrap();
    assert_eq!(s.conflicts.len(), 1);
}

#[test]
fn replace_keep_the_one_there_or_keep_both() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    for f in ["docs/a.txt", "docs/notes.md", "photos/big.bin"] {
        write(&e.out, f, b"mine");
    }
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    let paths: Vec<_> = s.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, ["docs/a.txt", "docs/notes.md", "photos/big.bin"]);
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, None, &s, &[Keep::This, Keep::Other, Keep::Both]).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    // Replaced: the backup's content under the name there, no copy left beside it.
    assert_eq!(fs::read(e.out.join("docs/a.txt")).unwrap(), fs::read(e.src.join("docs/a.txt")).unwrap());
    assert!(!e.out.join("docs/a (2).txt").exists());
    let t = |p: &Path| fs::metadata(p).unwrap().modified().unwrap();
    assert_eq!(t(&e.out.join("docs/a.txt")), t(&e.src.join("docs/a.txt")));
    // Kept the one there: the backup's isn't restored.
    assert_eq!(fs::read(e.out.join("docs/notes.md")).unwrap(), b"mine");
    assert!(!e.out.join("docs/notes (2).md").exists());
    // Both.
    assert_eq!(fs::read(e.out.join("photos/big.bin")).unwrap(), b"mine");
    assert_eq!(fs::read(e.out.join("photos/big (2).bin")).unwrap(), fs::read(e.src.join("photos/big.bin")).unwrap());

    assert_eq!((rs.files, rs.verified, rs.not_chosen), (105, 105, 1));
    assert_eq!(rs.choices.len(), 2, "{:#?}", rs.choices);
    assert!(rs.choices.iter().any(|c| c.ends_with("a.txt: replaced with the backup's, as you chose")), "{:#?}", rs.choices);
    assert!(rs.choices.iter().any(|c| c.ends_with("notes.md: not restored; you kept the one already in the folder")), "{:#?}", rs.choices);
    assert_eq!(rs.renamed.len(), 1, "only keep-both renames: {:?}", rs.renamed);

    // The notes file lists all of it, and says what was restored.
    let notes = rs.notes.clone().unwrap();
    assert_eq!(notes, e.out.join(NOTES_NAME));
    let text = fs::read_to_string(&notes).unwrap();
    assert!(text.starts_with("Sparepact restore notes"), "{text}");
    assert!(text.contains(&format!("(snapshot {})", h.id)) && text.contains("105 files, 105 of them verified"), "{text}");
    assert!(text.contains("Restored under new names (1):") && text.contains("Your choices (2):"), "{text}");
    assert!(!text.contains("Not restored or not verified"), "{text}");
    assert!(rs.lines().last().unwrap().starts_with("this list is also in "));
}

#[test]
fn a_file_there_that_changed_after_the_scan_is_never_overwritten_unasked() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.out, "docs/a.txt", b"mine");
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    // A file appears after the scan: nobody was asked about it, so both are kept.
    write(&e.out, "docs/notes.md", b"new since");
    // The file the user chose to replace is gone: the backup's goes under its own name.
    fs::remove_file(e.out.join("docs/a.txt")).unwrap();
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, None, &s, &[Keep::This]).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(fs::read(e.out.join("docs/notes.md")).unwrap(), b"new since");
    assert_eq!(fs::read(e.out.join("docs/notes (2).md")).unwrap(), fs::read(e.src.join("docs/notes.md")).unwrap());
    assert_eq!(fs::read(e.out.join("docs/a.txt")).unwrap(), fs::read(e.src.join("docs/a.txt")).unwrap());
}

#[test]
fn identical_files_the_scan_hashed_are_not_hashed_again_unless_changed() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(s.conflicts.is_empty());
    // Changed after the scan, same size: no longer trusted as the backup's.
    fs::write(e.out.join("x/y/z/deep.txt"), b"DEEP").unwrap();
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, None, &s, &[]).unwrap();
    assert_eq!((rs.files, rs.unchanged), (106, 105));
    assert_eq!(fs::read(e.out.join("x/y/z/deep (2).txt")).unwrap(), b"deep");
}

#[test]
fn one_file_restored_with_a_choice() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.out, "x/y/z/deep.txt", b"mine");
    let s = scan(&e.repo, &e.key, &h, &e.out, Some("x/y/z/deep.txt")).unwrap();
    assert_eq!(s.conflicts[0].path, "x/y/z/deep.txt");
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, Some("x/y/z/deep.txt"), &s, &[Keep::This]).unwrap();
    assert_eq!((rs.files, rs.verified, rs.choices.len()), (1, 1, 1));
    assert_eq!(fs::read(e.out.join("x/y/z/deep.txt")).unwrap(), b"deep");
    assert!(fs::read_to_string(e.out.join(NOTES_NAME)).unwrap().contains("Restored \"x/y/z/deep.txt\" from the backup of"));
}

#[test]
fn notes_from_an_earlier_restore_are_kept() {
    let e = env();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.out, "docs/a.txt", b"mine");
    let first = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(first.notes.as_deref(), Some(e.out.join(NOTES_NAME).as_path()));
    fs::write(e.out.join("docs/a (2).txt"), b"edited").unwrap();
    let again = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(again.notes.as_deref(), Some(e.out.join("Sparepact restore notes (2).txt").as_path()));
    assert!(fs::read_to_string(e.out.join(NOTES_NAME)).unwrap().contains("a.txt: restored as \"a (2).txt\""));
    // Nothing to note: no notes file.
    let third = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(third.notes, None);
}

#[cfg(unix)]
#[test]
fn two_backup_files_that_are_one_name_on_this_disk() {
    use sparepact_backup::restore::scan_with;
    let e = env();
    if !awkward(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let s = scan_with(&e.repo, &e.key, &h, &e.out, Some("awk"), ONTO_MAC).unwrap();
    let got: Vec<_> = s.conflicts.iter().map(|c| (c.other.as_str(), c.path.as_str(), c.in_backup)).collect();
    // In the snapshot's order; each pair as (the first, the one that clashes with it).
    assert_eq!(got, [(&*format!("awk/{NFD}"), &*format!("awk/{NFC}"), true), ("awk/File", "awk/file", true)]);
    // Keep the NFD name (the other), and `file` (this).
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, Some("awk"), &s, &[Keep::Other, Keep::This]).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    let awk = e.out.join("awk");
    assert_eq!(content(&awk, "file"), "content 5 of file");
    assert!(!awk.join("File").exists() && !awk.join("file (2)").exists());
    assert!(awk.join(NFD).exists() && !awk.join(NFC).exists());
    assert_eq!((rs.files, rs.not_chosen), (7, 2));
    assert!(rs.choices.iter().any(|c| c.ends_with("/awk/File: not restored; you kept awk/file from the backup")), "{:#?}", rs.choices);
}

#[cfg(unix)]
#[test]
fn two_backup_files_never_replace_the_same_file() {
    use sparepact_backup::restore::scan_with;
    let e = env();
    if !awkward(&e) {
        return;
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    // `File` and `file` are one name here, and a different `File` is there.
    write(&e.out, "awk/File", b"mine");
    let s = scan_with(&e.repo, &e.key, &h, &e.out, Some("awk"), ONTO_WINDOWS).unwrap();
    let on_disk: Vec<_> = s.conflicts.iter().filter(|c| !c.in_backup).map(|c| c.path.as_str()).collect();
    assert_eq!(on_disk, ["awk/File", "awk/file"], "{:#?}", s.conflicts);
    // "Replace them all": only one of them can.
    let keep = vec![Keep::This; s.conflicts.len()];
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, Some("awk"), &s, &keep).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    let awk = e.out.join("awk");
    let mut kept: Vec<_> = fs::read_dir(&awk)
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("File") || n.starts_with("file"))
        .map(|n| content(&awk, &n))
        .collect();
    kept.sort();
    assert_eq!(kept, ["content 4 of File", "content 5 of file"], "both backup files are there, the one there replaced");
    assert!(rs.choices.iter().any(|c| c.contains("kept both: another file of the backup replaces")), "{:#?}", rs.choices);
}

/// Windows attributes: read-only, hidden and system come back as they were.
#[cfg(windows)]
#[test]
fn windows_attributes_come_back() {
    use std::os::windows::fs::MetadataExt;
    let e = env();
    let attrs = |p: &Path| fs::metadata(p).unwrap().file_attributes() & 0x7;
    let set = |p: &Path, a: u32| {
        let ps: String = format!("$i = Get-Item -Force -LiteralPath '{}'; $i.Attributes = $i.Attributes -bor {a}", p.display());
        assert!(std::process::Command::new("powershell").args(["-NoProfile", "-Command", &ps]).status().unwrap().success());
    };
    write(&e.src, "w/desktop.ini", b"[.ShellClassInfo]");
    write(&e.src, "w/ro.txt", b"read only");
    write(&e.src, "w/custom/in.txt", b"x");
    set(&e.src.join("w/desktop.ini"), 0x2 | 0x4);
    set(&e.src.join("w/ro.txt"), 0x1);
    set(&e.src.join("w/custom"), 0x1); // a customised folder
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let rs = restore(&e.repo, &e.key, &h, &e.out, Some("w")).unwrap();
    assert!(rs.failed.is_empty() && rs.warnings.is_empty(), "{rs:?}");
    let w = e.out.join("w");
    assert_eq!((attrs(&w.join("desktop.ini")), attrs(&w.join("ro.txt")), attrs(&w.join("custom"))), (0x6, 0x1, 0x1));
    assert_eq!(fs::read(w.join("ro.txt")).unwrap(), b"read only");
    let t = |p: &Path| fs::metadata(p).unwrap().modified().unwrap();
    assert_eq!(t(&w.join("ro.txt")), t(&e.src.join("w/ro.txt")), "the time is set before read-only");
    for p in [w.join("ro.txt"), e.src.join("w/ro.txt")] {
        let mut perm = fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(false);
        fs::set_permissions(&p, perm).unwrap(); // so the temp folder can go
    }
}

/// A read-only file from the backup replacing a different one: the replace
/// happens, then the file is read-only.
#[cfg(windows)]
#[test]
fn a_read_only_file_from_the_backup_can_replace_one() {
    let e = env();
    write(&e.src, "w/ro.txt", b"the backup's");
    let mut p = fs::metadata(e.src.join("w/ro.txt")).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(e.src.join("w/ro.txt"), p).unwrap();
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    write(&e.out, "w/ro.txt", b"mine, different");
    let s = scan(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert_eq!(s.conflicts.len(), 1);
    let rs = restore_choosing(&e.repo, &e.key, &h, &e.out, None, &s, &[Keep::This]).unwrap();
    assert!(rs.failed.is_empty() && rs.warnings.is_empty(), "{rs:?}");
    let got = e.out.join("w/ro.txt");
    assert_eq!(fs::read(&got).unwrap(), b"the backup's");
    assert!(fs::metadata(&got).unwrap().permissions().readonly());
    assert!(!e.out.join("w/ro (2).txt").exists());
    for f in [got, e.src.join("w/ro.txt")] {
        let mut p = fs::metadata(&f).unwrap().permissions();
        p.set_readonly(false);
        fs::set_permissions(&f, p).unwrap();
    }
}

// Account dedup (research/account-dedup.md): this device's other folders'
// latest snapshots are searched too.

/// A second folder next to `e.src`, and options that look in `e.src` too.
fn second_folder(e: &Env) -> (PathBuf, BackupOptions) {
    let b = e._tmp.path().join("b");
    fs::create_dir_all(&b).unwrap();
    (b.canonicalize().unwrap(), BackupOptions { dedup_also: vec![e.src.canonicalize().unwrap()], ..opts() })
}

#[test]
fn a_copy_in_another_folder_is_not_uploaded_again() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let (b, also) = second_folder(&e);
    fs::copy(e.src.join("photos/big.bin"), b.join("big.bin")).unwrap();
    write(&b, "new.bin", &random(5_000, 21));

    // Without the other folder, the copy is packed again; with the rest of
    // the account searched (research/cross-device-dedup.md) it's found
    // there, pinned.
    let alone = Repo::open(e._tmp.path().join("repo2")).unwrap();
    backup(&alone, &e.key, &e.src, &opts(), t0()).unwrap();
    let own_only = BackupOptions { dedup_devices: false, ..opts() };
    let (_, _, s) = backup(&alone, &e.key, &b, &own_only, t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_other), (305_000, 0));
    let alone = Repo::open(e._tmp.path().join("repo3")).unwrap();
    backup(&alone, &e.key, &e.src, &opts(), t0()).unwrap();
    let (_, _, s) = backup(&alone, &e.key, &b, &opts(), t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_other, s.deduplicated_history), (5_000, 0, 1));

    let (_, h, s) = backup(&e.repo, &e.key, &b, &also, t0() + 60).unwrap();
    assert_eq!(s.packed_bytes, 5_000);
    assert_eq!((s.deduplicated, s.deduplicated_other, s.deduplicated_other_bytes), (1, 1, 300_000));
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(tree(&b), tree(&e.out));
}

/// A file moved to another folder points into the first folder's block.
/// When the first folder's next backup no longer has it and its old
/// snapshot is pruned (even at once, when trimming), the block stays.
#[test]
fn a_moved_file_keeps_its_block_after_the_old_folder_is_pruned() {
    let e = env();
    let t0 = t0();
    backup(&e.repo, &e.key, &e.src, &opts(), t0).unwrap();
    let (b, also) = second_folder(&e);
    fs::rename(e.src.join("photos/big.bin"), b.join("big.bin")).unwrap();
    let (_, hb, s) = backup(&e.repo, &e.key, &b, &also, t0 + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_other), (0, 1));
    let also_b = BackupOptions { dedup_also: vec![b.clone()], ..opts() };
    backup(&e.repo, &e.key, &e.src, &also_b, t0 + 120).unwrap();

    let p = prune(&e.repo, &e.key, 0, t0 + 365 * DAY).unwrap();
    assert_eq!((p.snapshots_removed, p.snapshots_kept), (1, 2));
    let rs = restore(&e.repo, &e.key, &hb, &e.out.join("b"), None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(tree(&b), tree(&e.out.join("b")));
    restore_latest(&e, &e.out.join("a"));
    assert_eq!(tree(&e.src), tree(&e.out.join("a")));
}

#[test]
fn content_in_the_folder_itself_is_not_counted_as_another_folders() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    let (b, also) = second_folder(&e);
    fs::copy(e.src.join("photos/big.bin"), b.join("big.bin")).unwrap();
    backup(&e.repo, &e.key, &b, &also, t0() + 60).unwrap();
    fs::copy(b.join("big.bin"), b.join("big2.bin")).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &b, &also, t0() + 120).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated, s.deduplicated_other), (0, 1, 0));
}

#[test]
fn an_unreadable_other_folder_only_warns() {
    let e = env();
    let (ra, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    e.repo.store().delete_block(&parse_block_id(&ra.header.block).unwrap()).unwrap();
    let (b, also) = second_folder(&e);
    fs::copy(e.src.join("photos/big.bin"), b.join("big.bin")).unwrap();
    let (_, h, s) = backup(&e.repo, &e.key, &b, &also, t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_other), (300_000, 0));
    assert!(s.warnings.iter().any(|w| w.contains("not looking for copies in it")), "{:?}", s.warnings);
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
}

#[test]
fn a_folder_listed_as_its_own_other_folder_changes_nothing() {
    let e = env();
    let own = BackupOptions { dedup_also: vec![e.src.canonicalize().unwrap()], ..opts() };
    backup(&e.repo, &e.key, &e.src, &own, t0()).unwrap();
    fs::copy(e.src.join("photos/big.bin"), e.src.join("photos/big2.bin")).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &own, t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated, s.deduplicated_other), (0, 1, 0));
}

/// A move from A to B, when A is backed up first: no longer in A's latest
/// snapshot when B runs, but in A's previous one, whose block gets pinned
/// (research/dedup-leftovers.md). Without that search it's uploaded again.
#[test]
fn a_move_is_found_when_the_old_folder_runs_first() {
    for history in [true, false] {
        let e = env();
        let opts = || BackupOptions { dedup_history: history, ..opts() };
        backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
        let (b, also) = second_folder(&e);
        let also = BackupOptions { dedup_history: history, ..also };
        fs::rename(e.src.join("photos/big.bin"), b.join("big.bin")).unwrap();
        let also_b = BackupOptions { dedup_also: vec![b.clone()], ..opts() };
        backup(&e.repo, &e.key, &e.src, &also_b, t0() + 60).unwrap();
        let (_, _, s) = backup(&e.repo, &e.key, &b, &also, t0() + 120).unwrap();
        match history {
            true => assert_eq!((s.packed_bytes, s.deduplicated_history, s.deduplicated_history_bytes), (0, 1, 300_000)),
            false => assert_eq!((s.packed_bytes, s.deduplicated_history), (300_000, 0)),
        }
    }
}

// Holding small changes (research/small-changes.md).

#[test]
fn pending_says_what_a_backup_would_pick_up() {
    use sparepact_backup::hold::{HOLD_BYTES, HOLD_SECS, hold, pending};
    let e = env();
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.must_run, "no snapshot yet: a first backup never waits");
    let t0 = t0();
    backup(&e.repo, &e.key, &e.src, &opts(), t0).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.is_empty() && !p.must_run, "{p:?}");

    // A small edit and a new folder: held for up to 4 hours from the last
    // snapshot, whatever the files' modified times say.
    write(&e.src, "docs/a.txt", b"edited!");
    write(&e.src, "new/n.txt", b"new file");
    touch(&e.src.join("new/n.txt"), 2_000_000_000);
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert_eq!((p.files, p.bytes, p.removed, p.folders, p.since), (2, 15, 0, 1, Some(t0)));
    assert!(hold(&p, t0 + 600));
    assert!(!hold(&p, t0 + HOLD_SECS));

    // Saved again later: still counted from the snapshot.
    write(&e.src, "docs/a.txt", b"edited again");
    assert_eq!(pending(&e.repo, &e.key, &e.src, &opts()).unwrap().since, Some(t0));

    fs::remove_file(e.src.join("empty.txt")).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert_eq!((p.files, p.removed), (2, 1));

    // A big change goes at once; the backup then leaves nothing pending.
    write(&e.src, "photos/big2.bin", &random(4_000_000, 3));
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.bytes >= HOLD_BYTES && !hold(&p, p.since.unwrap() + 60), "{p:?}");
    backup(&e.repo, &e.key, &e.src, &opts(), t0 + 60).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    assert!(p.is_empty(), "{p:?}");
}

/// A backup writes a folder's new modified time into the snapshot, so a
/// left-out file appearing still changes its folder; and a file with a new
/// inode but the same size and time is read again, so it counts.
#[test]
fn pending_counts_folder_changes_and_rechecks_but_not_left_out_files() {
    use sparepact_backup::hold::pending;
    let e = env();
    let o = BackupOptions { skip: vec!["*.tmp".into()], ..opts() };
    backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    write(&e.src, "docs/scratch.tmp", b"left out");
    let p = pending(&e.repo, &e.key, &e.src, &o).unwrap();
    assert_eq!((p.files, p.folders), (0, 1), "{p:?}");
    backup(&e.repo, &e.key, &e.src, &o, t0() + 60).unwrap();
    assert!(pending(&e.repo, &e.key, &e.src, &o).unwrap().is_empty());

    let data = fs::read(e.src.join("docs/notes.md")).unwrap();
    let m = fs::metadata(e.src.join("docs/notes.md")).unwrap().modified().unwrap();
    fs::remove_file(e.src.join("docs/notes.md")).unwrap();
    fs::write(e.src.join("docs/notes.md"), &data).unwrap();
    File::options().write(true).open(e.src.join("docs/notes.md")).unwrap().set_modified(m).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &o).unwrap();
    // Windows too since the file ID comes from the folder listing.
    assert_eq!((p.files, p.bytes), (1, data.len() as u64));
}

#[test]
fn an_interrupted_or_unreadable_last_snapshot_never_waits() {
    use sparepact_backup::hold::pending;
    let e = env();
    // Checkpoints, then the final snapshot lost: the latest is partial.
    let o = BackupOptions { checkpoint_bytes: 1, ..opts() };
    let (r, _, s) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    assert!(s.checkpoints > 0);
    e.repo.delete_snapshot(&r).unwrap();
    assert!(pending(&e.repo, &e.key, &e.src, &o).unwrap().must_run);

    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    e.repo.store().delete_block(&parse_block_id(&r.header.block).unwrap()).unwrap();
    assert!(pending(&e.repo, &e.key, &e.src, &opts()).unwrap().must_run);
}

/// A file the backup couldn't read stays out of the tree; it mustn't look
/// new to every check (the folder would never be held).
#[cfg(unix)]
#[test]
fn a_file_the_backup_could_not_read_is_not_pending() {
    use std::os::unix::fs::PermissionsExt;
    use sparepact_backup::hold::pending;
    let e = env();
    let p = e.src.join("docs/locked.bin");
    fs::write(&p, b"secret").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&p).is_ok() {
        return; // running as root
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert!(h.skipped.iter().any(|s| s.starts_with("docs/locked.bin: ")), "{:?}", h.skipped);
    let pend = pending(&e.repo, &e.key, &e.src, &opts()).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pend.is_empty(), "{pend:?}");
}

// ---- Seekable blocks (docs/research/seekable-blocks.md) ----

/// A local store that records how restores read blocks, and can write
/// blocks the way older agents did: one zstd stream, no frame records.
struct Spy {
    inner: sparepact_backup::LocalStore,
    one_stream: std::cell::Cell<bool>,
    /// (`from`, `plain_end`) of each seekable read; `None` for a read from the start.
    reads: std::cell::RefCell<Vec<Option<(sparepact_backup::Seek, u64)>>>,
}

/// A sink without seek support: what an older agent wrote.
struct OneStream<'a>(Box<dyn sparepact_backup::BlockSink + 'a>);

impl std::io::Write for OneStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl sparepact_backup::BlockSink for OneStream<'_> {
    fn block_id(&self) -> sparepact_backup::store::BlockId {
        self.0.block_id()
    }
    fn plain_len(&self) -> u64 {
        self.0.plain_len()
    }
    fn finish(self: Box<Self>) -> anyhow::Result<sparepact_core::BlockInfo> {
        self.0.finish()
    }
}

impl BlockStore for Spy {
    fn begin_block(
        &self,
        key: &MasterKey,
        opts: &EncodeOptions,
        kind: sparepact_backup::BlockKind,
    ) -> anyhow::Result<Box<dyn sparepact_backup::BlockSink + '_>> {
        let sink = self.inner.begin_block(key, opts, kind)?;
        Ok(if self.one_stream.get() { Box::new(OneStream(sink)) } else { sink })
    }
    fn get_block(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<sparepact_core::DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn get_block_upto(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, plain_end: u64, out: &mut dyn std::io::Write) -> anyhow::Result<()> {
        self.reads.borrow_mut().push(None);
        self.inner.get_block_upto(key, id, plain_end, out)
    }
    fn get_block_from(
        &self,
        key: &MasterKey,
        id: &sparepact_backup::store::BlockId,
        from: sparepact_backup::Seek,
        plain_end: u64,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        self.reads.borrow_mut().push(Some((from, plain_end)));
        self.inner.get_block_from(key, id, from, plain_end, out)
    }
    fn delete_block(&self, id: &sparepact_backup::store::BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<sparepact_backup::BlockListing>> {
        self.inner.list_blocks()
    }
}

struct SpyEnv {
    tmp: tempfile::TempDir,
    src: PathBuf,
    repo: Repo<Spy, sparepact_backup::LocalIndex>,
    key: MasterKey,
}

fn spy_env() -> SpyEnv {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let store = Spy {
        inner: sparepact_backup::LocalStore::open(tmp.path().join("repo/blocks")).unwrap(),
        one_stream: Default::default(),
        reads: Default::default(),
    };
    let repo = Repo::new(store, sparepact_backup::LocalIndex::open(tmp.path().join("repo/index")).unwrap());
    SpyEnv { tmp, src, repo, key: MasterKey::generate() }
}

/// Compressible text files: a block of 4 MB holds many 64 KB frames.
fn seek_opts() -> BackupOptions {
    BackupOptions {
        block_len: 4 * 1024 * 1024,
        frame_len: 64 * 1024,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        ..Default::default()
    }
}

/// Text with an incompressible run, so blocks span many 64 KB segments.
fn text(i: usize, lines: usize) -> Vec<u8> {
    let mut t: Vec<u8> = (0..lines).flat_map(|j| format!("file {i} line {j}: {}\n", j * 7919 % 10007).into_bytes()).collect();
    t.extend(random(lines * 10, i as u64 + 1));
    t
}

fn spy_listing(e: &SpyEnv, h: &SnapshotHeader) -> BTreeMap<String, Entry> {
    let mut out = BTreeMap::new();
    walk(&mut TreeReader::new(e.repo.store(), &e.key), &h.root, &mut |p, en| {
        out.insert(p.to_string(), en.clone());
    })
    .unwrap();
    out
}

fn spy_restore(e: &SpyEnv, h: &SnapshotHeader, include: Option<&str>, to: &str) -> PathBuf {
    let to = e.tmp.path().join(to);
    e.repo.store().reads.borrow_mut().clear();
    let rs = restore(&e.repo, &e.key, h, &to, include).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    to
}

/// Payload bytes per piece a seekable read of `from` fetches, against the
/// whole payload of the block's pieces.
fn rows_and_payload(e: &SpyEnv, block: &str, from: sparepact_backup::Seek) -> (u64, u64) {
    let (s, end) = sparepact_core::range_for(1024, from.z, from.end);
    let piece = e.repo.store().inner.block_dir(&parse_block_id(block).unwrap()).join("p00.piece");
    let payload = fs::metadata(piece).unwrap().len() - sparepact_core::piece::FOOTER_LEN as u64;
    (end.min(payload) - s, payload)
}

#[test]
fn a_small_file_restores_from_its_frame_alone() {
    let e = spy_env();
    for i in 0..300 {
        write(&e.src, &format!("d{}/f{i:03}.txt", i % 7), &text(i, 400));
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &seek_opts(), t0()).unwrap();
    let files: Vec<Entry> = spy_listing(&e, &h).into_values().filter(|en| en.size > 0).collect();
    let frames: std::collections::HashSet<u64> = files.iter().flat_map(|en| en.extents.iter().map(|x| x.seek.unwrap().z)).collect();
    assert!(frames.len() > 20, "{} frames", frames.len());
    for en in &files {
        for x in &en.extents {
            let s = x.seek.expect("every extent says where to read from");
            assert!(s.p <= x.offset && s.z < s.end, "{x:?}");
        }
    }

    // One file in the middle: one seekable read of a small part of its block.
    let to = spy_restore(&e, &h, Some("d3/f150.txt"), "one");
    assert_eq!(fs::read(to.join("d3/f150.txt")).unwrap(), text(150, 400));
    let reads = e.repo.store().reads.borrow().clone();
    assert_eq!(reads.len(), 1, "{reads:?}");
    let (from, _) = reads[0].expect("a seekable read");
    let block = &files.iter().find(|en| en.extents[0].seek.unwrap().z == from.z).unwrap().extents[0].block;
    let (rows, payload) = rows_and_payload(&e, block, from);
    assert!(rows * 5 < payload, "read {rows} of {payload} payload bytes per piece");

    // Everything: still each block once, every file verified.
    let all = spy_restore(&e, &h, None, "all");
    assert_eq!(tree(&e.src), tree(&all));
    assert!(e.repo.store().reads.borrow().iter().all(Option::is_some));
    assert_eq!(e.repo.store().inner.fallbacks(), 0, "every read used only its rows");
}

/// A file bigger than a frame, and than a block: each extent reads from
/// its own frame and the file comes back whole.
#[test]
fn a_file_across_frames_and_blocks_restores_alone() {
    let e = spy_env();
    let o = BackupOptions { block_len: 1024 * 1024, ..seek_opts() };
    write(&e.src, "before.txt", &text(0, 3000));
    let big: Vec<u8> = (0..150).flat_map(|i| if i % 3 == 0 { random(40_000, i) } else { text(i as usize, 800) }).collect();
    write(&e.src, "big.bin", &big);
    write(&e.src, "after.txt", &text(1, 3000));
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &o, t0()).unwrap();
    let en = spy_listing(&e, &h).remove("big.bin").unwrap();
    assert!(en.extents.len() >= 3, "{} extents", en.extents.len());
    let to = spy_restore(&e, &h, Some("big.bin"), "big");
    assert_eq!(fs::read(to.join("big.bin")).unwrap(), big);
    assert!(e.repo.store().reads.borrow().iter().all(Option::is_some));
    let to = spy_restore(&e, &h, Some("after.txt"), "after");
    assert_eq!(fs::read(to.join("after.txt")).unwrap(), text(1, 3000));
    assert_eq!(e.repo.store().inner.fallbacks(), 0);
}

/// Blocks an older agent wrote (one stream, no frame records) restore from
/// their start, beside new ones read by frame, in the same restore.
#[test]
fn old_one_stream_blocks_and_framed_blocks_restore_together() {
    let e = spy_env();
    for i in 0..40 {
        write(&e.src, &format!("old/f{i:02}.txt"), &text(i, 300));
    }
    e.repo.store().one_stream.set(true);
    backup(&e.repo, &e.key, &e.src, &seek_opts(), t0()).unwrap();
    e.repo.store().one_stream.set(false);
    for i in 0..40 {
        write(&e.src, &format!("new/f{i:02}.txt"), &text(100 + i, 300));
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &seek_opts(), t0() + 3600).unwrap();
    let l = spy_listing(&e, &h);
    assert!(l["old/f05.txt"].extents.iter().all(|x| x.seek.is_none()), "unchanged entries keep the old record");
    assert!(l["new/f05.txt"].extents.iter().all(|x| x.seek.is_some()));
    let all = spy_restore(&e, &h, None, "all");
    assert_eq!(tree(&e.src), tree(&all));
    assert_eq!(e.repo.store().inner.fallbacks(), 0);
    let reads = e.repo.store().reads.borrow();
    assert!(reads.iter().any(Option::is_none) && reads.iter().any(Option::is_some), "{reads:?}");
}

/// A damaged piece in the rows a seekable read uses: the block is rebuilt
/// whole from the good pieces, carrying on where the read stopped.
#[test]
fn a_damaged_piece_under_a_seekable_read_falls_back_to_the_whole_block() {
    let e = spy_env();
    for i in 0..200 {
        write(&e.src, &format!("f{i:03}.txt"), &text(i, 400));
    }
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &seek_opts(), t0()).unwrap();
    let l = spy_listing(&e, &h);
    // Damage piece 0 in the rows of f120..f129, once per range: files share
    // frames, and flipping the same bytes twice would undo it.
    let ranges: std::collections::BTreeSet<(String, u64, u64)> = (120..130)
        .map(|i| {
            let x = &l[&format!("f{i:03}.txt")].extents[0];
            let (s, end) = sparepact_core::range_for(1024, x.seek.unwrap().z, x.seek.unwrap().end);
            (x.block.clone(), s, end)
        })
        .collect();
    let spans: Vec<(String, u64, u64)> = ranges.into_iter().fold(Vec::new(), |mut v: Vec<(String, u64, u64)>, (b, s, e)| {
        match v.last_mut() {
            Some((lb, _, le)) if *lb == b && s <= *le => *le = (*le).max(e),
            _ => v.push((b, s, e)),
        }
        v
    });
    for (block, s, end) in spans {
        let x = sparepact_backup::Extent { block, offset: 0, len: 0, seek: None };
        let piece = e.repo.store().inner.block_dir(&parse_block_id(&x.block).unwrap()).join("p00.piece");
        let mut bytes = fs::read(&piece).unwrap();
        let payload = bytes.len() - sparepact_core::piece::FOOTER_LEN;
        for b in &mut bytes[s as usize..(end as usize).min(payload)] {
            *b ^= 0x40;
        }
        fs::write(&piece, bytes).unwrap();
    }
    let to = spy_restore(&e, &h, None, "all");
    assert_eq!(tree(&e.src), tree(&to));
    assert!(e.repo.store().inner.fallbacks() > 0, "the damage was read and caught");
    // A file far from the damage still reads only its rows.
    let before = e.repo.store().inner.fallbacks();
    let to = spy_restore(&e, &h, Some("f010.txt"), "one");
    assert_eq!(fs::read(to.join("f010.txt")).unwrap(), text(10, 400));
    assert_eq!(e.repo.store().inner.fallbacks(), before);
}

/// Extents without a frame record serialize exactly as before (so unchanged
/// folders keep their nodes), and older agents' entries load.
#[test]
fn frame_records_are_optional_in_the_folder_index() {
    let old = r#"{"block":"ab","offset":5,"len":7}"#;
    let x: sparepact_backup::Extent = serde_json::from_str(old).unwrap();
    assert_eq!(x.seek, None);
    assert_eq!(serde_json::to_string(&x).unwrap(), old);
    let new = r#"{"block":"ab","offset":5,"len":7,"seek":{"z":100,"p":0,"end":180}}"#;
    let x: sparepact_backup::Extent = serde_json::from_str(new).unwrap();
    assert_eq!(x.seek, Some(sparepact_backup::Seek { z: 100, p: 0, end: 180 }));
    assert_eq!(serde_json::to_string(&x).unwrap(), new);
}

/// A data block whose upload fails when it fills, mid-run.
struct FailFirstData<'a> {
    inner: &'a dyn BlockStore,
    failed: std::cell::Cell<bool>,
}

struct FailOnFinish<'a>(Box<dyn sparepact_backup::BlockSink + 'a>);

impl std::io::Write for FailOnFinish<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl sparepact_backup::BlockSink for FailOnFinish<'_> {
    fn block_id(&self) -> sparepact_backup::store::BlockId {
        self.0.block_id()
    }
    fn plain_len(&self) -> u64 {
        self.0.plain_len()
    }
    fn finish(self: Box<Self>) -> anyhow::Result<sparepact_core::BlockInfo> {
        anyhow::bail!("upload failed")
    }
}

impl BlockStore for FailFirstData<'_> {
    fn begin_block(
        &self,
        key: &MasterKey,
        opts: &EncodeOptions,
        kind: sparepact_backup::BlockKind,
    ) -> anyhow::Result<Box<dyn sparepact_backup::BlockSink + '_>> {
        let sink = self.inner.begin_block(key, opts, kind)?;
        if kind == sparepact_backup::BlockKind::Data && !self.failed.replace(true) {
            return Ok(Box::new(FailOnFinish(sink)));
        }
        Ok(sink)
    }
    fn get_block(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<sparepact_core::DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &sparepact_backup::store::BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<sparepact_backup::BlockListing>> {
        self.inner.list_blocks()
    }
}

/// A data block that can't be stored once it fills stops the run: files
/// already packed into it would otherwise point at a block that isn't there.
#[test]
fn a_data_block_that_fails_mid_run_stops_the_backup() {
    let e = env();
    for i in 0..20 {
        write(&e.src, &format!("many/f{i:02}.bin"), &random(20_000, i + 10));
    }
    let tmp = tempfile::tempdir().unwrap();
    let store = sparepact_backup::LocalStore::open(tmp.path().join("blocks")).unwrap();
    let flaky = FailFirstData { inner: &store, failed: Default::default() };
    let repo = Repo::new(flaky, sparepact_backup::LocalIndex::open(tmp.path().join("index")).unwrap());
    let r = backup(&repo, &e.key, &e.src, &opts(), t0());
    assert!(r.is_err(), "the run must fail, not skip a file and save a snapshot");
    assert!(repo.snapshots().unwrap().is_empty());
}

// ---- Content-defined chunking (docs/research/content-defined-chunking.md) ----

fn cdc_opts() -> BackupOptions {
    BackupOptions { block_len: 4 * 1024 * 1024, encode: EncodeOptions { stripe_len: 1024, ..Default::default() }, ..Default::default() }
}

/// Bytes of a big "mailbox": compressible text with incompressible runs.
fn mailbox(n: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 100_000);
    let mut i = 0;
    while out.len() < n {
        out.extend(text(seed as usize * 100_000 + i, 300));
        i += 1;
    }
    out.truncate(n);
    out
}

/// Writes `data` as a file's next version, with a new modified time.
fn change(dir: &Path, name: &str, data: &[u8], secs: u64) {
    write(dir, name, data);
    touch(&dir.join(name), secs);
}

/// A file's first change: its last byte flipped. The run packs it whole and
/// records its chunk list (a new or unchanged file has none).
fn first_change(dir: &Path, name: &str) -> Vec<u8> {
    let mut d = fs::read(dir.join(name)).unwrap();
    *d.last_mut().unwrap() ^= 0xff;
    change(dir, name, &d, 1_900_000_000);
    d
}

#[test]
fn a_file_gets_a_chunk_list_only_once_it_changes() {
    let e = spy_env();
    write(&e.src, "photo.jpg", &random(3_000_000, 1));
    write(&e.src, "mail.mbox", &mailbox(3_000_000, 2));
    let (_, h, _) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0()).unwrap();
    let before = spy_listing(&e, &h);
    assert!(before.values().all(|en| en.chunks.is_empty()), "new files: no chunk list");
    first_change(&e.src, "mail.mbox");
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.reused_files), (3_000_000, 0), "the first change uploads whole");
    let l = spy_listing(&e, &h);
    assert!(!l["mail.mbox"].chunks.is_empty() && l["photo.jpg"].chunks.is_empty());
    // The unchanged photo's entry is the same as before: nothing added to its folder.
    assert_eq!(l["photo.jpg"], before["photo.jpg"]);
}

#[test]
fn a_big_file_with_an_insert_uploads_only_its_changed_parts() {
    let e = spy_env();
    write(&e.src, "mail.mbox", &mailbox(12_000_000, 1));
    backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0()).unwrap();
    let v1 = first_change(&e.src, "mail.mbox");
    let (r1, h1, s1) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 30).unwrap();
    assert_eq!((s1.reused_files, s1.packed_bytes), (0, 12_000_000));
    let en1 = spy_listing(&e, &h1).remove("mail.mbox").unwrap();
    assert!(en1.chunks.len() >= 3, "{} chunks", en1.chunks.len());
    assert_eq!(en1.chunks.iter().map(|c| c.0).sum::<u64>(), 12_000_000);

    // 50 KB inserted near the start shifts everything after it.
    let mut v2 = v1[..1_000_000].to_vec();
    v2.extend(random(50_000, 77));
    v2.extend_from_slice(&v1[1_000_000..]);
    write(&e.src, "mail.mbox", &v2);
    touch(&e.src.join("mail.mbox"), 2_000_000_000);
    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 60).unwrap();
    assert_eq!(s2.reused_files, 1);
    assert!(s2.packed_bytes < 3_000_000, "packed {} of {}", s2.packed_bytes, v2.len());
    assert_eq!(s2.packed_bytes + s2.reused_bytes, v2.len() as u64);

    // Both versions restore whole, the new one by frame, with no read from a block's start.
    let to = spy_restore(&e, &h2, None, "v2");
    assert_eq!(fs::read(to.join("mail.mbox")).unwrap(), v2);
    assert!(e.repo.store().reads.borrow().iter().all(Option::is_some));
    let h1 = e.repo.load_header(&e.key, &r1).unwrap();
    let to = spy_restore(&e, &h1, None, "v1");
    assert_eq!(fs::read(to.join("mail.mbox")).unwrap(), v1);
    assert_eq!(e.repo.store().inner.fallbacks(), 0);
}

#[test]
fn a_mostly_rewritten_file_is_uploaded_whole() {
    let e = spy_env();
    write(&e.src, "db.sqlite", &mailbox(6_000_000, 2));
    backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0()).unwrap();
    let v1 = first_change(&e.src, "db.sqlite");
    backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 30).unwrap();
    let mut v2 = random(4_000_000, 5);
    v2.extend_from_slice(&v1[4_000_000..]);
    write(&e.src, "db.sqlite", &v2);
    touch(&e.src.join("db.sqlite"), 2_000_000_000);
    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 60).unwrap();
    assert_eq!((s2.reused_files, s2.reused_bytes, s2.packed_bytes), (0, 0, 6_000_000));
    assert!(!spy_listing(&e, &h2)["db.sqlite"].chunks.is_empty(), "still chunked, for the next change");
}

/// Random inserts, deletes and overwrites over many versions, in blocks
/// smaller than the file, so slices cross blocks and versions: every
/// version restores byte for byte.
#[test]
fn every_version_of_a_file_edited_at_random_restores_exactly() {
    let e = spy_env();
    let o = BackupOptions { block_len: 1024 * 1024, ..cdc_opts() };
    let mut s = 0x5eed_u64;
    let mut rnd = |n: u64| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s % n.max(1)
    };
    let mut data = mailbox(6_000_000, 3);
    let mut versions = Vec::new();
    let mut reused = 0;
    for v in 0..12u64 {
        if v > 0 {
            for _ in 0..1 + rnd(3) {
                let at = rnd(data.len() as u64) as usize;
                let n = 1 + rnd(200_000) as usize;
                match rnd(3) {
                    0 => {
                        let ins = random(n, v * 31 + at as u64);
                        data.splice(at..at, ins);
                    }
                    1 => {
                        data.drain(at..(at + n).min(data.len()));
                    }
                    _ => {
                        let end = (at + n).min(data.len());
                        data[at..end].copy_from_slice(&random(end - at, v * 7 + 1));
                    }
                }
            }
        }
        write(&e.src, "vm.img", &data);
        touch(&e.src.join("vm.img"), 2_000_000_000 + v);
        write(&e.src, &format!("note{v}.txt"), &text(v as usize, 50));
        let (r, _, st) = backup(&e.repo, &e.key, &e.src, &o, t0() + v as i64 * 60).unwrap();
        reused += st.reused_files;
        versions.push((r, data.clone()));
    }
    // At 1 MiB chunks, up to three edits of up to 200 KB often leave less
    // than half of a 6 MB file unchanged: those versions upload whole.
    assert!(reused >= 5, "reused in {reused} of 11 changed versions");
    for (i, (r, want)) in versions.iter().enumerate() {
        let h = e.repo.load_header(&e.key, r).unwrap();
        let en = &spy_listing(&e, &h)["vm.img"];
        // A new file has no chunk list; every changed version has one.
        assert_eq!(en.chunks.iter().map(|c| c.0).sum::<u64>(), if i == 0 { 0 } else { want.len() as u64 });
        for x in &en.extents {
            let sk = x.seek.expect("every extent says where to read from");
            assert!(sk.p <= x.offset && sk.z < sk.end, "{x:?}");
        }
        let to = spy_restore(&e, &h, Some("vm.img"), &format!("v{i}"));
        assert_eq!(&fs::read(to.join("vm.img")).unwrap(), want, "version {i}");
    }
    assert_eq!(e.repo.store().inner.fallbacks(), 0);
}

/// A part reused from deep inside the previous version's extent reads from
/// a frame near it, not from the old file's first frame.
#[test]
fn a_reused_part_restores_from_its_own_frame() {
    let e = spy_env();
    write(&e.src, "big.bin", &mailbox(24_000_000, 4));
    backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0()).unwrap();
    let v1 = first_change(&e.src, "big.bin");
    backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 30).unwrap();
    // After a cut, chunk boundaries line up again within a few chunks.
    let v2 = [random(300_000, 9), v1[10_000_000..].to_vec()].concat();
    write(&e.src, "big.bin", &v2);
    touch(&e.src.join("big.bin"), 2_000_000_000);
    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &cdc_opts(), t0() + 60).unwrap();
    assert_eq!(s2.reused_files, 1);
    // Every extent decodes from a frame at most one frame (plus a 256 KiB
    // write) before its bytes.
    for x in &spy_listing(&e, &h2)["big.bin"].extents {
        let sk = x.seek.unwrap();
        assert!(sk.p <= x.offset && x.offset - sk.p < 1024 * 1024 + 256 * 1024, "{x:?}");
    }
    let to = spy_restore(&e, &h2, Some("big.bin"), "v2");
    assert_eq!(fs::read(to.join("big.bin")).unwrap(), v2);
    let reads = e.repo.store().reads.borrow().clone();
    assert!(reads.iter().all(Option::is_some), "{reads:?}");
    // v2 needs v1's bytes from about 10 MB on, 1.6 MB into its third block:
    // that block is read from a frame past its first.
    assert!(reads.iter().flatten().any(|(from, _)| from.p >= 1024 * 1024), "{reads:?}");
    assert_eq!(e.repo.store().inner.fallbacks(), 0);
}

// Earlier snapshots as a source, their blocks pinned (research/dedup-leftovers.md).

#[test]
fn a_file_put_back_is_found_in_an_earlier_snapshot() {
    let e = env();
    let big = fs::read(e.src.join("photos/big.bin")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    fs::write(e.src.join("photos/big.bin"), random(300_000, 2)).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    fs::write(e.src.join("photos/big.bin"), &big).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_history, s.deduplicated_history_bytes), (0, 1, 300_000), "{s:?}");
    restore_latest(&e, &e.out);
    assert_eq!(tree(&e.src), tree(&e.out));
    assert!(fs::read_dir(e._tmp.path().join("repo/blocks/.pins")).unwrap().count() > 0, "its blocks were pinned");
}

#[test]
fn files_restored_from_an_earlier_backup_are_not_uploaded_again() {
    let e = env();
    let (_, h1, _) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    fs::remove_dir_all(e.src.join("photos")).unwrap();
    fs::remove_dir_all(e.src.join("docs")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    for folder in ["photos", "docs"] {
        let rs = restore(&e.repo, &e.key, &h1, &e.src, Some(folder)).unwrap();
        assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    }
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_history), (0, 4), "{s:?}");
}

/// Runs a trimming prune (nothing older than the latest kept) of the same
/// repository from a second handle when the backup pins, as another device
/// of the account could: just before the pin (`before`), or just after.
/// Once, at the first pin: its "now" is two days ahead, so a later one
/// would take the run's own new blocks for old unreferenced ones.
struct PruneAtPin<'a> {
    inner: &'a dyn BlockStore,
    repo: PathBuf,
    key: &'a MasterKey,
    before: bool,
    pruned: std::cell::Cell<Option<sparepact_backup::PruneStats>>,
}

impl PruneAtPin<'_> {
    fn prune_now(&self) {
        let done = self.pruned.take();
        let stats = done.unwrap_or_else(|| prune(&Repo::open(&self.repo).unwrap(), self.key, 0, t0() + 2 * DAY).unwrap());
        self.pruned.set(Some(stats));
    }
}

impl BlockStore for PruneAtPin<'_> {
    fn begin_block(
        &self,
        key: &MasterKey,
        opts: &EncodeOptions,
        kind: sparepact_backup::BlockKind,
    ) -> anyhow::Result<Box<dyn sparepact_backup::BlockSink + '_>> {
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<sparepact_core::DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &sparepact_backup::store::BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<sparepact_backup::BlockListing>> {
        self.inner.list_blocks()
    }
    fn pin(&self, ids: &[sparepact_backup::store::BlockId], secs: i64) -> anyhow::Result<Option<std::collections::HashSet<sparepact_backup::store::BlockId>>> {
        // The first call (no blocks) only asks whether pins work.
        if !ids.is_empty() && self.before {
            self.prune_now();
        }
        let r = self.inner.pin(ids, secs);
        if !ids.is_empty() && !self.before {
            self.prune_now();
        }
        r
    }
}

#[test]
fn a_prune_racing_the_pin_never_leaves_a_snapshot_pointing_at_a_deleted_block() {
    for before in [true, false] {
        let e = env();
        backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
        let big = e._tmp.path().join("big.bin");
        fs::rename(e.src.join("photos/big.bin"), &big).unwrap();
        backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
        fs::rename(&big, e.src.join("photos/big.bin")).unwrap();

        let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
        let racing = PruneAtPin {
            inner: e.repo.store(),
            repo: e._tmp.path().join("repo"),
            key: &e.key,
            before,
            pruned: Default::default(),
        };
        let racing_repo = Repo::new(racing, index);
        let (_, _, s) = backup(&racing_repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
        let pruned = racing_repo.store().pruned.take().expect("the prune ran");
        assert!(pruned.snapshots_removed >= 1, "{pruned:?}");
        match before {
            // The first snapshot and its blocks went first: found missing,
            // uploaded again.
            true => assert_eq!((s.packed_bytes, s.deduplicated_history), (300_000, 0), "{s:?}"),
            // Pinned first: the prune keeps them, and the new snapshot uses them.
            false => {
                assert_eq!((s.packed_bytes, s.deduplicated_history), (0, 1), "{s:?}");
                assert!(pruned.blocks_pinned > 0, "{pruned:?}");
            }
        }
        // Every snapshot left restores, the new one included.
        for r in e.repo.snapshots().unwrap() {
            let h = e.repo.load_header(&e.key, &r).unwrap();
            let rs = restore(&e.repo, &e.key, &h, &e.out.join(&r.id), None).unwrap();
            assert!(rs.failed.is_empty(), "{:?}", rs.failed);
        }
        restore_latest(&e, &e.out.join("latest"));
        assert_eq!(tree(&e.src), tree(&e.out.join("latest")));
    }
}

#[test]
fn a_store_that_cant_pin_reuses_only_latest_snapshots() {
    let e = env();
    let big = fs::read(e.src.join("photos/big.bin")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    fs::write(e.src.join("photos/big.bin"), random(300_000, 2)).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    fs::write(e.src.join("photos/big.bin"), &big).unwrap();
    // `Flaky` with no limit stands in for an older coordinator: no pins.
    let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
    let old = Repo::new(Flaky { inner: e.repo.store(), limit: usize::MAX, used: Default::default() }, index);
    let (_, _, s) = backup(&old, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_history), (300_000, 0), "{s:?}");
}

// Other devices' snapshots as a source, pinned (research/cross-device-dedup.md).

/// 300 files of 2 KB in 30 folders: a file list over more tree blocks than
/// the reader keeps decoded. Returns copies of them, flat, in `b`.
fn device_one_folder(e: &Env) -> (PathBuf, PathBuf) {
    let (a, b) = (e._tmp.path().join("a"), e._tmp.path().join("b"));
    for d in 0..30u64 {
        for f in 0..10u64 {
            let data = random(2_000, 1001 + 2 * (d * 10 + f));
            write(&a, &format!("d{d:02}/f{f}.bin"), &data);
            write(&b, &format!("d{d:02}-f{f}.bin"), &data);
        }
    }
    (a, b)
}

fn on(device: &str) -> BackupOptions {
    BackupOptions { device: Some(device.into()), ..opts() }
}

#[test]
fn a_new_devices_first_backup_borrows_what_another_device_stored() {
    let e = env();
    let (a, b) = device_one_folder(&e);
    let (_, ha, _) = backup(&e.repo, &e.key, &a, &on("dev-one"), t0()).unwrap();
    write(&b, "new.bin", &random(5_000, 7));
    let (_, hb, s) = backup(&e.repo, &e.key, &b, &on("dev-two"), t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_device, s.deduplicated_device_bytes), (5_000, 300, 600_000), "{s:?}");
    for (h, dir, label) in [(&ha, &a, "a"), (&hb, &b, "b")] {
        let rs = restore(&e.repo, &e.key, h, &e.out.join(label), None).unwrap();
        assert!(rs.failed.is_empty(), "{:?}", rs.failed);
        assert_eq!(tree(dir), tree(&e.out.join(label)));
    }
    // A store that can't pin (an older coordinator) borrows nothing.
    let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
    let old = Repo::new(Flaky { inner: e.repo.store(), limit: usize::MAX, used: Default::default() }, index);
    let c = e._tmp.path().join("c");
    fs::create_dir_all(&c).unwrap();
    fs::copy(a.join("d00/f0.bin"), c.join("f0.bin")).unwrap();
    let (_, _, s) = backup(&old, &e.key, &c, &on("dev-three"), t0() + 120).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_device), (2_000, 0), "{s:?}");
}

#[test]
fn this_devices_own_content_wins_over_another_devices() {
    let e = env();
    let (a, b) = device_one_folder(&e);
    backup(&e.repo, &e.key, &a, &on("dev-one"), t0()).unwrap();
    // Device two stored the same files itself, in a folder it has since
    // emptied: its own earlier snapshot is found first.
    backup(&e.repo, &e.key, &b, &on("dev-two"), t0() + 60).unwrap();
    let moved = e._tmp.path().join("moved");
    fs::rename(&b, &moved).unwrap();
    fs::create_dir_all(&b).unwrap();
    backup(&e.repo, &e.key, &b, &on("dev-two"), t0() + 120).unwrap();
    fs::remove_dir_all(&b).unwrap();
    fs::rename(&moved, &b).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &b, &on("dev-two"), t0() + 180).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_history, s.deduplicated_device), (0, 300, 0), "{s:?}");
}

/// A store whose first real pin takes just over a second.
struct SlowPin<'a> {
    inner: &'a dyn BlockStore,
    slept: std::cell::Cell<bool>,
}

impl BlockStore for SlowPin<'_> {
    fn begin_block(
        &self,
        key: &MasterKey,
        opts: &EncodeOptions,
        kind: sparepact_backup::BlockKind,
    ) -> anyhow::Result<Box<dyn sparepact_backup::BlockSink + '_>> {
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &sparepact_backup::store::BlockId, out: &mut dyn std::io::Write) -> anyhow::Result<sparepact_core::DecodeReport> {
        self.inner.get_block(key, id, out)
    }
    fn delete_block(&self, id: &sparepact_backup::store::BlockId) -> anyhow::Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> anyhow::Result<Vec<sparepact_backup::BlockListing>> {
        self.inner.list_blocks()
    }
    fn pin(&self, ids: &[sparepact_backup::store::BlockId], secs: i64) -> anyhow::Result<Option<std::collections::HashSet<sparepact_backup::store::BlockId>>> {
        if !ids.is_empty() && !self.slept.replace(true) {
            std::thread::sleep(Duration::from_millis(1_100));
        }
        self.inner.pin(ids, secs)
    }
}

/// A run that only borrows (a new device's first backup of what another
/// stores) packs nothing, but its pins end after 48 hours: it checkpoints
/// on time anyway, and the checkpoint reaches the borrowed blocks, so
/// prune keeps them from then on.
#[test]
fn a_run_that_only_borrows_still_checkpoints() {
    let e = env();
    let (a, b) = device_one_folder(&e);
    let (_, ha, _) = backup(&e.repo, &e.key, &a, &on("dev-one"), t0()).unwrap();
    let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
    let slow = Repo::new(SlowPin { inner: e.repo.store(), slept: Default::default() }, index);
    let two = BackupOptions { checkpoint_secs: 1, ..on("dev-two") };
    let (r, _, s) = backup(&slow, &e.key, &b, &two, t0() + 60).unwrap();
    assert_eq!((s.packed_bytes, s.deduplicated_device), (0, 300), "{s:?}");
    assert!(s.checkpoints >= 1, "{s:?}");
    let blocks_of = |root: &sparepact_backup::NodeRef| {
        let mut out = std::collections::HashSet::new();
        walk(&mut TreeReader::new(e.repo.store(), &e.key), root, &mut |_, en| {
            out.extend(en.extents.iter().map(|x| x.block.clone()));
        })
        .unwrap();
        out
    };
    let partial = e
        .repo
        .snapshots()
        .unwrap()
        .into_iter()
        .filter(|x| x.source_tag == r.source_tag)
        .map(|x| e.repo.load_header(&e.key, &x).unwrap())
        .find(|h| h.partial)
        .expect("a checkpoint");
    let borrowed = blocks_of(&partial.root);
    assert!(!borrowed.is_empty() && borrowed.is_subset(&blocks_of(&ha.root)), "{borrowed:?}");
}

/// Another device's trimming prune removes the snapshot being borrowed
/// from, its file list included, after this run read it: those files are
/// uploaded and the run carries on.
#[test]
fn another_devices_snapshot_pruned_mid_run_means_upload_not_failure() {
    let e = env();
    let (a, b) = device_one_folder(&e);
    backup(&e.repo, &e.key, &a, &on("dev-one"), t0()).unwrap();
    // Device one empties its folder: the files are only in its older snapshot.
    fs::remove_dir_all(&a).unwrap();
    write(&a, "keep.txt", b"kept");
    backup(&e.repo, &e.key, &a, &on("dev-one"), t0() + 60).unwrap();

    let index = sparepact_backup::LocalIndex::open(e._tmp.path().join("repo").join("snapshots")).unwrap();
    let racing = PruneAtPin {
        inner: e.repo.store(),
        repo: e._tmp.path().join("repo"),
        key: &e.key,
        before: true,
        pruned: Default::default(),
    };
    let racing_repo = Repo::new(racing, index);
    let (_, h, s) = backup(&racing_repo, &e.key, &b, &on("dev-two"), t0() + 120).unwrap();
    let pruned = racing_repo.store().pruned.take().expect("the prune ran");
    assert!(pruned.snapshots_removed == 1 && pruned.blocks_removed > 0, "{pruned:?}");
    assert_eq!((s.deduplicated_device, s.packed_files, s.packed_bytes), (0, 300, 600_000), "{s:?}");
    let rs = restore(&e.repo, &e.key, &h, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(tree(&b), tree(&e.out));
}

#[test]
fn prune_keeps_a_pinned_block_until_the_pin_ends() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    fs::remove_dir_all(e.src.join("photos")).unwrap();
    backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60).unwrap();
    let before: Vec<_> = e.repo.store().list_blocks().unwrap().into_iter().map(|b| b.id).collect();
    let pinned = e.repo.store().pin(&before, 3600).unwrap().unwrap();
    assert_eq!(pinned.len(), before.len());
    let s = prune(&e.repo, &e.key, 0, t0() + 2 * DAY).unwrap();
    assert!(s.blocks_pinned > 0 && s.blocks_removed == 0, "{s:?}");
    assert_eq!(e.repo.store().list_blocks().unwrap().len(), before.len());
    // Once the pins are over (written as already ended), the same prune deletes.
    for id in &before {
        let p = e._tmp.path().join("repo/blocks/.pins").join(hex::encode(id));
        fs::write(p, "1").unwrap();
    }
    let s = prune(&e.repo, &e.key, 0, t0() + 2 * DAY).unwrap();
    assert!(s.blocks_removed > 0 && s.blocks_pinned == 0, "{s:?}");
}

/// Deleting a folder's backups (research/delete-folder-backups.md) takes
/// only that computer's history of the path: another computer's backups of
/// the same path stay, and so does every block a remaining snapshot needs.
/// The blocks only the deleted folder used go at the next prune.
#[test]
fn forgetting_a_folder_deletes_only_that_computers_history() {
    let e = env();
    let t0 = t0();
    let (desk_a, _, _) = backup(&e.repo, &e.key, &e.src, &on("desk"), t0).unwrap();
    // Content only the old computer's backup of the path holds.
    write(&e.src, "only-old.bin", &random(250_000, 1005));
    backup(&e.repo, &e.key, &e.src, &on("old"), t0 + 1).unwrap();
    write(&e.src, "only-old.bin", &random(250_000, 1007));
    backup(&e.repo, &e.key, &e.src, &on("old"), t0 + 2).unwrap();
    // Another folder sharing a file with the deleted history.
    let b = e._tmp.path().join("b");
    write(&b, "big-copy.bin", &random(300_000, 1));
    let (desk_b, _, _) = backup(&e.repo, &e.key, &b, &on("desk"), t0 + 3).unwrap();
    let source = e.src.canonicalize().unwrap().to_string_lossy().into_owned();
    let blocks_before = e.repo.store().list_blocks().unwrap().len();

    assert_eq!(sparepact_backup::forget_folder(&e.repo, &e.key, &source, Some("old")).unwrap(), 2);
    assert_eq!(e.repo.snapshots().unwrap().len(), 2, "desk's two backups stay");
    assert!(e.repo.find(&desk_a.id).is_ok() && e.repo.find(&desk_b.id).is_ok());
    // Nothing of that history is left to delete again.
    assert_eq!(sparepact_backup::forget_folder(&e.repo, &e.key, &source, Some("old")).unwrap(), 0);

    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t0 + 2 * DAY).unwrap();
    // Two versions of a 250 kB file in 64 kB blocks: at least 6 data blocks.
    assert!(p.blocks_removed >= 6, "only-old.bin's blocks are freed, removed {}", p.blocks_removed);
    assert_eq!(e.repo.store().list_blocks().unwrap().len(), blocks_before - p.blocks_removed);
    for (snap, src) in [(&desk_a, e.src.clone()), (&desk_b, b.clone())] {
        let to = e._tmp.path().join(format!("out-{}", snap.id));
        let h = e.repo.load_header(&e.key, snap).unwrap();
        let rs = restore(&e.repo, &e.key, &h, &to, None).unwrap();
        assert!(rs.failed.is_empty(), "{:?}", rs.failed);
        let mut want = tree(&src);
        want.remove("only-old.bin");
        assert_eq!(want, tree(&to));
    }
}

/// A folder that can no longer be read (a permission taken away, like a Mac
/// asking again after an update) fails the backup: saved, it would be an
/// empty latest backup, as if every file had been deleted.
#[cfg(unix)]
#[test]
fn an_unreadable_folder_fails_and_saves_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let (_, h, s) = backup(&e.repo, &e.key, &e.src, &opts(), t0()).unwrap();
    assert!(s.files > 0 && h.skipped.is_empty());
    std::fs::set_permissions(&e.src, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read_dir(&e.src).is_err();
    let p = sparepact_backup::hold::pending(&e.repo, &e.key, &e.src, &opts());
    let r = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 60);
    std::fs::set_permissions(&e.src, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !unreadable {
        return; // root ignores permissions
    }
    let p = p.unwrap();
    assert!(p.must_run, "the small-change check doesn't hold it back as removals: {p:?}");
    let err = format!("{:#}", r.expect_err("the backup fails"));
    assert!(err.starts_with(sparepact_backup::backup::UNREADABLE_FOLDER), "{err}");
    assert_eq!(e.repo.snapshots().unwrap().len(), 1, "no new (empty) snapshot");
    // Readable again: backs up as before, nothing lost.
    let (_, h2, s2) = backup(&e.repo, &e.key, &e.src, &opts(), t0() + 120).unwrap();
    assert_eq!(listing(&e, &h2).len(), listing(&e, &h).len());
    assert!(!s2.new_snapshot || s2.files == s.files);
}

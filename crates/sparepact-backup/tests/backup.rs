use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use sparepact_backup::{BackupOptions, BlockStore, DEFAULT_RETENTION_SECS, Repo, backup, prune, restore};
use sparepact_core::{EncodeOptions, MasterKey, suite::PARITY_SHARDS};

const T0: i64 = 1_790_000_000;

/// Small blocks so a modest test tree spans many of them.
fn opts() -> BackupOptions {
    BackupOptions { block_len: 64 * 1024, encode: EncodeOptions { stripe_len: 1024, ..Default::default() } }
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
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                walk(root, &p, out);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn touch(path: &Path, secs: u64) {
    File::options().write(true).open(path).unwrap().set_modified(UNIX_EPOCH + Duration::from_secs(secs)).unwrap();
}

struct Env {
    _tmp: tempfile::TempDir,
    src: std::path::PathBuf,
    out: std::path::PathBuf,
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

#[test]
fn full_backup_and_restore_roundtrip() {
    let e = env();
    let (r, m, stats) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    assert_eq!(stats.files, 106);
    assert_eq!(stats.dirs, 7);
    assert!(stats.deduplicated >= 1, "a-copy.txt should be deduplicated");
    assert!(stats.new_blocks < 20, "106 files should pack into a few blocks, got {}", stats.new_blocks);
    assert!(stats.packed_bytes < m.total_bytes(), "duplicate content must not be packed twice");

    let m2 = e.repo.load_manifest(&e.key, &r).unwrap();
    assert_eq!(m, m2);
    let rs = restore(&e.repo, &e.key, &m2, &e.out, None).unwrap();
    assert!(rs.failed.is_empty(), "{:?}", rs.failed);
    assert_eq!(rs.verified, 106);
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn unchanged_second_run_stores_no_new_data() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    let (_, m, stats) = backup(&e.repo, &e.key, &e.src, &opts(), T0 + 60).unwrap();
    assert_eq!(stats.unchanged, 106);
    assert_eq!(stats.new_blocks, 0);
    assert_eq!(stats.packed_bytes, 0);
    assert!(m.parent.is_some());
}

#[test]
fn changes_are_incremental_and_old_versions_stay_restorable() {
    let e = env();
    let before = tree(&e.src);
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();

    write(&e.src, "docs/a.txt", b"changed!");
    touch(&e.src.join("docs/a.txt"), 2_000_000_000);
    write(&e.src, "new/file.txt", &random(5_000, 9));
    fs::remove_file(e.src.join("photos/big.bin")).unwrap();

    let (r2, _, s2) = backup(&e.repo, &e.key, &e.src, &opts(), T0 + 3600).unwrap();
    assert_eq!(s2.packed_files, 2);
    assert_eq!(s2.packed_bytes, 8 + 5_000);

    let m2 = e.repo.load_manifest(&e.key, &r2).unwrap();
    restore(&e.repo, &e.key, &m2, &e.out.join("latest"), None).unwrap();
    assert_eq!(tree(&e.src), tree(&e.out.join("latest")));

    // The deleted file and the old content come back from the first snapshot.
    let m1 = e.repo.load_manifest(&e.key, &r1).unwrap();
    restore(&e.repo, &e.key, &m1, &e.out.join("first"), None).unwrap();
    assert_eq!(before, tree(&e.out.join("first")));
}

#[test]
fn moved_file_is_not_uploaded_again() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    fs::create_dir_all(e.src.join("archive")).unwrap();
    fs::rename(e.src.join("photos/big.bin"), e.src.join("archive/big.bin")).unwrap();
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &opts(), T0 + 60).unwrap();
    assert_eq!(s.packed_bytes, 0);
    assert_eq!(s.deduplicated, 1);
}

#[test]
fn prune_keeps_recent_snapshots_and_removes_old_data() {
    let e = env();
    let (r1, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    fs::remove_file(e.src.join("photos/big.bin")).unwrap();
    let (r2, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0 + 86_400).unwrap();
    let blocks_before = e.repo.store().list_blocks().unwrap().len();

    // Within retention: nothing goes.
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, T0 + 7 * 86_400).unwrap();
    assert_eq!((p.snapshots_removed, p.blocks_removed), (0, 0));

    // After 15 days the first snapshot expires; big.bin's blocks are freed.
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, T0 + 15 * 86_400).unwrap();
    assert_eq!(p.snapshots_removed, 1);
    assert!(p.blocks_removed >= 4, "big.bin spans several blocks, removed {}", p.blocks_removed);
    assert_eq!(e.repo.store().list_blocks().unwrap().len(), blocks_before - p.blocks_removed);
    assert!(e.repo.find(&r1.id).is_err());

    // The latest snapshot is always kept and still restores perfectly.
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, T0 + 365 * 86_400).unwrap();
    assert_eq!(p.snapshots_kept, 1);
    let m2 = e.repo.load_manifest(&e.key, &r2).unwrap();
    restore(&e.repo, &e.key, &m2, &e.out, None).unwrap();
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn restores_with_six_pieces_missing_from_every_block() {
    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    for id in e.repo.store().list_blocks().unwrap() {
        let dir = e.repo.store().block_dir(&id);
        for i in 0..PARITY_SHARDS {
            fs::remove_file(dir.join(format!("p{:02}.piece", i * 2))).unwrap(); // mix of data and parity
        }
    }
    let m = e.repo.load_manifest(&e.key, &r).unwrap();
    let rs = restore(&e.repo, &e.key, &m, &e.out, None).unwrap();
    assert!(rs.failed.is_empty());
    assert_eq!(tree(&e.src), tree(&e.out));
}

#[test]
fn partial_restore_of_one_folder() {
    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    let m = e.repo.load_manifest(&e.key, &r).unwrap();
    let rs = restore(&e.repo, &e.key, &m, &e.out, Some("docs")).unwrap();
    assert_eq!(rs.files, 3);
    let got = tree(&e.out);
    assert!(got.keys().all(|k| k == "docs" || k.starts_with("docs/")), "{:?}", got.keys());
    assert_eq!(got.get("docs/notes.md"), tree(&e.src).get("docs/notes.md"));
}

#[test]
fn another_key_cannot_read_the_repository() {
    let e = env();
    let (r, _, _) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    assert!(e.repo.load_manifest(&MasterKey::generate(), &r).is_err());
}

#[test]
fn repository_contains_no_readable_names_or_content() {
    let e = env();
    backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    let needles: [&[u8]; 5] = [b"docs/", b"notes.md", b"Sparepact secret plans", b"quick brown fox", b"small file 42"];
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

#[cfg(unix)]
#[test]
fn symlinks_are_reported_not_followed() {
    let e = env();
    std::os::unix::fs::symlink("/etc/passwd", e.src.join("link")).unwrap();
    let (_, m, s) = backup(&e.repo, &e.key, &e.src, &opts(), T0).unwrap();
    assert_eq!(s.skipped, 1);
    assert!(m.skipped[0].starts_with("link: symlinks"));
    assert!(m.files.iter().all(|f| f.path != "link"));
}

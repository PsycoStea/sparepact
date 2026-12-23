//! Another user of the computer renaming things in a folder that is being
//! backed up or restored into (security audit run 5, R5-F1, F3, F5, F6, F7;
//! roadmap P12.4-P12.8). The other user is played by a hook in the block
//! store, which acts at a set moment, so nothing depends on timing.
#![cfg(unix)]

use std::{
    cell::{Cell, RefCell},
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    rc::Rc,
};

use anyhow::Result;
use sparepact_backup::{
    BackupOptions, BlockKind, BlockListing, BlockSink, BlockStore, Keep, LocalIndex, LocalStore, Repo, RestoreStats, Seek, SnapshotHeader,
    backup, names::Rules, restore, restore::restore_batched, restore_choosing, scan, store::BlockId,
};
use sparepact_core::{DecodeReport, EncodeOptions, MasterKey};

type Act = Box<dyn Fn() -> bool>;

/// A store that calls `act` before each call until it says it has acted.
struct Hook {
    inner: LocalStore,
    act: RefCell<Option<Act>>,
    fired: Rc<Cell<bool>>,
}

impl Hook {
    fn tick(&self) {
        let mut act = self.act.borrow_mut();
        if act.as_ref().is_some_and(|a| a()) {
            self.fired.set(true);
            *act = None;
        }
    }
}

impl BlockStore for Hook {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        self.tick();
        self.inner.begin_block(key, opts, kind)
    }
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport> {
        self.tick();
        self.inner.get_block(key, id, out)
    }
    fn get_block_upto(&self, key: &MasterKey, id: &BlockId, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        self.tick();
        self.inner.get_block_upto(key, id, plain_end, out)
    }
    fn get_block_from(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        self.tick();
        self.inner.get_block_from(key, id, from, plain_end, out)
    }
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.inner.delete_block(id)
    }
    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        self.inner.list_blocks()
    }
}

struct Lab {
    _t: tempfile::TempDir,
    root: PathBuf,
    key: MasterKey,
    fired: Rc<Cell<bool>>,
}

impl Lab {
    fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        Lab { _t: t, root, key: MasterKey::generate(), fired: Rc::default() }
    }
    fn repo(&self, act: impl Fn() -> bool + 'static) -> Repo<Hook, LocalIndex> {
        self.fired.set(false);
        let inner = LocalStore::open(self.root.join("repo/blocks")).unwrap();
        let hook = Hook { inner, act: RefCell::new(Some(Box::new(act))), fired: self.fired.clone() };
        Repo::new(hook, LocalIndex::open(self.root.join("repo/snapshots")).unwrap())
    }
    fn back_up(&self, src: &Path) -> SnapshotHeader {
        backup(&self.repo(|| false), &self.key, src, &opts(), 1_790_000_000).unwrap().1
    }
    fn dir(&self, name: &str, mode: u32) -> PathBuf {
        let p = self.root.join(name);
        fs::create_dir_all(&p).unwrap();
        chmod(&p, mode);
        p
    }
}

fn opts() -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: 8 * 1024,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        ..Default::default()
    }
}

fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}
fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}
fn put(p: PathBuf, content: &str, m: u32) {
    fs::write(&p, content).unwrap();
    chmod(&p, m);
}
fn read(p: PathBuf) -> String {
    fs::read_to_string(p).unwrap()
}
fn is_link(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}
fn failed(s: &RestoreStats, name: &str) -> bool {
    s.failed.iter().chain(&s.warnings).any(|f| f.contains(name))
}

/// Everything under `p`: path, mode, content.
fn state(p: &Path) -> Vec<(PathBuf, u32, Option<String>)> {
    let mut out = vec![(p.to_path_buf(), mode(p), None)];
    let mut kids: Vec<_> = fs::read_dir(p).unwrap().map(|e| e.unwrap().path()).collect();
    kids.sort();
    for k in kids {
        if k.is_dir() { out.extend(state(&k)) } else { out.push((k.clone(), mode(&k), Some(read(k)))) }
    }
    out
}

/// R5-F3: the restored entries swapped for links into the user's own files
/// while the blocks are fetched. Nothing outside is written, and each
/// swapped entry is reported; the others are restored.
#[test]
fn a_restore_never_writes_through_a_link_swapped_in() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    put(src.join("profile"), "echo planted\n", 0o755);
    put(src.join("keyfile"), "", 0o644);
    put(src.join("long"), "BACKUP", 0o644);
    put(src.join("honest"), "honest\n", 0o640);
    lab.dir("src/box", 0o777);
    let h = lab.back_up(&src);
    let home = lab.dir("home", 0o700);
    put(home.join("dot_profile"), "", 0o644);
    put(home.join("id_key"), "KEY\n", 0o600);
    put(home.join("notes"), "original notes\n", 0o600);
    let before = state(&home);
    let shared = lab.dir("shared", 0o777);
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        let all = [("profile", "dot_profile"), ("keyfile", "id_key"), ("long", "notes"), ("box", "")];
        if !all.iter().chain(&[("honest", "")]).all(|(n, _)| s.join(n).exists()) {
            return false;
        }
        for (n, to) in all {
            fs::rename(s.join(n), s.join(format!(".{n}"))).unwrap();
            symlink(v.join(to), s.join(n)).unwrap();
        }
        true
    });
    let st = restore(&repo, &lab.key, &h, &shared, None).unwrap();
    assert!(lab.fired.get());
    assert_eq!(state(&home), before, "the user's own files changed");
    for n in ["profile", "keyfile", "long", "box"] {
        assert!(failed(&st, n), "{n} isn't reported: {st:?}");
    }
    assert_eq!((read(shared.join("honest")), mode(&shared.join("honest"))), ("honest\n".into(), 0o640));
    assert_eq!(st.verified, 1, "{st:?}");
}

/// R5-F3: a folder swapped for a link before its content is made, moved
/// away, or replaced by one this user can't open. The rest is restored.
#[test]
fn a_restore_never_makes_entries_inside_a_folder_taken_away() {
    for how in ["link", "gone", "locked"] {
        let lab = Lab::new();
        let src = lab.dir("src", 0o755);
        for i in 1..=5 {
            put(src.join(format!("a{i}")), &format!("top file {i}\n"), 0o644);
        }
        lab.dir("src/z/sub", 0o755);
        put(src.join("z/sub/planted.txt"), "planted\n", 0o644);
        lab.dir("src/zz", 0o755);
        put(src.join("zz/after.txt"), "after\n", 0o644);
        let h = lab.back_up(&src);
        let private = lab.dir("private", 0o700);
        let shared = lab.dir("shared", 0o777);
        let (s, v) = (shared.clone(), private.clone());
        let repo = lab.repo(move || {
            if !s.join("z").is_dir() || s.join("z/sub").exists() {
                return false;
            }
            fs::rename(s.join("z"), s.join(".z")).unwrap();
            match how {
                "link" => symlink(&v, s.join("z")).unwrap(),
                "locked" => {
                    fs::create_dir(s.join("z")).unwrap();
                    chmod(&s.join("z"), 0);
                }
                _ => {}
            }
            true
        });
        let r = restore_batched(&repo, &lab.key, &h, &shared, None, Rules::probe(&shared), 1, None);
        assert!(lab.fired.get());
        assert_eq!(state(&private), [(private.clone(), 0o700, None)], "{how}: made in the user's private folder");
        if how == "locked" {
            chmod(&shared.join("z"), 0o700);
        }
        let st = r.unwrap_or_else(|e| panic!("{how}: the rest is still restored: {e:#}"));
        assert!(failed(&st, "z: folder not restored"), "{how}: {st:?}");
        assert_eq!(read(shared.join("a5")), "top file 5\n");
        assert_eq!(read(shared.join("zz/after.txt")), "after\n", "{how}: a folder after it");
    }
}

/// A block missing from the backup is a "not found" too, but still ends the
/// restore: it isn't a folder someone took away.
#[test]
fn a_missing_block_still_ends_the_restore() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    lab.dir("src/z", 0o755);
    put(src.join("z/f"), "text\n", 0o644);
    // A folder with a long list, written between z's list and the top one:
    // those two are in different blocks. Its files are empty, so no content
    // is fetched that would fail as well.
    lab.dir("src/zz", 0o755);
    for i in 0..400 {
        put(src.join(format!("zz/a{i:03}")), "", 0o644);
    }
    let h = lab.back_up(&src);
    let shared = lab.dir("shared", 0o777);
    let (s, blocks) = (shared.clone(), lab.root.join("repo/blocks"));
    let repo = lab.repo(move || {
        if !s.join("z").is_dir() {
            return false;
        }
        fs::remove_dir_all(&blocks).unwrap();
        true
    });
    let r = restore_batched(&repo, &lab.key, &h, &shared, None, Rules::probe(&shared), 1, None);
    assert!(lab.fired.get());
    assert!(r.is_err(), "{r:?}");
    assert!(!shared.join("z/f").exists(), "the missing block was the subfolder's list");
}

/// Deeper than the folders kept open.
#[test]
fn a_deep_tree_comes_back_whole() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    let mut p = src.clone();
    for i in 0..45 {
        p.push(format!("d{i}"));
        fs::create_dir(&p).unwrap();
        put(p.join("f"), &format!("level {i}\n"), 0o640);
        fs::create_dir(p.join("zside")).unwrap();
        put(p.join("zside/g"), &format!("side {i}\n"), 0o600);
    }
    let h = lab.back_up(&src);
    let out = lab.dir("out", 0o755);
    let st = restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    assert!(st.verified == 90 && st.failed.is_empty() && st.warnings.is_empty(), "{st:?}");
    let rel = |root: &Path| state(root).into_iter().map(|(p, m, t)| (p.strip_prefix(root).unwrap().to_path_buf(), m, t)).collect::<Vec<_>>();
    assert_eq!(rel(&out), rel(&src));
    let again = restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    assert_eq!((again.unchanged, again.renamed.len()), (90, 0), "{again:?}");
}

/// R5-F7: nobody else can read a restored file or folder before it has its
/// permissions, which are the backup's at the end.
#[test]
fn restored_entries_are_private_until_they_get_their_permissions() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    put(src.join("secret"), "secret\n", 0o600);
    put(src.join("open"), "open\n", 0o664);
    lab.dir("src/private", 0o700);
    put(src.join("private/inner"), "inner\n", 0o600);
    lab.dir("src/public", 0o775);
    let h = lab.back_up(&src);
    let target = lab.dir("target", 0o755);
    let seen: Rc<RefCell<Vec<(String, u32)>>> = Rc::default();
    let (t, s2) = (target.clone(), seen.clone());
    let names = ["secret", "open", "private", "private/inner", "public"];
    let repo = lab.repo(move || {
        if !names.iter().all(|n| t.join(n).exists()) {
            return false;
        }
        s2.borrow_mut().extend(names.iter().map(|n| (n.to_string(), mode(&t.join(n)))));
        true
    });
    let st = restore(&repo, &lab.key, &h, &target, None).unwrap();
    assert!(lab.fired.get() && st.failed.is_empty(), "{st:?}");
    for (n, m) in seen.borrow().iter() {
        assert_eq!(m & 0o077, 0, "{n} was {m:o} while restoring");
    }
    let end: Vec<u32> = names.iter().map(|n| mode(&target.join(n))).collect();
    assert_eq!(end, [0o600, 0o664, 0o700, 0o600, 0o775]);
}

/// R5-F1: the restored file belongs to whoever restores it, so another
/// user's setuid bit must not come back on it. It's said once, with a count.
#[test]
fn setuid_and_setgid_do_not_come_back_on_files() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    put(src.join("tool"), "a", 0o4755);
    put(src.join("gtool"), "b", 0o2755);
    put(src.join("plain"), "c", 0o755);
    lab.dir("src/team", 0o2775);
    let h = lab.back_up(&src);
    let target = lab.dir("target", 0o755);
    let st = restore(&lab.repo(|| false), &lab.key, &h, &target, None).unwrap();
    let got: Vec<u32> = ["tool", "gtool", "plain", "team"].iter().map(|n| mode(&target.join(n))).collect();
    assert_eq!(got, [0o755, 0o755, 0o755, 0o2775], "a folder's setgid only sets its files' group");
    assert_eq!(st.verified, 3);
    let said: Vec<_> = st.lines().into_iter().filter(|l| l.contains("setuid")).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains('2') && st.failed.is_empty(), "{said:?}");
}

/// A copy that failed and was removed isn't counted as restored without its
/// setuid.
#[test]
fn a_removed_copy_is_not_counted_as_losing_its_setuid() {
    for spoil in [false, true] {
        let lab = Lab::new();
        let src = lab.dir("src", 0o755);
        put(src.join("tool"), "from the backup", 0o4755);
        let h = lab.back_up(&src);
        let target = lab.dir("target", 0o755);
        put(target.join("tool"), "mine", 0o644);
        let sc = scan(&lab.repo(|| false), &lab.key, &h, &target, None).unwrap();
        let t = target.clone();
        let repo = lab.repo(move || {
            // The copy, once it's made: longer than it should be.
            let copy = fs::read_dir(&t).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap() != "tool");
            let Some(copy) = copy else { return false };
            if spoil {
                fs::OpenOptions::new().append(true).open(copy).unwrap().write_all(b"!").unwrap();
            }
            true
        });
        let st = restore_choosing(&repo, &lab.key, &h, &target, None, &sc, &[Keep::This]).unwrap();
        assert!(lab.fired.get());
        assert_eq!((st.setid_dropped, st.failed.len()), if spoil { (0, 1) } else { (1, 0) }, "{st:?}");
        assert_eq!(read(target.join("tool")), if spoil { "mine" } else { "from the backup" });
        assert_eq!(mode(&target.join("tool")), if spoil { 0o644 } else { 0o755 });
    }
}

/// R5-F6: a link to a file with the backup's content isn't the restored
/// file; a plain file with it is (the control).
#[test]
fn a_link_to_the_same_content_is_not_the_restored_file() {
    for choosing in [false, true] {
        let lab = Lab::new();
        let src = lab.dir("src", 0o755);
        put(src.join("report.txt"), "report v1\n", 0o644);
        put(src.join("mine.txt"), "mine\n", 0o644);
        let h = lab.back_up(&src);
        let other = lab.dir("other", 0o755);
        put(other.join("report.txt"), "report v1\n", 0o644);
        let target = lab.dir("target", 0o777);
        symlink(other.join("report.txt"), target.join("report.txt")).unwrap();
        put(target.join("mine.txt"), "mine\n", 0o644);
        let repo = lab.repo(|| false);
        let st = if choosing {
            let sc = scan(&repo, &lab.key, &h, &target, None).unwrap();
            restore_choosing(&repo, &lab.key, &h, &target, None, &sc, &[]).unwrap()
        } else {
            restore(&repo, &lab.key, &h, &target, None).unwrap()
        };
        assert_eq!((st.unchanged, st.verified), (1, 2), "choosing {choosing}: {st:?}");
        assert!(is_link(&target.join("report.txt")), "left alone");
        let copy = target.join("report (2).txt");
        assert!(!is_link(&copy));
        assert_eq!(read(copy), "report v1\n");
    }
}

/// R5-F6: the same, with the plain file swapped after the scan hashed it.
#[test]
fn a_file_swapped_after_the_scan_is_not_trusted() {
    let lab = Lab::new();
    let src = lab.dir("src", 0o755);
    put(src.join("report.txt"), "report v1\n", 0o644);
    let h = lab.back_up(&src);
    let target = lab.dir("target", 0o777);
    put(target.join("report.txt"), "report v1\n", 0o644);
    let repo = lab.repo(|| false);
    let sc = scan(&repo, &lab.key, &h, &target, None).unwrap();
    // Another file of the same size and time takes its name.
    let t = fs::metadata(target.join("report.txt")).unwrap().modified().unwrap();
    put(target.join("new"), "report XX\n", 0o644);
    fs::File::options().write(true).open(target.join("new")).unwrap().set_modified(t).unwrap();
    fs::rename(target.join("new"), target.join("report.txt")).unwrap();
    let st = restore_choosing(&repo, &lab.key, &h, &target, None, &sc, &[]).unwrap();
    assert_eq!(st.unchanged, 0, "{st:?}");
    assert_eq!(read(target.join("report (2).txt")), "report v1\n");
    // Swapped for a copy of the same content, it's hashed again and kept.
    let sc = scan(&repo, &lab.key, &h, &target, None).unwrap();
    let t = fs::metadata(target.join("report (2).txt")).unwrap().modified().unwrap();
    put(target.join("new"), "report v1\n", 0o644);
    fs::File::options().write(true).open(target.join("new")).unwrap().set_modified(t).unwrap();
    fs::rename(target.join("new"), target.join("report (2).txt")).unwrap();
    let st = restore_choosing(&repo, &lab.key, &h, &target, None, &sc, &[]).unwrap();
    assert_eq!(st.unchanged, 1, "{st:?}");
    assert!(!target.join("report (3).txt").exists());
}

/// R5-F5: a folder swapped for a link while it's being backed up. The files
/// already listed there must not be read from the user's private folder.
#[test]
fn a_backup_never_reads_through_a_folder_swapped_for_a_link() {
    let lab = Lab::new();
    let shared = lab.dir("shared", 0o777);
    let drop = lab.dir("shared/drop", 0o755);
    let big: String = (0..40_000).map(|i| format!("{i:05}")).collect();
    put(drop.join("aaa.bin"), &big, 0o644);
    put(drop.join("id_key"), "decoy key\n", 0o644);
    put(drop.join("notes.txt"), "decoy notes\n", 0o644);
    let home = lab.dir("home", 0o700);
    put(home.join("id_key"), "OWNER KEY\n", 0o600);
    put(home.join("notes.txt"), "OWNER NOTES\n", 0o644);
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        fs::rename(s.join("drop"), s.join("drop.moved")).unwrap();
        symlink(&v, s.join("drop")).unwrap();
        true
    });
    let h = backup(&repo, &lab.key, &shared, &opts(), 1_790_000_000).unwrap().1;
    assert!(lab.fired.get());
    let out = lab.dir("out", 0o755);
    restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    for (n, decoy) in [("id_key", "decoy key\n"), ("notes.txt", "decoy notes\n")] {
        assert_eq!(read(out.join("drop").join(n)), decoy, "{n}");
    }
}

/// R5-F5: one file swapped for a link, and another for a named pipe (which
/// used to hang the backup), after the listing. Neither is read; a file
/// saved anew under its name (as editors do) is backed up as it is now.
#[test]
fn a_backup_never_reads_through_a_file_swapped_for_a_link() {
    let lab = Lab::new();
    let shared = lab.dir("shared", 0o777);
    let big: String = (0..40_000).map(|i| format!("{i:05}")).collect();
    put(shared.join("aaa.bin"), &big, 0o644);
    for n in ["link", "pipe", "saved"] {
        put(shared.join(n), "decoy\n", 0o644);
    }
    let home = lab.dir("home", 0o700);
    put(home.join("key"), "OWNER KEY\n", 0o600);
    // All in the same moment: while the first file is packed.
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        for n in ["link", "pipe"] {
            fs::remove_file(s.join(n)).unwrap();
        }
        symlink(v.join("key"), s.join("link")).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(s.join("pipe")).status().unwrap().success());
        put(s.join("new"), "saved anew, longer\n", 0o600);
        fs::rename(s.join("new"), s.join("saved")).unwrap();
        true
    });
    let h = backup(&repo, &lab.key, &shared, &opts(), 1_790_000_000).unwrap().1;
    assert!(lab.fired.get());
    let out = lab.dir("out", 0o755);
    restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    assert!(!out.join("link").exists() || is_link(&out.join("link")), "the link's target was stored as a file");
    assert!(!out.join("pipe").exists());
    assert_eq!((read(out.join("saved")), mode(&out.join("saved"))), ("saved anew, longer\n".into(), 0o600));
}

//! `swaps.rs` on Windows, with junctions (which anyone can make) and, where
//! a file is swapped, symbolic links (which need an elevated session or
//! developer mode: these tests fail without).
#![cfg(windows)]

mod hooked;

use std::{
    fs,
    os::windows::fs::symlink_file,
    path::{Path, PathBuf},
};

use hooked::{Lab, opts};
use sparepact_backup::{Keep, RestoreStats, backup, names::Rules, restore, restore::restore_batched, restore_choosing, scan};

fn dir(lab: &Lab, name: &str) -> PathBuf {
    let p = lab.root.join(name.replace('/', "\\"));
    fs::create_dir_all(&p).unwrap();
    p
}

/// Makes the junction `at`, pointing at the folder `to`.
fn junction(to: &Path, at: &Path) {
    let plain = |p: &Path| p.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
    let out = std::process::Command::new("cmd").args(["/c", "mklink", "/J", &plain(at), &plain(to)]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(fs::symlink_metadata(at).unwrap().file_type().is_symlink());
}

fn read(p: PathBuf) -> String {
    fs::read_to_string(p).unwrap()
}

fn failed(s: &RestoreStats, name: &str) -> bool {
    s.failed.iter().chain(&s.warnings).any(|f| f.contains(name))
}

fn names(p: &Path) -> Vec<String> {
    let mut v: Vec<_> = fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

#[test]
fn a_restore_never_writes_through_a_link_swapped_in() {
    let lab = Lab::new();
    let src = dir(&lab, "src");
    fs::write(src.join("long"), "BACKUP").unwrap();
    fs::write(src.join("honest"), "honest\n").unwrap();
    let h = lab.back_up(&src);
    let home = dir(&lab, "home");
    fs::write(home.join("notes"), "original notes\n").unwrap();
    let shared = dir(&lab, "shared");
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        if !(s.join("long").exists() && s.join("honest").exists()) {
            return false;
        }
        fs::rename(s.join("long"), s.join(".long")).unwrap();
        symlink_file(v.join("notes"), s.join("long")).unwrap();
        true
    });
    let st = restore(&repo, &lab.key, &h, &shared, None).unwrap();
    assert!(lab.fired.get());
    assert_eq!(read(home.join("notes")), "original notes\n");
    assert!(failed(&st, "long") && st.verified == 1, "{st:?}");
    assert_eq!(read(shared.join("honest")), "honest\n");
}

#[test]
fn a_restore_never_makes_entries_inside_a_folder_taken_away() {
    for how in ["junction", "gone"] {
        let lab = Lab::new();
        let src = dir(&lab, "src");
        for i in 1..=5 {
            fs::write(src.join(format!("a{i}")), format!("top file {i}\n")).unwrap();
        }
        dir(&lab, "src/z/sub");
        fs::write(src.join("z\\sub\\planted.txt"), "planted\n").unwrap();
        let h = lab.back_up(&src);
        let (private, shared) = (dir(&lab, "private"), dir(&lab, "shared"));
        let (s, v) = (shared.clone(), private.clone());
        let repo = lab.repo(move || {
            if !s.join("z").is_dir() || s.join("z\\sub").exists() {
                return false;
            }
            fs::rename(s.join("z"), s.join(".z")).unwrap();
            if how == "junction" {
                junction(&v, &s.join("z"));
            }
            true
        });
        let r = restore_batched(&repo, &lab.key, &h, &shared, None, Rules::probe(&shared), 1, None);
        assert!(lab.fired.get());
        assert!(names(&private).is_empty(), "{how}: made in the user's private folder");
        let st = r.unwrap_or_else(|e| panic!("{how}: the rest is still restored: {e:#}"));
        assert!(failed(&st, "z: folder not restored"), "{how}: {st:?}");
        assert_eq!(read(shared.join("a5")), "top file 5\n");
    }
}

#[test]
fn a_link_to_the_same_content_is_not_the_restored_file() {
    let lab = Lab::new();
    let src = dir(&lab, "src");
    fs::write(src.join("report.txt"), "report v1\n").unwrap();
    fs::write(src.join("mine.txt"), "mine\n").unwrap();
    let h = lab.back_up(&src);
    let (other, target) = (dir(&lab, "other"), dir(&lab, "target"));
    fs::write(other.join("report.txt"), "report v1\n").unwrap();
    symlink_file(other.join("report.txt"), target.join("report.txt")).unwrap();
    fs::write(target.join("mine.txt"), "mine\n").unwrap();
    let st = restore(&lab.repo(|| false), &lab.key, &h, &target, None).unwrap();
    assert_eq!((st.unchanged, st.verified), (1, 2), "{st:?}");
    assert_eq!(read(target.join("report (2).txt")), "report v1\n");
}

/// The folder can't be moved while the backup has a file in it open, so
/// this is done while a file beside it is packed.
#[test]
fn a_backup_never_reads_through_a_folder_swapped_for_a_junction() {
    let lab = Lab::new();
    let shared = dir(&lab, "shared");
    let big: String = (0..40_000).map(|i| format!("{i:05}")).collect();
    fs::write(shared.join("aaa.bin"), &big).unwrap();
    dir(&lab, "shared/drop");
    fs::write(shared.join("drop\\id_key"), "decoy\n").unwrap();
    let home = dir(&lab, "home");
    fs::write(home.join("id_key"), "OWNER KEY\n").unwrap();
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        fs::rename(s.join("drop"), s.join("moved")).unwrap();
        junction(&v, &s.join("drop"));
        true
    });
    let h = backup(&repo, &lab.key, &shared, &opts(), 1_790_000_000).unwrap().1;
    assert!(lab.fired.get());
    let out = dir(&lab, "out");
    restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    assert!(!out.join("drop\\id_key").exists(), "{:?}", names(&out));
}

/// The same, with the folder's files listed already. Windows itself may
/// refuse the move; whichever way, the owner's file isn't read.
#[test]
fn a_backup_never_reads_through_the_folder_it_is_in() {
    let lab = Lab::new();
    let shared = dir(&lab, "shared");
    let drop = dir(&lab, "shared/drop");
    let big: String = (0..40_000).map(|i| format!("{i:05}")).collect();
    fs::write(drop.join("aaa.bin"), &big).unwrap();
    fs::write(drop.join("id_key"), "decoy\n").unwrap();
    let home = dir(&lab, "home");
    fs::write(home.join("id_key"), "OWNER KEY\n").unwrap();
    let (s, v) = (shared.clone(), home.clone());
    let repo = lab.repo(move || {
        match fs::rename(s.join("drop"), s.join("moved")) {
            Ok(()) => junction(&v, &s.join("drop")),
            Err(e) => println!("Windows refused the move: {e}"),
        }
        true
    });
    let h = backup(&repo, &lab.key, &shared, &opts(), 1_790_000_000).unwrap().1;
    assert!(lab.fired.get());
    let out = dir(&lab, "out");
    restore(&lab.repo(|| false), &lab.key, &h, &out, None).unwrap();
    assert_eq!(read(out.join("drop\\id_key")), "decoy\n");
}

#[test]
fn a_chosen_file_is_replaced_read_only_or_not_or_kept() {
    let lab = Lab::new();
    let src = dir(&lab, "src");
    for n in ["plain", "readonly", "in use"] {
        fs::write(src.join(n), "from the backup").unwrap();
    }
    let h = lab.back_up(&src);
    let target = dir(&lab, "target");
    let set = |ro: bool| {
        let mut p = fs::metadata(target.join("readonly")).unwrap().permissions();
        p.set_readonly(ro);
        fs::set_permissions(target.join("readonly"), p).unwrap();
    };
    for n in ["plain", "readonly", "in use"] {
        fs::write(target.join(n), "mine").unwrap();
    }
    set(true);
    let sc = scan(&lab.repo(|| false), &lab.key, &h, &target, None).unwrap();
    // As most programs open a file: nobody else may delete it.
    let held = std::os::windows::fs::OpenOptionsExt::share_mode(fs::OpenOptions::new().read(true), 3).open(target.join("in use")).unwrap();
    let st = restore_choosing(&lab.repo(|| false), &lab.key, &h, &target, None, &sc, &[Keep::This; 3]).unwrap();
    drop(held);
    assert_eq!((read(target.join("plain")), read(target.join("readonly"))), ("from the backup".into(), "from the backup".into()));
    assert_eq!(read(target.join("in use")), "mine");
    assert!(st.failed.len() == 1 && failed(&st, "is it open in another program"), "{st:?}");
    set(false);
}

#[test]
fn a_second_backup_reads_nothing_and_a_deep_tree_comes_back() {
    let lab = Lab::new();
    let src = dir(&lab, "src");
    let mut p = src.clone();
    for i in 0..45 {
        p.push(format!("d{i}"));
        fs::create_dir(&p).unwrap();
        fs::write(p.join("f"), format!("level {i}\n")).unwrap();
    }
    let repo = lab.repo(|| false);
    backup(&repo, &lab.key, &src, &opts(), 1_790_000_000).unwrap();
    let (_, h, st) = backup(&repo, &lab.key, &src, &opts(), 1_790_000_100).unwrap();
    assert_eq!((st.unchanged, st.rechecked, st.skipped), (45, 0, 0));
    let out = dir(&lab, "out");
    let st = restore(&repo, &lab.key, &h, &out, None).unwrap();
    assert!(st.verified == 45 && st.failed.is_empty() && st.warnings.is_empty(), "{st:?}");
    assert_eq!(restore(&repo, &lab.key, &h, &out, None).unwrap().unchanged, 45);
}

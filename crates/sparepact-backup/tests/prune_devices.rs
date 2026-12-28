//! Two computers of one account that back up the same path (roadmap P16.8).
//! Their snapshots share a folder tag, which comes from the path alone.
//! Prune used to treat them as one history, so one computer's only backup
//! counted as replaced by the other's next one and was deleted. In every
//! test the other computer goes on as usual, and its own replaced versions
//! must still go: a prune that keeps everything would pass otherwise.

use std::{fs, path::PathBuf};

use sparepact_backup::{
    BackupOptions, DEFAULT_RETENTION_SECS, Repo, SnapshotHeader, SnapshotRef, backup, hold::pending, prune, restore,
};
use sparepact_core::{EncodeOptions, MasterKey};

const DAY: i64 = 86_400;

struct Env {
    tmp: tempfile::TempDir,
    repo: Repo,
    key: MasterKey,
    /// The path both computers back up (one folder here, with other content
    /// for each).
    src: PathBuf,
    /// Backups are made in the past, so blocks written now are old enough
    /// to be deleted.
    t0: i64,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("Documents");
    let repo = Repo::open(tmp.path().join("repo")).unwrap();
    let t0 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    Env { repo, key: MasterKey::generate(), src, tmp, t0 }
}

fn on(device: Option<&str>) -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: 8 * 1024,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        device: device.map(str::to_string),
        ..Default::default()
    }
}

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            s ^= s << 7;
            s ^= s >> 9;
            (s >> 24) as u8
        })
        .collect()
}

impl Env {
    /// Backs the path up from `device`, holding one file with content `seed`.
    fn back_up(&self, device: Option<&str>, seed: u64, t: i64) -> SnapshotRef {
        let _ = fs::remove_dir_all(&self.src);
        fs::create_dir_all(&self.src).unwrap();
        fs::write(self.src.join("work.bin"), random(150_000, seed)).unwrap();
        backup(&self.repo, &self.key, &self.src, &on(device), t).unwrap().0
    }

    fn ids(&self) -> Vec<String> {
        self.repo.snapshots().unwrap().into_iter().map(|r| r.id).collect()
    }

    fn header(&self, r: &SnapshotRef) -> SnapshotHeader {
        self.repo.load_header(&self.key, r).unwrap()
    }

    /// The backup is listed and restores to exactly what was backed up.
    fn restores(&self, r: &SnapshotRef, seed: u64) -> bool {
        if !self.ids().contains(&r.id) {
            return false;
        }
        let to = self.tmp.path().join(format!("out-{}", r.id));
        let s = restore(&self.repo, &self.key, &self.header(r), &to, None).unwrap();
        s.failed.is_empty() && fs::read(to.join("work.bin")).unwrap() == random(150_000, seed)
    }
}

/// The laptop broke, or was put away; the desktop goes on. After the
/// retention the laptop's newest backup is still there.
#[test]
fn a_computer_that_stopped_keeps_its_newest_backup() {
    let e = env();
    let t = e.t0;
    let old = e.back_up(Some("laptop"), 1, t);
    let laptop = e.back_up(Some("laptop"), 2, t + 60);
    let d1 = e.back_up(Some("desk"), 3, t + 120);
    let d2 = e.back_up(Some("desk"), 4, t + 180);
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t + 60 * DAY).unwrap();
    assert!(e.restores(&laptop, 2), "the laptop's newest backup was deleted: {p:?}");
    assert!(e.restores(&d2, 4));
    let left = e.ids();
    assert!(!left.contains(&old.id) && !left.contains(&d1.id), "each computer's replaced version still goes");
    assert!(p.blocks_removed > 0, "and its space comes back: {p:?}");
}

/// Both computers are on, but the laptop's folder doesn't change, so it
/// writes no new snapshot; the desktop's does every day.
#[test]
fn an_unchanged_folder_survives_the_other_computers_daily_backups() {
    let e = env();
    let t = e.t0;
    let laptop = e.back_up(Some("laptop"), 1, t);
    let mut last = None;
    for day in 1..40 {
        last = Some(e.back_up(Some("desk"), 100 + day, t + day as i64 * DAY));
        prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t + day as i64 * DAY + 60).unwrap();
    }
    assert!(e.restores(&laptop, 1), "the unchanged folder's only backup was deleted");
    assert!(e.restores(&last.unwrap(), 139));
    assert!(e.ids().len() < 20, "the desktop's own old versions go: {}", e.ids().len());
}

/// Over the allowance past the grace period nothing replaced is kept: each
/// computer's newest backup is not "replaced" by the other's.
#[test]
fn trimming_keeps_each_computers_newest_backup() {
    let e = env();
    let t = e.t0;
    let l1 = e.back_up(Some("laptop"), 1, t);
    let l2 = e.back_up(Some("laptop"), 2, t + 60);
    let d1 = e.back_up(Some("desk"), 3, t + 120);
    let d2 = e.back_up(Some("desk"), 4, t + 180);
    let p = prune(&e.repo, &e.key, 0, t + 2 * DAY).unwrap();
    assert!(e.restores(&l2, 2), "the laptop's newest backup was deleted: {p:?}");
    assert!(e.restores(&d2, 4));
    assert!(!e.ids().contains(&l1.id) && !e.ids().contains(&d1.id));
}

/// The newest complete backup is kept per computer too: the desktop's
/// complete one doesn't stand in for the laptop's, whose newer snapshots
/// are only checkpoints of a run that was interrupted.
#[test]
fn an_interrupted_run_keeps_its_own_computers_complete_backup() {
    let e = env();
    let t = e.t0;
    let complete = e.back_up(Some("laptop"), 1, t);
    // Checkpoints of a run that got no further: every one but the finished
    // last snapshot, which is taken away.
    for i in 0..6 {
        fs::write(e.src.join(format!("new{i}.bin")), random(60_000, 50 + i)).unwrap();
    }
    fs::remove_file(e.src.join("work.bin")).unwrap();
    let o = BackupOptions { checkpoint_bytes: 100_000, ..on(Some("laptop")) };
    let (finished, _, _) = backup(&e.repo, &e.key, &e.src, &o, t + 60).unwrap();
    e.repo.delete_snapshot(&finished).unwrap();
    let partials = e.repo.snapshots().unwrap().iter().filter(|r| e.header(r).partial).count();
    assert!(partials >= 2, "{partials}");
    let desk = e.back_up(Some("desk"), 9, t + 3600);
    prune(&e.repo, &e.key, 0, t + 2 * DAY).unwrap();
    assert!(e.restores(&complete, 1), "the laptop's last complete backup was deleted");
    assert!(e.restores(&desk, 9));
    let partials = e.repo.snapshots().unwrap().iter().filter(|r| e.header(r).partial).count();
    assert_eq!(partials, 1, "and only its newest checkpoint stays");
}

/// A snapshot that doesn't say which computer made it (an old agent's) may
/// be any computer's only backup: it stays. The others of its path are
/// replaced only by their own computer's, so those are pruned as usual.
#[test]
fn an_unmarked_snapshot_stays_and_holds_back_nothing_else() {
    let e = env();
    let t = e.t0;
    let unmarked = e.back_up(None, 1, t);
    let d1 = e.back_up(Some("desk"), 2, t + 60);
    let d2 = e.back_up(Some("desk"), 3, t + 120);
    let other = Env { src: e.tmp.path().join("Pictures"), tmp: tempfile::tempdir().unwrap(), repo: Repo::open(e.repo.root()).unwrap(), key: e.key.clone(), t0: t };
    let o1 = other.back_up(Some("desk"), 4, t + 180);
    let o2 = other.back_up(Some("desk"), 5, t + 240);
    let p = prune(&e.repo, &e.key, DEFAULT_RETENTION_SECS, t + 60 * DAY).unwrap();
    assert!(e.restores(&unmarked, 1), "the unmarked backup was deleted: {p:?}");
    assert!(!e.ids().contains(&d1.id) && e.restores(&d2, 3), "the desktop's own old version goes");
    assert!(!e.ids().contains(&o1.id) && e.restores(&o2, 5));
    assert_eq!((p.unmarked, p.folders_unreadable), (1, 0));
}

/// However often the other computer backed the path up since, this one finds
/// its own last backup: it doesn't start over, and the check for small
/// changes doesn't either.
#[test]
fn many_snapshots_of_another_computer_dont_hide_this_ones() {
    let e = env();
    let t = e.t0;
    let laptop = e.back_up(Some("laptop"), 1, t);
    let before = fs::metadata(e.src.join("work.bin")).unwrap().modified().unwrap();
    for i in 0..60 {
        e.back_up(Some("desk"), 200 + i, t + 60 + i as i64);
    }
    // The laptop's folder as it was.
    fs::write(e.src.join("work.bin"), random(150_000, 1)).unwrap();
    fs::File::options().write(true).open(e.src.join("work.bin")).unwrap().set_modified(before).unwrap();
    let p = pending(&e.repo, &e.key, &e.src, &on(Some("laptop"))).unwrap();
    assert!(!p.must_run, "{p:?}");
    let (r, h, s) = backup(&e.repo, &e.key, &e.src, &on(Some("laptop")), t + DAY).unwrap();
    assert!(!s.new_snapshot || h.parent.as_deref() == Some(laptop.id.as_str()), "{} has parent {:?}", r.id, h.parent);
    assert_eq!(s.packed_bytes, 0, "{s:?}");
}

/// An unmarked backup may be another computer's. As the last backup of a new
/// one it only says what is stored: a file of the same name, size and time,
/// without the details that tell files apart, is read, not taken as the same.
#[test]
fn an_unmarked_backup_is_checked_before_it_is_built_on() {
    let e = env();
    let t = e.t0;
    e.back_up(None, 1, t);
    let was = fs::metadata(e.src.join("work.bin")).unwrap().modified().unwrap();
    // This computer's file: other content, same size and time. On a disk
    // without inode numbers and change times that is all there is to see;
    // here the backup before is stripped of them.
    fs::write(e.src.join("work.bin"), random(150_000, 2)).unwrap();
    fs::File::options().write(true).open(e.src.join("work.bin")).unwrap().set_modified(was).unwrap();
    let (r, _, s) = backup(&e.repo, &e.key, &e.src, &on(Some("desk")), t + 60).unwrap();
    assert_eq!((s.unchanged, s.rechecked), (0, 1), "{s:?}");
    assert!(e.restores(&r, 2));
    // Untouched files of a marked one of its own aren't read again.
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &on(Some("desk")), t + 120).unwrap();
    assert_eq!((s.unchanged, s.rechecked), (1, 0), "{s:?}");
    // Even when nothing about the unmarked one looks different.
    let e = env();
    e.back_up(None, 1, t);
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &on(Some("desk")), t + 60).unwrap();
    assert_eq!((s.unchanged, s.rechecked, s.rechecked_same), (0, 1, 1), "{s:?}");
    // Read once: what was found is noted in a backup of its own, though
    // nothing changed, and the next run builds on that.
    let all = e.repo.snapshots().unwrap();
    assert_eq!(all.len(), 2);
    let h = e.repo.load_header(&e.key, &all[1]).unwrap();
    assert!(h.device.as_deref() == Some("desk") && h.proof.is_some());
    let (_, _, s) = backup(&e.repo, &e.key, &e.src, &on(Some("desk")), t + 120).unwrap();
    assert_eq!((s.unchanged, s.rechecked), (1, 0), "{s:?}");
    assert_eq!(e.repo.snapshots().unwrap().len(), 2);
}

/// A replaced or reinstalled computer has a new ID. Its old one's newest
/// backup stays, prune after prune, beside the new one's.
#[test]
fn a_replaced_computers_last_backup_stays() {
    let e = env();
    let t = e.t0;
    let gone = e.back_up(Some("old-id"), 1, t);
    for day in 1..60 {
        e.back_up(Some("new-id"), 100 + day, t + day as i64 * DAY);
        prune(&e.repo, &e.key, if day % 2 == 0 { 0 } else { DEFAULT_RETENTION_SECS }, t + day as i64 * DAY + 60).unwrap();
    }
    assert!(e.restores(&gone, 1), "the replaced computer's only backup");
    assert!(e.restores(e.repo.snapshots().unwrap().last().unwrap(), 159));
}

/// A list of snapshots during whose first deletion another computer runs a
/// whole prune of its own.
struct PruneInside {
    inner: sparepact_backup::LocalIndex,
    other: Box<dyn Fn()>,
    ran: std::cell::Cell<bool>,
}

impl sparepact_backup::SnapshotIndex for PruneInside {
    fn list(&self) -> anyhow::Result<Vec<SnapshotRef>> {
        self.inner.list()
    }
    fn save(&self, r: &SnapshotRef) -> anyhow::Result<()> {
        self.inner.save(r)
    }
    fn delete(&self, r: &SnapshotRef) -> anyhow::Result<()> {
        if !self.ran.replace(true) {
            (self.other)();
        }
        // The other one was first: the coordinator says it's gone.
        let _ = self.inner.delete(r);
        Ok(())
    }
}

/// Two computers prune at the same time: each one's newest backup, and all
/// it needs, is left.
#[test]
fn two_prunes_at_once_keep_each_computers_newest() {
    let e = env();
    let t = e.t0;
    for i in 0..3 {
        e.back_up(Some("laptop"), 10 + i, t + i as i64);
        e.back_up(Some("desk"), 20 + i, t + 100 + i as i64);
    }
    let (root, key) = (e.repo.root().to_path_buf(), e.key.clone());
    let at = t + 2 * DAY;
    let other = Box::new(move || {
        prune(&Repo::open(&root).unwrap(), &key, 0, at).unwrap();
    });
    let index = PruneInside { inner: sparepact_backup::LocalIndex::open(e.repo.root().join("snapshots")).unwrap(), other, ran: false.into() };
    let mine = Repo::new(sparepact_backup::LocalStore::open(e.repo.root().join("blocks")).unwrap(), index);
    prune(&mine, &e.key, 0, at).unwrap();
    let left = e.repo.snapshots().unwrap();
    assert_eq!(left.len(), 2);
    let seeds: Vec<u64> = vec![12, 22];
    assert!(left.iter().zip(seeds).all(|(r, s)| e.restores(r, s)));
}

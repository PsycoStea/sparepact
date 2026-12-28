//! Planning what goes when a backup no longer fits (roadmap P15.6): the plan
//! frees what it says, takes as little as it can, in the promised order, and
//! gives up rather than guess. In every test something has to survive.

use std::{collections::HashSet, fs, path::PathBuf};

use sparepact_backup::{
    BackupOptions, BlockStore, Repo, SnapshotRef, backup, prune, restore,
    store::parse_block_id,
    trim::{Cut, Folder, Plan, Refusal, Survey},
};
use sparepact_core::{EncodeOptions, MasterKey};

const DAY: i64 = 86_400;

struct Env {
    tmp: tempfile::TempDir,
    repo: Repo,
    key: MasterKey,
    t0: i64,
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

const NOBODY: &dyn Fn(&Folder) -> bool = &|_| false;

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let repo = Repo::open(tmp.path().join("repo")).unwrap();
        let t0 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        Env { repo, key: MasterKey::generate(), tmp, t0 }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Backs `name` up from `device`, holding these files (size, content).
    fn back_up(&self, name: &str, device: Option<&str>, files: &[(usize, u64)], at: i64) -> SnapshotRef {
        let src = self.dir(name);
        let _ = fs::remove_dir_all(&src);
        fs::create_dir_all(&src).unwrap();
        for (n, seed) in files {
            fs::write(src.join(format!("{seed}.bin")), random(*n, *seed)).unwrap();
        }
        let o = BackupOptions {
            block_len: 64 * 1024,
            tree_block_len: 8 * 1024,
            dedup_min_size: 0,
            encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
            device: device.map(str::to_string),
            ..Default::default()
        };
        backup(&self.repo, &self.key, &src, &o, self.t0 + at).unwrap().0
    }

    fn survey(&self) -> Survey {
        Survey::read(&self.repo, &self.key).unwrap()
    }

    fn plan(&self, limit: u64, keep_last: &[&SnapshotRef]) -> Plan {
        let tags = keep_last.iter().map(|r| r.source_tag.clone()).collect();
        self.survey().plan(&self.repo, &self.key, limit, false, &tags, NOBODY).unwrap()
    }

    fn cut(&self, limit: u64, keep_last: &[&SnapshotRef]) -> Cut {
        match self.plan(limit, keep_last) {
            Plan::Cut(c) => c,
            p => panic!("{p:?}"),
        }
    }

    /// Deletes what the plan lists, then the normal cleanup, late enough
    /// for every block to go. Returns what is stored after it.
    fn carry_out(&self, c: &Cut) -> u64 {
        let all = self.repo.snapshots().unwrap();
        for id in c.versions.iter().chain(c.folders.iter().flat_map(|(_, s)| s)) {
            self.repo.delete_snapshot(all.iter().find(|r| r.id == *id).unwrap()).unwrap();
        }
        let p = prune(&self.repo, &self.key, 400 * DAY, self.t0 + 3 * DAY).unwrap();
        assert_eq!(p.snapshots_removed, 0, "nothing beyond the plan");
        self.survey().used()
    }

    fn restores(&self, r: &SnapshotRef, files: &[(usize, u64)]) {
        let to = self.dir(&format!("out-{}", r.id));
        let h = self.repo.load_header(&self.key, r).unwrap();
        assert!(restore(&self.repo, &self.key, &h, &to, None).unwrap().failed.is_empty());
        for (n, seed) in files {
            assert_eq!(fs::read(to.join(format!("{seed}.bin"))).unwrap(), random(*n, *seed));
        }
    }
}

fn whole(c: &Cut) -> Vec<Vec<String>> {
    c.folders.iter().map(|(_, s)| s.clone()).collect()
}

/// The largest folder shares nearly everything with one that stays, so
/// taking it frees almost nothing: the plan goes on to the next one, and
/// what is stored after it is what it said.
#[test]
fn the_plan_frees_what_it_says_with_shared_blocks() {
    let e = Env::new();
    let shared = [(300_000, 1), (300_000, 2)];
    let keep = e.back_up("small", Some("pc"), &[shared[0], shared[1]], 0);
    // Larger, but only 40 kB of its own.
    let big = e.back_up("big", Some("pc"), &[shared[0], shared[1], (40_000, 3)], 60);
    let middle = e.back_up("middle", Some("pc"), &[(610_000, 4)], 120);
    let used = e.survey().used();
    let c = e.cut(used - 500_000, &[]);
    assert_eq!(whole(&c), vec![vec![big.id.clone()], vec![middle.id.clone()]]);
    assert_eq!(e.carry_out(&c), c.after, "exactly what was planned is left");
    assert!(c.after <= used - 500_000);
    e.restores(&keep, &shared);
}

/// Old versions go before any folder, oldest first and no more than needed;
/// each computer's newest backup of a path isn't an old version, whatever
/// another computer did with the same path since.
#[test]
fn old_versions_go_first_and_only_as_many_as_needed() {
    let e = Env::new();
    let laptop = e.back_up("docs", Some("laptop"), &[(200_000, 1)], 0);
    let v: Vec<_> = (0..4).map(|i| e.back_up("docs", Some("desk"), &[(200_000, 10 + i)], 60 + i as i64)).collect();
    let used = e.survey().used();
    let c = e.cut(used - 300_000, &[]);
    assert_eq!((c.versions.clone(), c.folders.len()), (vec![v[0].id.clone(), v[1].id.clone()], 0));
    // One less wouldn't be enough.
    let one: HashSet<String> = [v[0].id.clone()].into();
    assert!(e.survey().without(&e.repo, &e.key, &one).unwrap() > used - 300_000);
    assert_eq!(e.carry_out(&c), c.after);
    e.restores(&laptop, &[(200_000, 1)]);
    e.restores(&v[3], &[(200_000, 13)]);
    // All old versions, and still too much: then the folders.
    let c = e.cut(250_000, &[]);
    assert_eq!(c.versions, vec![v[2].id.clone()]);
    assert_eq!(c.folders.len(), 1);
}

/// Whole folders: largest first, the ones the user wants to keep after all
/// others, however big they are.
#[test]
fn the_largest_folders_go_first_and_kept_ones_last() {
    let e = Env::new();
    let photos = e.back_up("photos", Some("pc"), &[(600_000, 1)], 0);
    let work = e.back_up("work", Some("pc"), &[(300_000, 2)], 60);
    let notes = e.back_up("notes", Some("pc"), &[(100_000, 3)], 120);
    let used = e.survey().used();
    assert_eq!(whole(&e.cut(used - 200_000, &[])), vec![vec![photos.id.clone()]]);
    assert_eq!(whole(&e.cut(used - 200_000, &[&photos])), vec![vec![work.id.clone()]]);
    assert_eq!(whole(&e.cut(used - 200_000, &[&photos, &work])), vec![vec![notes.id.clone()], vec![photos.id.clone()]]);
    // They fit as they are: no plan. Down to nothing: all of them, though
    // the last would have fitted the slack.
    assert_eq!(e.plan(used, &[]), Plan::Fits);
    let all = e.survey().plan(&e.repo, &e.key, used, true, &HashSet::new(), NOBODY).unwrap();
    let Plan::Cut(c) = all else { panic!("{all:?}") };
    assert_eq!((c.folders.len(), c.after), (3, 0));
    let c = e.cut(used - 200_000, &[&photos]);
    assert_eq!(e.carry_out(&c), c.after);
    e.restores(&photos, &[(600_000, 1)]);
    e.restores(&notes, &[(100_000, 3)]);
}

/// A run that was interrupted: its newest checkpoint and the last complete
/// backup both stay until the whole folder goes, and then go together.
#[test]
fn the_newest_complete_backup_is_not_an_old_version() {
    let e = Env::new();
    let complete = e.back_up("docs", Some("pc"), &[(200_000, 1)], 0);
    let src = e.dir("docs");
    for i in 0..6 {
        fs::write(src.join(format!("n{i}")), random(60_000, 20 + i)).unwrap();
    }
    let o = BackupOptions { checkpoint_bytes: 100_000, block_len: 64 * 1024, device: Some("pc".into()), dedup_min_size: 0, encode: EncodeOptions { stripe_len: 1024, ..Default::default() }, ..Default::default() };
    let (done, _, _) = backup(&e.repo, &e.key, &src, &o, e.t0 + 60).unwrap();
    e.repo.delete_snapshot(&done).unwrap();
    let newest = e.repo.snapshots().unwrap().pop().unwrap();
    assert!(e.repo.load_header(&e.key, &newest).unwrap().partial);
    let c = e.cut(1, &[]);
    assert!(!c.versions.contains(&complete.id) && !c.versions.contains(&newest.id));
    assert_eq!(whole(&c), vec![vec![complete.id, newest.id]]);
}

/// Nothing is planned on a guess: a snapshot that doesn't say whose it is,
/// a folder whose computer can't delete it, a header or a file list that
/// can't be read.
#[test]
fn no_plan_when_unsure() {
    let e = Env::new();
    let small = e.back_up("small", Some("pc"), &[(100_000, 1)], 0);
    e.back_up("big", None, &[(400_000, 2)], 60);
    e.back_up("big", Some("pc"), &[(400_000, 3)], 120);
    let s = e.survey();
    let p = |limit| s.plan(&e.repo, &e.key, limit, false, &HashSet::new(), NOBODY).unwrap();
    let Plan::Stuck(f) = p(300_000) else { panic!("{:?}", p(300_000)) };
    assert!(s.folders[f].unsure && s.folders[f].source.ends_with("big"));
    assert_eq!(p(s.used()), Plan::Fits);

    let e = Env::new();
    let a = e.back_up("a", Some("other"), &[(300_000, 1)], 0);
    let b = e.back_up("b", Some("pc"), &[(100_000, 2)], 60);
    let s = e.survey();
    let cant = |f: &Folder| f.device.as_deref() == Some("other");
    let p = |limit| s.plan(&e.repo, &e.key, limit, false, &HashSet::new(), &cant).unwrap();
    assert!(matches!(p(200_000), Plan::Stuck(_)), "the next largest doesn't go in its place");

    // One file list can't be read: which blocks it needs isn't known.
    let h = e.repo.load_header(&e.key, &b).unwrap();
    assert_eq!(h.root.block, b.header.block);
    e.repo.store().delete_block(&parse_block_id(&b.header.block).unwrap()).unwrap();
    assert!(Survey::read(&e.repo, &e.key).is_err());
    let _ = (small, a);
}

/// Just before deleting: a list is refused if a folder that would go was
/// backed up since, or if it takes the newest backup of one that stays.
#[test]
fn a_list_is_checked_against_the_backups_as_they_are_now() {
    let e = Env::new();
    let old = e.back_up("docs", Some("pc"), &[(100_000, 1)], 0);
    let new = e.back_up("docs", Some("pc"), &[(100_000, 2)], 60);
    let other = e.back_up("docs", Some("laptop"), &[(100_000, 3)], 30);
    let list = |ids: &[&SnapshotRef]| ids.iter().map(|r| r.id.clone()).collect::<HashSet<_>>();
    let check = |ids: &[&SnapshotRef], w: &[&SnapshotRef]| {
        e.survey().check(&list(ids), &w.iter().map(|r| r.id.clone()).collect::<Vec<_>>(), &HashSet::new())
    };
    assert_eq!(check(&[&old], &[]), Ok(()), "an old version");
    assert_eq!(check(&[&old, &new], &[&new]), Ok(()), "the whole folder");
    assert_eq!(check(&[&new], &[&new]), Ok(()), "another computer was given the old version");
    assert_eq!(check(&[&old, &new], &[]), Err(Refusal::NotPlanned), "the newest, but not as a whole folder");
    assert_eq!(check(&[&other], &[&new]), Err(Refusal::NotPlanned), "another computer's newest of the same path");
    // Unless that one goes entirely by the same plan.
    let theirs = [(other.source_tag.clone(), Some("laptop".to_string()))].into();
    assert_eq!(e.survey().check(&list(&[&other]), &[], &theirs), Ok(()));
    assert_eq!(e.survey().check(&list(&[&new]), &[], &theirs), Err(Refusal::NotPlanned), "only that one");
    let newer = e.back_up("docs", Some("pc"), &[(100_000, 4)], 120);
    assert_eq!(check(&[&old, &new], &[&new]), Err(Refusal::NewerBackup));
    assert_eq!(check(&[&old], &[]), Ok(()));
    e.repo.delete_snapshot(&old).unwrap();
    assert_eq!(check(&[&old], &[]), Ok(()), "gone already");
    e.restores(&newer, &[(100_000, 4)]);
}

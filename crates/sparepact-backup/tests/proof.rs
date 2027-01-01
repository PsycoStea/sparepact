//! A snapshot header proves that a holder of the master key wrote it
//! (roadmap P16.2). Without that, a coordinator could point a snapshot at a
//! backed-up file made to look like a header: the file's bytes are encrypted
//! with a key from the same master key.

use std::{fs, path::PathBuf};

use serde::Deserialize;
use sparepact_backup::{
    BackupOptions, NodeRef, NotGenuine, RepackOptions, Repo, SnapshotHeader, SnapshotIndex, SnapshotRef, TreeReader, backup, prune,
    hold::pending, repack, restore, walk,
    trim::{Plan, Survey},
};
use sparepact_core::{EncodeOptions, MasterKey};

const DAY: i64 = 86_400;

struct Env {
    tmp: tempfile::TempDir,
    repo: Repo,
    key: MasterKey,
    t0: i64,
}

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

    fn opts(&self) -> BackupOptions {
        BackupOptions {
            block_len: 64 * 1024,
            tree_block_len: 8 * 1024,
            dedup_min_size: 0,
            encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
            device: Some("pc".into()),
            ..Default::default()
        }
    }

    fn back_up(&self, name: &str, content: &[u8], at: i64) -> (SnapshotRef, SnapshotHeader) {
        fs::create_dir_all(self.dir(name)).unwrap();
        fs::write(self.dir(name).join("f"), content).unwrap();
        let (r, h, _) = backup(&self.repo, &self.key, &self.dir(name), &self.opts(), self.t0 + at).unwrap();
        (r, h)
    }

    fn json(&self, r: &SnapshotRef) -> serde_json::Value {
        TreeReader::new(self.repo.store(), &self.key).read(&r.header).unwrap()
    }

    /// Backs up a file holding this text, and returns where its bytes are:
    /// what someone who can place a file in a backed-up folder, and controls
    /// the coordinator, can point a snapshot at.
    fn plant(&self, text: &str, at: i64) -> NodeRef {
        let (_, h) = self.back_up(&format!("planted{at}"), text.as_bytes(), at);
        let mut found = None;
        walk(&mut TreeReader::new(self.repo.store(), &self.key), &h.root, &mut |_, e| {
            let x = &e.extents[0];
            found = Some(NodeRef { block: x.block.clone(), offset: x.offset, len: x.len, hash: e.hash.clone() });
        })
        .unwrap();
        found.unwrap()
    }

    /// A backup as an agent makes it that rolled itself back to 0.2.50: real,
    /// but without a proof.
    fn back_up_old(&self, name: &str, content: &[u8], at: i64) -> SnapshotRef {
        let (r, _) = self.back_up(name, content, at);
        let mut v = self.json(&r);
        v.as_object_mut().unwrap().remove("proof");
        let r = SnapshotRef { header: self.plant(&v.to_string(), 100_000 + at), ..r };
        self.list(&r);
        r
    }

    fn listed(&self, r: &SnapshotRef) -> bool {
        self.repo.snapshots().unwrap().iter().any(|x| x.id == r.id)
    }

    /// Listed, and restores to this content.
    fn restores(&self, r: &SnapshotRef, content: &[u8]) -> bool {
        let Ok(h) = self.repo.find(&r.id).and_then(|r| self.repo.load_header(&self.key, &r)) else { return false };
        let to = self.dir(&format!("out-{}-{}", r.id, content.len()));
        let _ = fs::remove_dir_all(&to);
        restore(&self.repo, &self.key, &h, &to, None).is_ok_and(|s| s.failed.is_empty()) && fs::read(to.join("f")).unwrap() == content
    }

    fn list(&self, r: &SnapshotRef) {
        sparepact_backup::LocalIndex::open(self.dir("repo/snapshots")).unwrap().save(r).unwrap();
    }
}

fn not_genuine(r: anyhow::Result<SnapshotHeader>) -> bool {
    r.is_err_and(|e| e.is::<NotGenuine>())
}

#[test]
fn a_planted_header_is_never_genuine() {
    let e = Env::new();
    let (r, h) = e.back_up("docs", b"real", 0);
    assert!(h.proof.is_some() && e.repo.load_header(&e.key, &r).unwrap() == h);

    // A copy of a real header with one thing changed, its proof kept.
    let mut v = e.json(&r);
    v["bytes"] = 999.into();
    let forged = SnapshotRef { header: e.plant(&v.to_string(), 60), ..r.clone() };
    assert!(not_genuine(e.repo.load_header(&e.key, &forged)));
    // Without a proof it reads, as an old backup does, and says so.
    v.as_object_mut().unwrap().remove("proof");
    let bare = SnapshotRef { header: e.plant(&v.to_string(), 120), ..r.clone() };
    assert_eq!(e.repo.load_header(&e.key, &bare).unwrap().proof, None);
    // A real header listed under another time or folder.
    assert!(not_genuine(e.repo.load_header(&e.key, &SnapshotRef { created: r.created + 1, ..r.clone() })));
    assert!(not_genuine(e.repo.load_header(&e.key, &SnapshotRef { source_tag: "ab".repeat(16), ..r.clone() })));
    // Another account's key makes another proof.
    let other = Env::new();
    let (r2, _) = other.back_up("docs", b"real", 0);
    let planted = SnapshotRef { header: e.plant(&other.json(&r2).to_string(), 180), ..r2 };
    assert!(not_genuine(e.repo.load_header(&e.key, &planted)));
}

/// A false snapshot is never built on, and while it is listed nothing is
/// deleted. (Its folder's real backups stay.)
#[test]
fn a_false_snapshot_is_no_parent_and_deletes_nothing() {
    let e = Env::new();
    let (real, _) = e.back_up("docs", b"one", 0);
    let mut v = e.json(&real);
    (v["id"], v["created"]) = ("0123456789abcdef".into(), (e.t0 + 500).into());
    let forged = SnapshotRef { id: "0123456789abcdef".into(), created: e.t0 + 500, header: e.plant(&v.to_string(), 60), ..real.clone() };
    e.list(&forged);
    let (next, h) = e.back_up("docs", b"the second", 1000);
    assert_eq!(h.parent.as_deref(), Some(real.id.as_str()));
    let p = prune(&e.repo, &e.key, 0, e.t0 + 5 * DAY).unwrap();
    assert_eq!((p.blocks_removed, p.folders_unreadable), (0, 1));
    assert!(e.listed(&forged) && e.restores(&next, b"the second"), "the real one is replaced by a real one only");
}

/// Agents 0.2.49 and 0.2.50 (the struct as they have it) read a header with
/// a proof; and a field a later version adds is covered by its proof, not a
/// reason to call the backup false.
#[test]
fn older_agents_read_it_and_later_fields_count() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct HeaderIn0250 {
        format: u32,
        id: String,
        created: i64,
        source: String,
        parent: Option<String>,
        root: NodeRef,
        files: u64,
        dirs: u64,
        bytes: u64,
        skipped: Vec<String>,
        #[serde(default)]
        partial: bool,
        #[serde(default)]
        device: Option<String>,
    }
    let e = Env::new();
    let (r, h) = e.back_up("docs", b"real", 0);
    let old: HeaderIn0250 = serde_json::from_value(e.json(&r)).unwrap();
    assert_eq!((old.format, old.id, old.device), (h.format, h.id.clone(), h.device.clone()));

    let mut v = e.json(&r);
    v["later"] = serde_json::json!({"b": [1, "x"], "a": -5});
    let added = SnapshotRef { header: e.plant(&v.to_string(), 60), ..r.clone() };
    assert!(not_genuine(e.repo.load_header(&e.key, &added)), "the proof covers fields this version doesn't know");
}

/// Repack rewrites headers: a proven one is proven again, one without a
/// proof doesn't get one (that would make a planted one genuine).
#[test]
fn repack_keeps_proofs_and_grants_none() {
    let e = Env::new();
    for i in 0..8 {
        // Another length each time: a rewrite of the same length within one
        // tick of the clock looks unchanged.
        e.back_up("docs", "x".repeat(10 + i as usize).as_bytes(), i);
    }
    let refs = e.repo.snapshots().unwrap();
    assert_eq!(refs.len(), 8);
    // The third as an old agent wrote it.
    let mut v = e.json(&refs[2]);
    v.as_object_mut().unwrap().remove("proof");
    let bare = SnapshotRef { header: e.plant(&v.to_string(), 60), ..refs[2].clone() };
    e.list(&bare);
    let mut o = RepackOptions::new("pc".into(), [refs[0].source_tag.clone()].into());
    (o.encode, o.small_block, o.min_blocks_saved) = (EncodeOptions { stripe_len: 1024, ..Default::default() }, 1 << 30, 2);
    let s = repack(&e.repo, &e.key, &o, e.t0 + 5 * DAY).unwrap();
    assert!(s.snapshots_swapped >= 8, "{s:?}");
    for r in e.repo.snapshots().unwrap().iter().filter(|r| r.source_tag == refs[0].source_tag) {
        let was = refs.iter().find(|x| x.id == r.id).unwrap();
        assert_ne!(r.header, was.header, "rewritten");
        let h = e.repo.load_header(&e.key, r).unwrap();
        assert_eq!(h.proof.is_none(), r.id == bare.id, "{}", r.id);
    }
}

/// A planted snapshot without a proof, newer than the real one: the real one
/// isn't replaced by it, not even while trimming or planning, and the next
/// backup builds on the real one.
#[test]
fn a_planted_snapshot_cant_push_out_a_real_one() {
    let e = Env::new();
    let (first, _) = e.back_up("docs", b"first", 0);
    let (real, _) = e.back_up("docs", b"the real one", 60);
    let mut v = e.json(&real);
    v.as_object_mut().unwrap().remove("proof");
    (v["id"], v["created"], v["bytes"]) = ("0123456789abcdef".into(), (e.t0 + 500).into(), 1_000_000_000u64.into());
    let planted = SnapshotRef { id: "0123456789abcdef".into(), created: e.t0 + 500, header: e.plant(&v.to_string(), 90), ..real.clone() };
    e.list(&planted);

    prune(&e.repo, &e.key, 0, e.t0 + 5 * DAY).unwrap();
    assert!(e.restores(&real, b"the real one"));
    assert!(!e.listed(&first), "what the real one replaced goes as usual");
    assert!(e.listed(&planted), "not deleted for lacking a proof");
    let s = Survey::read(&e.repo, &e.key).unwrap();
    let Plan::Cut(c) = s.plan(&e.repo, &e.key, 0, true, &Default::default(), &|_| false).unwrap() else { panic!() };
    assert!(!c.versions.contains(&real.id) && !c.versions.contains(&planted.id), "neither is an old version");
    let docs = s.folder(&real.id).unwrap();
    assert_eq!(docs.bytes, 12, "nor does it say how big the folder is");

    assert!(pending(&e.repo, &e.key, &e.dir("docs"), &e.opts()).unwrap().must_run);
    // The folder's files aren't touched.
    let run = |at: i64| backup(&e.repo, &e.key, &e.dir("docs"), &e.opts(), e.t0 + at).unwrap();
    let (next, h, _) = run(1000);
    assert_eq!(h.parent.as_deref(), Some(real.id.as_str()));
    assert!(next.id != real.id && next.created > planted.created, "written though nothing changed, so the newest is a real one");
    // Once: the run after it finds nothing new.
    assert_eq!(run(2000).0.id, next.id);
    assert!(!pending(&e.repo, &e.key, &e.dir("docs"), &e.opts()).unwrap().must_run);
}

/// An agent rolled itself back, made real backups without a proof, and was
/// updated again. Nothing of that time is lost before a complete new backup
/// has replaced it for as long as any version is kept.
#[test]
fn backups_from_a_rolled_back_agent_are_not_lost() {
    let e = Env::new();
    let (p1, _) = e.back_up("docs", b"one", 0);
    let (p2, _) = e.back_up("docs", b"two!", 60);
    let old = [e.back_up_old("docs", b"three", DAY), e.back_up_old("docs", b"four..", 2 * DAY), e.back_up_old("docs", b"five...", 3 * DAY)];
    let texts: [&[u8]; 3] = [b"three", b"four..", b"five..."];
    let all_there = || old.iter().zip(texts).all(|(r, t)| e.restores(r, t));

    // Updated again, before its first backup: even a prune that keeps
    // nothing leaves them, and the last proven one.
    prune(&e.repo, &e.key, 0, e.t0 + 90 * DAY).unwrap();
    assert!(all_there() && e.restores(&p2, b"two!") && !e.listed(&p1));

    // Its first run is interrupted: a checkpoint replaces nothing.
    let src = e.dir("docs");
    for i in 0..6 {
        fs::write(src.join(format!("n{i}")), vec![i as u8 + 1; 60_000 + i]).unwrap();
    }
    let o = BackupOptions { checkpoint_bytes: 100_000, ..e.opts() };
    let (done, _, _) = backup(&e.repo, &e.key, &src, &o, e.t0 + 91 * DAY).unwrap();
    e.repo.delete_snapshot(&done).unwrap();
    assert!(e.repo.snapshots().unwrap().last().map(|r| e.repo.load_header(&e.key, r).unwrap()).is_some_and(|h| h.partial && h.proof.is_some()));
    prune(&e.repo, &e.key, 0, e.t0 + 120 * DAY).unwrap();
    assert!(all_there() && e.restores(&p2, b"two!"));

    // It completes: they are kept as long as any replaced version, then go.
    let (new, _) = e.back_up("docs", b"six.....", 121 * DAY);
    prune(&e.repo, &e.key, 14 * DAY, e.t0 + 130 * DAY).unwrap();
    assert!(all_there());
    prune(&e.repo, &e.key, 14 * DAY, e.t0 + 136 * DAY).unwrap();
    assert!(old.iter().all(|r| !e.listed(r)) && e.restores(&new, b"six....."));
}

/// A planted snapshot that says some content is stored already, at a place
/// that holds something else: neither as the last backup nor as an older one
/// is it believed, whether it has no proof or a false one.
#[test]
fn a_planted_file_list_is_not_believed() {
    for proof in [None, Some("00".repeat(32))] {
        let e = Env::new();
        let (real, h) = e.back_up("docs", b"what is stored", 0);
        let wanted = b"what is wanted";
        // The real list with the name and fingerprint of the wanted content,
        // still pointing at the stored one.
        let mut node: serde_json::Value = TreeReader::new(e.repo.store(), &e.key).read(&h.root).unwrap();
        (node["entries"][0]["name"], node["entries"][0]["hash"]) = ("g".into(), blake3::hash(wanted).to_hex().as_str().into());
        let mut v = e.json(&real);
        v["root"] = serde_json::to_value(e.plant(&node.to_string(), 60)).unwrap();
        (v["id"], v["created"]) = ("0123456789abcdef".into(), (e.t0 + 500).into());
        match &proof {
            Some(p) => v["proof"] = p.as_str().into(),
            None => drop(v.as_object_mut().unwrap().remove("proof")),
        }
        let planted = SnapshotRef { id: "0123456789abcdef".into(), created: e.t0 + 500, header: e.plant(&v.to_string(), 90), ..real.clone() };
        e.list(&planted);
        fs::write(e.dir("docs").join("g"), wanted).unwrap();
        let (_, h, s) = backup(&e.repo, &e.key, &e.dir("docs"), &e.opts(), e.t0 + 1000).unwrap();
        assert_eq!(s.packed_files, 1, "read and stored, not taken as stored: {s:?}");
        let to = e.dir("out");
        assert!(restore(&e.repo, &e.key, &h, &to, None).unwrap().failed.is_empty(), "{proof:?}");
        assert_eq!(fs::read(to.join("g")).unwrap(), wanted);
    }
}

/// The last backup is from 0.2.50 or before and the folder never changes:
/// every file is read once, against what that backup says, and a confirmed
/// backup is written. The old one stays until that is there and complete.
#[test]
fn a_folder_that_never_changes_gets_a_confirmed_backup() {
    let e = Env::new();
    let old = e.back_up_old("docs", b"never changed", 0);
    // Only the old one, as after an update.
    for r in e.repo.snapshots().unwrap() {
        if r.source_tag == old.source_tag && r.header != old.header {
            e.repo.delete_snapshot(&r).unwrap();
        }
    }
    e.list(&old);
    let run = |at: i64| backup(&e.repo, &e.key, &e.dir("docs"), &e.opts(), e.t0 + at).unwrap();
    assert!(e.repo.load_header(&e.key, &old).unwrap().proof.is_none());
    let (r, h, s) = run(DAY);
    assert_eq!((s.unchanged, s.rechecked, s.rechecked_same, s.packed_files), (0, 1, 1, 0), "read, and nothing stored again: {s:?}");
    assert!(s.new_snapshot && h.proof.is_some() && !h.partial && r.id != old.id);
    assert!(e.restores(&r, b"never changed"));
    // Once: the next run reads nothing and writes nothing.
    let (again, _, s) = run(2 * DAY);
    assert_eq!((again.id.as_str(), s.unchanged, s.rechecked, s.new_snapshot), (r.id.as_str(), 1, 0, false), "{s:?}");
    // The old one goes only once the confirmed one has replaced it for as long as versions are kept.
    prune(&e.repo, &e.key, 14 * DAY, e.t0 + 10 * DAY).unwrap();
    assert!(e.listed(&old) && e.listed(&r));
    prune(&e.repo, &e.key, 14 * DAY, e.t0 + 20 * DAY).unwrap();
    assert!(!e.listed(&old) && e.restores(&r, b"never changed"));
}

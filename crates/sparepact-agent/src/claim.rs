//! Claiming what a restored coordinator database lacks (docs/research/
//! piece-map-recovery.md).
//!
//! When an admin restores the coordinator's database from an older dump and
//! turns recovery mode on (`/v0/health` then shows `recovery_until`), a backup
//! device replays its [`Journal`]: the blocks it committed, with their donors'
//! receipts, and the snapshots it saved since the dump.
//!
//! **Blocks first, snapshots only once whole.** A snapshot whose data block
//! can't be adopted would still read fine, and the next backup would copy its
//! files as "unchanged" into a snapshot that can't be restored. So each
//! missing snapshot's tree is read (`referenced_blocks`, the walk prune does)
//! after its blocks are adopted, and the snapshot is claimed only if every
//! block it needs exists. The rest stay unclaimed, and the next backup of that
//! folder starts from an older snapshot.
//!
//! **Swaps are replayed too.** Repack and merge (research/merge-small-blocks.md)
//! point a snapshot at a rewritten index in place, same id, and delete the old
//! index's blocks. A dump from before the swap still has the snapshot, with the
//! old header, so it isn't missing: it is pointed back at the journal's header
//! (the same compare-and-swap repack uses) once that header's blocks are back.

use std::{
    collections::{HashMap, HashSet},
    time::SystemTime,
};

use anyhow::Result;
use sparepact_backup::{NodeRef, SnapshotRef};
use sparepact_protocol::{
    BlockList, ClaimRequest, ClaimResponse, ClaimedBlock, HeaderPointer, MAX_CLAIM_ITEMS, SnapshotList,
    SnapshotRecord, SnapshotSwap,
};
use tokio::runtime::Handle;
use tracing::{info, warn};

use crate::{
    coord::Coordinator,
    journal::{Journal, Live},
};

/// What a claim did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimReport {
    pub blocks_adopted: u32,
    pub blocks_present: u32,
    pub snapshots_adopted: u32,
    pub snapshots_present: u32,
    /// Missing snapshots left out because a block they need doesn't exist.
    pub snapshots_skipped: u32,
    /// Items the coordinator refused for good.
    pub refused: u32,
    /// Blocks, and snapshots that need them, the coordinator asked to retry
    /// ("wait:": the donors haven't reported the pieces yet). The next
    /// check-in tries again; nothing is lost yet.
    pub waiting: u32,
    /// Snapshots the restored database had with an index repack has since
    /// replaced, pointed back at the new one.
    pub snapshots_repointed: u32,
}

impl ClaimReport {
    /// Did anything change on the coordinator?
    pub fn claimed_something(&self) -> bool {
        self.blocks_adopted + self.snapshots_adopted + self.snapshots_repointed > 0
    }

    /// One plain-words line.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "re-registered {} block(s) and {} snapshot(s) lost when the coordinator's database was restored",
            self.blocks_adopted, self.snapshots_adopted
        );
        if self.snapshots_repointed > 0 {
            s.push_str(&format!(
                "; {} snapshot(s) pointed back at the index this device rewrote after the copy was made",
                self.snapshots_repointed
            ));
        }
        let left = self.snapshots_skipped + self.refused;
        if left > 0 {
            s.push_str(&format!("; {left} item(s) couldn't be recovered and will be backed up again"));
        }
        if self.waiting > 0 {
            s.push_str(&format!("; {} item(s) wait for the donors to report their pieces", self.waiting));
        }
        s
    }

    fn add(&mut self, r: &ClaimResponse) {
        self.blocks_adopted += r.blocks_adopted;
        self.blocks_present += r.blocks_present;
        self.snapshots_adopted += r.snapshots_adopted;
        self.snapshots_present += r.snapshots_present;
        let waiting = r.unclaimable.iter().filter(|u| is_waiting(&u.reason)).count() as u32;
        self.waiting += waiting;
        self.refused += r.unclaimable.len() as u32 - waiting;
    }
}

/// The coordinator's reason for a block it wants asked for again later.
fn is_waiting(reason: &str) -> bool {
    reason.starts_with("wait:")
}

/// What the journal has that the coordinator lacks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub blocks: Vec<ClaimedBlock>,
    /// Oldest first.
    pub snapshots: Vec<SnapshotRecord>,
    /// Snapshots the coordinator has with another header than the journal's
    /// (a swap after the dump), with the coordinator's header. Oldest first.
    pub repoint: Vec<(SnapshotRecord, HeaderPointer)>,
}

pub fn plan(live: &Live, have_blocks: &HashSet<String>, have_snapshots: &HashMap<String, HeaderPointer>) -> Plan {
    let blocks = live
        .blocks
        .iter()
        .filter(|(id, _)| !have_blocks.contains(*id))
        .map(|(id, (c, o))| ClaimedBlock { block_id: id.clone(), commit: c.clone(), ownership: o.clone() })
        .collect();
    let mut snapshots: Vec<SnapshotRecord> =
        live.snapshots.values().filter(|s| !have_snapshots.contains_key(&s.id)).cloned().collect();
    snapshots.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    let mut repoint: Vec<(SnapshotRecord, HeaderPointer)> = live
        .snapshots
        .values()
        .filter_map(|s| have_snapshots.get(&s.id).filter(|h| **h != s.header).map(|h| (s.clone(), h.clone())))
        .collect();
    repoint.sort_by(|a, b| (a.0.created, &a.0.id).cmp(&(b.0.created, &b.0.id)));
    Plan { blocks, snapshots, repoint }
}

/// The coordinator, as a claim needs it.
pub trait ClaimApi {
    /// `/v0/health`'s `recovery_until`.
    fn recovery_until(&self) -> Result<Option<i64>>;
    /// IDs of the account's blocks.
    fn blocks(&self) -> Result<HashSet<String>>;
    /// The account's snapshots, by ID, with where each one's header is.
    fn snapshots(&self) -> Result<HashMap<String, HeaderPointer>>;
    fn claim(&self, req: &ClaimRequest) -> Result<ClaimResponse>;
    /// `PUT /v0/snapshots/{id}`: repack's compare-and-swap.
    fn swap(&self, id: &str, swap: &SnapshotSwap) -> Result<()>;
}

/// The real thing. Call from a blocking thread, like the stores.
pub struct CoordApi<'a> {
    pub coord: &'a Coordinator,
    pub rt: &'a Handle,
}

impl ClaimApi for CoordApi<'_> {
    fn recovery_until(&self) -> Result<Option<i64>> {
        Ok(self.rt.block_on(self.coord.health())?.recovery_until)
    }

    fn blocks(&self) -> Result<HashSet<String>> {
        let l: BlockList = self.rt.block_on(self.coord.get("/v0/blocks"))?;
        Ok(l.blocks.into_iter().map(|b| b.block_id).collect())
    }

    fn snapshots(&self) -> Result<HashMap<String, HeaderPointer>> {
        let l: SnapshotList = self.rt.block_on(self.coord.get("/v0/snapshots"))?;
        Ok(l.snapshots.into_iter().map(|s| (s.id, s.header)).collect())
    }

    fn claim(&self, req: &ClaimRequest) -> Result<ClaimResponse> {
        self.rt.block_on(self.coord.send("POST", "/v0/recovery/claim", Some(req)))
    }

    fn swap(&self, id: &str, swap: &SnapshotSwap) -> Result<()> {
        self.rt.block_on(self.coord.send_empty("PUT", &format!("/v0/snapshots/{id}"), Some(swap)))
    }
}

/// The journal's snapshot as the backup crate knows it.
pub fn snapshot_ref(r: &SnapshotRecord) -> SnapshotRef {
    SnapshotRef {
        id: r.id.clone(),
        created: r.created,
        source_tag: r.source_tag.clone(),
        header: NodeRef {
            block: r.header.block.clone(),
            offset: r.header.offset,
            len: r.header.len,
            hash: r.header.hash.clone(),
        },
    }
}

/// Replays `live` onto the coordinator if recovery mode is on and it lacks
/// anything. `referenced` lists the blocks a snapshot needs (it reads the
/// snapshot's tree, so call it only once the blocks are adopted).
pub fn claim_gap<A: ClaimApi>(
    api: &A,
    live: &Live,
    now: i64,
    mut referenced: impl FnMut(&SnapshotRecord) -> Result<HashSet<String>>,
) -> Result<ClaimReport> {
    let mut report = ClaimReport::default();
    if live.is_empty() || !api.recovery_until()?.is_some_and(|until| until > now) {
        return Ok(report);
    }
    let have_blocks = api.blocks()?;
    let todo = plan(live, &have_blocks, &api.snapshots()?);
    let mut known = have_blocks;
    let mut waiting: HashSet<String> = HashSet::new();
    for chunk in todo.blocks.chunks(MAX_CLAIM_ITEMS) {
        let resp = api.claim(&ClaimRequest { blocks: chunk.to_vec(), snapshots: Vec::new() })?;
        for u in &resp.unclaimable {
            let short = u.id.get(..8).unwrap_or(&u.id);
            if is_waiting(&u.reason) {
                info!(block = %short, "recovery: block not re-registered yet: {}", u.reason);
                waiting.insert(u.id.clone());
            } else {
                warn!(block = %short, "recovery: block not re-registered: {}", u.reason);
            }
        }
        let refused: HashSet<&str> = resp.unclaimable.iter().map(|u| u.id.as_str()).collect();
        known.extend(chunk.iter().map(|b| b.block_id.clone()).filter(|id| !refused.contains(id.as_str())));
        report.add(&resp);
    }
    // Is every block the snapshot (as the journal has it) needs there?
    let mut whole_now = |s: &SnapshotRecord, report: &mut ClaimReport| match referenced(s) {
        Ok(need) => {
            let missing: Vec<&String> = need.iter().filter(|b| !known.contains(*b)).collect();
            if missing.is_empty() {
                true
            } else if missing.iter().all(|b| waiting.contains(*b)) {
                // Only blocks the coordinator hasn't seen on donors yet: the
                // next attempt may take it.
                info!(snapshot = %s.id, "recovery: snapshot waits for blocks the donors haven't reported yet");
                report.waiting += 1;
                false
            } else {
                warn!(snapshot = %s.id, missing = missing.len(), "recovery: snapshot left out, a block it needs isn't there");
                report.snapshots_skipped += 1;
                false
            }
        }
        Err(e) => {
            warn!(snapshot = %s.id, "recovery: snapshot left out, couldn't read it: {e:#}");
            report.snapshots_skipped += 1;
            false
        }
    };
    let mut whole = Vec::new();
    for s in todo.snapshots {
        if whole_now(&s, &mut report) {
            whole.push(s);
        }
    }
    let mut repoint = Vec::new();
    for (s, theirs) in todo.repoint {
        if whole_now(&s, &mut report) {
            repoint.push((s, theirs));
        }
    }
    for chunk in whole.chunks(MAX_CLAIM_ITEMS) {
        let resp = api.claim(&ClaimRequest { blocks: Vec::new(), snapshots: chunk.to_vec() })?;
        for u in &resp.unclaimable {
            warn!(snapshot = %u.id, "recovery: snapshot not re-registered: {}", u.reason);
        }
        report.add(&resp);
    }
    for (s, theirs) in repoint {
        match api.swap(&s.id, &SnapshotSwap { expected: theirs, header: s.header.clone() }) {
            Ok(()) => report.snapshots_repointed += 1,
            Err(e) => {
                warn!(snapshot = %s.id, "recovery: snapshot not pointed back at its new index: {e:#}");
                report.refused += 1;
            }
        }
    }
    Ok(report)
}

/// [`claim_gap`] against the real coordinator and repository, for the
/// backup run to call before it looks up its parent snapshot. Never fails the
/// caller: a problem is a warning.
pub fn try_claim(
    repo: &sparepact_backup::Repo<crate::netstore::NetworkStore, crate::netstore::CoordIndex>,
    key: &sparepact_core::MasterKey,
    journal: &Journal,
    coord: &Coordinator,
    rt: &Handle,
) -> ClaimReport {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let api = CoordApi { coord, rt };
    let r = claim_gap(&api, &journal.live(), t, |s| sparepact_backup::referenced_blocks(repo, key, &snapshot_ref(s)));
    match r {
        Ok(report) => {
            if report.claimed_something() || report.snapshots_skipped > 0 || report.refused > 0 || report.waiting > 0 {
                info!("recovery: {}", report.summary());
            }
            report
        }
        Err(e) => {
            warn!("recovery: couldn't re-register this device's backups: {e:#}");
            ClaimReport::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::BTreeSet};

    use sparepact_protocol::{BlockKind, CommitBlockRequest, CommittedPiece, HeaderPointer, Unclaimable};

    use super::*;

    fn commit() -> CommitBlockRequest {
        CommitBlockRequest {
            kind: BlockKind::Data,
            piece_len: 1,
            pieces: vec![CommittedPiece {
                index: 0,
                device_id: "d".into(),
                piece_hash: "h".into(),
                receipt: "r".into(),
                nonce: None,
            }],
            footer_digest: None,
        }
    }

    fn snap(id: &str, created: i64, block: &str) -> SnapshotRecord {
        SnapshotRecord {
            id: id.into(),
            created,
            source_tag: "t".into(),
            header: HeaderPointer { block: block.into(), offset: 0, len: 1, hash: "h".into() },
        }
    }

    fn live(blocks: &[&str], snaps: &[SnapshotRecord]) -> Live {
        Live {
            blocks: blocks.iter().map(|b| (b.to_string(), (commit(), None))).collect(),
            snapshots: snaps.iter().map(|s| (s.id.clone(), s.clone())).collect(),
        }
    }

    fn set(v: &[&str]) -> HashSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// A coordinator that knows some blocks and snapshots, refuses the
    /// blocks in `refuse`, and records every claim it gets.
    struct Fake {
        recovery: Option<i64>,
        blocks: RefCell<HashSet<String>>,
        snaps: RefCell<HashMap<String, HeaderPointer>>,
        refuse: BTreeSet<String>,
        /// Blocks answered with a retry-later reason.
        wait: BTreeSet<String>,
        claims: RefCell<Vec<ClaimRequest>>,
    }

    impl Fake {
        fn new(recovery: Option<i64>, blocks: &[&str], snaps: &[SnapshotRecord]) -> Self {
            Self {
                recovery,
                blocks: RefCell::new(set(blocks)),
                snaps: RefCell::new(snaps.iter().map(|s| (s.id.clone(), s.header.clone())).collect()),
                refuse: BTreeSet::new(),
                wait: BTreeSet::new(),
                claims: RefCell::default(),
            }
        }
    }

    impl ClaimApi for Fake {
        fn recovery_until(&self) -> Result<Option<i64>> {
            Ok(self.recovery)
        }
        fn blocks(&self) -> Result<HashSet<String>> {
            Ok(self.blocks.borrow().clone())
        }
        fn snapshots(&self) -> Result<HashMap<String, HeaderPointer>> {
            Ok(self.snaps.borrow().clone())
        }
        fn swap(&self, id: &str, swap: &SnapshotSwap) -> Result<()> {
            let mut snaps = self.snaps.borrow_mut();
            let h = snaps.get_mut(id).ok_or_else(|| anyhow::anyhow!("404"))?;
            if *h != swap.expected {
                anyhow::bail!("409 the snapshot points at another header now");
            }
            if !self.blocks.borrow().contains(&swap.header.block) {
                anyhow::bail!("400 the new header's block isn't stored");
            }
            *h = swap.header.clone();
            Ok(())
        }
        fn claim(&self, req: &ClaimRequest) -> Result<ClaimResponse> {
            self.claims.borrow_mut().push(req.clone());
            let mut r = ClaimResponse::default();
            for b in &req.blocks {
                if self.wait.contains(&b.block_id) {
                    r.unclaimable.push(Unclaimable {
                        id: b.block_id.clone(),
                        reason: "wait: only 4 of 16 pieces seen on donors yet".into(),
                    });
                } else if self.refuse.contains(&b.block_id) {
                    r.unclaimable.push(Unclaimable { id: b.block_id.clone(), reason: "unknown donor".into() });
                } else if self.blocks.borrow_mut().insert(b.block_id.clone()) {
                    r.blocks_adopted += 1;
                } else {
                    r.blocks_present += 1;
                }
            }
            for s in &req.snapshots {
                if self.snaps.borrow_mut().insert(s.id.clone(), s.header.clone()).is_none() {
                    r.snapshots_adopted += 1;
                } else {
                    r.snapshots_present += 1;
                }
            }
            Ok(r)
        }
    }

    #[test]
    fn the_plan_is_what_the_coordinator_lacks_oldest_first() {
        let l = live(&["b1", "b2", "b3"], &[snap("s2", 20, "b3"), snap("s1", 10, "b2"), snap("s0", 5, "b1")]);
        let have = |ss: &[SnapshotRecord]| -> HashMap<String, HeaderPointer> {
            ss.iter().map(|s| (s.id.clone(), s.header.clone())).collect()
        };
        let p = plan(&l, &set(&["b1"]), &have(&[snap("s0", 5, "b1")]));
        assert_eq!(p.blocks.iter().map(|b| b.block_id.as_str()).collect::<Vec<_>>(), ["b2", "b3"]);
        assert_eq!(p.snapshots.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["s1", "s2"]);
        assert!(p.repoint.is_empty());
        let all = [snap("s0", 5, "b1"), snap("s1", 10, "b2"), snap("s2", 20, "b3")];
        assert_eq!(plan(&l, &set(&["b1", "b2", "b3"]), &have(&all)), Plan::default());
        // The dump has s1 with the header from before a repack swap.
        let p = plan(&l, &set(&["b1", "b2", "b3"]), &have(&[snap("s0", 5, "b1"), snap("s1", 10, "b-old"), snap("s2", 20, "b3")]));
        assert_eq!(p.repoint, vec![(snap("s1", 10, "b2"), snap("s1", 10, "b-old").header)]);
    }

    #[test]
    fn nothing_happens_outside_recovery_mode_or_with_nothing_to_claim() {
        let l = live(&["b1"], &[snap("s1", 10, "b1")]);
        for recovery in [None, Some(50)] {
            let api = Fake::new(recovery, &[], &[]);
            let r = claim_gap(&api, &l, 100, |_| panic!("no tree reads")).unwrap();
            assert_eq!(r, ClaimReport::default());
            assert!(api.claims.borrow().is_empty());
        }
        // Recovery on but the coordinator has everything: no claim.
        let api = Fake::new(Some(500), &["b1"], &[snap("s1", 10, "b1")]);
        assert_eq!(claim_gap(&api, &l, 100, |_| panic!()).unwrap(), ClaimReport::default());
        assert!(api.claims.borrow().is_empty());
        // An empty journal: no calls at all.
        let api = Fake::new(Some(500), &[], &[]);
        assert_eq!(claim_gap(&api, &Live::default(), 100, |_| panic!()).unwrap(), ClaimReport::default());
    }

    #[test]
    fn blocks_go_first_then_only_whole_snapshots() {
        let l = live(&["b1", "b2", "b3", "b4"], &[snap("s1", 10, "b1"), snap("s2", 20, "b3"), snap("s3", 30, "b4")]);
        // The dump had b1 and s1... b4 is refused; s3 needs it, s2 needs b3 only.
        let mut api = Fake::new(Some(500), &["b1"], &[snap("s1", 10, "b1")]);
        api.refuse.insert("b4".into());
        let r = claim_gap(&api, &l, 100, |s| {
            Ok(match s.id.as_str() {
                "s2" => set(&["b1", "b2", "b3"]),
                "s3" => set(&["b1", "b4"]),
                other => panic!("{other} is already on the coordinator"),
            })
        })
        .unwrap();
        assert_eq!(
            r,
            ClaimReport {
                blocks_adopted: 2,
                blocks_present: 0,
                snapshots_adopted: 1,
                snapshots_present: 0,
                snapshots_skipped: 1,
                refused: 1,
                waiting: 0,
                snapshots_repointed: 0,
            }
        );
        let claims = api.claims.borrow();
        // Blocks in the first request (b2, b3, b4), snapshots last, only s2.
        assert_eq!(claims.len(), 2);
        assert!(claims[0].snapshots.is_empty() && claims[0].blocks.len() == 3);
        assert!(claims[1].blocks.is_empty());
        assert_eq!(claims[1].snapshots.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["s2"]);
        assert!(r.claimed_something());
        assert!(r.summary().contains("2 block(s)") && r.summary().contains("2 item(s)"));
    }

    #[test]
    fn blocks_the_donors_have_not_reported_yet_wait_and_are_not_refusals() {
        let l = live(&["b1", "b2"], &[snap("s1", 10, "b1"), snap("s2", 20, "b2")]);
        let mut api = Fake::new(Some(500), &[], &[]);
        api.wait.insert("b2".into());
        let r = claim_gap(&api, &l, 100, |s| Ok(set(&[if s.id == "s1" { "b1" } else { "b2" }]))).unwrap();
        // b1 and s1 go through; b2 and s2 wait, nothing counts as refused or skipped.
        assert_eq!(
            (r.blocks_adopted, r.snapshots_adopted, r.refused, r.snapshots_skipped, r.waiting),
            (1, 1, 0, 0, 2)
        );
        assert!(r.summary().contains("wait for the donors"));
        // The next attempt, once the donors have reported, takes them.
        api.wait.clear();
        let r2 = claim_gap(&api, &l, 100, |s| Ok(set(&[if s.id == "s1" { "b1" } else { "b2" }]))).unwrap();
        assert_eq!((r2.blocks_adopted, r2.snapshots_adopted, r2.waiting), (1, 1, 0));
    }

    #[test]
    fn a_snapshot_that_cannot_be_read_is_left_out() {
        let l = live(&["b1"], &[snap("s1", 10, "b1")]);
        let api = Fake::new(Some(500), &[], &[]);
        let r = claim_gap(&api, &l, 100, |_| anyhow::bail!("tree block unreadable")).unwrap();
        assert_eq!((r.blocks_adopted, r.snapshots_adopted, r.snapshots_skipped), (1, 0, 1));
        assert_eq!(api.claims.borrow().len(), 1, "the snapshot isn't sent");
    }

    #[test]
    fn large_gaps_are_sent_in_chunks() {
        let ids: Vec<String> = (0..250).map(|i| format!("b{i:03}")).collect();
        let l = live(&ids.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let api = Fake::new(Some(500), &[], &[]);
        let r = claim_gap(&api, &l, 100, |_| panic!()).unwrap();
        assert_eq!(r.blocks_adopted, 250);
        let sizes: Vec<usize> = api.claims.borrow().iter().map(|c| c.blocks.len()).collect();
        assert_eq!(sizes, [100, 100, 50]);
    }

    /// A repack or merge swapped s1 to a new index (block t2) and deleted the
    /// old one (t1) after the dump: the restored database has s1 pointing at
    /// t1. The claim adopts t2, then points s1 back at it.
    #[test]
    fn a_swap_after_the_dump_is_replayed_once_its_blocks_are_back() {
        let l = live(&["d1", "t2"], &[snap("s1", 10, "t2")]);
        let api = Fake::new(Some(500), &["d1"], &[snap("s1", 10, "t1")]);
        let r = claim_gap(&api, &l, 100, |s| {
            assert_eq!(s.header.block, "t2", "the journal's header is what's checked");
            Ok(set(&["t2", "d1"]))
        })
        .unwrap();
        assert_eq!((r.blocks_adopted, r.snapshots_adopted, r.snapshots_repointed, r.refused), (1, 0, 1, 0), "{r:?}");
        assert_eq!(api.snaps.borrow()["s1"].block, "t2");
        assert!(r.claimed_something() && r.summary().contains("1 snapshot(s) pointed back"), "{}", r.summary());
        // Nothing left to do on the next check-in.
        let again = claim_gap(&api, &l, 100, |_| panic!("no tree reads")).unwrap();
        assert_eq!(again, ClaimReport::default());

        // The new index's block can't be adopted: s1 keeps the old header.
        let mut api = Fake::new(Some(500), &["d1"], &[snap("s1", 10, "t1")]);
        api.refuse.insert("t2".into());
        let r = claim_gap(&api, &l, 100, |_| Ok(set(&["t2", "d1"]))).unwrap();
        assert_eq!((r.snapshots_repointed, r.snapshots_skipped, r.refused), (0, 1, 1), "{r:?}");
        assert_eq!(api.snaps.borrow()["s1"].block, "t1");
    }
}

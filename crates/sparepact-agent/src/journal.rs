//! A local journal of what this device committed to the coordinator, so that
//! after the coordinator's database is restored from an older dump the device
//! can claim what the dump lacks (docs/research/piece-map-recovery.md).
//!
//! `commits.jsonl` in the state folder, one JSON line per event, appended only
//! after the coordinator accepted it. A block's line holds its whole commit,
//! the 16 donors' receipts included (about 3.5 KB), which is the proof the
//! coordinator checks again on a claim. Deletes and repack swaps are lines of
//! their own, so replaying the file ([`Journal::live`]) gives the blocks and
//! snapshots this device believes are live. No key is involved.
//!
//! Writing is best effort: a failure warns and never fails a backup. A lost
//! line costs one claim, which re-uploads instead.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sparepact_protocol::{CommitBlockRequest, HeaderPointer, Ownership, SnapshotRecord};
use tracing::warn;

/// One event. Lines of a kind this version doesn't know are skipped on replay.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Entry {
    Block {
        block_id: String,
        commit: CommitBlockRequest,
        /// The coordinator's word that this account committed it. Absent
        /// from older coordinators, and in lines older agents wrote.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ownership: Option<Ownership>,
    },
    Snapshot {
        record: SnapshotRecord,
    },
    Swap {
        id: String,
        header: HeaderPointer,
    },
    DelBlock {
        block_id: String,
    },
    DelSnapshot {
        id: String,
    },
    #[serde(other)]
    Unknown,
}

/// What replaying the journal leaves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Live {
    pub blocks: BTreeMap<String, (CommitBlockRequest, Option<Ownership>)>,
    pub snapshots: BTreeMap<String, SnapshotRecord>,
}

impl Live {
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.snapshots.is_empty()
    }

    fn apply(&mut self, e: Entry) {
        match e {
            Entry::Block { block_id, commit, ownership } => {
                self.blocks.insert(block_id, (commit, ownership));
            }
            Entry::Snapshot { record } => {
                self.snapshots.insert(record.id.clone(), record);
            }
            Entry::Swap { id, header } => {
                if let Some(s) = self.snapshots.get_mut(&id) {
                    s.header = header;
                }
            }
            Entry::DelBlock { block_id } => {
                self.blocks.remove(&block_id);
            }
            Entry::DelSnapshot { id } => {
                self.snapshots.remove(&id);
            }
            Entry::Unknown => {}
        }
    }

    /// The journal that replays to exactly this.
    fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        let blocks = self.blocks.iter().map(|(b, (c, o))| Entry::Block {
            block_id: b.clone(),
            commit: c.clone(),
            ownership: o.clone(),
        });
        let snaps = self.snapshots.values().map(|r| Entry::Snapshot { record: r.clone() });
        blocks.chain(snaps)
    }
}

pub struct Journal {
    path: PathBuf,
    /// Appends and compaction from this process don't interleave.
    lock: Mutex<()>,
}

impl Journal {
    pub fn new(dir: &Path) -> Self {
        Self { path: dir.join("commits.jsonl"), lock: Mutex::new(()) }
    }

    /// Appends `e`; a failure is a warning, never an error.
    pub fn record(&self, e: &Entry) {
        if let Err(err) = self.append(e) {
            warn!("couldn't write the commit journal ({}): {err:#}", self.path.display());
        }
    }

    fn append(&self, e: &Entry) -> Result<()> {
        // A leading newline ends any torn line a crash left behind (replay
        // skips the empty lines this makes).
        let mut line = vec![b'\n'];
        serde_json::to_writer(&mut line, e)?;
        line.push(b'\n');
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        // One write of the whole line: with O_APPEND two processes (the
        // service and a CLI run) don't tear each other's lines.
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600); // like the other files in the state folder
        }
        // On Windows another program may have it for a moment.
        let mut f = crate::state_file::again(|| opts.open(&self.path))?;
        f.write_all(&line)?;
        Ok(())
    }

    /// Replays the file. A torn or unreadable line is skipped.
    pub fn live(&self) -> Live {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.replay().unwrap_or_else(|e| {
            // To all who ask, empty means waiting, or nothing to claim yet.
            warn!("{e}");
            Live::default()
        })
    }

    /// An error: the file is there, but can't be read now.
    fn replay(&self) -> std::io::Result<Live> {
        let mut live = Live::default();
        let Some(text) = crate::state_file::bytes(&self.path)? else { return Ok(live) };
        for line in text.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            if let Ok(e) = serde_json::from_slice::<Entry>(line) {
                live.apply(e);
            }
        }
        Ok(live)
    }

    /// Rewrites the file as what it replays to (deleted blocks and expired
    /// snapshots drop out), through a temporary file and a rename. A line
    /// another process appends in between is lost, which costs one claim.
    pub fn compact(&self) -> Result<()> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        if !self.path.exists() {
            return Ok(());
        }
        // Not read, not replaced: it would be emptied.
        let live = self.replay()?;
        let tmp = self.path.with_extension("jsonl.tmp");
        {
            let mut f = fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            for e in live.entries() {
                let mut line = serde_json::to_vec(&e)?;
                line.push(b'\n');
                f.write_all(&line)?;
            }
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path).with_context(|| format!("replacing {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::{BlockKind, CommittedPiece};

    fn commit(n: u8) -> CommitBlockRequest {
        CommitBlockRequest {
            kind: BlockKind::Data,
            piece_len: 100 + u64::from(n),
            pieces: vec![CommittedPiece {
                index: n,
                device_id: "d".into(),
                piece_hash: "h".into(),
                receipt: "r".into(),
                nonce: None,
            }],
            footer_digest: None,
        }
    }

    fn snap(id: &str, block: &str) -> SnapshotRecord {
        SnapshotRecord {
            id: id.into(),
            created: 5,
            source_tag: "tag".into(),
            header: HeaderPointer { block: block.into(), offset: 1, len: 2, hash: "h".into() },
        }
    }

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn replay_applies_adds_swaps_and_deletes() {
        let d = dir();
        let j = Journal::new(d.path());
        assert!(j.live().is_empty());
        j.record(&Entry::Block { block_id: "b1".into(), commit: commit(1), ownership: None });
        j.record(&Entry::Block { block_id: "b2".into(), commit: commit(2), ownership: None });
        j.record(&Entry::Snapshot { record: snap("s1", "b1") });
        j.record(&Entry::Snapshot { record: snap("s2", "b2") });
        j.record(&Entry::Swap {
            id: "s1".into(),
            header: HeaderPointer { block: "b2".into(), offset: 9, len: 9, hash: "x".into() },
        });
        j.record(&Entry::DelBlock { block_id: "b1".into() });
        j.record(&Entry::DelSnapshot { id: "s2".into() });
        // A swap or delete for something unknown is harmless.
        j.record(&Entry::Swap { id: "nope".into(), header: snap("x", "y").header });
        j.record(&Entry::DelBlock { block_id: "nope".into() });
        let live = j.live();
        assert_eq!(live.blocks.keys().collect::<Vec<_>>(), ["b2"]);
        assert_eq!(live.snapshots.keys().collect::<Vec<_>>(), ["s1"]);
        assert_eq!(live.snapshots["s1"].header.block, "b2");
        assert_eq!(live.snapshots["s1"].header.offset, 9);
    }

    #[test]
    fn a_torn_or_unknown_line_is_skipped() {
        let d = dir();
        let j = Journal::new(d.path());
        j.record(&Entry::Block { block_id: "b1".into(), commit: commit(1), ownership: None });
        let mut f = OpenOptions::new().append(true).open(d.path().join("commits.jsonl")).unwrap();
        f.write_all(b"{\"t\":\"from_the_future\",\"x\":1}\n{\"t\":\"block\",\"block_id\":\"b3\",\"comm").unwrap();
        drop(f);
        // A later append still lands on a line of its own.
        j.record(&Entry::Block { block_id: "b2".into(), commit: commit(2), ownership: None });
        let live = j.live();
        assert_eq!(live.blocks.keys().collect::<Vec<_>>(), ["b1", "b2"]);
    }

    /// The coordinator's ownership token (roadmap P11.3) survives a
    /// compaction; lines from older agents have none.
    #[test]
    fn an_ownership_token_is_kept_and_older_lines_still_read() {
        let d = dir();
        let j = Journal::new(d.path());
        let token = Ownership { committed_at: 7, signature: "s".into() };
        j.record(&Entry::Block { block_id: "b1".into(), commit: commit(1), ownership: Some(token.clone()) });
        let mut f = OpenOptions::new().append(true).open(d.path().join("commits.jsonl")).unwrap();
        f.write_all(
            br#"{"t":"block","block_id":"b2","commit":{"kind":"data","piece_len":9,"pieces":[{"index":0,"device_id":"d","piece_hash":"h","receipt":"r"}]}}"#,
        )
        .unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        for _ in 0..2 {
            let live = j.live();
            assert_eq!(live.blocks["b1"], (commit(1), Some(token.clone())));
            assert_eq!((live.blocks["b2"].0.piece_len, &live.blocks["b2"].1), (9, &None));
            j.compact().unwrap();
        }
    }

    #[test]
    fn compaction_keeps_only_the_live_state() {
        let d = dir();
        let j = Journal::new(d.path());
        for i in 0..5u8 {
            j.record(&Entry::Block { block_id: format!("b{i}"), commit: commit(i), ownership: None });
        }
        j.record(&Entry::Snapshot { record: snap("s1", "b4") });
        for i in 0..4u8 {
            j.record(&Entry::DelBlock { block_id: format!("b{i}") });
        }
        let before = j.live();
        let size = |p: &Path| fs::metadata(p).unwrap().len();
        let big = size(&d.path().join("commits.jsonl"));
        j.compact().unwrap();
        assert_eq!(j.live(), before);
        assert!(size(&d.path().join("commits.jsonl")) < big);
        assert!(!d.path().join("commits.jsonl.tmp").exists());
        // Appending after a compaction still works.
        j.record(&Entry::DelSnapshot { id: "s1".into() });
        assert!(j.live().snapshots.is_empty());
        // No file, nothing to compact.
        Journal::new(&d.path().join("nowhere")).compact().unwrap();
    }

    /// Another program has it for itself while the cleanup compacts it.
    #[cfg(unix)]
    #[test]
    fn a_journal_in_use_is_not_emptied() {
        use crate::state_file::tests::lock;
        let d = dir();
        let j = Journal::new(d.path());
        j.record(&Entry::Snapshot { record: snap("s1", "b1") });
        let file = d.path().join("commits.jsonl");
        let was = fs::read(&file).unwrap();
        lock(&file, true);
        let r = j.compact();
        lock(&file, false);
        assert_eq!(fs::read(&file).unwrap(), was);
        assert!(r.is_err());
        j.compact().unwrap();
        assert!(j.live().snapshots.contains_key("s1"));
    }

    #[cfg(unix)]
    #[test]
    fn the_journal_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let j = Journal::new(d.path());
        j.record(&Entry::DelBlock { block_id: "b".into() });
        let mode = fs::metadata(d.path().join("commits.jsonl")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

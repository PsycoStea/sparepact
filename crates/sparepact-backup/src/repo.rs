//! A repository: a block store plus the list of snapshots.
//!
//! ```text
//! <repo>/blocks/<block id>/pNN.piece
//! <repo>/snapshots/<created>-<id>.json   (SnapshotRef: no names, no paths)
//! ```
//!
//! In the real network the snapshot list lives with the coordinator; it only
//! ever sees these refs, never what's inside a snapshot.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_core::MasterKey;

use crate::{
    store::{BlockStore, LocalStore},
    tree::{NodeRef, SnapshotHeader, TREE_FORMAT, TreeReader, header_proof},
};

const SOURCE_TAG_CONTEXT: &str = "sparepact 2026-10-04 source tag v1";

/// The plaintext record of a snapshot. Deliberately reveals nothing about
/// the files: just when, where its encrypted header is, and a keyed tag that
/// groups snapshots of the same folder without revealing its path.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRef {
    pub id: String,
    pub created: i64,
    pub source_tag: String,
    pub header: NodeRef,
}

/// [`SnapshotIndex::swap`]: the snapshot no longer exists (another
/// device's prune removed it).
#[derive(Debug)]
pub struct SnapshotGone;

impl std::fmt::Display for SnapshotGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the snapshot is gone")
    }
}

impl std::error::Error for SnapshotGone {}

/// [`Repo::load_header`]: the snapshot isn't one this account's computers
/// made, or was changed since.
#[derive(Debug)]
pub struct NotGenuine(pub String);

impl std::fmt::Display for NotGenuine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "backup {} is not genuine: none of your computers made it like this", self.0)
    }
}

impl std::error::Error for NotGenuine {}

/// Where the list of snapshot refs lives: a folder of JSON files locally, the
/// coordinator on the network.
pub trait SnapshotIndex {
    /// All snapshot refs, in any order.
    fn list(&self) -> Result<Vec<SnapshotRef>>;
    fn save(&self, r: &SnapshotRef) -> Result<()>;
    fn delete(&self, r: &SnapshotRef) -> Result<()>;
    /// Points snapshot `r` at a rewritten `header`, keeping its id, time and
    /// folder, only if it still points at `r.header` (research/repack.md).
    fn swap(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        let _ = (r, header);
        bail!("this snapshot list can't swap a snapshot's header")
    }
}

/// Snapshot refs as `<dir>/<created>-<id>.json`.
pub struct LocalIndex {
    dir: PathBuf,
}

impl LocalIndex {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, r: &SnapshotRef) -> PathBuf {
        self.dir.join(format!("{}-{}.json", r.created, r.id))
    }
}

impl SnapshotIndex for LocalIndex {
    fn list(&self) -> Result<Vec<SnapshotRef>> {
        let mut refs = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|x| x == "json") {
                refs.push(
                    serde_json::from_slice(&fs::read(&path)?).with_context(|| format!("reading {}", path.display()))?,
                );
            }
        }
        Ok(refs)
    }

    fn save(&self, r: &SnapshotRef) -> Result<()> {
        let path = self.path(r);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        fs::remove_file(self.path(r))?;
        Ok(())
    }

    fn swap(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        let Ok(bytes) = fs::read(self.path(r)) else { return Err(SnapshotGone.into()) };
        let now: SnapshotRef = serde_json::from_slice(&bytes)?;
        if now.header != r.header {
            bail!("snapshot {} points at another header now", r.id);
        }
        self.save(&SnapshotRef { header: header.clone(), ..now })
    }
}

/// A block store plus a snapshot index.
pub struct Repo<S: BlockStore = LocalStore, I: SnapshotIndex = LocalIndex> {
    store: S,
    index: I,
    root: Option<PathBuf>,
}

impl Repo<LocalStore, LocalIndex> {
    /// A repository in a local folder.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let index = LocalIndex::open(root.join("snapshots"))?;
        let store = LocalStore::open(root.join("blocks"))?;
        Ok(Self { store, index, root: Some(root) })
    }

    pub fn root(&self) -> &Path {
        self.root.as_deref().expect("local repositories have a root")
    }
}

impl<S: BlockStore, I: SnapshotIndex> Repo<S, I> {
    pub fn new(store: S, index: I) -> Self {
        Self { store, index, root: None }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// All snapshots, oldest first.
    pub fn snapshots(&self) -> Result<Vec<SnapshotRef>> {
        let mut refs = self.index.list()?;
        refs.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        Ok(refs)
    }

    /// Finds a snapshot by ID, unique ID prefix, or `latest`.
    pub fn find(&self, what: &str) -> Result<SnapshotRef> {
        let all = self.snapshots()?;
        if what == "latest" {
            return all.last().cloned().context("repository has no snapshots");
        }
        let matches: Vec<_> = all.into_iter().filter(|r| r.id.starts_with(what)).collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => bail!("no snapshot matches {what:?}"),
            n => bail!("{n} snapshots match {what:?}; use more characters"),
        }
    }

    pub fn load_header(&self, key: &MasterKey, r: &SnapshotRef) -> Result<SnapshotHeader> {
        Self::header_from(&mut TreeReader::new(&self.store, key), r)
    }

    /// As [`Self::load_header`], through a reader whose cache a walk shares:
    /// headers sit in the same tree blocks as the nodes. One whose proof is
    /// wrong is refused ([`NotGenuine`]); one without a proof
    /// ([`SnapshotHeader::proof`]) is the caller's to judge.
    pub fn header_from(reader: &mut TreeReader, r: &SnapshotRef) -> Result<SnapshotHeader> {
        read_header(reader, r)
    }

    pub(crate) fn save_ref(&self, r: &SnapshotRef) -> Result<()> {
        self.index.save(r)
    }

    pub fn delete_snapshot(&self, r: &SnapshotRef) -> Result<()> {
        self.index.delete(r)
    }

    pub(crate) fn swap_header(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        self.index.swap(r, header)
    }
}

/// The one way a snapshot's header is read: see [`Repo::header_from`].
pub(crate) fn read_header(reader: &mut TreeReader, r: &SnapshotRef) -> Result<SnapshotHeader> {
    let raw: serde_json::Value = reader.read(&r.header)?;
    let given = raw.get("proof").and_then(|p| p.as_str()).map(|p| p == header_proof(reader.key(), &raw));
    let h: SnapshotHeader = serde_json::from_value(raw).context("not a snapshot header")?;
    if h.format != TREE_FORMAT {
        bail!("unsupported snapshot format {}", h.format);
    }
    if h.id != r.id {
        bail!("snapshot header {} doesn't belong to snapshot {}", h.id, r.id);
    }
    // Prune and the restore pages go by the listed time and folder: a
    // real header under a false one is no better.
    if let Some(right) = given
        && !(right && h.created == r.created && source_tag(reader.key(), &h.source) == r.source_tag)
    {
        return Err(NotGenuine(r.id.clone()).into());
    }
    Ok(h)
}

/// Keyed hash of the source folder: lets the next run find its parent
/// snapshot without the path ever being stored in the clear.
pub fn source_tag(key: &MasterKey, source: &str) -> String {
    let tag_key = blake3::derive_key(SOURCE_TAG_CONTEXT, key.as_bytes());
    hex::encode(&blake3::keyed_hash(&tag_key, source.as_bytes()).as_bytes()[..16])
}

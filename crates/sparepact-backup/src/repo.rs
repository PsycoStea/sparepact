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
    store::LocalStore,
    tree::{NodeRef, SnapshotHeader, TREE_FORMAT, TreeReader},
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

pub struct Repo {
    root: PathBuf,
    store: LocalStore,
}

impl Repo {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("snapshots"))?;
        let store = LocalStore::open(root.join("blocks"))?;
        Ok(Self { root, store })
    }

    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// All snapshots, oldest first.
    pub fn snapshots(&self) -> Result<Vec<SnapshotRef>> {
        let mut refs = Vec::new();
        for entry in fs::read_dir(self.root.join("snapshots"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|x| x == "json") {
                let r: SnapshotRef =
                    serde_json::from_slice(&fs::read(&path)?).with_context(|| format!("reading {}", path.display()))?;
                refs.push(r);
            }
        }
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
        let h: SnapshotHeader = TreeReader::new(&self.store, key).read(&r.header)?;
        if h.format != TREE_FORMAT {
            bail!("unsupported snapshot format {}", h.format);
        }
        if h.id != r.id {
            bail!("snapshot header {} doesn't belong to snapshot {}", h.id, r.id);
        }
        Ok(h)
    }

    pub(crate) fn save_ref(&self, r: &SnapshotRef) -> Result<()> {
        let path = self.ref_path(r);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn delete_snapshot(&self, r: &SnapshotRef) -> Result<()> {
        fs::remove_file(self.ref_path(r))?;
        Ok(())
    }

    fn ref_path(&self, r: &SnapshotRef) -> PathBuf {
        self.root.join("snapshots").join(format!("{}-{}.json", r.created, r.id))
    }
}

/// Keyed hash of the source folder: lets the next run find its parent
/// snapshot without the path ever being stored in the clear.
pub fn source_tag(key: &MasterKey, source: &str) -> String {
    let tag_key = blake3::derive_key(SOURCE_TAG_CONTEXT, key.as_bytes());
    hex::encode(&blake3::keyed_hash(&tag_key, source.as_bytes()).as_bytes()[..16])
}

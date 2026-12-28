//! The snapshot tree (manifest format 2).
//!
//! Every folder is one [`Node`] listing its files (with the extents holding
//! their bytes) and subfolders (each a [`NodeRef`] to its own node). A
//! `NodeRef` carries the BLAKE3 of the node's bytes, making the tree a
//! Merkle tree: an unchanged folder produces an identical node, so the next
//! snapshot just reuses the old `NodeRef` and nothing below it is rewritten.
//!
//! Nodes are small, so many are packed into each *tree block* rather than
//! each getting 16 pieces of its own. Like data blocks, tree blocks are
//! compressed and encrypted: donors never see names.

use std::{collections::VecDeque, rc::Rc};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sparepact_core::{EncodeOptions, MasterKey};

use crate::store::{BlockKind, BlockSink, BlockStore, parse_block_id};

pub const TREE_FORMAT: u32 = 2;

/// Where a node is stored, and its fingerprint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRef {
    /// Tree block ID (hex).
    pub block: String,
    pub offset: u64,
    pub len: u64,
    /// BLAKE3 of the node's serialized bytes (hex).
    pub hash: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
}

/// A run of a file's bytes inside a data block's plaintext.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Extent {
    /// Data block ID (hex).
    pub block: String,
    pub offset: u64,
    pub len: u64,
    /// Where the block can be read from for these bytes, so a restore
    /// fetches only that part (research/seekable-blocks.md). Absent for
    /// blocks written as one stream, and dropped by older agents when they
    /// copy an entry: the block is then read from its start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seek: Option<Seek>,
}

/// A place in a seekable data block: the extent's bytes decode from the
/// zstd frame starting at compressed byte `z` (plaintext offset `p`) once
/// the compressed bytes up to `end` are in.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Seek {
    pub z: u64,
    pub p: u64,
    pub end: u64,
}

/// Changed files at least this big are split into content-defined chunks.
pub const CHUNK_MIN_FILE: u64 = 1024 * 1024;

/// A content-defined chunk: its length and the first 16 bytes of its
/// BLAKE3 (hex). Stored as `[len, "hash"]`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk(pub u64, pub String);

/// Where a symbolic link points: its target as the OS gave it, never
/// followed, with `/` between parts (Windows takes either), and whether it
/// points at a folder (Windows makes file and folder links differently).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Link {
    pub target: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    /// Unix permission bits, where the platform has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Windows attributes kept: read-only, hidden, system ([`ATTR_READONLY`]
    /// and the others), where the platform has them and any is set. Older
    /// agents ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<u32>,
    /// Files: inode number, where the platform gives one (Linux, macOS).
    /// With `ctime_ns`, lets the next backup notice a rewrite that kept the
    /// size and modified time (research/change-detection.md). Older agents
    /// ignore the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
    /// Files: change time (status change), nanoseconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_ns: Option<i64>,
    /// Files: size in bytes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    /// Files: BLAKE3 of the content (hex).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
    /// Files: where the bytes are, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extents: Vec<Extent>,
    /// Files of [`CHUNK_MIN_FILE`] or more stored because they changed: their
    /// content-defined chunks, in order, so the next change reuses the
    /// unchanged ones (research/content-defined-chunking.md). Files that never
    /// changed have none. Says nothing about where
    /// the bytes are. Older agents ignore it, and drop it when they copy an
    /// entry: the file's next change is then uploaded whole.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<Chunk>,
    /// A symbolic link, stored as a file of size 0 with no content so older
    /// agents can still read the folder (research/symlinks.md): they ignore
    /// the field and restore an empty file, listed as not verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Link>,
    /// Folders: their node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtree: Option<NodeRef>,
}

/// Windows' `FILE_ATTRIBUTE_READONLY`, `_HIDDEN` and `_SYSTEM`: the
/// attributes a backup keeps.
pub const ATTR_READONLY: u32 = 0x1;
pub const ATTR_HIDDEN: u32 = 0x2;
pub const ATTR_SYSTEM: u32 = 0x4;
pub const ATTRS_KEPT: u32 = ATTR_READONLY | ATTR_HIDDEN | ATTR_SYSTEM;

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// One folder. Entries are sorted by name.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Node {
    pub entries: Vec<Entry>,
}

/// The top of a snapshot, stored like a node; the plaintext snapshot ref
/// only says where it is.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub format: u32,
    pub id: String,
    /// Unix seconds.
    pub created: i64,
    /// The folder that was backed up, as named on the backing-up device.
    pub source: String,
    pub parent: Option<String>,
    pub root: NodeRef,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Entries not backed up, with the reason.
    pub skipped: Vec<String>,
    /// A checkpoint of a backup still in progress (or interrupted): only
    /// part of the folder is in it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
    /// The device that wrote the snapshot. Two devices backing up the same
    /// path share a folder tag but not a history: prune and the restore
    /// pages keep them apart by this, and repack only rewrites a folder whose
    /// every snapshot this device wrote (research/repack.md). Absent from
    /// older agents' snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Shows that a holder of the master key wrote this header
    /// ([`header_proof`]). Everything on the network is encrypted with a key
    /// from the same master key, a backed-up file's bytes too: without this,
    /// a coordinator could point a snapshot at a file made to look like a
    /// header (roadmap P16.2). Absent from older agents' snapshots, and lost
    /// when one of them rewrites the header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

const PROOF_CONTEXT: &str = "sparepact 2026-12-26 snapshot header proof v1";

impl SnapshotHeader {
    /// The header with its proof.
    pub(crate) fn proven(mut self, key: &MasterKey) -> Result<Self> {
        self.proof = None;
        self.proof = Some(header_proof(key, &serde_json::to_value(&self)?));
        Ok(self)
    }
}

/// The proof of a header given as JSON: a keyed BLAKE3 over every field but
/// `proof`, names sorted, without spaces. Taken from the JSON as stored, not
/// from the fields this version knows, so a later version can add fields
/// without older ones calling its backups false.
pub(crate) fn header_proof(key: &MasterKey, header: &serde_json::Value) -> String {
    fn write(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(m) => {
                let mut names: Vec<&String> = m.keys().collect();
                names.sort();
                out.push('{');
                for (i, n) in names.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::Value::from(n.as_str()).to_string());
                    out.push(':');
                    write(&m[n], out);
                }
                out.push('}');
            }
            serde_json::Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut v = header.clone();
    if let Some(m) = v.as_object_mut() {
        m.remove("proof");
    }
    let mut text = String::new();
    write(&v, &mut text);
    blake3::keyed_hash(&blake3::derive_key(PROOF_CONTEXT, key.as_bytes()), text.as_bytes()).to_hex().to_string()
}

/// Appends nodes to tree blocks of roughly `cap` bytes.
pub struct TreeWriter<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    opts: EncodeOptions,
    cap: u64,
    sink: Option<Box<dyn BlockSink + 's>>,
    pub bytes_written: u64,
    pub blocks_written: usize,
}

impl<'s> TreeWriter<'s> {
    pub fn new(store: &'s dyn BlockStore, key: &'s MasterKey, opts: EncodeOptions, cap: u64) -> Self {
        Self { store, key, opts, cap, sink: None, bytes_written: 0, blocks_written: 0 }
    }

    pub fn write<T: Serialize>(&mut self, value: &T) -> Result<NodeRef> {
        let bytes = serde_json::to_vec(value)?;
        let hash = blake3::hash(&bytes).to_hex().to_string();
        self.write_bytes(&bytes, hash)
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8], hash: String) -> Result<NodeRef> {
        if self.sink.is_none() {
            self.sink = Some(self.store.begin_block(self.key, &self.opts, BlockKind::Tree)?);
        }
        let sink = self.sink.as_mut().unwrap();
        let offset = sink.plain_len();
        sink.write_all(bytes)?;
        let r = NodeRef { block: hex::encode(sink.block_id()), offset, len: bytes.len() as u64, hash };
        self.bytes_written += r.len;
        if sink.plain_len() >= self.cap {
            self.flush()?;
        }
        Ok(r)
    }

    pub fn flush(&mut self) -> Result<()> {
        if let Some(sink) = self.sink.take() {
            sink.finish()?;
            self.blocks_written += 1;
        }
        Ok(())
    }
}

/// Reads nodes, keeping the few most recently used tree blocks decoded.
/// Every node is checked against the hash in its `NodeRef`.
pub struct TreeReader<'s> {
    store: &'s dyn BlockStore,
    key: &'s MasterKey,
    cache: VecDeque<(String, Rc<Vec<u8>>)>,
    cache_blocks: usize,
    /// Most bytes kept decoded (the newest block always stays).
    cache_budget: usize,
    pub blocks_decoded: usize,
}

impl<'s> TreeReader<'s> {
    pub fn new(store: &'s dyn BlockStore, key: &'s MasterKey) -> Self {
        Self { store, key, cache: VecDeque::new(), cache_blocks: 4, cache_budget: usize::MAX, blocks_decoded: 0 }
    }

    /// Also caps the cache by bytes: many small tree blocks fit where few big
    /// ones would (merging a folder's one-per-snapshot index blocks walks
    /// all of them several times, research/merge-small-blocks.md).
    pub fn with_cache_budget(mut self, bytes: usize) -> Self {
        self.cache_budget = bytes;
        self.trim();
        self
    }

    fn trim(&mut self) {
        self.cache.truncate(self.cache_blocks);
        let mut total: usize = self.cache.iter().map(|(_, d)| d.len()).sum();
        while total > self.cache_budget && self.cache.len() > 1 {
            total -= self.cache.pop_back().map_or(0, |(_, d)| d.len());
        }
    }

    /// Keeps up to `blocks` tree blocks decoded (4 by default), for walks
    /// that visit many snapshots of a folder.
    pub fn with_cache(mut self, blocks: usize) -> Self {
        self.set_cache(blocks);
        self
    }

    /// As [`Self::with_cache`], for a reader in use (a backup reading its
    /// older snapshots).
    pub fn set_cache(&mut self, blocks: usize) {
        self.cache_blocks = blocks.max(1);
        self.trim();
    }

    pub(crate) fn key(&self) -> &'s MasterKey {
        self.key
    }

    pub fn read<T: DeserializeOwned>(&mut self, r: &NodeRef) -> Result<T> {
        let block = self.block(&r.block)?;
        let start = usize::try_from(r.offset)?;
        let end = start.checked_add(usize::try_from(r.len)?).context("node range overflows")?;
        let Some(bytes) = block.get(start..end) else {
            bail!("node at {}+{} is outside tree block {}", r.offset, r.len, r.block);
        };
        if blake3::hash(bytes).to_hex().as_str() != r.hash {
            bail!("tree node in block {} doesn't match its fingerprint", r.block);
        }
        serde_json::from_slice(bytes).context("tree node is not valid JSON")
    }

    fn block(&mut self, id: &str) -> Result<Rc<Vec<u8>>> {
        if let Some(pos) = self.cache.iter().position(|(b, _)| b == id) {
            let hit = self.cache.remove(pos).unwrap();
            let data = hit.1.clone();
            self.cache.push_front(hit);
            return Ok(data);
        }
        let mut buf = Vec::new();
        self.store.get_block(self.key, &parse_block_id(id)?, &mut buf)?;
        self.blocks_decoded += 1;
        let data = Rc::new(buf);
        self.cache.push_front((id.to_string(), data.clone()));
        self.trim();
        Ok(data)
    }
}

/// Visits every entry of the tree under `root`, depth first in name order,
/// with its `/`-separated path.
pub fn walk(reader: &mut TreeReader, root: &NodeRef, f: &mut dyn FnMut(&str, &Entry)) -> Result<()> {
    fn go(reader: &mut TreeReader, r: &NodeRef, prefix: &str, f: &mut dyn FnMut(&str, &Entry)) -> Result<()> {
        let node: Node = reader.read(r)?;
        for e in &node.entries {
            let path = if prefix.is_empty() { e.name.clone() } else { format!("{prefix}/{}", e.name) };
            f(&path, e);
            if let Some(sub) = &e.subtree {
                go(reader, sub, &path, f)?;
            }
        }
        Ok(())
    }
    go(reader, root, "", f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_reads_as_an_empty_file_to_older_agents() {
        let e = Entry {
            name: "python".into(),
            kind: Kind::File,
            mtime_secs: 1,
            mtime_nanos: 0,
            mode: None,
            attrs: None,
            ino: None,
            ctime_ns: None,
            size: 0,
            hash: String::new(),
            extents: Vec::new(),
            chunks: Vec::new(),
            link: Some(Link { target: "/usr/bin/python3".into(), dir: false }),
            subtree: None,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"name":"python","kind":"file","mtime_secs":1,"mtime_nanos":0,"link":{"target":"/usr/bin/python3"}}"#
        );
        assert_eq!(serde_json::from_str::<Entry>(&json).unwrap(), e);
        // An entry from before links: none.
        let old: Entry = serde_json::from_str(r#"{"name":"a","kind":"file","mtime_secs":1,"mtime_nanos":0}"#).unwrap();
        assert!(old.link.is_none());
    }
}

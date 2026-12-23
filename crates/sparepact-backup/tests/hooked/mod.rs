//! A block store that lets a test act as another user of the computer at a
//! set moment of a backup or restore, so nothing depends on timing.

use std::{
    cell::{Cell, RefCell},
    io::Write,
    path::{Path, PathBuf},
    rc::Rc,
};

use anyhow::Result;
use sparepact_backup::{
    BackupOptions, BlockKind, BlockListing, BlockSink, BlockStore, LocalIndex, LocalStore, Repo, Seek, SnapshotHeader, backup, store::BlockId,
};
use sparepact_core::{DecodeReport, EncodeOptions, MasterKey};

type Act = Box<dyn Fn() -> bool>;

/// A store that calls `act` before each call until it says it has acted.
pub struct Hook {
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

pub struct Lab {
    _t: tempfile::TempDir,
    pub root: PathBuf,
    pub key: MasterKey,
    pub fired: Rc<Cell<bool>>,
}

impl Lab {
    pub fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        Lab { _t: t, root, key: MasterKey::generate(), fired: Rc::default() }
    }
    pub fn repo(&self, act: impl Fn() -> bool + 'static) -> Repo<Hook, LocalIndex> {
        self.fired.set(false);
        let inner = LocalStore::open(self.root.join("repo/blocks")).unwrap();
        let hook = Hook { inner, act: RefCell::new(Some(Box::new(act))), fired: self.fired.clone() };
        Repo::new(hook, LocalIndex::open(self.root.join("repo/snapshots")).unwrap())
    }
    pub fn back_up(&self, src: &Path) -> SnapshotHeader {
        backup(&self.repo(|| false), &self.key, src, &opts(), 1_790_000_000).unwrap().1
    }
}

pub fn opts() -> BackupOptions {
    BackupOptions {
        block_len: 64 * 1024,
        tree_block_len: 8 * 1024,
        dedup_min_size: 0,
        encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
        ..Default::default()
    }
}

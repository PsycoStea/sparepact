//! Where blocks live. Today: a local folder of pieces, standing in for the
//! network. Later, an implementation that sends pieces to donor devices.

use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use sparepact_core::{
    BlockInfo, BlockWriter, DecodeReport, EncodeOptions, MasterKey, decode_block, keys::random_bytes,
    suite::TOTAL_SHARDS,
};

pub type BlockId = [u8; 16];

/// What a block holds. Network placement records it; local storage ignores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockKind {
    /// File contents.
    Data,
    /// Folder nodes and snapshot headers.
    Tree,
}

/// A stored block and when it was stored (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockListing {
    pub id: BlockId,
    pub created: i64,
}

/// A block being written. Its ID is known from the start, so callers can
/// record where bytes will live before the block is finished.
pub trait BlockSink: Write {
    fn block_id(&self) -> BlockId;
    /// Plaintext bytes written so far: the offset of the next write.
    fn plain_len(&self) -> u64;
    fn finish(self: Box<Self>) -> Result<BlockInfo>;
}

pub trait BlockStore {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>>;
    /// Rebuilds a block from its stored pieces and streams the plaintext to `out`.
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport>;
    /// Streams the block's plaintext to `out` at least up to `plain_end`,
    /// for a reader that needs no more. A network store fetches only the
    /// pieces' beginning when that's enough (docs/research/ranged-fetch.md);
    /// by default the whole block is rebuilt.
    fn get_block_upto(&self, key: &MasterKey, id: &BlockId, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        let _ = plain_end;
        self.get_block(key, id, out).map(|_| ())
    }
    fn delete_block(&self, id: &BlockId) -> Result<()>;
    fn list_blocks(&self) -> Result<Vec<BlockListing>>;

    /// Encodes everything `input` yields as one data block.
    fn put_block(&self, key: &MasterKey, input: &mut dyn Read, opts: &EncodeOptions) -> Result<BlockInfo> {
        let mut sink = self.begin_block(key, opts, BlockKind::Data)?;
        io::copy(input, &mut sink)?;
        sink.finish()
    }
}

/// Blocks as `<root>/<block id hex>/pNN.piece`.
pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        Ok(Self { root })
    }

    pub fn block_dir(&self, id: &BlockId) -> PathBuf {
        self.root.join(hex::encode(id))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl BlockStore for LocalStore {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, _kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        // Pieces go into a temporary folder that is renamed into place once
        // complete, so a crash never leaves a half-written block under a real ID.
        let tmp = self.root.join(format!(".tmp-{}", hex::encode(random_bytes::<8>())));
        fs::create_dir_all(&tmp)?;
        let sinks = (0..TOTAL_SHARDS)
            .map(|i| File::create(tmp.join(format!("p{i:02}.piece"))).map(BufWriter::new))
            .collect::<io::Result<Vec<_>>>()?;
        let writer = BlockWriter::new(key, sinks, opts)?;
        let dest = self.block_dir(&writer.block_id());
        Ok(Box::new(LocalSink { tmp, dest, writer: Some(writer) }))
    }

    fn get_block(&self, key: &MasterKey, id: &BlockId, mut out: &mut dyn Write) -> Result<DecodeReport> {
        let dir = self.block_dir(id);
        if !dir.is_dir() {
            bail!("block {} not found", hex::encode(id));
        }
        let pieces = fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "piece"))
            .map(|p| File::open(p).map(BufReader::new))
            .collect::<io::Result<Vec<_>>>()?;
        decode_block(key, pieces, &mut out).with_context(|| format!("rebuilding block {}", hex::encode(id)))
    }

    fn delete_block(&self, id: &BlockId) -> Result<()> {
        fs::remove_dir_all(self.block_dir(id))?;
        Ok(())
    }

    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().and_then(|n| hex::decode(n).ok()).and_then(|b| b.try_into().ok())
            else {
                continue;
            };
            let created = entry
                .metadata()?
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            out.push(BlockListing { id, created });
        }
        Ok(out)
    }
}

struct LocalSink {
    tmp: PathBuf,
    dest: PathBuf,
    writer: Option<BlockWriter<BufWriter<File>>>,
}

impl Write for LocalSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.as_mut().expect("sink already finished").write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BlockSink for LocalSink {
    fn block_id(&self) -> BlockId {
        self.writer.as_ref().expect("sink already finished").block_id()
    }

    fn plain_len(&self) -> u64 {
        self.writer.as_ref().expect("sink already finished").plain_len()
    }

    fn finish(mut self: Box<Self>) -> Result<BlockInfo> {
        let (info, sinks) = self.writer.take().expect("sink already finished").finish()?;
        for sink in sinks {
            sink.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        }
        fs::rename(&self.tmp, &self.dest)?;
        Ok(info)
    }
}

impl Drop for LocalSink {
    /// A sink dropped without `finish` (e.g. after an error) leaves no debris.
    fn drop(&mut self) {
        if self.writer.is_some() {
            let _ = fs::remove_dir_all(&self.tmp);
        }
    }
}

pub fn parse_block_id(hex_id: &str) -> Result<BlockId> {
    hex::decode(hex_id)?.try_into().map_err(|_| anyhow::anyhow!("block id must be 16 bytes"))
}

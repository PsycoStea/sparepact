//! Where blocks live. Today: a local folder of pieces, standing in for the
//! network. Later, an implementation that sends pieces to donor devices.

use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Seek as _, SeekFrom, Write},
    collections::HashSet,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use sparepact_core::{
    BlockInfo, BlockWriter, DecodeReport, EncodeOptions, MasterKey, decode_block, decode_range,
    keys::random_bytes,
    piece::{FOOTER_LEN, Footer},
    range_for,
    suite::{DATA_SHARDS, TOTAL_SHARDS},
};

use crate::tree::Seek;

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
    /// Size of each piece (footer included), where the store says: what
    /// deleting the block frees is 10 of them. Repack needs it.
    pub piece_len: Option<u64>,
}

/// A block being written. Its ID is known from the start, so callers can
/// record where bytes will live before the block is finished.
pub trait BlockSink: Write {
    fn block_id(&self) -> BlockId;
    /// Plaintext bytes written so far: the offset of the next write.
    fn plain_len(&self) -> u64;
    fn finish(self: Box<Self>) -> Result<BlockInfo>;
    /// Seekable blocks (research/seekable-blocks.md): makes everything
    /// written so far decodable from the compressed bytes before the
    /// returned position. `None`: this sink can't say, so readers decode
    /// the block from its start.
    fn flush_point(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Starts a new zstd frame, at the returned compressed position.
    fn cut_frame(&mut self) -> Result<Option<u64>> {
        Ok(None)
    }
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
    /// Streams the block's plaintext from `from.p` on to `out`, at least up
    /// to `plain_end`, for extents of a seekable block: their bytes decode
    /// from the frame at compressed byte `from.z` once the compressed bytes
    /// up to `from.end` are in. A store that reads ranges fetches only
    /// those; by default the block is read from its start and the bytes
    /// before `from.p` dropped.
    fn get_block_from(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        self.get_block_upto(key, id, plain_end, &mut Skip { inner: out, skip: from.p })
    }
    fn delete_block(&self, id: &BlockId) -> Result<()>;
    fn list_blocks(&self) -> Result<Vec<BlockListing>>;

    /// Pins `ids` for `secs`, so that no prune, on any device of the
    /// account, deletes them before the backup reusing them has saved its
    /// snapshot (research/dedup-leftovers.md). Returns the ones pinned; the
    /// rest are gone. `None`: this store can't pin (an older coordinator),
    /// so content only an older snapshot reaches must not be reused.
    fn pin(&self, ids: &[BlockId], secs: i64) -> Result<Option<HashSet<BlockId>>> {
        let _ = (ids, secs);
        Ok(None)
    }

    /// Deletes the block unless a backup has it pinned; whether it went.
    fn delete_unless_pinned(&self, id: &BlockId) -> Result<bool> {
        self.delete_block(id).map(|()| true)
    }
    /// Marks the blocks begun from now on as repack's (research/repack.md):
    /// a network store lets them take the account up to one block over its
    /// allowance, since repack frees older blocks minutes later.
    fn repacking(&self, on: bool) {
        let _ = on;
    }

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
    fallbacks: AtomicUsize,
}

impl LocalStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        Ok(Self { root, fallbacks: AtomicUsize::new(0) })
    }

    /// Seekable reads that failed and rebuilt the whole block instead.
    pub fn fallbacks(&self) -> usize {
        self.fallbacks.load(Ordering::Relaxed)
    }

    pub fn block_dir(&self, id: &BlockId) -> PathBuf {
        self.root.join(hex::encode(id))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<root>/.pins/<block id hex>`: until when (Unix seconds) it's pinned.
    fn pin_path(&self, id: &BlockId) -> PathBuf {
        self.root.join(".pins").join(hex::encode(id))
    }

    fn pinned_until(&self, id: &BlockId) -> Option<i64> {
        fs::read_to_string(self.pin_path(id)).ok()?.trim().parse().ok()
    }

    fn is_pinned(&self, id: &BlockId) -> bool {
        self.pinned_until(id).is_some_and(|u| u > unix_now())
    }
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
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

    fn get_block_from(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        let mut counted = Counted { inner: out, n: 0 };
        let ranged = self.read_range(key, id, from, plain_end, &mut counted);
        let (out, written) = (counted.inner, counted.n);
        match ranged {
            Ok(()) => Ok(()),
            // A damaged piece: rebuild the whole block, checking every piece.
            Err(_) => {
                self.fallbacks.fetch_add(1, Ordering::Relaxed);
                self.get_block_upto(key, id, plain_end, &mut Skip { inner: out, skip: from.p + written })
            }
        }
    }

    /// A pinned block stays, as the coordinator keeps it.
    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.delete_unless_pinned(id).map(|_| ())
    }

    fn delete_unless_pinned(&self, id: &BlockId) -> Result<bool> {
        if self.is_pinned(id) {
            return Ok(false);
        }
        fs::remove_dir_all(self.block_dir(id))?;
        let _ = fs::remove_file(self.pin_path(id));
        Ok(true)
    }

    /// One process at a time, unlike the coordinator's row locks: enough for
    /// a local repository, which only one program writes.
    fn pin(&self, ids: &[BlockId], secs: i64) -> Result<Option<HashSet<BlockId>>> {
        let until = unix_now() + secs;
        let mut pinned = HashSet::new();
        for id in ids {
            if !self.block_dir(id).is_dir() {
                continue;
            }
            let path = self.pin_path(id);
            fs::create_dir_all(path.parent().expect("pins folder"))?;
            fs::write(&path, until.max(self.pinned_until(id).unwrap_or(0)).to_string())?;
            pinned.insert(*id);
        }
        Ok(Some(pinned))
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
            let piece_len = fs::metadata(entry.path().join("p00.piece")).ok().map(|m| m.len());
            out.push(BlockListing { id, created, piece_len });
        }
        Ok(out)
    }
}

impl LocalStore {
    /// Reads only the rows of 10 pieces that `from` needs.
    fn read_range(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        let mut pieces = Vec::new();
        for entry in fs::read_dir(self.block_dir(id))? {
            let path = entry?.path();
            if path.extension().is_none_or(|x| x != "piece") {
                continue;
            }
            let mut file = File::open(&path)?;
            let len = file.seek(SeekFrom::End(0))?;
            let mut tail = [0u8; FOOTER_LEN];
            file.seek(SeekFrom::Start(len.saturating_sub(FOOTER_LEN as u64)))?;
            file.read_exact(&mut tail)?;
            if let Ok(f) = Footer::from_bytes(&tail)
                && f.block_id == *id
            {
                pieces.push((f, file));
            }
        }
        pieces.sort_by_key(|(f, _)| f.index);
        pieces.dedup_by_key(|(f, _)| f.index);
        pieces.truncate(DATA_SHARDS);
        let Some(footer) = pieces.first().map(|(f, _)| f.clone()) else { bail!("block {} not found", hex::encode(id)) };
        let (start, end) = range_for(footer.stripe_len, from.z, from.end);
        let rows = (start, end.min(footer.payload_len));
        let mut readers = Vec::new();
        for (f, mut file) in pieces {
            if !f.same_block(&footer) {
                bail!("pieces describe different blocks");
            }
            file.seek(SeekFrom::Start(rows.0))?;
            readers.push((f.index, file.take(rows.1 - rows.0)));
        }
        let reached = decode_range(key, &footer, readers, rows, (from.z, from.p), from.p, plain_end, out)?;
        if reached < plain_end {
            bail!("block {} ended at {reached} but files need bytes up to {plain_end}", hex::encode(id));
        }
        Ok(())
    }
}

/// Counts what reaches `inner`.
struct Counted<'a> {
    inner: &'a mut dyn Write,
    n: u64,
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.n += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Passes on what comes after the first `skip` bytes.
pub struct Skip<'a> {
    pub inner: &'a mut dyn Write,
    pub skip: u64,
}

impl Write for Skip<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let drop = self.skip.min(buf.len() as u64) as usize;
        self.skip -= drop as u64;
        self.inner.write_all(&buf[drop..])?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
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

    fn flush_point(&mut self) -> Result<Option<u64>> {
        Ok(Some(self.writer.as_mut().expect("sink already finished").flush_point()?))
    }

    fn cut_frame(&mut self) -> Result<Option<u64>> {
        Ok(Some(self.writer.as_mut().expect("sink already finished").cut_frame()?))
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

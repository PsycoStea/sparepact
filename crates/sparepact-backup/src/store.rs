//! Where blocks live. Today: a local folder of pieces, standing in for the
//! network. Later, an implementation that sends pieces to donor devices.

use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use sparepact_core::{
    BlockInfo, DecodeReport, EncodeOptions, MasterKey, decode_block, encode_block, keys::random_bytes,
    suite::TOTAL_SHARDS,
};

pub type BlockId = [u8; 16];

pub trait BlockStore {
    /// Encodes everything `input` yields as one block and stores its pieces.
    fn put_block(&self, key: &MasterKey, input: &mut dyn Read, opts: &EncodeOptions) -> Result<BlockInfo>;
    /// Rebuilds a block from its stored pieces and streams the plaintext to `out`.
    fn get_block(&self, key: &MasterKey, id: &BlockId, out: &mut dyn Write) -> Result<DecodeReport>;
    fn delete_block(&self, id: &BlockId) -> Result<()>;
    fn list_blocks(&self) -> Result<Vec<BlockId>>;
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
    fn put_block(&self, key: &MasterKey, mut input: &mut dyn Read, opts: &EncodeOptions) -> Result<BlockInfo> {
        // Write into a temporary folder and rename it into place once complete,
        // so a crash never leaves a half-written block under a real ID.
        let tmp = self.root.join(format!(".tmp-{}", hex::encode(random_bytes::<8>())));
        fs::create_dir_all(&tmp)?;
        let sinks = (0..TOTAL_SHARDS)
            .map(|i| File::create(tmp.join(format!("p{i:02}.piece"))).map(BufWriter::new))
            .collect::<std::io::Result<Vec<_>>>()?;
        let (info, sinks) = encode_block(key, &mut input, sinks, opts)?;
        for sink in sinks {
            sink.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        }
        fs::rename(&tmp, self.block_dir(&info.block_id))?;
        Ok(info)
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
            .collect::<std::io::Result<Vec<_>>>()?;
        decode_block(key, pieces, &mut out).with_context(|| format!("rebuilding block {}", hex::encode(id)))
    }

    fn delete_block(&self, id: &BlockId) -> Result<()> {
        fs::remove_dir_all(self.block_dir(id))?;
        Ok(())
    }

    fn list_blocks(&self) -> Result<Vec<BlockId>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(|n| hex::decode(n).ok()).and_then(|b| b.try_into().ok()) {
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

pub fn parse_block_id(hex_id: &str) -> Result<BlockId> {
    hex::decode(hex_id)?.try_into().map_err(|_| anyhow::anyhow!("block id must be 16 bytes"))
}

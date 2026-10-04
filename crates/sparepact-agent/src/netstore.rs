//! Blocks and snapshot refs on the network: [`NetworkStore`] implements the
//! backup crate's `BlockStore`, [`CoordIndex`] its `SnapshotIndex`.
//!
//! Storing a block: encode it into 16 piece files in a temp folder, ask the
//! coordinator where they go, upload all 16 in parallel (one retry each),
//! then commit with the donors' receipts. Fetching: ask where the pieces
//! are, fetch the 10 data pieces into temp files (no Reed-Solomon work
//! needed), add parity pieces only for those that fail, check each against
//! its recorded fingerprint, then decode.
//!
//! The backup crate is synchronous and networking is async: these methods
//! must be called from a blocking thread (e.g. `spawn_blocking`); they drive
//! async work with the runtime `Handle`.
//!
//! v0 limitation: pieces uploaded for a block whose commit then fails stay on
//! their donors as orphans until donors reconcile with the coordinator.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, anyhow, bail};
use futures::future::{join_all, try_join_all};
use iroh::{Endpoint, endpoint::Connection};
use sparepact_backup::{
    BlockKind, BlockListing, BlockSink, BlockStore, NodeRef, SnapshotIndex, SnapshotRef, store::BlockId,
};
use sparepact_core::{
    BlockInfo, BlockWriter, DecodeReport, EncodeOptions, MasterKey, decode_block,
    keys::random_bytes,
    piece::verify_piece,
    suite::{DATA_SHARDS, TOTAL_SHARDS},
};
use sparepact_protocol::{
    BlockKind as WireKind, BlockList, BlockLocation, CommitBlockRequest, CommittedPiece, DialInfo, HeaderPointer,
    PieceLocation, Placement, PlacementRequest, SnapshotList, SnapshotRecord,
};
use tokio::runtime::Handle;

use crate::{
    cache::BlockCache,
    coord::Coordinator,
    endpoint_addr,
    pieces::{PIECE_ALPN, StoreHeader, fetch_piece, store_piece},
};

#[derive(Clone, Debug, Default)]
pub struct NetStats {
    pub blocks_stored: usize,
    pub blocks_fetched: usize,
    pub pieces_up: usize,
    pub pieces_down: usize,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Tree blocks served from the local cache instead of the network.
    pub cache_hits: usize,
}

pub struct NetworkStore {
    rt: Handle,
    coord: Arc<Coordinator>,
    endpoint: Endpoint,
    tmp: PathBuf,
    cache: Option<BlockCache>,
    stats: Mutex<NetStats>,
}

impl NetworkStore {
    pub fn new(
        rt: Handle,
        coord: Arc<Coordinator>,
        endpoint: Endpoint,
        tmp: PathBuf,
        cache: Option<BlockCache>,
    ) -> Result<Self> {
        fs::create_dir_all(&tmp)?;
        Ok(Self { rt, coord, endpoint, tmp, cache, stats: Mutex::default() })
    }

    pub fn stats(&self) -> NetStats {
        self.stats.lock().unwrap().clone()
    }

    fn scratch(&self) -> Result<PathBuf> {
        let dir = self.tmp.join(hex::encode(random_bytes::<8>()));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    async fn connect_all<'a>(
        &self,
        devices: impl Iterator<Item = (&'a str, &'a DialInfo)>,
    ) -> HashMap<String, Result<Connection>> {
        let mut unique: HashMap<&str, &DialInfo> = HashMap::new();
        for (id, dial) in devices {
            unique.entry(id).or_insert(dial);
        }
        let futs = unique.into_iter().map(|(id, dial)| async move {
            // One retry after a short pause: a donor that just restarted (or
            // whose program was just replaced on Windows) has been seen to
            // time out once and then answer normally.
            let attempt = || async {
                self.endpoint
                    .connect(endpoint_addr(id, dial)?, PIECE_ALPN)
                    .await
                    .map_err(|e| anyhow!("can't reach device {}: {e:#}", &id[..8]))
            };
            let conn = match attempt().await {
                Ok(c) => Ok(c),
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    attempt().await
                }
            };
            (id.to_string(), conn)
        });
        join_all(futs).await.into_iter().collect()
    }

    async fn upload(&self, info: &BlockInfo, dir: &Path, kind: WireKind) -> Result<()> {
        let block_id = hex::encode(info.block_id);
        let placement: Placement = self
            .coord
            .send(
                "POST",
                "/v0/placements",
                Some(&PlacementRequest { block_id: block_id.clone(), kind, piece_len: info.piece_len }),
            )
            .await?;
        if placement.targets.len() != TOTAL_SHARDS {
            bail!("placement returned {} targets", placement.targets.len());
        }
        let conns = self.connect_all(placement.targets.iter().map(|t| (t.device_id.as_str(), &t.dial))).await;
        let uploads = placement.targets.iter().map(|t| {
            let conn = conns.get(&t.device_id);
            let header = StoreHeader {
                block_id: block_id.clone(),
                index: t.index,
                piece_hash: info.piece_hashes[t.index as usize].to_hex().to_string(),
                piece_len: info.piece_len,
            };
            let path = dir.join(format!("p{:02}.piece", t.index));
            async move {
                let conn = match conn {
                    Some(Ok(c)) => c,
                    Some(Err(e)) => bail!("piece {}: {e:#}", t.index),
                    None => bail!("piece {}: no connection", t.index),
                };
                let receipt = match store_piece(conn, &header, &path).await {
                    Ok(r) => r,
                    Err(_) => store_piece(conn, &header, &path).await?, // one retry
                };
                Ok::<_, anyhow::Error>(CommittedPiece {
                    index: t.index,
                    device_id: t.device_id.clone(),
                    piece_hash: header.piece_hash,
                    receipt,
                })
            }
        });
        let pieces = try_join_all(uploads).await.with_context(|| format!("uploading block {}", &block_id[..8]))?;
        self.coord
            .send_empty(
                "POST",
                &format!("/v0/blocks/{block_id}"),
                Some(&CommitBlockRequest { kind, piece_len: info.piece_len, pieces }),
            )
            .await?;
        let mut s = self.stats.lock().unwrap();
        s.blocks_stored += 1;
        s.pieces_up += TOTAL_SHARDS;
        s.bytes_up += info.piece_len * TOTAL_SHARDS as u64;
        Ok(())
    }

    /// Fetches enough verified pieces of a block into `dir`.
    async fn download(&self, block_id: &str, dir: &Path) -> Result<(Vec<PathBuf>, WireKind)> {
        let loc: BlockLocation = self.coord.get(&format!("/v0/blocks/{block_id}")).await?;
        let (data, parity): (Vec<&PieceLocation>, Vec<&PieceLocation>) =
            loc.pieces.iter().partition(|p| (p.index as usize) < DATA_SHARDS);
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        let mut conns: HashMap<String, Result<Connection>> = HashMap::new();
        for batch in [data, parity] {
            if ok.len() >= DATA_SHARDS {
                break;
            }
            let missing: Vec<_> = batch
                .iter()
                .filter(|p| !conns.contains_key(&p.device_id))
                .map(|p| (p.device_id.as_str(), &p.dial))
                .collect();
            conns.extend(self.connect_all(missing.into_iter()).await);
            let fetches = batch.iter().map(|p| {
                let conn = conns.get(&p.device_id);
                let dest = dir.join(format!("p{:02}.piece", p.index));
                async move {
                    let conn = match conn {
                        Some(Ok(c)) => c,
                        Some(Err(e)) => bail!("piece {}: {e:#}", p.index),
                        None => bail!("piece {}: no connection", p.index),
                    };
                    let len = fetch_piece(conn, block_id, p.index, &dest).await?;
                    let check = dest.clone();
                    let footer = tokio::task::spawn_blocking(move || verify_piece(&mut File::open(check)?))
                        .await?
                        .map_err(|e| anyhow!("piece {}: {e}", p.index))?;
                    if footer.payload_hash.to_hex().as_str() != p.piece_hash
                        || hex::encode(footer.block_id) != block_id
                        || footer.index != p.index
                    {
                        bail!("piece {}: doesn't match the recorded fingerprint", p.index);
                    }
                    Ok::<_, anyhow::Error>((dest, len))
                }
            });
            for r in join_all(fetches).await {
                match r {
                    Ok((path, len)) => {
                        let mut s = self.stats.lock().unwrap();
                        s.pieces_down += 1;
                        s.bytes_down += len;
                        ok.push(path);
                    }
                    Err(e) => errors.push(format!("{e:#}")),
                }
            }
        }
        if ok.len() < DATA_SHARDS {
            // The same failure usually repeats per piece (e.g. a donor is offline).
            let mut reasons: Vec<(String, usize)> = Vec::new();
            for e in errors {
                let reason = e.split_once(": ").map_or(e.as_str(), |(_, r)| r).to_string();
                match reasons.iter_mut().find(|(r, _)| *r == reason) {
                    Some((_, n)) => *n += 1,
                    None => reasons.push((reason, 1)),
                }
            }
            let reasons: Vec<String> = reasons.into_iter().map(|(r, n)| format!("{n} piece(s): {r}")).collect();
            bail!("block {}: only {} of 16 pieces could be fetched ({})", &block_id[..8], ok.len(), reasons.join("; "));
        }
        self.stats.lock().unwrap().blocks_fetched += 1;
        Ok((ok, loc.kind))
    }
}

fn wire_kind(k: BlockKind) -> WireKind {
    match k {
        BlockKind::Data => WireKind::Data,
        BlockKind::Tree => WireKind::Tree,
    }
}

impl BlockStore for NetworkStore {
    fn begin_block(&self, key: &MasterKey, opts: &EncodeOptions, kind: BlockKind) -> Result<Box<dyn BlockSink + '_>> {
        let dir = self.scratch()?;
        let sinks = (0..TOTAL_SHARDS)
            .map(|i| File::create(dir.join(format!("p{i:02}.piece"))).map(BufWriter::new))
            .collect::<std::io::Result<Vec<_>>>()?;
        let writer = BlockWriter::new(key, sinks, opts)?;
        Ok(Box::new(NetSink { store: self, dir, writer: Some(writer), kind: wire_kind(kind) }))
    }

    fn get_block(&self, key: &MasterKey, id: &BlockId, mut out: &mut dyn Write) -> Result<DecodeReport> {
        let block_id = hex::encode(id);
        if let Some(cache) = &self.cache
            && let Some(paths) = cache.get(&block_id)
        {
            // Decode into memory first: a damaged cache entry must not leave
            // half a block written to `out` before falling back.
            let mut buf = Vec::new();
            let cached = paths
                .iter()
                .map(|p| File::open(p).map(BufReader::new))
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(anyhow::Error::from)
                .and_then(|r| decode_block(key, r, &mut buf).map_err(anyhow::Error::from));
            match cached {
                Ok(report) if report.block_id == *id => {
                    out.write_all(&buf)?;
                    self.stats.lock().unwrap().cache_hits += 1;
                    return Ok(report);
                }
                _ => cache.remove(&block_id),
            }
        }
        let dir = self.scratch()?;
        let result = (|| {
            let (paths, kind) = self.rt.block_on(self.download(&block_id, &dir))?;
            if kind == WireKind::Tree
                && let Some(cache) = &self.cache
            {
                cache.put(&block_id, &paths);
            }
            let readers =
                paths.iter().map(|p| File::open(p).map(BufReader::new)).collect::<std::io::Result<Vec<_>>>()?;
            decode_block(key, readers, &mut out).with_context(|| format!("rebuilding block {}", &block_id[..8]))
        })();
        let _ = fs::remove_dir_all(&dir);
        result
    }

    fn delete_block(&self, id: &BlockId) -> Result<()> {
        if let Some(cache) = &self.cache {
            cache.remove(&hex::encode(id));
        }
        self.rt.block_on(self.coord.send_empty::<()>("DELETE", &format!("/v0/blocks/{}", hex::encode(id)), None))
    }

    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        let list: BlockList = self.rt.block_on(self.coord.get("/v0/blocks"))?;
        list.blocks
            .into_iter()
            .map(|b| {
                let id: BlockId = hex::decode(&b.block_id)?.try_into().map_err(|_| anyhow!("bad block id"))?;
                Ok(BlockListing { id, created: b.created_at })
            })
            .collect()
    }
}

struct NetSink<'a> {
    store: &'a NetworkStore,
    dir: PathBuf,
    writer: Option<BlockWriter<BufWriter<File>>>,
    kind: WireKind,
}

impl Write for NetSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer.as_mut().expect("sink already finished").write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl BlockSink for NetSink<'_> {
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
        self.store.rt.block_on(self.store.upload(&info, &self.dir, self.kind))?;
        if self.kind == WireKind::Tree
            && let Some(cache) = &self.store.cache
        {
            let data: Vec<PathBuf> = (0..DATA_SHARDS).map(|i| self.dir.join(format!("p{i:02}.piece"))).collect();
            cache.put(&hex::encode(info.block_id), &data);
        }
        Ok(info)
    }
}

impl Drop for NetSink<'_> {
    /// Uploaded or abandoned, the local copies of the pieces go.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Snapshot refs kept on the coordinator.
pub struct CoordIndex {
    rt: Handle,
    coord: Arc<Coordinator>,
}

impl CoordIndex {
    pub fn new(rt: Handle, coord: Arc<Coordinator>) -> Self {
        Self { rt, coord }
    }
}

impl SnapshotIndex for CoordIndex {
    fn list(&self) -> Result<Vec<SnapshotRef>> {
        let list: SnapshotList = self.rt.block_on(self.coord.get("/v0/snapshots"))?;
        Ok(list
            .snapshots
            .into_iter()
            .map(|s| SnapshotRef {
                id: s.id,
                created: s.created,
                source_tag: s.source_tag,
                header: NodeRef {
                    block: s.header.block,
                    offset: s.header.offset,
                    len: s.header.len,
                    hash: s.header.hash,
                },
            })
            .collect())
    }

    fn save(&self, r: &SnapshotRef) -> Result<()> {
        let rec = SnapshotRecord {
            id: r.id.clone(),
            created: r.created,
            source_tag: r.source_tag.clone(),
            header: HeaderPointer {
                block: r.header.block.clone(),
                offset: r.header.offset,
                len: r.header.len,
                hash: r.header.hash.clone(),
            },
        };
        self.rt.block_on(self.coord.send_empty("POST", "/v0/snapshots", Some(&rec)))
    }

    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        self.rt.block_on(self.coord.send_empty::<()>("DELETE", &format!("/v0/snapshots/{}", r.id), None))
    }
}

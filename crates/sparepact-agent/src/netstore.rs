//! Blocks and snapshot refs on the network: [`NetworkStore`] implements the
//! backup crate's `BlockStore`, [`CoordIndex`] its `SnapshotIndex`.
//!
//! Storing a block: encode it into 16 piece files in a temp folder, ask the
//! coordinator where they go, upload all 16 in parallel (one retry each),
//! then commit with the donors' receipts. Pieces a donor couldn't take are
//! re-placed on other donors, and that donor is left out for the rest of
//! the run (docs/research/unreachable-donor.md). Fetching: ask where the pieces
//! are, fetch the 10 data pieces into temp files (no Reed-Solomon work
//! needed), add parity pieces only for those that fail, check each against
//! its recorded fingerprint, then decode.
//!
//! The backup crate is synchronous and networking is async: these methods
//! must be called from a blocking thread (e.g. `spawn_blocking`); they drive
//! async work with the runtime `Handle`.
//!
//! Repairing a block ([`NetworkStore::repair`]) reuses both halves: fetch any
//! 10 pieces, regenerate the lost ones without the key, upload, commit.
//!
//! Pieces uploaded for a block whose commit then fails stay on their donors
//! until the donors reconcile with the coordinator (after its orphan window).
//!
//! Speed (star-numbers.md, Campaign 5b): a connection to a donor is kept for
//! the whole run and shared by every block that goes there, instead of a new
//! one per block (each new connection starts slow); and a backup encodes the
//! next block while up to [`pipeline_depth`] blocks upload in the background.
//! Snapshot refs are only saved once every block before them is committed
//! ([`CoordIndex::with_uploads`]), and a backup waits for its uploads before
//! it reports ([`Uploads::wait`]).

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    ops::Deref,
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
    regenerate_pieces,
    suite::{DATA_SHARDS, TOTAL_SHARDS},
};
use sparepact_protocol::{
    BlockKind as WireKind, BlockList, BlockLocation, CommitBlockRequest, CommittedPiece, DialInfo, HeaderPointer,
    PieceLocation, PieceTarget, Placement, PlacementRequest, RepairCommitRequest, RepairJob, RepairPlacementRequest,
    SnapshotList, SnapshotRecord,
};
use tokio::{runtime::Handle, sync::Semaphore, task::JoinHandle};
use tracing::warn;

use crate::{
    cache::BlockCache,
    coord::Coordinator,
    endpoint_addr,
    limits::{Dir, Lane},
    pieces::{PIECE_ALPN, PieceStore, StoreHeader, Transfer, fetch_piece, store_piece},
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
    /// Pieces sent to another donor because theirs couldn't be reached.
    pub pieces_replaced: usize,
    pub speeds: Speeds,
}

/// Piece transfers per device and direction, for the summary after a run.
#[derive(Clone, Debug, Default)]
pub struct Speeds {
    pub up: HashMap<String, Agg>,
    pub down: HashMap<String, Agg>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Agg {
    pub bytes: u64,
    pub ms: u64,
    /// Time this device was busy for us (see `Transfer::busy_ms`).
    pub busy_ms: u64,
    pub pieces: u32,
    pub relayed: u32,
}

impl Agg {
    /// The speed the device delivered: pieces sent to it at once share it.
    pub fn mbps(&self) -> f64 {
        let ms = if self.busy_ms > 0 { self.busy_ms } else { self.ms };
        self.bytes as f64 * 8.0 / 1000.0 / ms.max(1) as f64
    }
}

impl Speeds {
    pub fn add(&mut self, t: &Transfer) {
        let a = match t.dir {
            Dir::Up => &mut self.up,
            Dir::Down => &mut self.down,
        }
        .entry(t.device.clone())
        .or_default();
        a.bytes += t.bytes;
        a.ms += t.ms;
        a.busy_ms += t.busy_ms;
        a.pieces += 1;
        a.relayed += u32::from(t.relayed);
    }

    /// One line per direction: "16 pieces up to 16 devices: typically 45
    /// Mbps per device, slowest a7aa7ce4 at 12 Mbps".
    pub fn summary(&self) -> Vec<String> {
        [("up to", &self.up), ("down from", &self.down)]
            .into_iter()
            .filter(|(_, m)| !m.is_empty())
            .map(|(what, m)| {
                let mut v: Vec<(&String, &Agg)> = m.iter().collect();
                v.sort_by(|a, b| a.1.mbps().total_cmp(&b.1.mbps()));
                let pieces: u32 = v.iter().map(|(_, a)| a.pieces).sum();
                let relayed: u32 = v.iter().map(|(_, a)| a.relayed).sum();
                let typical = v[v.len() / 2].1.mbps();
                let (slow_id, slow) = v[0];
                let mut line = format!(
                    "{pieces} piece(s) {what} {} device(s): typically {typical:.1} Mbps per device",
                    v.len()
                );
                if v.len() > 1 {
                    line.push_str(&format!(", slowest {} at {:.1} Mbps", &slow_id[..8.min(slow_id.len())], slow.mbps()));
                }
                if relayed > 0 {
                    line.push_str(&format!(", {relayed} through a relay"));
                }
                line
            })
            .collect()
    }
}

/// Lab knob `SPAREPACT_LAB_CONN_REUSE=0`: a new connection per block, as
/// before Campaign 5b, to measure what reuse changes.
fn conn_reuse() -> bool {
    std::env::var("SPAREPACT_LAB_CONN_REUSE").map_or(true, |v| v != "0")
}

/// Blocks a backup may have uploading at once while it encodes the next
/// (lab knob `SPAREPACT_LAB_PIPELINE`; 1 = one block at a time, as before
/// Campaign 5b).
pub fn pipeline_depth() -> usize {
    std::env::var("SPAREPACT_LAB_PIPELINE").ok().and_then(|v| v.parse().ok()).unwrap_or(3).clamp(1, 8)
}

/// How many times a block's unsent pieces are re-placed before the block
/// fails (docs/research/unreachable-donor.md).
const REPLACE_ROUNDS: usize = 2;

/// Block uploads running in the background during a backup.
pub struct Uploads {
    rt: Handle,
    slots: Arc<Semaphore>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The first upload that failed; the backup stops at the next block, and
    /// no snapshot ref is saved after it.
    failed: Mutex<Option<String>>,
}

impl Uploads {
    fn new(rt: Handle) -> Self {
        Self {
            rt,
            slots: Arc::new(Semaphore::new(pipeline_depth())),
            tasks: Mutex::default(),
            failed: Mutex::default(),
        }
    }

    fn check(&self) -> Result<()> {
        match self.failed.lock().unwrap().as_ref() {
            Some(e) => Err(anyhow!("{e}")),
            None => Ok(()),
        }
    }

    /// Waits for every upload started so far; an error if any failed. Call
    /// from a blocking thread, like the store's other methods.
    pub fn wait(&self) -> Result<()> {
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        self.rt.block_on(async {
            for t in tasks {
                let _ = t.await;
            }
        });
        self.check()
    }
}

/// The store; its state is shared with the uploads it runs in the background.
pub struct NetworkStore {
    inner: Arc<Inner>,
}

impl Deref for NetworkStore {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.inner
    }
}

pub struct Inner {
    rt: Handle,
    coord: Arc<Coordinator>,
    endpoint: Endpoint,
    tmp: PathBuf,
    cache: Option<BlockCache>,
    stats: Mutex<NetStats>,
    /// Whose traffic this is, for the bandwidth limits: background work
    /// (backups, repair) unless set to `Free` for a restore.
    lane: Lane,
    /// This device's ID and piece store, when it also donates: pieces of a
    /// block it holds itself are read from disk (a device can't dial itself).
    local: Option<(String, Arc<PieceStore>)>,
    /// One open connection per donor, shared by every block that goes there
    /// (one dial at a time per donor, so blocks uploading together don't
    /// open duplicates).
    conns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<Connection>>>>>,
    reuse: bool,
    uploads: Arc<Uploads>,
    /// Donors this store couldn't send a piece to: left out of every later
    /// placement (a store lives for one folder's backup run, so a sleeping
    /// laptop costs one timeout, not one per block).
    unreachable: Mutex<BTreeSet<String>>,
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
        let uploads = Arc::new(Uploads::new(rt.clone()));
        Ok(Self {
            inner: Arc::new(Inner {
                rt,
                coord,
                endpoint,
                tmp,
                cache,
                stats: Mutex::default(),
                lane: Lane::Own,
                local: None,
                conns: Mutex::default(),
                reuse: conn_reuse(),
                uploads,
                unreachable: Mutex::default(),
            }),
        })
    }

    fn configure(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.inner).expect("configured before use")
    }

    /// Restores the user started run at full speed (bandwidth-limits.md decision 2).
    pub fn with_lane(mut self, lane: Lane) -> Self {
        self.configure().lane = lane;
        self
    }

    /// Reads pieces this device holds from its own piece store instead of
    /// the network (lab test 3, 2026-10-06: a repairer holding some of the
    /// block's pieces tried to dial itself and couldn't fetch enough).
    pub fn with_local(mut self, device_id: String, store: Arc<PieceStore>) -> Self {
        self.configure().local = Some((device_id, store));
        self
    }

    /// The background uploads, for the snapshot index to wait on.
    pub fn uploads(&self) -> Arc<Uploads> {
        self.uploads.clone()
    }

    /// Waits for the backup's block uploads; an error if any failed.
    pub fn wait_uploads(&self) -> Result<()> {
        self.uploads.wait()
    }
}

impl Inner {
    /// Copies a held piece into `dest`; returns its length.
    async fn copy_local(&self, block_id: &str, index: u8, dest: &Path) -> Result<u64> {
        let (_, store) = self.local.as_ref().ok_or_else(|| anyhow!("no local pieces"))?;
        let (path, _) = store.piece_file(block_id, index)?.ok_or_else(|| anyhow!("piece {index}: not held here"))?;
        Ok(tokio::fs::copy(&path, dest).await?)
    }

    pub fn stats(&self) -> NetStats {
        self.stats.lock().unwrap().clone()
    }

    fn scratch(&self) -> Result<PathBuf> {
        let dir = self.tmp.join(hex::encode(random_bytes::<8>()));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    async fn dial(&self, id: &str, dial: &DialInfo) -> Result<Connection> {
        // One retry after a short pause: a donor that just restarted (or
        // whose program was just replaced on Windows) has been seen to
        // time out once and then answer normally.
        let attempt = || async {
            self.endpoint
                .connect(endpoint_addr(id, dial)?, PIECE_ALPN)
                .await
                .map_err(|e| anyhow!("can't reach device {}: {e:#}", &id[..8]))
        };
        let c = match attempt().await {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                attempt().await?
            }
        };
        crate::transfers::watch(&c);
        Ok(c)
    }

    /// The open connection to a donor, or a new one. With `remember` (a
    /// backup's uploads), a donor that couldn't be dialed goes on the run's
    /// unreachable list, and every later dial to it in this run fails at
    /// once: blocks uploading together that were placed on it before it was
    /// found out would otherwise each wait out the dial timeout in turn
    /// (lab 2026-10-16: ~60 s per block).
    async fn connection(&self, id: &str, dial: &DialInfo, remember: bool) -> Result<Connection> {
        let known_gone = || remember && self.unreachable.lock().unwrap().contains(id);
        let gone = || anyhow!("can't reach device {}: it didn't answer earlier in this backup", &id[..8.min(id.len())]);
        if known_gone() {
            return Err(gone());
        }
        let dialed = |r: Result<Connection>| {
            if remember && r.is_err() {
                self.unreachable.lock().unwrap().insert(id.to_string());
            }
            r
        };
        if !self.reuse {
            return dialed(self.dial(id, dial).await);
        }
        let slot = self.conns.lock().unwrap().entry(id.to_string()).or_default().clone();
        let mut held = slot.lock().await;
        if let Some(c) = held.as_ref()
            && c.close_reason().is_none()
        {
            return Ok(c.clone());
        }
        // Found out while this one waited for the slot.
        if known_gone() {
            return Err(gone());
        }
        let c = dialed(self.dial(id, dial).await)?;
        *held = Some(c.clone());
        Ok(c)
    }

    /// A new connection in place of one a transfer just failed on (unless
    /// another task has replaced it already).
    async fn reconnect(&self, id: &str, dial: &DialInfo, failed: &Connection) -> Result<Connection> {
        if !self.reuse {
            return Ok(failed.clone());
        }
        let slot = self.conns.lock().unwrap().entry(id.to_string()).or_default().clone();
        let mut held = slot.lock().await;
        if let Some(c) = held.as_ref()
            && c.stable_id() != failed.stable_id()
            && c.close_reason().is_none()
        {
            return Ok(c.clone());
        }
        let c = self.dial(id, dial).await?;
        *held = Some(c.clone());
        Ok(c)
    }

    /// Drops the held connections (a long-lived store, e.g. repair duty,
    /// shouldn't keep one to every donor it ever used).
    pub fn clear_connections(&self) {
        self.conns.lock().unwrap().clear();
    }

    async fn connect_all<'a>(
        &self,
        devices: impl Iterator<Item = (&'a str, &'a DialInfo)>,
        remember: bool,
    ) -> HashMap<String, Result<Connection>> {
        let mut unique: HashMap<&str, &DialInfo> = HashMap::new();
        for (id, dial) in devices {
            unique.entry(id).or_insert(dial);
        }
        let futs = unique.into_iter().map(|(id, dial)| async move { (id.to_string(), self.connection(id, dial, remember).await) });
        join_all(futs).await.into_iter().collect()
    }

    async fn upload(&self, info: &BlockInfo, dir: &Path, kind: WireKind) -> Result<()> {
        let block_id = hex::encode(info.block_id);
        let mut request = PlacementRequest {
            block_id: block_id.clone(),
            kind,
            piece_len: info.piece_len,
            piece_hashes: info.piece_hashes.iter().map(|h| h.to_hex().to_string()).collect(),
            replace: Vec::new(),
            exclude: self.unreachable_ids(),
        };
        let placement: Placement = self.coord.send("POST", "/v0/placements", Some(&request)).await?;
        if placement.targets.len() != TOTAL_SHARDS {
            bail!("placement returned {} targets", placement.targets.len());
        }
        let hashes: HashMap<u8, String> =
            (0..TOTAL_SHARDS).map(|i| (i as u8, info.piece_hashes[i].to_hex().to_string())).collect();
        let pieces = self
            .store_replacing(&mut request, placement.targets, &hashes, dir)
            .await
            .with_context(|| format!("uploading block {}", &block_id[..8]))?;
        let (path, commit) = (format!("/v0/blocks/{block_id}"), CommitBlockRequest { kind, piece_len: info.piece_len, pieces });
        if let Err(e) = self.coord.send_empty("POST", &path, Some(&commit)).await {
            // A server error (e.g. a database deadlock between two commits)
            // rolls the commit back, and a lost reply may hide one that went
            // through: try once more; "already committed" means it did.
            let refused = e.downcast_ref::<crate::coord::Refused>().map(|r| r.status);
            if refused.is_some_and(|s| s < 500) {
                return Err(e);
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if let Err(e2) = self.coord.send_empty("POST", &path, Some(&commit)).await
                && e2.downcast_ref::<crate::coord::Refused>().is_none_or(|r| r.status != 409)
            {
                return Err(e2);
            }
        }
        let mut s = self.stats.lock().unwrap();
        s.blocks_stored += 1;
        s.pieces_up += TOTAL_SHARDS;
        s.bytes_up += info.piece_len * TOTAL_SHARDS as u64;
        Ok(())
    }

    fn unreachable_ids(&self) -> Vec<String> {
        self.unreachable.lock().unwrap().iter().cloned().collect()
    }

    /// Sends a block's pieces to `targets`; a piece that can't be sent is
    /// re-placed on another donor (`request` with `replace`, its device
    /// added to the run's `exclude`) up to [`REPLACE_ROUNDS`] times. Returns
    /// all 16 with receipts, in index order.
    async fn store_replacing(
        &self,
        request: &mut PlacementRequest,
        mut targets: Vec<PieceTarget>,
        hashes: &HashMap<u8, String>,
        dir: &Path,
    ) -> Result<Vec<CommittedPiece>> {
        let mut stored = Vec::with_capacity(TOTAL_SHARDS);
        for round in 0.. {
            let results = self.send_each(&request.block_id, &targets, hashes, request.piece_len, dir).await;
            let mut failed = Vec::new();
            for (t, r) in targets.iter().zip(results) {
                match r {
                    Ok(p) => stored.push(p),
                    Err(e) => failed.push((t.index, t.device_id.clone(), e)),
                }
            }
            let Some((_, _, first)) = failed.first() else {
                break;
            };
            // Nothing of the block got through: more likely this device's
            // own network than every donor at once, and excluding them all
            // would only fail the next blocks too. (A re-placement round
            // that fails whole is a second sleeping donor: go on.)
            if round == REPLACE_ROUNDS || stored.is_empty() {
                bail!("{first:#}");
            }
            let replace: Vec<u8> = failed.iter().map(|(i, _, _)| *i).collect();
            {
                let mut gone = self.unreachable.lock().unwrap();
                for (index, device, e) in &failed {
                    warn!(piece = index, device = &device[..8.min(device.len())], "{e:#}; sending it to another donor");
                    gone.insert(device.clone());
                }
            }
            request.replace = replace.clone();
            request.exclude = self.unreachable_ids();
            let placement: Placement = match self.coord.send("POST", "/v0/placements", Some(&*request)).await {
                Ok(p) => p,
                Err(e) => bail!("{first:#} (and no other donor for it: {e:#})"),
            };
            // An older coordinator ignores `replace` and places all 16 anew,
            // possibly on an excluded device: the pieces already sent no
            // longer match its placement, so the block fails as before.
            if !replacement_fits(&placement.targets, &replace, &request.exclude) {
                bail!("{first:#} (the coordinator couldn't place it elsewhere)");
            }
            self.stats.lock().unwrap().pieces_replaced += replace.len();
            targets = placement.targets;
        }
        stored.sort_by_key(|p| p.index);
        Ok(stored)
    }

    /// Like [`Self::store_on`], but waits for every piece and returns each
    /// one's result, in `targets` order.
    async fn send_each(
        &self,
        block_id: &str,
        targets: &[PieceTarget],
        hashes: &HashMap<u8, String>,
        piece_len: u64,
        dir: &Path,
    ) -> Vec<Result<CommittedPiece>> {
        let conns = self.connect_all(targets.iter().map(|t| (t.device_id.as_str(), &t.dial)), true).await;
        join_all(targets.iter().map(|t| self.send_piece(block_id, t, conns.get(&t.device_id), hashes, piece_len, dir)))
            .await
    }

    /// Sends the piece files `dir/pNN.piece` to their placement targets in
    /// parallel (one retry each) and returns them with the donors' receipts.
    async fn store_on(
        &self,
        block_id: &str,
        targets: &[PieceTarget],
        hashes: &HashMap<u8, String>,
        piece_len: u64,
        dir: &Path,
    ) -> Result<Vec<CommittedPiece>> {
        let conns = self.connect_all(targets.iter().map(|t| (t.device_id.as_str(), &t.dial)), false).await;
        try_join_all(targets.iter().map(|t| self.send_piece(block_id, t, conns.get(&t.device_id), hashes, piece_len, dir)))
            .await
    }

    /// Sends one piece file `dir/pNN.piece` to its target (one retry).
    async fn send_piece(
        &self,
        block_id: &str,
        t: &PieceTarget,
        conn: Option<&Result<Connection>>,
        hashes: &HashMap<u8, String>,
        piece_len: u64,
        dir: &Path,
    ) -> Result<CommittedPiece> {
        let header = StoreHeader {
            block_id: block_id.to_string(),
            index: t.index,
            piece_hash: hashes.get(&t.index).cloned().unwrap_or_default(),
            piece_len,
            ticket: t.ticket.clone(),
        };
        let path = dir.join(format!("p{:02}.piece", t.index));
        let conn = match conn {
            Some(Ok(c)) => c,
            Some(Err(e)) => bail!("piece {}: {e:#}", t.index),
            None => bail!("piece {}: no connection", t.index),
        };
        // Uploads are this device's own work, whatever the store is for.
        let (receipt, transfer) = match store_piece(conn, &header, &path, Lane::Own).await {
            Ok(r) => r,
            // One retry, on a new connection if this one went bad.
            Err(_) => {
                let conn = self
                    .reconnect(&t.device_id, &t.dial, conn)
                    .await
                    .with_context(|| format!("piece {}", t.index))?;
                store_piece(&conn, &header, &path, Lane::Own).await.with_context(|| format!("piece {}", t.index))?
            }
        };
        self.stats.lock().unwrap().speeds.add(&transfer);
        Ok(CommittedPiece { index: t.index, device_id: t.device_id.clone(), piece_hash: header.piece_hash, receipt })
    }

    /// Owner repair (docs/research/repair.md §4): fetches any 10 of the
    /// block's pieces, regenerates the lost ones byte for byte (no key needed:
    /// nothing is decrypted), asks where they go, uploads them and commits.
    /// Returns how many pieces were rebuilt.
    pub async fn repair(&self, job: &RepairJob) -> Result<usize> {
        let dir = self.scratch()?;
        let result = self.repair_in(job, &dir).await;
        let _ = fs::remove_dir_all(&dir);
        self.clear_connections();
        result.with_context(|| format!("repairing block {}", &job.block_id[..8.min(job.block_id.len())]))
    }

    async fn repair_in(&self, job: &RepairJob, dir: &Path) -> Result<usize> {
        let fetched = dir.join("fetched");
        let rebuilt = dir.join("rebuilt");
        fs::create_dir_all(&fetched)?;
        fs::create_dir_all(&rebuilt)?;
        let (paths, _) = self.download(&job.block_id, &fetched).await?;

        let (missing, out) = (job.missing.clone(), rebuilt.clone());
        let report = tokio::task::spawn_blocking(move || -> Result<_> {
            let inputs =
                paths.iter().map(|p| File::open(p).map(BufReader::new)).collect::<std::io::Result<Vec<_>>>()?;
            let sinks = missing
                .iter()
                .map(|&i| Ok((i, BufWriter::new(File::create(out.join(format!("p{i:02}.piece")))?))))
                .collect::<std::io::Result<Vec<_>>>()?;
            let (report, sinks) = regenerate_pieces(inputs, sinks)?;
            for (_, s) in sinks {
                s.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            }
            Ok(report)
        })
        .await??;
        if hex::encode(report.block_id) != job.block_id {
            bail!("the fetched pieces belong to another block");
        }

        let block_id = &job.block_id;
        let placement: Placement = self
            .coord
            .send(
                "POST",
                &format!("/v0/blocks/{block_id}/repair-placement"),
                Some(&RepairPlacementRequest { job_id: job.id.clone(), indices: job.missing.clone() }),
            )
            .await?;
        let hashes: HashMap<u8, String> = report.rebuilt.iter().map(|(i, h)| (*i, h.to_hex().to_string())).collect();
        let pieces = self.store_on(block_id, &placement.targets, &hashes, report.piece_len, &rebuilt).await?;
        let n = pieces.len();
        self.coord
            .send_empty(
                "POST",
                &format!("/v0/blocks/{block_id}/repair"),
                Some(&RepairCommitRequest { job_id: job.id.clone(), pieces }),
            )
            .await?;
        let mut s = self.stats.lock().unwrap();
        s.pieces_up += n;
        s.bytes_up += report.piece_len * n as u64;
        Ok(n)
    }

    /// Fetches enough verified pieces of a block into `dir`.
    async fn download(&self, block_id: &str, dir: &Path) -> Result<(Vec<PathBuf>, WireKind)> {
        // Fetch tickets are issued for this endpoint's identity, which donors
        // check against the connection (exposing-the-coordinator.md D).
        let fetcher = hex::encode(self.endpoint.id().as_bytes());
        let loc: BlockLocation = self.coord.get(&format!("/v0/blocks/{block_id}?fetcher={fetcher}")).await.map_err(|e| {
            // Over the download cap (download-caps.md): the coordinator's
            // reason is the whole message.
            match e.downcast_ref::<crate::coord::Refused>() {
                Some(r) if r.status == 403 => anyhow!("{}", r.msg),
                _ => e,
            }
        })?;
        let (data, parity): (Vec<&PieceLocation>, Vec<&PieceLocation>) =
            loc.pieces.iter().partition(|p| (p.index as usize) < DATA_SHARDS);
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        let mut conns: HashMap<String, Result<Connection>> = HashMap::new();
        for batch in [data, parity] {
            if ok.len() >= DATA_SHARDS {
                break;
            }
            let me = self.local.as_ref().map(|(id, _)| id.as_str());
            let missing: Vec<_> = batch
                .iter()
                .filter(|p| !conns.contains_key(&p.device_id) && Some(p.device_id.as_str()) != me)
                .map(|p| (p.device_id.as_str(), &p.dial))
                .collect();
            conns.extend(self.connect_all(missing.into_iter(), false).await);
            let fetches = batch.iter().map(|p| {
                let conn = conns.get(&p.device_id);
                let dest = dir.join(format!("p{:02}.piece", p.index));
                async move {
                    let len = if Some(p.device_id.as_str()) == me {
                        self.copy_local(block_id, p.index, &dest).await?
                    } else {
                        let conn = match conn {
                            Some(Ok(c)) => c,
                            Some(Err(e)) => bail!("piece {}: {e:#}", p.index),
                            None => bail!("piece {}: no connection", p.index),
                        };
                        let t = fetch_piece(conn, block_id, p.index, p.fetch_ticket.as_ref(), &dest, self.lane).await?;
                        self.stats.lock().unwrap().speeds.add(&t);
                        t.bytes
                    };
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

/// A re-placement reply targets exactly the indices asked for and none of
/// the excluded devices (an older coordinator returns all 16, anywhere).
fn replacement_fits(targets: &[PieceTarget], replace: &[u8], exclude: &[String]) -> bool {
    let mut got: Vec<u8> = targets.iter().map(|t| t.index).collect();
    got.sort_unstable();
    let mut want = replace.to_vec();
    want.sort_unstable();
    got == want && !targets.iter().any(|t| exclude.contains(&t.device_id))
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
        let store = &self.store.inner;
        if pipeline_depth() <= 1 {
            store.rt.block_on(store.upload(&info, &self.dir, self.kind))?;
            store.cache_tree(&info, &self.dir, self.kind);
            return Ok(info);
        }
        // Stop at the first failed upload, and wait for a free slot *before*
        // asking for placement: its tickets expire (TICKET_SECS).
        let uploads = store.uploads.clone();
        uploads.check()?;
        let permit = store.rt.block_on(uploads.slots.clone().acquire_owned())?;
        uploads.check()?;
        let (inner, dir, kind, block) = (store.clone(), std::mem::take(&mut self.dir), self.kind, info.clone());
        let failed = uploads.clone();
        let task = store.rt.spawn(async move {
            let _permit = permit;
            let r = inner.upload(&block, &dir, kind).await;
            if r.is_ok() {
                inner.cache_tree(&block, &dir, kind);
            }
            let _ = fs::remove_dir_all(&dir);
            if let Err(e) = r {
                failed.failed.lock().unwrap().get_or_insert_with(|| format!("{e:#}"));
            }
        });
        let mut tasks = uploads.tasks.lock().unwrap();
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
        Ok(info)
    }
}

impl Inner {
    /// Keeps an uploaded tree block's data pieces in the local cache.
    fn cache_tree(&self, info: &BlockInfo, dir: &Path, kind: WireKind) {
        if kind == WireKind::Tree
            && let Some(cache) = &self.cache
        {
            let data: Vec<PathBuf> = (0..DATA_SHARDS).map(|i| dir.join(format!("p{i:02}.piece"))).collect();
            cache.put(&hex::encode(info.block_id), &data);
        }
    }
}

impl Drop for NetSink<'_> {
    /// Uploaded or abandoned, the local copies of the pieces go (a block
    /// handed to a background upload takes its folder with it).
    fn drop(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Snapshot refs kept on the coordinator.
pub struct CoordIndex {
    rt: Handle,
    coord: Arc<Coordinator>,
    uploads: Option<Arc<Uploads>>,
}

impl CoordIndex {
    pub fn new(rt: Handle, coord: Arc<Coordinator>) -> Self {
        Self { rt, coord, uploads: None }
    }

    /// A snapshot ref (checkpoints included) is saved only once every block
    /// uploading before it is committed, so no ref points at a missing block.
    pub fn with_uploads(mut self, uploads: Arc<Uploads>) -> Self {
        self.uploads = Some(uploads);
        self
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
        if let Some(u) = &self.uploads {
            u.wait().context("not saving the snapshot: a block upload failed")?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn target(index: u8, device: &str) -> PieceTarget {
        PieceTarget {
            index,
            device_id: device.into(),
            dial: DialInfo { relay_url: None, direct_addrs: vec![] },
            ticket: None,
        }
    }

    #[test]
    fn a_replacement_must_cover_the_asked_indices_and_skip_excluded_devices() {
        let gone = vec!["sleepy".to_string()];
        assert!(replacement_fits(&[target(7, "b"), target(3, "a")], &[3, 7], &gone));
        // A missing or an extra index.
        assert!(!replacement_fits(&[target(3, "a")], &[3, 7], &gone));
        assert!(!replacement_fits(&[target(3, "a"), target(7, "b"), target(9, "c")], &[3, 7], &gone));
        // Placed on the device that just failed.
        assert!(!replacement_fits(&[target(3, "a"), target(7, "sleepy")], &[3, 7], &gone));
        // An older coordinator ignores `replace` and returns all 16.
        let all: Vec<_> = (0..16).map(|i| target(i, "x")).collect();
        assert!(!replacement_fits(&all, &[3, 7], &gone));
    }
}

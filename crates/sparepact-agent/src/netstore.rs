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
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File},
    future::Future,
    io::{BufReader, BufWriter, Write},
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use futures::{
    StreamExt,
    future::{join_all, try_join_all},
    stream::FuturesUnordered,
};
use iroh::{
    Endpoint,
    endpoint::{Connection, ConnectionError},
};
use sparepact_backup::{
    BlockKind, BlockListing, BlockSink, BlockStore, NodeRef, Seek, SnapshotGone, SnapshotIndex, SnapshotRef,
    store::BlockId,
};
use sparepact_core::{
    BlockInfo, BlockWriter, DecodeReport, EncodeOptions, MasterKey, decode_block, decode_prefix, decode_range,
    keys::random_bytes,
    piece::{FOOTER_LEN, Footer, SharedFields, verify_piece},
    range_for, regenerate_pieces,
    suite::{DATA_SHARDS, DEFAULT_BLOCK_LEN, DEFAULT_STRIPE_LEN, SEGMENT_LEN, TAG_LEN, TOTAL_SHARDS},
};
use sparepact_protocol::{
    BlockKind as WireKind, BlockList, BlockLocation, CommitBlockRequest, CommitBlockResponse, CommittedPiece,
    DeleteKept, DialInfo,
    HeaderPointer, MAX_PIN_IDS, PieceLocation, PieceTarget, PinRequest, PinResponse, Placement, PlacementRequest,
    RepairCommitRequest, RepairFailedRequest, RepairFailure, RepairJob, RepairPlacementRequest, SnapshotList, SnapshotRecord, SnapshotSwap,
};
use tokio::{runtime::Handle, sync::Semaphore, task::JoinHandle};
use tracing::warn;

use crate::{
    cache::BlockCache,
    coord::{Coordinator, Refused},
    endpoint_addr,
    journal::{Entry, Journal},
    limits::{Dir, Lane},
    patience::{Patience, Waits},
    pieces::{
        BadPiece, CUT_SHORT_BYTES, PIECE_ALPN, PieceStore, StoreHeader, Transfer, fetch_piece, fetch_piece_range,
        is_bad_piece, store_piece,
    },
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
    /// Extra pieces fetched because one failed or was late
    /// (fetch-fastest-10.md), and the bytes of fetches that were then
    /// cancelled or failed part way.
    pub spares: usize,
    pub cut_short_bytes: u64,
    /// Blocks a restore read only the start of (ranged-fetch.md): how many,
    /// the bytes fetched for them, and what fetching them whole would have been.
    pub ranged_blocks: usize,
    pub ranged_bytes: u64,
    pub ranged_whole_bytes: u64,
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
                    line.push_str(&format!(", slowest {} at {:.1} Mbps", crate::short(slow_id), slow.mbps()));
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

/// The most devices a placement may exclude (the coordinator's `MAX_EXCLUDED`).
const MAX_EXCLUDED: usize = 256;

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
                self.joined(t.await);
            }
        });
        self.check()
    }

    /// An upload task that panicked or was cancelled failed too: its block
    /// may never have been committed (repack deletes the blocks it replaces).
    fn joined(&self, r: std::result::Result<(), tokio::task::JoinError>) {
        if let Err(e) = r {
            self.failed.lock().unwrap().get_or_insert_with(|| format!("a block upload stopped: {e}"));
        }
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
    /// What fetches learned about holders lately (`HOLDER_MEMORY`).
    holders: Mutex<HashMap<String, Holder>>,
    /// Blocks begun now are repack's (research/repack.md).
    repacking: AtomicBool,
    /// Commits and deletes are written here once the coordinator has
    /// accepted them (piece-map-recovery.md).
    journal: Option<Arc<Journal>>,
    /// A restore: a lost connection is waited out ([`Inner::be_patient`]).
    patience: Mutex<Option<Arc<Patience>>>,
}

/// How long a store remembers a holder's speed and trouble (a failed or
/// late piece): across the blocks of one restore, but a long-lived store
/// (the service, repair duty) forgets them (fetch-fastest-10.md).
const HOLDER_MEMORY: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, Default)]
struct Holder {
    /// Bytes and busy milliseconds it delivered to us since the instant,
    /// for its speed. Summed: one piece's busy time is only its share of
    /// a stretch shared with others (`Transfer::busy_ms`).
    delivered: Option<(u64, u64, Instant)>,
    /// Its last failed or late piece.
    trouble: Option<Instant>,
}

impl Holder {
    fn add(&mut self, t: &Transfer, now: Instant) {
        let ms = if t.busy_ms > 0 { t.busy_ms } else { t.ms };
        self.delivered = Some(match self.delivered {
            Some((b, m, since)) if now.duration_since(since) < HOLDER_MEMORY => (b + t.bytes, m + ms, since),
            _ => (t.bytes, ms, now),
        });
    }

    /// Its speed for us lately: bytes × 8 ÷ busy ms, as `Agg::mbps` and the
    /// coordinator's figures (kbps).
    fn kbps(&self, now: Instant) -> Option<f64> {
        let (b, m, since) = self.delivered?;
        (now.duration_since(since) < HOLDER_MEMORY && m > 0).then(|| b as f64 * 8.0 / m as f64)
    }
}

/// A block's piece as `fetch_order` sees it.
#[derive(Clone, Debug)]
struct Choice {
    index: u8,
    device: String,
    /// Held by this device: read from disk.
    local: bool,
    /// Expected kbps from its holder: measured lately, else the
    /// coordinator's hint.
    kbps: Option<f64>,
    /// Its holder failed or was late lately.
    trouble: bool,
}

/// The order to fetch a block's pieces in (fetch-fastest-10.md): pieces
/// held here first; then, one at a time, the piece expected to arrive
/// soonest, counting the pieces already chosen from the same device (they
/// share its speed); parity 10% behind data (it costs a rebuild); devices
/// with recent trouble last. An unmeasured device counts as the median of
/// the measured ones.
fn fetch_order(pieces: &[Choice]) -> Vec<usize> {
    let mut known: Vec<f64> = pieces.iter().filter_map(|p| p.kbps).filter(|k| *k > 0.0).collect();
    known.sort_by(f64::total_cmp);
    let typical = known.get(known.len() / 2).copied().unwrap_or(1.0);
    let mut load: HashMap<&str, f64> = HashMap::new();
    let mut left: Vec<usize> = (0..pieces.len()).collect();
    let mut order = Vec::with_capacity(pieces.len());
    while !left.is_empty() {
        let key = |i: usize| {
            let p = &pieces[i];
            let tier = if p.local {
                0
            } else if p.trouble {
                2
            } else {
                1
            };
            let kbps = p.kbps.filter(|k| *k > 0.0).unwrap_or(typical);
            let mut eta = (load.get(p.device.as_str()).copied().unwrap_or(0.0) + 1.0) / kbps;
            if usize::from(p.index) >= DATA_SHARDS {
                eta *= 1.1;
            }
            (tier, eta, p.index)
        };
        let (pos, best) = left
            .iter()
            .copied()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                let (a, b) = (key(*a), key(*b));
                a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)).then(a.2.cmp(&b.2))
            })
            .expect("not empty");
        *load.entry(pieces[best].device.as_str()).or_default() += 1.0;
        order.push(best);
        left.swap_remove(pos);
    }
    order
}

/// Pieces that must have arrived before any counts as late, and the least
/// time a piece is given.
const LATE_AFTER_PIECES: usize = 5;
const LATE_MIN: Duration = Duration::from_secs(3);

/// How long a piece may take before a spare is started for it: twice the
/// median time the pieces that arrived took, once 5 have.
fn late_after(took: &[Duration]) -> Option<Duration> {
    if took.len() < LATE_AFTER_PIECES {
        return None;
    }
    let mut v = took.to_vec();
    v.sort();
    Some((v[v.len() / 2] * 2).max(LATE_MIN))
}

/// The next piece in `order` not started yet, on none of the `avoid`
/// devices; with `fallback`, any piece not started if there's no such one.
fn next_spare(order: &[usize], pieces: &[Choice], started: &[bool], avoid: &HashSet<String>, fallback: bool) -> Option<usize> {
    let free = |i: &&usize| !started[**i];
    order
        .iter()
        .filter(free)
        .find(|i| !avoid.contains(&pieces[**i].device))
        .or_else(|| if fallback { order.iter().find(free) } else { None })
        .copied()
}

/// Lab knob `SPAREPACT_LAB_FETCH=13`: start 13 pieces of every block and
/// keep the first 10 (swarming.md's "always ask for 13", to compare).
fn first_fetches() -> usize {
    match std::env::var("SPAREPACT_LAB_FETCH").ok().as_deref() {
        Some("13") => 13,
        _ => DATA_SHARDS,
    }
}

/// Lab knob `SPAREPACT_LAB_DEAD_DEVICE=<id prefix>`: dials to that device
/// hang for 60 s and fail, as a holder that's switched off would.
fn lab_dead(id: &str) -> bool {
    std::env::var("SPAREPACT_LAB_DEAD_DEVICE").is_ok_and(|p| !p.is_empty() && id.starts_with(&p))
}

/// What `race` got: the pieces kept (at most 10, all with the same `key`),
/// the failures, the pieces refused for what their holders sent, and how
/// many spares it started.
struct Raced<T> {
    ok: Vec<T>,
    errors: Vec<String>,
    /// (position in `choices`, why, whether its fetch failed): failed
    /// fetches whose holder sent a piece that failed a check (`BadPiece`,
    /// also in `errors`), and pieces that arrived but were left out because
    /// their footer disagrees with the ones kept.
    bad: Vec<(usize, String, bool)>,
    spares: usize,
    /// The pieces (as in `bad`) whose connection was lost or never made: they
    /// may come at the next try.
    lost: Vec<usize>,
    /// The other failed ones.
    refused: Vec<usize>,
}

/// A piece's holder couldn't be reached.
#[derive(Debug)]
struct Unreached(String);

impl std::fmt::Display for Unreached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreached {}

/// Whether a piece's fetch failed for its connection, not for what its
/// holder said or sent.
fn lost(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.is::<Unreached>() || c.downcast_ref::<ConnectionError>().is_some_and(|c| !matches!(c, ConnectionError::LocallyClosed))
    })
}

/// Runs a block's fetches (fetch-fastest-10.md): the first `first` pieces
/// of `order`, then a spare for each one that fails (from a device that
/// hasn't failed, else any) or is late (from another device), until 10
/// with the same `key` have arrived or 10 can't any more. The key is the
/// footer's shared fields: a piece whose footer disagrees with the most
/// common one doesn't count, and gets a spare too (security audit run 2,
/// R2-F1). The fetches still going when it returns are dropped, which
/// cancels them. `trouble` is told of each device that failed, was late or
/// sent a piece that was left out.
async fn race<T, K, F, Fut>(
    order: &[usize],
    choices: &[Choice],
    first: usize,
    mut fetch: F,
    key: impl Fn(&T) -> K,
    trouble: impl Fn(&str),
) -> Raced<T>
where
    K: PartialEq,
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = (usize, Result<T>)>,
{
    let mut started = vec![false; choices.len()];
    // Pieces going: when each started, and whether it has a spare.
    let mut live: HashMap<usize, (tokio::time::Instant, bool)> = HashMap::new();
    let mut running = FuturesUnordered::new();
    for &i in order.iter().take(first) {
        started[i] = true;
        live.insert(i, (tokio::time::Instant::now(), false));
        running.push(fetch(i));
    }
    let mut raced = Raced { ok: Vec::new(), errors: Vec::new(), bad: Vec::new(), spares: 0, lost: Vec::new(), refused: Vec::new() };
    let mut took = Vec::new();
    let mut failed: HashSet<String> = HashSet::new();
    // The pieces that arrived, by key, in the order the keys first came.
    let mut groups: Vec<(K, Vec<(usize, T)>)> = Vec::new();
    let most = |groups: &[(K, Vec<(usize, T)>)]| groups.iter().map(|(_, g)| g.len()).max().unwrap_or(0);
    let (mut arrived, mut outvoted) = (0, 0);
    while most(&groups) < DATA_SHARDS && !running.is_empty() {
        let late = late_after(&took);
        let wake = late.and_then(|l| live.values().filter(|(_, spared)| !spared).map(|(t, _)| *t + l).min());
        let sleep = async {
            match wake {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        let mut spare_for = Vec::new();
        tokio::select! {
            Some((i, r)) = running.next() => {
                let (t0, _) = live.remove(&i).expect("started");
                match r {
                    Ok(got) => {
                        took.push(t0.elapsed());
                        let k = key(&got);
                        match groups.iter_mut().find(|(g, _)| *g == k) {
                            Some((_, g)) => g.push((i, got)),
                            None => groups.push((k, vec![(i, got)])),
                        }
                        // Pieces outside the biggest group don't count
                        // towards the 10: a spare for each (never fewer
                        // as more arrive, so this only grows).
                        arrived += 1;
                        while arrived - most(&groups) > outvoted {
                            outvoted += 1;
                            spare_for.push((failed.clone(), true));
                        }
                    }
                    Err(e) => {
                        if is_bad_piece(&e) {
                            raced.bad.push((i, format!("{e:#}"), true));
                        }
                        if lost(&e) { &mut raced.lost } else { &mut raced.refused }.push(i);
                        raced.errors.push(format!("{e:#}"));
                        let device = choices[i].device.clone();
                        trouble(&device);
                        failed.insert(device);
                        spare_for.push((failed.clone(), true));
                    }
                }
            }
            () = sleep => {
                let l = late.expect("a wake time needs the late rule");
                let now = tokio::time::Instant::now();
                for (&i, (t0, spared)) in live.iter_mut() {
                    if !*spared && now.duration_since(*t0) >= l {
                        *spared = true;
                        let device = &choices[i].device;
                        trouble(device);
                        let mut avoid = failed.clone();
                        avoid.insert(device.clone());
                        // A spare on the same device wouldn't be faster.
                        spare_for.push((avoid, false));
                    }
                }
            }
        }
        for (avoid, fallback) in spare_for {
            if let Some(j) = next_spare(order, choices, &started, &avoid, fallback) {
                started[j] = true;
                live.insert(j, (tokio::time::Instant::now(), false));
                running.push(fetch(j));
                raced.spares += 1;
            }
        }
        // Out of pieces to try: 10 can't arrive any more.
        if most(&groups) + running.len() < DATA_SHARDS && !started.contains(&false) {
            break;
        }
    }
    // Keep the biggest group (on a tie, the first to form). 10 agreeing
    // pieces can't be outnumbered: a block has 16. The others' holders sent
    // a footer that disagrees.
    let best = groups.iter().enumerate().rev().max_by_key(|(_, (_, g))| g.len()).map(|(n, _)| n);
    for (n, (_, g)) in groups.into_iter().enumerate() {
        if Some(n) == best {
            raced.ok = g.into_iter().map(|(_, t)| t).collect();
            continue;
        }
        for (i, _) in g {
            trouble(&choices[i].device);
            let why = format!("piece {}: its footer disagrees with the other pieces'", choices[i].index);
            raced.bad.push((i, why, false));
            raced.refused.push(i);
        }
    }
    raced.ok.truncate(DATA_SHARDS);
    raced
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
                holders: Mutex::default(),
                repacking: AtomicBool::new(false),
                journal: None,
                patience: Mutex::default(),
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

    /// Writes every block this store commits or deletes to `journal`.
    pub fn with_journal(mut self, journal: Arc<Journal>) -> Self {
        self.configure().journal = Some(journal);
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
        if lab_dead(id) {
            tokio::time::sleep(Duration::from_secs(60)).await;
            bail!("can't reach device {}: lab: timed out", crate::short(id));
        }
        let attempt = || async {
            self.endpoint
                .connect(endpoint_addr(id, dial)?, PIECE_ALPN)
                .await
                .map_err(|e| anyhow!("can't reach device {}: {e:#}", crate::short(id)))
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
        self.connection_noting(id, dial, remember.then_some((&self.unreachable, "in this backup"))).await
    }

    /// `connection`, with the set of devices found unreachable (`gone`) and
    /// where they were found so ("in this backup", "for this block").
    async fn connection_noting(
        &self,
        id: &str,
        dial: &DialInfo,
        gone_set: Option<(&Mutex<BTreeSet<String>>, &str)>,
    ) -> Result<Connection> {
        let known_gone = || gone_set.is_some_and(|(g, _)| g.lock().unwrap().contains(id));
        let gone = || {
            let when = gone_set.map_or("", |(_, w)| w);
            anyhow!("can't reach device {}: it didn't answer earlier {when}", crate::short(id))
        };
        if known_gone() {
            return Err(gone());
        }
        let dialed = |r: Result<Connection>| {
            if let (Some((g, _)), Err(_)) = (gone_set, &r) {
                g.lock().unwrap().insert(id.to_string());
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

    async fn upload(&self, info: &BlockInfo, dir: &Path, kind: WireKind, repack: bool) -> Result<()> {
        let block_id = hex::encode(info.block_id);
        let mut request = PlacementRequest {
            block_id: block_id.clone(),
            kind,
            piece_len: info.piece_len,
            piece_hashes: info.piece_hashes.iter().map(|h| h.to_hex().to_string()).collect(),
            replace: Vec::new(),
            exclude: self.unreachable_ids(),
            repack,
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
            .with_context(|| format!("uploading block {}", crate::short(&block_id)))?;
        let path = format!("/v0/blocks/{block_id}");
        let footer_digest = Some(info.footer_digest.to_hex().to_string());
        let commit = CommitBlockRequest { kind, piece_len: info.piece_len, pieces, footer_digest };
        // The reply has the coordinator's word that this account committed the
        // block, for the journal (roadmap P11.3). Older coordinators send none.
        let sent: Result<Option<CommitBlockResponse>> = self.coord.send_maybe("POST", &path, Some(&commit)).await;
        let reply = match sent {
            Ok(r) => r,
            Err(e) => {
                // A server error (e.g. a database deadlock between two commits)
                // rolls the commit back, and a lost reply may hide one that went
                // through: try once more; "already committed" means it did
                // (what the lost reply said is gone).
                let refused = e.downcast_ref::<crate::coord::Refused>().map(|r| r.status);
                if refused.is_some_and(|s| s < 500) {
                    return Err(e);
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                match self.coord.send_maybe("POST", &path, Some(&commit)).await {
                    Ok(r) => r,
                    Err(e2) if e2.downcast_ref::<crate::coord::Refused>().is_some_and(|r| r.status == 409) => None,
                    Err(e2) => return Err(e2),
                }
            }
        };
        if let Some(j) = &self.journal {
            j.record(&Entry::Block { block_id: block_id.clone(), commit, ownership: reply.and_then(|r| r.ownership) });
        }
        let mut s = self.stats.lock().unwrap();
        s.blocks_stored += 1;
        s.pieces_up += TOTAL_SHARDS;
        s.bytes_up += info.piece_len * TOTAL_SHARDS as u64;
        Ok(())
    }

    /// The donors this run couldn't reach, at most [`MAX_EXCLUDED`]: the coordinator refuses a longer
    /// list, which would fail every placement (continuity-sweep.md, C3).
    fn unreachable_ids(&self) -> Vec<String> {
        self.unreachable.lock().unwrap().iter().take(MAX_EXCLUDED).cloned().collect()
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
                    warn!(piece = index, device = crate::short(device), "{e:#}; sending it to another donor");
                    gone.insert(device.clone());
                }
            }
            request.replace = replace.clone();
            request.exclude = self.unreachable_ids();
            let placement: Placement = match self.coord.send("POST", "/v0/placements", Some(&*request)).await {
                Ok(p) => p,
                Err(e) => bail!("{first:#} (and no other donor for it: {e:#})"),
            };
            // A reply that ignored `replace` (all 16 anew, possibly on an
            // excluded device) no longer matches the pieces already sent, so
            // the block fails as before.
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
        Ok(CommittedPiece {
            index: t.index,
            device_id: t.device_id.clone(),
            piece_hash: header.piece_hash,
            receipt,
            nonce: header.ticket.and_then(|t| t.nonce),
        })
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
        result.with_context(|| format!("repairing block {}", crate::short(&job.block_id)))
    }

    async fn repair_in(&self, job: &RepairJob, dir: &Path) -> Result<usize> {
        let fetched = dir.join("fetched");
        let rebuilt = dir.join("rebuilt");
        fs::create_dir_all(&fetched)?;
        fs::create_dir_all(&rebuilt)?;
        let loc = self.locate(&job.block_id, None).await?;
        room_for_repair(dir, loc.piece_len)?;
        let (paths, _) = self.download_from(&job.block_id, loc, &fetched).await?;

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

    /// What this store knows about each holder of a block's pieces, for
    /// `fetch_order`: its speed for us lately, else the coordinator's hint.
    fn choices(&self, pieces: &[PieceLocation], me: Option<&str>) -> Vec<Choice> {
        let now = Instant::now();
        let fresh = |t: &Instant| now.duration_since(*t) < HOLDER_MEMORY;
        let holders = self.holders.lock().unwrap();
        pieces
            .iter()
            .map(|p| {
                let h = holders.get(&p.device_id).copied().unwrap_or_default();
                Choice {
                    index: p.index,
                    device: p.device_id.clone(),
                    local: Some(p.device_id.as_str()) == me,
                    kbps: h.kbps(now).or(p.speed_kbps.map(f64::from)),
                    trouble: h.trouble.is_some_and(|t| fresh(&t)),
                }
            })
            .collect()
    }

    fn note_trouble(&self, device: &str) {
        self.holders.lock().unwrap().entry(device.to_string()).or_default().trouble = Some(Instant::now());
    }

    /// One piece: dial its holder (unless it didn't answer earlier for this
    /// block), fetch it (or copy it, if held here), check it against
    /// `loc`, the coordinator's record. Returns its length and footer.
    async fn fetch_one(
        &self,
        block_id: &str,
        (p, loc): (&PieceLocation, &BlockLocation),
        dest: &Path,
        me: Option<&str>,
        gone: &Mutex<BTreeSet<String>>,
    ) -> Result<(u64, Footer)> {
        let (len, transfer) = if Some(p.device_id.as_str()) == me {
            (self.copy_local(block_id, p.index, dest).await?, None)
        } else {
            let conn = self
                .connection_noting(&p.device_id, &p.dial, Some((gone, "for this block")))
                .await
                .map_err(|e| Unreached(format!("piece {}: {e:#}", p.index)))?;
            let t = fetch_piece(&conn, block_id, p.index, loc.piece_len, p.fetch_ticket.as_ref(), dest, self.lane).await?;
            (t.bytes, Some(t))
        };
        let check = dest.to_path_buf();
        let footer = tokio::task::spawn_blocking(move || verify_piece(&mut File::open(check)?))
            .await?
            .map_err(|e| BadPiece { index: p.index, why: e.to_string() })?;
        check_footer(&footer, block_id, p, NETWORK_STRIPE_LEN)?;
        check_digest(&footer, loc)?;
        if let Some(t) = transfer {
            self.stats.lock().unwrap().speeds.add(&t);
            self.holders.lock().unwrap().entry(p.device_id.clone()).or_default().add(&t, Instant::now());
        }
        Ok((len, footer))
    }

    /// Where a block's pieces are, with tickets for this endpoint (charged to
    /// the download cap): fetch tickets for whole pieces, or range tickets
    /// for payload bytes `start..end` (ranged-fetch.md).
    async fn locate(&self, block_id: &str, range: Option<(u64, u64)>) -> Result<BlockLocation> {
        // Fetch tickets are issued for this endpoint's identity, which donors
        // check against the connection (exposing-the-coordinator.md D).
        let fetcher = hex::encode(self.endpoint.id().as_bytes());
        let mut path = format!("/v0/blocks/{block_id}?fetcher={fetcher}");
        if let Some((start, end)) = range {
            path.push_str(&format!("&range={start}-{end}"));
        }
        self.coord.get(&path).await.map_err(|e| {
            // Over the download cap (download-caps.md): the coordinator's
            // reason is the whole message.
            match e.downcast_ref::<crate::coord::Refused>() {
                Some(r) if r.status == 403 => anyhow::Error::new(OverCap(r.msg.clone())),
                _ => e,
            }
        })
    }

    /// From now on a lost connection is waited out instead of ending the read
    /// (a restore, see [`patience`](crate::patience)). `tell` hears when it
    /// starts and stops waiting.
    pub fn be_patient(&self, tell: impl Fn(bool) + Send + Sync + 'static) {
        self.be_patient_for(Waits::default(), tell);
    }

    fn be_patient_for(&self, waits: Waits, tell: impl Fn(bool) + Send + Sync + 'static) {
        *self.patience.lock().unwrap() = Some(Arc::new(Patience::new(waits, tell)));
    }

    fn patience(&self) -> Option<Arc<Patience>> {
        self.patience.lock().unwrap().clone()
    }

    /// Runs one step of a read of only a part of a block. Not tried again
    /// here: the whole block is fetched instead, and that is.
    fn step<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        match self.patience() {
            Some(p) => self.rt.block_on(p.watch(work)).0,
            None => self.rt.block_on(work),
        }
    }

    /// [`Self::download_from`], for as long as it takes if this store is
    /// patient: each time with fresh tickets and addresses and on new
    /// connections, for the pieces that haven't come yet.
    async fn download_patiently(&self, block_id: &str, dir: &Path) -> Result<(Vec<PathBuf>, WireKind)> {
        let Some(p) = self.patience() else { return self.download(block_id, dir).await };
        let (have, tries) = (Have::default(), std::cell::Cell::new(0));
        let work = || async {
            // Its own folder: a write of the last try may still be going on.
            let dir = dir.join(format!("try{}", tries.replace(tries.get() + 1)));
            fs::create_dir_all(&dir)?;
            let loc = self.locate(block_id, None).await?;
            self.download_missing(block_id, loc, &dir, &have).await
        };
        let passes = |e: &anyhow::Error| {
            let short = e.chain().find_map(|c| c.downcast_ref::<FetchShort>());
            !self.endpoint.is_closed() && !over_cap(e) && short.map_or_else(|| crate::coord::passing(e), |s| s.lost && have.enough_left())
        };
        let before_again = |slept: bool| {
            self.clear_connections();
            // Perhaps only because the ticket had run out.
            if slept {
                have.refused.lock().unwrap().clear();
            }
        };
        p.persist(work, passes, before_again).await
    }

    /// Fetches the first 10 verified pieces of a block whose footers agree
    /// into `dir` (fetch-fastest-10.md): the 10 expected soonest, a spare
    /// from another holder for each piece that fails, is late or disagrees,
    /// the rest cancelled. A failure caused by what holders sent carries a
    /// [`DonorFault`].
    async fn download(&self, block_id: &str, dir: &Path) -> Result<(Vec<PathBuf>, WireKind)> {
        let loc = self.locate(block_id, None).await?;
        self.download_from(block_id, loc, dir).await
    }

    async fn download_from(&self, block_id: &str, loc: BlockLocation, dir: &Path) -> Result<(Vec<PathBuf>, WireKind)> {
        self.download_missing(block_id, loc, dir, &Have::default()).await
    }

    /// [`Self::download_from`], without the pieces in `have`, which grows by
    /// each verified piece that comes.
    async fn download_missing(&self, block_id: &str, loc: BlockLocation, dir: &Path, have: &Have) -> Result<(Vec<PathBuf>, WireKind)> {
        let me = self.local.as_ref().map(|(id, _)| id.as_str());
        let choices = self.choices(&loc.pieces, me);
        let mut order = fetch_order(&choices);
        {
            let (held, refused) = (have.pieces.lock().unwrap(), have.refused.lock().unwrap());
            let at = |i: usize| loc.pieces[i].index;
            order.sort_by_key(|&i| (!held.contains_key(&at(i)), refused.contains(&at(i))));
        }
        let cut_before = CUT_SHORT_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        // Devices that didn't answer a dial for this block: their other
        // pieces fail at once instead of dialing again.
        let gone = Mutex::new(BTreeSet::new());
        let fetch = |i: usize| {
            let (loc, p) = (&loc, &loc.pieces[i]);
            let dest = dir.join(format!("p{:02}.piece", p.index));
            let gone = &gone;
            async move {
                // The record is the coordinator's word of now, as for a piece
                // that comes now.
                let held = have.pieces.lock().unwrap().get(&p.index).cloned();
                if let Some((path, f)) = held
                    && check_footer(&f, block_id, p, NETWORK_STRIPE_LEN).is_ok()
                    && check_digest(&f, loc).is_ok()
                {
                    return (i, Ok((path, 0, f)));
                }
                let r = self.fetch_one(block_id, (p, loc), &dest, me, gone).await;
                if let Ok((len, f)) = &r {
                    have.pieces.lock().unwrap().insert(p.index, (dest.clone(), f.clone()));
                    let mut s = self.stats.lock().unwrap();
                    s.pieces_down += 1;
                    s.bytes_down += len;
                }
                (i, r.map(|(len, f)| (dest, len, f)))
            }
        };
        let shared = |(_, _, f): &(PathBuf, u64, Footer)| f.shared();
        let raced = race(&order, &choices, first_fetches(), fetch, shared, |d| self.note_trouble(d)).await;
        let cut = CUT_SHORT_BYTES.load(std::sync::atomic::Ordering::Relaxed).saturating_sub(cut_before);
        {
            let mut s = self.stats.lock().unwrap();
            s.spares += raced.spares;
            s.cut_short_bytes += cut;
        }
        if raced.ok.len() < DATA_SHARDS {
            have.refused.lock().unwrap().extend(raced.refused.iter().map(|&i| loc.pieces[i].index));
            return Err(fetch_failed(block_id, &choices, &raced));
        }
        if !raced.bad.is_empty() {
            // Rebuilt from the others; say who sent the pieces left out.
            warn!("block {}: {}", crate::short(block_id), fetch_failed(block_id, &choices, &raced).root_cause());
        }
        self.stats.lock().unwrap().blocks_fetched += 1;
        Ok((raced.ok.into_iter().map(|(path, _, _)| path).collect(), loc.kind))
    }

    /// Payload bytes `start..end` of one piece appended to `dest` (from this
    /// device's own store if it holds it), with its footer checked against
    /// the coordinator's record. Returns the footer and the bytes fetched.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_range_one(
        &self,
        block_id: &str,
        (p, loc): (&PieceLocation, &BlockLocation),
        (start, end): (u64, u64),
        dest: &Path,
        me: Option<&str>,
        gone: &Mutex<BTreeSet<String>>,
    ) -> Result<(Footer, u64)> {
        let (footer, transfer) = if Some(p.device_id.as_str()) == me {
            let (_, store) = self.local.as_ref().ok_or_else(|| anyhow!("no local pieces"))?;
            let (footer, file) = store.read_range(block_id, p.index, start, end).await?;
            let mut out = tokio::fs::OpenOptions::new().create(true).append(true).open(dest).await?;
            tokio::io::copy(&mut tokio::io::AsyncReadExt::take(file, end - start), &mut out).await?;
            (footer, None)
        } else {
            let conn = self
                .connection_noting(&p.device_id, &p.dial, Some((gone, "for this block")))
                .await
                .map_err(|e| Unreached(format!("piece {}: {e:#}", p.index)))?;
            let (footer, t) =
                fetch_piece_range(&conn, block_id, p.index, start, end, p.range_ticket.as_ref(), dest, self.lane).await?;
            (footer, Some(t))
        };
        let footer = Footer::from_bytes(&footer).map_err(|e| BadPiece { index: p.index, why: e.to_string() })?;
        if footer.payload_len + FOOTER_LEN as u64 != loc.piece_len {
            return Err(BadPiece { index: p.index, why: "doesn't match the recorded fingerprint".into() }.into());
        }
        check_footer(&footer, block_id, p, NETWORK_STRIPE_LEN)?;
        check_digest(&footer, loc)?;
        if let Some(t) = transfer {
            self.stats.lock().unwrap().speeds.add(&t);
            self.holders.lock().unwrap().entry(p.device_id.clone()).or_default().add(&t, Instant::now());
        }
        Ok((footer, end - start + FOOTER_LEN as u64))
    }

    /// One round of a ranged read into `dir`/pNN.part. The first round
    /// races for the fastest 10 holders whose footers agree, like a whole
    /// fetch; later rounds continue those same 10 pieces (`chosen`), whose
    /// footers must still be the first round's (`agreed`), and any failure
    /// there ends the ranged read. Returns the 10 pieces' footers and the
    /// bytes fetched.
    async fn range_round(
        &self,
        block_id: &str,
        loc: &BlockLocation,
        range: (u64, u64),
        (chosen, agreed): (&[u8], Option<&SharedFields>),
        dir: &Path,
    ) -> Result<(Vec<Footer>, u64)> {
        let me = self.local.as_ref().map(|(id, _)| id.as_str());
        let gone = Mutex::new(BTreeSet::new());
        let part = |index: u8| dir.join(format!("p{index:02}.part"));
        if !chosen.is_empty() {
            let got = try_join_all(chosen.iter().map(|&index| {
                let gone = &gone;
                async move {
                    let p = loc.pieces.iter().find(|p| p.index == index).ok_or_else(|| anyhow!("piece {index}: no holder now"))?;
                    let (f, n) = self.fetch_range_one(block_id, (p, loc), range, &part(index), me, gone).await?;
                    if agreed.is_some_and(|a| f.shared() != *a) {
                        self.note_trouble(&p.device_id);
                        let why = "its footer changed since the first round".to_string();
                        return Err(anyhow::Error::new(DonorFault { pieces: vec![(p.device_id.clone(), index, why)] }));
                    }
                    Ok((f, n))
                }
            }))
            .await?;
            let bytes = got.iter().map(|(_, n)| n).sum();
            return Ok((got.into_iter().map(|(f, _)| f).collect(), bytes));
        }
        let choices = self.choices(&loc.pieces, me);
        let order = fetch_order(&choices);
        let fetch = |i: usize| {
            let p = &loc.pieces[i];
            let gone = &gone;
            async move {
                let r = self.fetch_range_one(block_id, (p, loc), range, &part(p.index), me, gone).await;
                (i, r)
            }
        };
        let shared = |(f, _): &(Footer, u64)| f.shared();
        let raced = race(&order, &choices, first_fetches(), fetch, shared, |d| self.note_trouble(d)).await;
        self.stats.lock().unwrap().spares += raced.spares;
        if raced.ok.len() < DATA_SHARDS {
            let e = fetch_failed(block_id, &choices, &raced);
            return Err(e.context("a range fetch"));
        }
        let bytes = raced.ok.iter().map(|(_, n)| n).sum();
        Ok((raced.ok.into_iter().map(|(f, _)| f).collect(), bytes))
    }

    /// Writes plaintext bytes `out.n..plain_end` of a data block to `out`
    /// fetching only the pieces' beginning, in rounds (ranged-fetch.md).
    /// `Ok(false)`: a ranged read doesn't apply (an older coordinator, a tree
    /// block, or the whole block would be about as cheap); nothing charged
    /// beyond what a whole fetch would be. Success or not, `out.n` says how
    /// far `out` got (a decode can fail after writing part of a round), so a
    /// fallback carries on from there.
    fn read_prefix(&self, key: &MasterKey, block_id: &str, plain_end: u64, out: &mut Counted, dir: &Path) -> Result<bool> {
        // How big the pieces are, without tickets or a charge.
        let info: BlockLocation = self.step(self.coord.get(&format!("/v0/blocks/{block_id}")))?;
        let payload = info.piece_len.saturating_sub(FOOTER_LEN as u64);
        if info.kind != WireKind::Data || payload == 0 {
            return Ok(false);
        }
        let Some(mut end) = first_end(payload, plain_end) else { return Ok(false) };
        let (mut have, mut chosen, mut fetched, mut rounds) = (0u64, Vec::<u8>::new(), 0u64, 0);
        let mut agreed = None;
        loop {
            let loc = self.step(self.locate(block_id, Some((have, end))))?;
            if loc.range != Some([have, end]) {
                // Whole-piece tickets instead of range ones (an old
                // coordinator binary): fetch whole pieces instead.
                return Ok(false);
            }
            let round = self.range_round(block_id, &loc, (have, end), (&chosen, agreed.as_ref()), dir);
            let (footers, bytes) = self.step(round)?;
            fetched += bytes;
            rounds += 1;
            if footers.iter().any(|f| !f.same_block(&footers[0])) {
                bail!("the pieces' footers describe different blocks");
            }
            agreed = Some(footers[0].shared());
            chosen = footers.iter().map(|f| f.index).collect();
            have = end;
            let readers = chosen
                .iter()
                .map(|&i| File::open(dir.join(format!("p{i:02}.part"))).map(|f| (i, BufReader::new(f))))
                .collect::<std::io::Result<Vec<_>>>()?;
            let skip = out.n;
            let reached = decode_prefix(key, &footers[0], readers, have, skip, plain_end, out)
                .with_context(|| format!("rebuilding the start of block {}", crate::short(block_id)))?;
            if reached >= plain_end {
                break;
            }
            if have >= payload {
                bail!("block {} ends at {reached} but files need bytes up to {plain_end}", crate::short(block_id));
            }
            end = next_end(payload, plain_end, have, reached, rounds);
        }
        self.count_ranged(fetched, info.piece_len);
        Ok(true)
    }

    /// Writes plaintext bytes `from.p..plain_end` of a seekable data block
    /// to `out` (research/seekable-blocks.md), fetching only the stripe rows
    /// that hold compressed bytes `from.z..from.end`, in one round.
    /// `Ok(false)` and `out.n` as for [`Self::read_prefix`].
    fn read_frames(&self, key: &MasterKey, block_id: &str, from: Seek, plain_end: u64, out: &mut Counted, dir: &Path) -> Result<bool> {
        let info: BlockLocation = self.step(self.coord.get(&format!("/v0/blocks/{block_id}")))?;
        let payload = info.piece_len.saturating_sub(FOOTER_LEN as u64);
        if info.kind != WireKind::Data || payload == 0 {
            return Ok(false);
        }
        let (start, end) = range_for(DEFAULT_STRIPE_LEN, from.z, from.end);
        let end = end.min(payload);
        if start >= end || (end - start) as f64 >= payload as f64 * RANGE_WORTH {
            return Ok(false);
        }
        let loc = self.step(self.locate(block_id, Some((start, end))))?;
        if loc.range != Some([start, end]) {
            return Ok(false);
        }
        let (footers, fetched) = self.step(self.range_round(block_id, &loc, (start, end), (&[], None), dir))?;
        if footers.iter().any(|f| !f.same_block(&footers[0])) {
            bail!("the pieces' footers describe different blocks");
        }
        let readers = footers
            .iter()
            .map(|f| File::open(dir.join(format!("p{:02}.part", f.index))).map(|r| (f.index, BufReader::new(r))))
            .collect::<std::io::Result<Vec<_>>>()?;
        let reached = decode_range(key, &footers[0], readers, (start, end), (from.z, from.p), from.p, plain_end, out)
            .with_context(|| format!("rebuilding part of block {}", crate::short(block_id)))?;
        if reached < plain_end {
            bail!("block {} ran out at {reached} but files need bytes up to {plain_end}", crate::short(block_id));
        }
        self.count_ranged(fetched, info.piece_len);
        Ok(true)
    }

    fn count_ranged(&self, fetched: u64, piece_len: u64) {
        let mut s = self.stats.lock().unwrap();
        s.blocks_fetched += 1;
        s.pieces_down += DATA_SHARDS;
        s.bytes_down += fetched;
        s.ranged_blocks += 1;
        s.ranged_bytes += fetched;
        s.ranged_whole_bytes += piece_len * DATA_SHARDS as u64;
    }
}

/// What earlier tries for a block found out.
#[derive(Default)]
struct Have {
    /// Verified pieces, by index.
    pieces: Mutex<HashMap<u8, (PathBuf, Footer)>>,
    /// Pieces that were refused or bad.
    refused: Mutex<HashSet<u8>>,
}

impl Have {
    /// 10 good pieces can still come, as far as is known.
    fn enough_left(&self) -> bool {
        self.refused.lock().unwrap().len() + DATA_SHARDS <= TOTAL_SHARDS
    }
}

/// The coordinator refused a fetch over the download cap; its reason is the
/// whole message.
#[derive(Debug)]
struct OverCap(String);

impl std::fmt::Display for OverCap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OverCap {}

/// Whether `e` is the coordinator refusing a fetch over the download cap.
pub fn over_cap(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<OverCap>())
}

/// The only stripe length a piece fetched from the network may have: the
/// one every agent has always written (`EncodeOptions::default`, unchanged
/// since the first release). The footer's own value sizes the rebuild's
/// buffers and sets its stripe count, and whoever wrote the piece chose it
/// (security audit run 5, R5-F4: a repair-duty peer rebuilding another
/// account's block). Donors refuse to store any other.
pub(crate) const NETWORK_STRIPE_LEN: u32 = DEFAULT_STRIPE_LEN;

/// Why a piece's footer has a stripe length other than `stripe_len`, if it
/// does: the rule for fetched pieces and for stored ones alike.
pub(crate) fn stripe_refusal(footer: &Footer, stripe_len: u32) -> Option<String> {
    if footer.stripe_len != stripe_len {
        return Some(format!("written with stripes of {} bytes, not {stripe_len}", footer.stripe_len));
    }
    None
}

/// Checks a fetched piece's footer against the coordinator's record (its
/// hash, block and index) and against the stripe length allowed, before
/// anything is rebuilt from it. A refusal fails this piece only: the next
/// holder or a spare is tried.
fn check_footer(footer: &Footer, block_id: &str, p: &PieceLocation, stripe_len: u32) -> Result<()> {
    let bad = |why: String| Err(BadPiece { index: p.index, why }.into());
    if footer.payload_hash.to_hex().as_str() != p.piece_hash
        || hex::encode(footer.block_id) != block_id
        || footer.index != p.index
    {
        return bad("doesn't match the recorded fingerprint".into());
    }
    if let Some(why) = stripe_refusal(footer, stripe_len) {
        return bad(why);
    }
    Ok(())
}

/// Checks a fetched piece's footer against the digest the block's owner
/// committed (roadmap P11.2). Nothing else covers the fields all 16 pieces
/// share, so without it changed footers win when most of the pieces that
/// arrive carry them. Blocks from older agents have no digest: they are
/// rebuilt from the pieces that agree.
fn check_digest(footer: &Footer, loc: &BlockLocation) -> Result<()> {
    match &loc.footer_digest {
        Some(d) if footer.shared().digest().to_hex().as_str() != d => {
            Err(BadPiece { index: footer.index, why: "its footer isn't the one the block's owner wrote".into() }.into())
        }
        _ => Ok(()),
    }
}

/// Pieces refused for what their holders sent, when a block couldn't be
/// fetched: a footer, hash or length that failed a check (`BadPiece`), or
/// a footer that disagrees with the block's other pieces (security audit
/// run 2, R2-F1). The holders' doing (or the block owner's), not this
/// device's: repair and restore find it in the error's chain with
/// [`donor_fault`].
#[derive(Debug)]
pub struct DonorFault {
    /// (holder's device ID, piece index, why).
    pub pieces: Vec<(String, u8, String)>,
}

impl std::fmt::Display for DonorFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pieces refused for what their holders sent:")?;
        for (i, (device, index, why)) in self.pieces.iter().enumerate() {
            let sep = if i == 0 { " " } else { "; " };
            write!(f, "{sep}piece {index} from device {} ({why})", crate::short(device))?;
        }
        Ok(())
    }
}

impl std::error::Error for DonorFault {}

/// The pieces refused for what their holders sent, if that's (part of)
/// why `e` happened.
pub fn donor_fault(e: &anyhow::Error) -> Option<&DonorFault> {
    e.chain().find_map(|c| c.downcast_ref::<DonorFault>())
}

/// A block's fetch got fewer than 10 agreeing pieces: its message, and what
/// the holders' answers say about the block (decision D18). Pieces this
/// device holds itself count as not answered either way.
#[derive(Debug)]
pub struct FetchShort {
    msg: String,
    /// The biggest group of pieces whose footers agree.
    pub agreeing: usize,
    /// Pieces another holder sent (kept or refused).
    pub answered: usize,
    /// Pieces that never came: unreachable, failed for another reason,
    /// cancelled or never asked for. They might have been good.
    pub unanswered: usize,
    /// Connections were lost or never made.
    pub lost: bool,
}

impl std::fmt::Display for FetchShort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for FetchShort {}

/// Why a repair job failed, for giving it back to the coordinator (`POST
/// /v0/repairs/{id}/failed`, decision D18), or `None` when the coordinator
/// itself refused a step (it already knows; its lease runs out as before).
/// `me` is this device's ID, never named as a holder at fault.
/// - `Block`: the block's own pieces can't make it whatever the holders that
///   didn't answer would have sent (the agreeing pieces plus those are under
///   10): footers with no majority of 10, or a stripe refused on every piece.
/// - `Donors`: they could have, but too few holders served a good piece.
/// - `Local`: nothing came from any holder (this device's connection), or the
///   failure wasn't the fetch at all (disk, rebuild, uploading the pieces).
pub fn repair_failure(e: &anyhow::Error, me: &str) -> Option<RepairFailedRequest> {
    if e.chain().any(|c| c.is::<crate::coord::Refused>() || c.is::<crate::coord::Unverified>()) || over_cap(e) {
        return None;
    }
    let mut devices: Vec<String> = Vec::new();
    for (d, _, _) in donor_fault(e).map(|f| f.pieces.as_slice()).unwrap_or_default() {
        if d != me && !devices.contains(d) {
            devices.push(d.clone());
        }
    }
    let cause = match e.downcast_ref::<FetchShort>() {
        Some(s) if s.answered == 0 => RepairFailure::Local,
        Some(s) if s.agreeing + s.unanswered < DATA_SHARDS => RepairFailure::Block,
        Some(_) => RepairFailure::Donors,
        None => RepairFailure::Local,
    };
    Some(RepairFailedRequest { cause, devices })
}

/// Why a block's fetch got fewer than 10 agreeing pieces, from what `race`
/// returned: the failures counted by reason, with a [`DonorFault`] in the
/// chain when holders sent bad pieces.
fn fetch_failed<T>(block_id: &str, choices: &[Choice], raced: &Raced<T>) -> anyhow::Error {
    // The same failure usually repeats per piece (e.g. a donor is offline).
    let mut reasons: Vec<(String, usize)> = Vec::new();
    for e in raced.errors.iter().chain(raced.bad.iter().filter(|(_, _, failed)| !failed).map(|(_, why, _)| why)) {
        let reason = e.split_once(": ").map_or(e.as_str(), |(_, r)| r).to_string();
        match reasons.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, n)) => *n += 1,
            None => reasons.push((reason, 1)),
        }
    }
    let reasons: Vec<String> = reasons.into_iter().map(|(r, n)| format!("{n} piece(s): {r}")).collect();
    let msg = format!(
        "block {}: only {} of 16 pieces could be fetched ({})",
        crate::short(block_id),
        raced.ok.len(),
        reasons.join("; ")
    );
    // This device's own pieces say nothing about the holders or the
    // network: a refused one counts as not answered, and the ones kept
    // (copied here, so taken to be among them) don't count as answers.
    let theirs = |i: &usize| !choices[*i].local;
    let refused = raced.bad.iter().filter(|(i, _, _)| theirs(i)).count();
    let own = choices.iter().filter(|c| c.local).count();
    let short = FetchShort {
        lost: !raced.lost.is_empty(),
        msg,
        agreeing: raced.ok.len(),
        answered: raced.ok.len().saturating_sub(own) + refused,
        unanswered: choices.len() - raced.ok.len() - refused,
    };
    if raced.bad.is_empty() {
        return anyhow::Error::new(short);
    }
    let pieces = raced
        .bad
        .iter()
        .map(|(i, why, _)| {
            let why = why.split_once(": ").map_or(why.as_str(), |(_, r)| r).to_string();
            (choices[*i].device.clone(), choices[*i].index, why)
        })
        .collect();
    anyhow::Error::new(DonorFault { pieces }).context(short)
}

/// Lab knob `SPAREPACT_LAB_FETCH=whole`: restores fetch whole pieces, as
/// before ranged reads, to compare.
fn ranged_fetch() -> bool {
    std::env::var("SPAREPACT_LAB_FETCH").ok().as_deref() != Some("whole")
}

/// Lab knob `SPAREPACT_LAB_FETCH=prefix`: seekable blocks are read from
/// their start, as before seekable blocks, to compare.
fn frame_fetch() -> bool {
    ranged_fetch() && std::env::var("SPAREPACT_LAB_FETCH").ok().as_deref() != Some("prefix")
}

/// Ranged reads use whole stripe rows (`decode_prefix`): every block is
/// written with the default stripe length.
const STRIPE: u64 = DEFAULT_STRIPE_LEN as u64;

/// Below this share of the payload a range is worth it; above, a ranged
/// read fetches the whole payload in its last round (or a whole fetch).
const RANGE_WORTH: f64 = 0.9;

/// Payload bytes per piece that hold `compressed` bytes of the zstd
/// stream: whole 64 KB segments with their tags, in whole stripe rows. As
/// the measurements in ranged-fetch.md computed it.
fn per_piece(compressed: u64, payload: u64) -> u64 {
    let sealed = compressed.div_ceil(SEGMENT_LEN as u64).max(1) * (SEGMENT_LEN + TAG_LEN) as u64;
    (sealed.div_ceil(DATA_SHARDS as u64 * STRIPE) * STRIPE).min(payload)
}

/// Round 1 of a ranged read (ranged-fetch.md): payload bytes per piece to
/// reach plaintext `plain_end`, guessing the block compressed evenly and is
/// a full 64 MB, plus a stripe row. `None` when that's most of the piece
/// anyway: fetch it whole.
fn first_end(payload: u64, plain_end: u64) -> Option<u64> {
    let sealed = payload * DATA_SHARDS as u64;
    let guess = (plain_end as f64 * sealed as f64 / DEFAULT_BLOCK_LEN as f64) as u64;
    let end = per_piece(guess + DATA_SHARDS as u64 * STRIPE, payload);
    (end < (payload as f64 * RANGE_WORTH) as u64).then_some(end)
}

/// The end for the round after `rounds` rounds reached plaintext `reached`
/// with `have` payload bytes per piece. After round 1: the compression it
/// saw, +15% and a row. After that: a bound that reaches `plain_end`
/// (zstd never grows data by more than a block of 128 KB plus 3 bytes per
/// block, and seekable blocks end a block at every file, so 1/32 more
/// covers files from ~100 bytes up). Always at least a row more; the whole
/// payload once that's nearly all of it.
fn next_end(payload: u64, plain_end: u64, have: u64, reached: u64, rounds: usize) -> u64 {
    let bound = per_piece(plain_end + 128 * 1024 + plain_end / 32 + 64, payload);
    let mut end = bound;
    if rounds == 1 && reached > 0 {
        let seen = (have * DATA_SHARDS as u64) as f64 / reached as f64;
        let guess = (plain_end as f64 * seen * 1.15) as u64;
        end = per_piece(guess + DATA_SHARDS as u64 * STRIPE, payload).min(bound);
    }
    let end = end.max((have + STRIPE).min(payload));
    if end as f64 >= payload as f64 * RANGE_WORTH { payload } else { end }
}

/// Counts what reaches `inner`: how far a ranged read really got, even when
/// a round failed part way.
struct Counted<'a> {
    inner: &'a mut dyn Write,
    n: u64,
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.n += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Passes on what comes after the first `skip` bytes: a whole fetch that
/// carries on where a ranged read stopped.
struct Skip<'a> {
    inner: &'a mut dyn Write,
    skip: u64,
}

impl Write for Skip<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let drop = self.skip.min(buf.len() as u64) as usize;
        self.skip -= drop as u64;
        self.inner.write_all(&buf[drop..])?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A re-placement reply targets exactly the indices asked for and none of
/// the excluded devices (a reply that ignored `replace` has all 16, anywhere).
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
        let repack = self.repacking.load(Ordering::Relaxed);
        Ok(Box::new(NetSink { store: self, dir, writer: Some(writer), kind: wire_kind(kind), repack }))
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
            let (paths, kind) = self.rt.block_on(self.download_patiently(&block_id, &dir))?;
            if kind == WireKind::Tree
                && let Some(cache) = &self.cache
            {
                cache.put(&block_id, &paths);
            }
            let readers =
                paths.iter().map(|p| File::open(p).map(BufReader::new)).collect::<std::io::Result<Vec<_>>>()?;
            decode_block(key, readers, &mut out).with_context(|| format!("rebuilding block {}", crate::short(&block_id)))
        })();
        let _ = fs::remove_dir_all(&dir);
        result
    }

    fn get_block_upto(&self, key: &MasterKey, id: &BlockId, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        if !ranged_fetch() {
            return self.get_block(key, id, out).map(|_| ());
        }
        // A full block's worth: a ranged read would fetch it all anyway (see
        // `first_end`), so don't spend the extra coordinator call.
        if plain_end as f64 >= DEFAULT_BLOCK_LEN as f64 * RANGE_WORTH {
            return self.get_block(key, id, out).map(|_| ());
        }
        let block_id = hex::encode(id);
        let dir = self.scratch()?;
        let mut counted = Counted { inner: out, n: 0 };
        let ranged = self.read_prefix(key, &block_id, plain_end, &mut counted, &dir);
        let (out, written) = (counted.inner, counted.n);
        let _ = fs::remove_dir_all(&dir);
        match ranged {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if e.is::<OverCap>() => return Err(e),
            // A wrong byte in a piece, a holder gone between rounds, an
            // unknown request at an older donor: whole pieces, checked by hash.
            Err(e) => warn!("block {}: reading only its start failed ({e:#}); fetching it whole", crate::short(&block_id)),
        }
        self.get_block(key, id, &mut Skip { inner: out, skip: written }).map(|_| ())
    }

    fn get_block_from(&self, key: &MasterKey, id: &BlockId, from: Seek, plain_end: u64, out: &mut dyn Write) -> Result<()> {
        if !frame_fetch() {
            return self.get_block_upto(key, id, plain_end, &mut Skip { inner: out, skip: from.p });
        }
        // Most of a full block (a big restore): fetch it whole, without the
        // extra coordinator call, as `get_block_upto` does.
        if plain_end.saturating_sub(from.p) as f64 >= DEFAULT_BLOCK_LEN as f64 * RANGE_WORTH {
            return self.get_block(key, id, &mut Skip { inner: out, skip: from.p }).map(|_| ());
        }
        let block_id = hex::encode(id);
        let dir = self.scratch()?;
        let mut counted = Counted { inner: out, n: 0 };
        let ranged = self.read_frames(key, &block_id, from, plain_end, &mut counted, &dir);
        let (out, written) = (counted.inner, counted.n);
        let _ = fs::remove_dir_all(&dir);
        match ranged {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if e.is::<OverCap>() => return Err(e),
            // As for `get_block_upto`: whole pieces, checked by hash.
            Err(e) => warn!("block {}: reading only the part needed failed ({e:#}); fetching it whole", crate::short(&block_id)),
        }
        self.get_block(key, id, &mut Skip { inner: out, skip: from.p + written }).map(|_| ())
    }

    fn delete_block(&self, id: &BlockId) -> Result<()> {
        self.delete_unless_pinned(id).map(|_| ())
    }

    /// The coordinator keeps a block a backup has pinned, answering 200
    /// with `kept` instead of 204 (research/dedup-leftovers.md).
    fn delete_unless_pinned(&self, id: &BlockId) -> Result<bool> {
        let path = format!("/v0/blocks/{}", hex::encode(id));
        if self.rt.block_on(self.coord.send_maybe::<(), DeleteKept>("DELETE", &path, None))?.is_some() {
            return Ok(false);
        }
        if let Some(cache) = &self.cache {
            cache.remove(&hex::encode(id));
        }
        if let Some(j) = &self.journal {
            j.record(&Entry::DelBlock { block_id: hex::encode(id) });
        }
        Ok(true)
    }

    fn pin(&self, ids: &[BlockId], secs: i64) -> Result<Option<HashSet<BlockId>>> {
        let mut pinned = HashSet::new();
        // An empty list still asks: it's how a backup learns pins work.
        for part in ids.chunks(MAX_PIN_IDS).chain(ids.is_empty().then_some(&[][..])) {
            let req = PinRequest { block_ids: part.iter().map(hex::encode).collect(), secs };
            match self.rt.block_on(self.coord.send::<_, PinResponse>("POST", "/v0/pins", Some(&req))) {
                Ok(r) => pinned.extend(r.pinned.iter().filter_map(|b| BlockId::try_from(hex::decode(b).ok()?).ok())),
                // A coordinator without pins (an old binary after a
                // rollback): back up without them rather than fail.
                Err(e) if e.downcast_ref::<Refused>().is_some_and(|r| r.status == 404) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(pinned))
    }

    fn repacking(&self, on: bool) {
        self.repacking.store(on, Ordering::Relaxed);
    }

    fn list_blocks(&self) -> Result<Vec<BlockListing>> {
        let list: BlockList = self.rt.block_on(self.coord.get("/v0/blocks"))?;
        list.blocks
            .into_iter()
            .map(|b| {
                let id: BlockId = hex::decode(&b.block_id)?.try_into().map_err(|_| anyhow!("bad block id"))?;
                Ok(BlockListing { id, created: b.created_at, piece_len: b.piece_len })
            })
            .collect()
    }
}

struct NetSink<'a> {
    store: &'a NetworkStore,
    dir: PathBuf,
    writer: Option<BlockWriter<BufWriter<File>>>,
    kind: WireKind,
    /// Begun by repack: may go one block over the allowance.
    repack: bool,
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
        let store = &self.store.inner;
        if !self.repack {
            crate::limits::count_own_queued(info.piece_len * TOTAL_SHARDS as u64);
        }
        if pipeline_depth() <= 1 {
            store.rt.block_on(store.upload(&info, &self.dir, self.kind, self.repack))?;
            store.cache_tree(&info, &self.dir, self.kind);
            return Ok(info);
        }
        // Stop at the first failed upload, and wait for a free slot *before*
        // asking for placement: its tickets expire (TICKET_SECS).
        let uploads = store.uploads.clone();
        uploads.check()?;
        let permit = store.rt.block_on(uploads.slots.clone().acquire_owned())?;
        uploads.check()?;
        let (inner, dir, kind, block, repack) = (store.clone(), std::mem::take(&mut self.dir), self.kind, info.clone(), self.repack);
        let failed = uploads.clone();
        let task = store.rt.spawn(async move {
            let _permit = permit;
            let r = inner.upload(&block, &dir, kind, repack).await;
            if r.is_ok() {
                inner.cache_tree(&block, &dir, kind);
            }
            let _ = fs::remove_dir_all(&dir);
            if let Err(e) = r {
                failed.failed.lock().unwrap().get_or_insert_with(|| format!("{e:#}"));
            }
        });
        let mut tasks = uploads.tasks.lock().unwrap();
        let (done, mut running): (Vec<_>, Vec<_>) = std::mem::take(&mut *tasks).into_iter().partition(|t| t.is_finished());
        running.push(task);
        *tasks = running;
        drop(tasks);
        for t in done {
            uploads.joined(store.rt.block_on(t));
        }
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
    journal: Option<Arc<Journal>>,
}

impl CoordIndex {
    pub fn new(rt: Handle, coord: Arc<Coordinator>) -> Self {
        Self { rt, coord, uploads: None, journal: None }
    }

    /// Writes every snapshot this index saves, swaps or deletes to `journal`
    /// once the coordinator has accepted it (piece-map-recovery.md).
    pub fn with_journal(mut self, journal: Arc<Journal>) -> Self {
        self.journal = Some(journal);
        self
    }

    /// A snapshot ref (checkpoints included) is saved only once every block
    /// uploading before it is committed, so no ref points at a missing block.
    pub fn with_uploads(mut self, uploads: Arc<Uploads>) -> Self {
        self.uploads = Some(uploads);
        self
    }
}

/// A repair works outside the space set aside for others: only while the
/// disk keeps room for the user (roadmap P16.4). Needed at most: every
/// piece of the block, fetched or rebuilt.
fn room_for_repair(dir: &Path, piece_len: u64) -> Result<()> {
    let need = piece_len.saturating_mul(sparepact_core::suite::TOTAL_SHARDS as u64).saturating_add(crate::locations::QUOTA_ONLY_MARGIN);
    let free = fs4::available_space(dir)?;
    if free < need {
        bail!("not enough free disk space on this device for a repair");
    }
    Ok(())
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
        self.rt.block_on(self.coord.send_empty("POST", "/v0/snapshots", Some(&rec)))?;
        if let Some(j) = &self.journal {
            j.record(&Entry::Snapshot { record: rec });
        }
        Ok(())
    }

    fn delete(&self, r: &SnapshotRef) -> Result<()> {
        self.rt.block_on(self.coord.send_empty::<()>("DELETE", &format!("/v0/snapshots/{}", r.id), None))?;
        if let Some(j) = &self.journal {
            j.record(&Entry::DelSnapshot { id: r.id.clone() });
        }
        Ok(())
    }

    /// The new header's blocks must be committed first, as for `save`.
    fn swap(&self, r: &SnapshotRef, header: &NodeRef) -> Result<()> {
        if let Some(u) = &self.uploads {
            u.wait().context("not swapping the snapshot: a block upload failed")?;
        }
        let pointer = |n: &NodeRef| HeaderPointer { block: n.block.clone(), offset: n.offset, len: n.len, hash: n.hash.clone() };
        let swap = SnapshotSwap { expected: pointer(&r.header), header: pointer(header) };
        let done = match self.rt.block_on(self.coord.send_empty("PUT", &format!("/v0/snapshots/{}", r.id), Some(&swap))) {
            Err(e) if e.downcast_ref::<crate::coord::Refused>().is_some_and(|x| x.status == 404) => Err(SnapshotGone.into()),
            Err(e) if e.downcast_ref::<crate::coord::Refused>().is_some_and(|x| x.status == 405) => {
                Err(e.context("the coordinator is older than this agent"))
            }
            // A retry after a lost reply finds its own swap done.
            Err(e) if e.downcast_ref::<crate::coord::Refused>().is_some_and(|x| x.status == 409) => {
                match self.list()?.into_iter().find(|s| s.id == r.id) {
                    Some(now) if now.header == *header => Ok(()),
                    _ => Err(e),
                }
            }
            r => r,
        };
        if done.is_ok()
            && let Some(j) = &self.journal
        {
            j.record(&Entry::Swap { id: r.id.clone(), header: swap.header });
        }
        done
    }
}

#[cfg(test)]
mod tests {
    /// A refusal over the download cap is still found under the context
    /// the restore adds on the way up.
    #[test]
    fn over_cap_is_found_under_context() {
        use anyhow::Context as _;
        let e: anyhow::Result<()> = Err(anyhow::Error::new(super::OverCap("download cap reached".into())));
        let e = e.context("fetching block 1f2e").context("restoring Cape Point").unwrap_err();
        assert!(super::over_cap(&e));
        assert!(!super::over_cap(&anyhow::anyhow!("no donor answered")));
    }

    use super::*;

    /// A repair is refused before it fetches anything when the disk hasn't
    /// room for the block and the user.
    #[test]
    fn a_repair_leaves_the_user_disk_space() {
        let t = tempfile::tempdir().unwrap();
        let free = fs4::available_space(t.path()).unwrap();
        assert!(room_for_repair(t.path(), free / 16).is_err());
        assert!(room_for_repair(t.path(), u64::MAX).is_err());
        assert_eq!(room_for_repair(t.path(), 1).is_ok(), free > crate::locations::QUOTA_ONLY_MARGIN + 16);
    }

    const MB: u64 = 1 << 20;

    /// Round 1 guesses from the block's average compression as a full 64 MB
    /// block, plus a row; most of the piece means a whole fetch.
    #[test]
    fn first_round_guesses_from_the_blocks_compression() {
        // A 64 MB block that compressed 3x: payload ~2.2 MB per piece.
        let payload = 64 * MB / 3 / 10;
        // The row of margin spills into a second row once AEAD tags are added.
        assert_eq!(first_end(payload, 4096), Some(2 * STRIPE), "a file at the start");
        let mid = first_end(payload, 32 * MB).unwrap();
        assert_eq!(mid % STRIPE, 0);
        assert!(mid >= payload / 2 && mid <= payload / 2 + 3 * STRIPE, "{mid} for half the block");
        assert_eq!(first_end(payload, 62 * MB), None, "near the end: fetch it whole");
        assert_eq!(first_end(STRIPE, 1), None, "a one-row piece: nothing to save");
    }

    #[test]
    fn later_rounds_use_what_round_one_saw_then_a_bound() {
        let payload = 64 * MB / 10; // incompressible block
        let plain_end = 20 * MB;
        let have = 3 * MB / 10 / STRIPE * STRIPE; // round 1 thought it compressed ~6x
        let reached = 3 * MB;
        let r2 = next_end(payload, plain_end, have, reached, 1);
        assert_eq!(r2 % STRIPE, 0);
        let seen = (plain_end as f64 * (have * 10) as f64 / reached as f64 * 1.15 / 10.0) as u64;
        assert!(r2 >= seen && r2 <= seen + 3 * STRIPE, "{r2} vs {seen}");
        // The bound: enough even for incompressible data, every segment's tag included.
        let r3 = next_end(payload, plain_end, r2, plain_end - 1, 2);
        let sealed = plain_end.div_ceil(SEGMENT_LEN as u64) * (SEGMENT_LEN + TAG_LEN) as u64;
        assert!(r3 * 10 >= sealed && r3 >= r2, "{r3}");
        assert_eq!(next_end(payload, plain_end, have, 0, 1), r3.max(next_end(payload, plain_end, have, 0, 2)), "nothing reached: the bound");
        // Always at least a row more, never past the payload, the whole payload when close.
        assert_eq!(next_end(payload, 1, STRIPE, 0, 2), 2 * STRIPE);
        assert_eq!(next_end(payload, 63 * MB, have, reached, 1), payload);
    }

    /// A ranged read that failed part way, then the whole block from the
    /// start: what the writer counted is skipped, so `out` sees each byte once.
    #[test]
    fn a_fallback_carries_on_from_what_reached_the_writer() {
        let block = b"0123456789abcdef";
        let mut out = Vec::new();
        let mut counted = Counted { inner: &mut out, n: 0 };
        counted.write_all(&block[..7]).unwrap(); // then the round failed
        let (inner, n) = (counted.inner, counted.n);
        let mut rest = Skip { inner, skip: n };
        rest.write_all(&block[..10]).unwrap();
        rest.write_all(&block[10..]).unwrap();
        assert_eq!(out, block);
    }

    #[test]
    fn skip_drops_what_was_already_written() {
        let mut out = Vec::new();
        let mut s = Skip { inner: &mut out, skip: 5 };
        s.write_all(b"abc").unwrap();
        s.write_all(b"defgh").unwrap();
        s.write_all(b"ij").unwrap();
        assert_eq!(out, b"fghij");
    }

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

    // ------------------------------------------------- fetch-fastest-10

    /// 16 pieces, piece `i` on device `devices[i]`, at `kbps[device]`.
    fn block(devices: &[&str], kbps: &[(&str, f64)]) -> Vec<Choice> {
        devices
            .iter()
            .enumerate()
            .map(|(i, d)| Choice {
                index: i as u8,
                device: d.to_string(),
                local: false,
                kbps: kbps.iter().find(|(k, _)| k == d).map(|(_, v)| *v),
                trouble: false,
            })
            .collect()
    }

    fn sixteen() -> Vec<String> {
        (0..16).map(|i| format!("dev{i:02}")).collect()
    }

    #[test]
    fn without_measurements_the_data_pieces_come_first() {
        let devs = sixteen();
        let devs: Vec<&str> = devs.iter().map(String::as_str).collect();
        assert_eq!(fetch_order(&block(&devs, &[])), (0..16).collect::<Vec<_>>());
    }

    #[test]
    fn a_piece_held_here_comes_first_and_a_troubled_device_last() {
        let devs = sixteen();
        let devs: Vec<&str> = devs.iter().map(String::as_str).collect();
        let mut c = block(&devs, &[]);
        c[12].local = true;
        c[0].trouble = true;
        let order = fetch_order(&c);
        assert_eq!(order[0], 12);
        assert_eq!(*order.last().unwrap(), 0);
    }

    #[test]
    fn pieces_on_one_device_share_its_speed() {
        // A fast device (40) holds pieces 0-5; ten others at 10 hold one each.
        let devs: Vec<String> = (0..16).map(|i| if i < 6 { "fast".into() } else { format!("dev{i:02}") }).collect();
        let devs: Vec<&str> = devs.iter().map(String::as_str).collect();
        let kbps: Vec<(&str, f64)> = devs.iter().map(|d| (*d, if *d == "fast" { 40.0 } else { 10.0 })).collect();
        let order = fetch_order(&block(&devs, &kbps));
        // 4 from the fast device (its 4th ties with a slow device's one
        // piece), then the slow data pieces, then 2 parity pieces before a
        // 5th from the fast device would arrive.
        let mut first: Vec<usize> = order[..10].to_vec();
        first.sort_unstable();
        assert_eq!(first, vec![0, 1, 2, 3, 6, 7, 8, 9, 10, 11]);
    }

    #[test]
    fn a_slow_holder_of_data_loses_to_parity() {
        let devs = sixteen();
        let devs: Vec<&str> = devs.iter().map(String::as_str).collect();
        // dev03 (data piece 3) is measured at 1/20 of the others.
        let kbps: Vec<(&str, f64)> = devs.iter().map(|d| (*d, if *d == "dev03" { 5.0 } else { 100.0 })).collect();
        let order = fetch_order(&block(&devs, &kbps));
        assert!(!order[..10].contains(&3), "{order:?}");
        assert_eq!(order[9], 10);
    }

    #[test]
    fn a_holders_speed_sums_its_pieces_busy_time() {
        let t = |bytes, ms, busy_ms| Transfer {
            device: "d".into(),
            dir: Dir::Down,
            bytes,
            ms,
            relayed: false,
            concurrent: 3,
            busy_ms,
            limited: false,
        };
        let now = Instant::now();
        let mut h = Holder::default();
        // Three 1 MB pieces at once, done at 5.0, 5.1 and 5.2 s: each one's
        // busy time is its share of the stretch (5000, 100, 100 ms).
        for (ms, busy) in [(5000, 5000), (5100, 100), (5200, 100)] {
            h.add(&t(1_000_000, ms, busy), now);
        }
        assert_eq!(h.kbps(now).map(f64::round), Some(4615.0), "3 MB in 5.2 s, not 1 MB in 100 ms");
        // Forgotten after HOLDER_MEMORY, and started afresh.
        let later = now + HOLDER_MEMORY;
        assert_eq!(h.kbps(later), None);
        h.add(&t(1_000_000, 1000, 1000), later);
        assert_eq!(h.kbps(later), Some(8000.0));
    }

    #[test]
    fn the_late_rule_needs_5_pieces_and_gives_at_least_3_s() {
        let s = Duration::from_secs;
        assert_eq!(late_after(&[s(1); 4]), None);
        assert_eq!(late_after(&[s(1); 5]), Some(s(3)));
        assert_eq!(late_after(&[s(4), s(5), s(6), s(7), s(30)]), Some(s(12)));
    }

    #[test]
    fn a_spare_avoids_the_given_devices_unless_falling_back() {
        let devs = ["a", "a", "b", "b"];
        let c = block(&devs, &[]);
        let order = vec![0, 1, 2, 3];
        let started = [true, false, true, false];
        let avoid: HashSet<String> = ["b".to_string()].into();
        assert_eq!(next_spare(&order, &c, &started, &avoid, false), Some(1));
        let avoid: HashSet<String> = ["a".to_string(), "b".to_string()].into();
        assert_eq!(next_spare(&order, &c, &started, &avoid, false), None);
        assert_eq!(next_spare(&order, &c, &started, &avoid, true), Some(1));
        assert_eq!(next_spare(&order, &c, &[true; 4], &avoid, true), None);
    }

    /// Runs `race` over 16 pieces on 16 devices with fetches that take
    /// `secs[i]` (None: never finish) and fail where `fail[i]`.
    async fn run_race(secs: [Option<u64>; 16], fail: [bool; 16]) -> (Raced<Got>, Duration, Vec<String>) {
        run_race_keyed(secs, fail, [0; 16]).await
    }

    /// A piece that arrived in `run_race_keyed`: its name, length and key.
    type Got = (PathBuf, u64, u8);

    /// `run_race`, with piece `i`'s footer standing as `keys[i]`.
    async fn run_race_keyed(
        secs: [Option<u64>; 16],
        fail: [bool; 16],
        keys: [u8; 16],
    ) -> (Raced<Got>, Duration, Vec<String>) {
        let devs = sixteen();
        let devs: Vec<&str> = devs.iter().map(String::as_str).collect();
        let c = block(&devs, &[]);
        let order = fetch_order(&c);
        let troubled = Mutex::new(Vec::new());
        let t0 = tokio::time::Instant::now();
        let raced = race(
            &order,
            &c,
            DATA_SHARDS,
            |i| async move {
                match secs[i] {
                    Some(n) => tokio::time::sleep(Duration::from_secs(n)).await,
                    None => std::future::pending().await,
                }
                let r = if fail[i] {
                    Err(anyhow!("piece {i}: can't reach device"))
                } else {
                    Ok((PathBuf::from(format!("p{i:02}")), 1, keys[i]))
                };
                (i, r)
            },
            |g: &Got| g.2,
            |d| troubled.lock().unwrap().push(d.to_string()),
        )
        .await;
        (raced, t0.elapsed(), troubled.into_inner().unwrap())
    }

    fn got(r: &Raced<Got>) -> Vec<String> {
        let mut v: Vec<String> = r.ok.iter().map(|(p, _, _)| p.display().to_string()).collect();
        v.sort();
        v
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_piece_gets_a_spare_from_another_device() {
        let mut secs = [Some(1); 16];
        secs[3] = Some(100);
        let (r, took, troubled) = run_race(secs, [false; 16]).await;
        assert_eq!(r.ok.len(), 10);
        assert!(!got(&r).contains(&"p03".to_string()));
        assert_eq!(r.spares, 1);
        // Late at 3 s (2 × 1 s, at least 3 s), the spare takes 1 s.
        assert_eq!(took, Duration::from_secs(4));
        assert_eq!(troubled, vec!["dev03"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_holder_that_never_answers_isnt_waited_for() {
        let mut secs = [Some(2); 16];
        secs[0] = None;
        secs[5] = None;
        let (r, took, _) = run_race(secs, [false; 16]).await;
        assert_eq!(r.ok.len(), 10);
        assert_eq!(r.spares, 2);
        assert_eq!(took, Duration::from_secs(6));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_piece_is_replaced_at_once() {
        let mut fail = [false; 16];
        fail[2] = true;
        let mut secs = [Some(5); 16];
        secs[2] = Some(1);
        let (r, took, troubled) = run_race(secs, fail).await;
        assert_eq!(r.ok.len(), 10);
        assert_eq!(r.errors, vec!["piece 2: can't reach device"]);
        assert_eq!(r.spares, 1);
        // The spare started at 1 s and took 5 s.
        assert_eq!(took, Duration::from_secs(6));
        assert_eq!(troubled, vec!["dev02"]);
    }

    #[tokio::test(start_paused = true)]
    async fn without_enough_pieces_left_it_stops_at_once() {
        let mut fail = [false; 16];
        for i in [0, 1, 2, 3, 10, 11, 12] {
            fail[i] = true;
        }
        let mut secs = [Some(1); 16];
        // The good ones would take long: it must not wait for them.
        for (i, s) in secs.iter_mut().enumerate() {
            if !fail[i] {
                *s = Some(50);
            }
        }
        let (r, took, _) = run_race(secs, fail).await;
        assert_eq!(r.errors.len(), 7);
        assert!(r.ok.is_empty());
        // 0-3 fail at 1 s; their spares 10-12 fail at 2 s, leaving 9 pieces.
        assert_eq!(took, Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn when_nothing_is_slow_no_spares_are_fetched() {
        let (r, took, troubled) = run_race([Some(2); 16], [false; 16]).await;
        assert_eq!(got(&r), (0..10).map(|i| format!("p{i:02}")).collect::<Vec<_>>());
        assert_eq!(r.spares, 0);
        assert_eq!(took, Duration::from_secs(2));
        assert!(troubled.is_empty());
    }

    // ------------------------------------------- footers (audit R5-F4, R2-F1)

    /// A block of `n` random bytes encoded with `opts`: its record and pieces.
    fn encoded(n: usize, opts: &EncodeOptions) -> (BlockInfo, Vec<Vec<u8>>, Vec<u8>) {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let plain: Vec<u8> = (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect();
        let key = MasterKey::from_bytes([7u8; 32]);
        let (info, pieces) =
            sparepact_core::encode_block(&key, &mut &plain[..], vec![Vec::new(); TOTAL_SHARDS], opts).unwrap();
        (info, pieces, plain)
    }

    /// A piece with its footer rewritten by `edit` and the footer's own
    /// check recomputed, as any holder (or the block's owner) can.
    fn reforged(piece: &[u8], edit: impl Fn(&mut Footer)) -> Vec<u8> {
        let n = piece.len() - FOOTER_LEN;
        let mut f = Footer::from_bytes(piece[n..].try_into().unwrap()).unwrap();
        edit(&mut f);
        let mut out = piece[..n].to_vec();
        out.extend_from_slice(&f.to_bytes());
        out
    }

    /// The coordinator's record of piece `index` of `info`, held by `device`.
    fn located(info: &BlockInfo, index: u8, device: &str) -> PieceLocation {
        PieceLocation {
            index,
            device_id: device.into(),
            piece_hash: info.piece_hashes[index as usize].to_hex().to_string(),
            dial: DialInfo { relay_url: None, direct_addrs: vec![] },
            last_seen: None,
            fetch_ticket: None,
            range_ticket: None,
            speed_kbps: None,
        }
    }

    /// R5-F4: footers that a block's owner set to a 4 GiB or a 2-byte
    /// stripe pass `verify_piece` and the recorded fingerprint, so only
    /// the stripe check stands between them and the rebuild's buffers.
    /// Honest pieces pass; another stripe length is allowed when asked for.
    #[test]
    fn a_fetched_piece_must_have_the_stripe_length_agents_write() {
        let (info, pieces, _) = encoded(999, &EncodeOptions::default());
        let block_id = hex::encode(info.block_id);
        for (i, p) in pieces.iter().enumerate() {
            let f = verify_piece(&mut std::io::Cursor::new(p)).unwrap();
            check_footer(&f, &block_id, &located(&info, i as u8, "d"), NETWORK_STRIPE_LEN).unwrap();
        }
        for stripe in [0xFFFF_FFFE, 2] {
            for (i, p) in pieces.iter().enumerate() {
                let forged = reforged(p, |f| {
                    f.stripe_len = stripe;
                    f.sealed_len = 10 * f.payload_len;
                });
                let f = verify_piece(&mut std::io::Cursor::new(&forged)).expect("a forged footer is self-consistent");
                assert_eq!((f.payload_hash, f.index, f.stripe_len), (info.piece_hashes[i], i as u8, stripe));
                let e = check_footer(&f, &block_id, &located(&info, i as u8, "d"), NETWORK_STRIPE_LEN).unwrap_err();
                assert!(e.to_string().contains(&format!("stripes of {stripe} bytes")), "{e}");
            }
        }
        let (info, pieces, _) = encoded(999, &EncodeOptions { stripe_len: 64, ..Default::default() });
        let f = verify_piece(&mut std::io::Cursor::new(&pieces[3])).unwrap();
        let p = located(&info, 3, "d");
        assert!(check_footer(&f, &hex::encode(info.block_id), &p, NETWORK_STRIPE_LEN).is_err());
        check_footer(&f, &hex::encode(info.block_id), &p, 64).unwrap();
    }

    /// When piece 3 (of 0-9, fetched first) arrives among the first 10:
    /// first, in the middle or last. Pieces 10-15 take 10 s.
    fn arrivals() -> [(&'static str, [Option<u64>; 16]); 3] {
        let mut first = [Some(10); 16];
        for s in &mut first[..10] {
            *s = Some(11);
        }
        first[3] = Some(10);
        let mut middle = [Some(10); 16];
        middle[3] = Some(11);
        for s in &mut middle[6..10] {
            *s = Some(12);
        }
        let mut last = [Some(10); 16];
        last[3] = Some(11);
        [("first", first), ("middle", middle), ("last", last)]
    }

    /// R2-F1: a piece whose footer disagrees with the others is left out
    /// wherever it arrives, a spare takes its place, and its holder is
    /// marked as trouble.
    #[tokio::test(start_paused = true)]
    async fn a_piece_whose_footer_disagrees_is_left_out_wherever_it_arrives() {
        let mut keys = [0u8; 16];
        keys[3] = 1;
        for (name, secs) in arrivals() {
            let (r, _, troubled) = run_race_keyed(secs, [false; 16], keys).await;
            let want: Vec<String> = (0..11).filter(|&i| i != 3).map(|i| format!("p{i:02}")).collect();
            assert_eq!(got(&r), want, "{name}");
            assert_eq!(r.spares, 1, "{name}");
            assert_eq!(troubled, vec!["dev03"], "{name}");
            assert_eq!(r.bad.iter().map(|(i, _, failed)| (*i, *failed)).collect::<Vec<_>>(), vec![(3, false)], "{name}");
        }
    }

    /// With exactly 10 pieces reachable and one of them disagreeing, the
    /// block can't be fetched: the error says so and names the holder.
    #[tokio::test(start_paused = true)]
    async fn with_exactly_10_reachable_a_disagreeing_piece_fails_naming_its_holder() {
        let mut keys = [0u8; 16];
        keys[3] = 1;
        let mut fail = [false; 16];
        for f in &mut fail[10..] {
            *f = true;
        }
        let (r, _, troubled) = run_race_keyed([Some(1); 16], fail, keys).await;
        assert_eq!(r.ok.len(), 9);
        assert!(!got(&r).contains(&"p03".to_string()));
        assert!(troubled.contains(&"dev03".to_string()), "{troubled:?}");
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let e = fetch_failed(&"ab".repeat(16), &c, &r);
        let fault = donor_fault(&e).expect("a failure the holders caused");
        assert_eq!(fault.pieces.iter().map(|(d, i, _)| (d.as_str(), *i)).collect::<Vec<_>>(), vec![("dev03", 3)]);
        let msg = format!("{e:#}");
        assert!(msg.contains("only 9 of 16") && msg.contains("footer disagrees") && msg.contains("device dev03"), "{msg}");
        // Holders that only couldn't be reached aren't a fault of theirs.
        let (r, _, _) = run_race_keyed([Some(1); 16], fail, [0; 16]).await;
        assert_eq!(r.ok.len(), 10);
        let mut fail9 = fail;
        fail9[0] = true;
        let (r, _, _) = run_race_keyed([Some(1); 16], fail9, [0; 16]).await;
        assert!(donor_fault(&fetch_failed(&"ab".repeat(16), &c, &r)).is_none());
    }

    /// `pieces` as their holders send them, `secs[i]` after asked (None:
    /// the holder can't be reached, after 1 s), written to `dir` and
    /// checked as `fetch_one` checks them, raced as `download` does.
    async fn race_real(
        info: &BlockInfo,
        pieces: &[Vec<u8>],
        secs: [Option<u64>; 16],
        dir: &Path,
    ) -> (Raced<(PathBuf, u64, Footer)>, Vec<String>) {
        race_against(info, pieces, secs, dir, None).await
    }

    /// The same with the footer digest the block's owner committed.
    async fn race_against(
        info: &BlockInfo,
        pieces: &[Vec<u8>],
        secs: [Option<u64>; 16],
        dir: &Path,
        footer_digest: Option<String>,
    ) -> (Raced<(PathBuf, u64, Footer)>, Vec<String>) {
        let loc = &recorded(info, footer_digest);
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let order = fetch_order(&c);
        let block_id = hex::encode(info.block_id);
        let troubled = Mutex::new(Vec::new());
        let (block_id, c_ref) = (&block_id, &c);
        let fetch = |i: usize| async move {
            let dest = dir.join(format!("p{i:02}.piece"));
            let Some(n) = secs[i] else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                return (i, Err(anyhow!("piece {i}: can't reach device")));
            };
            tokio::time::sleep(Duration::from_secs(n)).await;
            let r = (|| -> Result<(PathBuf, u64, Footer)> {
                fs::write(&dest, &pieces[i])?;
                let f = verify_piece(&mut File::open(&dest)?)
                    .map_err(|e| BadPiece { index: i as u8, why: e.to_string() })?;
                check_footer(&f, block_id, &located(info, i as u8, &c_ref[i].device), NETWORK_STRIPE_LEN)?;
                check_digest(&f, loc)?;
                Ok((dest, pieces[i].len() as u64, f))
            })();
            (i, r)
        };
        let shared = |(_, _, f): &(PathBuf, u64, Footer)| f.shared();
        let raced = race(&order, &c, DATA_SHARDS, fetch, shared, |d| troubled.lock().unwrap().push(d.to_string())).await;
        (raced, troubled.into_inner().unwrap())
    }

    /// R2-F1 with real pieces: one holder changed the nonce prefix in its
    /// piece's footer (self-check recomputed, so it passes every check a
    /// fetch makes). Wherever it arrives, the other 10 restore the block
    /// and rebuild every piece not fetched, the changed one included, as
    /// recorded; its holder is marked as trouble.
    #[tokio::test(start_paused = true)]
    async fn one_changed_footer_among_the_holders_still_restores_and_repairs() {
        let (info, pieces, plain) = encoded(300_000, &EncodeOptions::default());
        let key = MasterKey::from_bytes([7u8; 32]);
        let mut sent = pieces.clone();
        sent[3] = reforged(&pieces[3], |f| f.nonce_prefix[0] ^= 0xff);
        for (name, secs) in arrivals() {
            let dir = tempfile::tempdir().unwrap();
            let (r, troubled) = race_real(&info, &sent, secs, dir.path()).await;
            assert_eq!(r.ok.len(), 10, "{name}");
            assert!(r.ok.iter().all(|(_, _, f)| f.index != 3), "{name}");
            assert_eq!(troubled, vec!["dev03"], "{name}");
            let open = || {
                let files = r.ok.iter().map(|(p, _, _)| File::open(p).map(BufReader::new));
                files.collect::<std::io::Result<Vec<_>>>().unwrap()
            };
            let mut out = Vec::new();
            decode_block(&key, open(), &mut out).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(out, plain, "{name}");
            let kept: Vec<u8> = r.ok.iter().map(|(_, _, f)| f.index).collect();
            let want: Vec<(u8, Vec<u8>)> = (0..16u8).filter(|i| !kept.contains(i)).map(|i| (i, Vec::new())).collect();
            let (report, rebuilt) = regenerate_pieces(open(), want).unwrap_or_else(|e| panic!("{name}: {e}"));
            for (i, p) in &rebuilt {
                assert!(*p == pieces[*i as usize], "{name}: piece {i}");
            }
            assert!(report.rebuilt.contains(&(3, info.piece_hashes[3])), "{name}");
        }
        // Exactly 10 reachable, one of them changed: no block, a clear
        // error naming the holder, and nothing rebuilt from 9.
        let mut secs = [Some(10); 16];
        for s in &mut secs[10..] {
            *s = None;
        }
        let dir = tempfile::tempdir().unwrap();
        let (r, _) = race_real(&info, &sent, secs, dir.path()).await;
        assert_eq!(r.ok.len(), 9);
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let e = fetch_failed(&hex::encode(info.block_id), &c, &r);
        let named = donor_fault(&e).map(|f| f.pieces.iter().map(|(d, i, _)| (d.clone(), *i)).collect::<Vec<_>>());
        assert_eq!(named, Some(vec![("dev03".into(), 3)]));
    }

    /// The coordinator's record of `info`.
    fn recorded(info: &BlockInfo, footer_digest: Option<String>) -> BlockLocation {
        BlockLocation {
            block_id: hex::encode(info.block_id),
            kind: sparepact_protocol::BlockKind::Data,
            piece_len: info.piece_len,
            created_at: 0,
            range: None,
            pieces: (0..16).map(|i| located(info, i, &format!("dev{i:02}"))).collect(),
            footer_digest,
        }
    }

    /// Roadmap P11.2: 6 of the 16 holders send a changed footer, the same
    /// change in each, and theirs arrive first: 6 of the first 10. Agreement
    /// alone sides with them. With the digest the owner committed every
    /// changed one is refused on arrival, and the other 10 make the block.
    #[tokio::test(start_paused = true)]
    async fn changed_footers_are_refused_even_as_the_majority_of_the_first_ten() {
        let (info, pieces, plain) = encoded(300_000, &EncodeOptions::default());
        let key = MasterKey::from_bytes([7u8; 32]);
        let mut sent = pieces.clone();
        let mut secs = [Some(5); 16];
        for i in 0..6 {
            sent[i] = reforged(&pieces[i], |f| f.nonce_prefix[0] ^= 0xff);
            secs[i] = Some(1);
        }
        let dir = tempfile::tempdir().unwrap();
        let (r, troubled) =
            race_against(&info, &sent, secs, dir.path(), Some(info.footer_digest.to_hex().to_string())).await;
        let mut got: Vec<u8> = r.ok.iter().map(|(_, _, f)| f.index).collect();
        got.sort_unstable();
        assert_eq!(got, (6..16).collect::<Vec<u8>>());
        assert_eq!(troubled.len(), 6, "{troubled:?}");
        assert!(r.bad.iter().all(|(_, why, failed)| *failed && why.contains("block's owner wrote")), "{:?}", r.bad);
        let open = || {
            let files = r.ok.iter().map(|(p, _, _)| File::open(p).map(BufReader::new));
            files.collect::<std::io::Result<Vec<_>>>().unwrap()
        };
        let mut out = Vec::new();
        decode_block(&key, open(), &mut out).unwrap();
        assert_eq!(out, plain);
        // A repair rebuilds the refused pieces as their owner made them.
        let (_, rebuilt) = regenerate_pieces(open(), (0..6u8).map(|i| (i, Vec::new())).collect()).unwrap();
        for (i, p) in &rebuilt {
            assert!(*p == pieces[*i as usize], "piece {i}");
        }
        // A block from an older agent has no digest: nothing to check with.
        let f = verify_piece(&mut std::io::Cursor::new(&sent[0])).unwrap();
        assert!(check_digest(&f, &recorded(&info, None)).is_ok());
        assert!(check_digest(&f, &recorded(&info, Some(info.footer_digest.to_hex().to_string()))).is_err());
    }

    /// R5-F4 at the fetch: a block whose owner wrote a 4 GiB stripe into
    /// every footer is refused piece by piece before anything is rebuilt,
    /// and the failure is one the holders' pieces caused.
    #[tokio::test(start_paused = true)]
    async fn a_block_with_a_forged_stripe_is_refused_before_rebuilding() {
        let (info, pieces, _) = encoded(999, &EncodeOptions::default());
        let sent: Vec<Vec<u8>> = pieces
            .iter()
            .map(|p| {
                reforged(p, |f| {
                    f.stripe_len = 0xFFFF_FFFE;
                    f.sealed_len = 10 * f.payload_len;
                })
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let (r, troubled) = race_real(&info, &sent, [Some(1); 16], dir.path()).await;
        // It stops once 10 can't arrive (7 refusals here): every one is
        // the stripe check, before any rebuild.
        assert!(r.ok.is_empty());
        assert!(r.bad.len() >= 7 && r.bad.len() == troubled.len(), "{:?}", r.bad);
        assert!(r.bad.iter().all(|(_, why, failed)| *failed && why.contains("stripes of 4294967294 bytes")), "{:?}", r.bad);
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let e = fetch_failed(&hex::encode(info.block_id), &c, &r);
        assert_eq!(donor_fault(&e).map(|f| f.pieces.len()), Some(r.bad.len()));
    }

    /// Decision D18: why a repair failed, for giving the job back. A failure
    /// wrapped as `repair()` wraps it.
    fn why(e: anyhow::Error, me: &str) -> Option<RepairFailedRequest> {
        repair_failure(&e.context("repairing block abababab"), me)
    }

    fn named(r: &RepairFailedRequest) -> Vec<&str> {
        r.devices.iter().map(String::as_str).collect()
    }

    /// Holders unreachable or one outvoted, while the rest could have made
    /// the block: the holders' doing (`Donors`), naming only the one whose
    /// piece was refused. Nothing from any holder: this device's (`Local`).
    #[tokio::test(start_paused = true)]
    async fn a_repair_failed_by_its_holders_is_given_back_as_theirs() {
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let id = "ab".repeat(16);
        // Stage 1's case: exactly 10 reachable, one of them disagreeing.
        let mut keys = [0u8; 16];
        keys[3] = 1;
        let mut fail = [false; 16];
        for f in &mut fail[10..] {
            *f = true;
        }
        let (r, _, _) = run_race_keyed([Some(1); 16], fail, keys).await;
        let got = why(fetch_failed(&id, &c, &r), "dev15").expect("given back");
        assert_eq!((got.cause, named(&got)), (RepairFailure::Donors, vec!["dev03"]));
        // 7 unreachable, the 9 that answered agree: theirs, nobody named.
        let mut fail7 = [false; 16];
        for f in &mut fail7[9..] {
            *f = true;
        }
        let (r, _, _) = run_race_keyed([Some(1); 16], fail7, [0; 16]).await;
        let got = why(fetch_failed(&id, &c, &r), "dev15").unwrap();
        assert_eq!((got.cause, got.devices.len()), (RepairFailure::Donors, 0));
        // Nobody answered at all: this device's connection.
        let (r, _, _) = run_race_keyed([Some(1); 16], [true; 16], [0; 16]).await;
        assert_eq!(why(fetch_failed(&id, &c, &r), "dev15").unwrap().cause, RepairFailure::Local);
    }

    /// Footers split 5/5/6 with every holder answering: no 10 can ever
    /// agree, so the block's own pieces are at fault (`Block`), naming the
    /// outvoted holders.
    #[tokio::test(start_paused = true)]
    async fn a_block_whose_pieces_never_agree_is_given_back_as_the_blocks() {
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let mut keys = [2u8; 16];
        keys[..5].fill(0);
        keys[5..10].fill(1);
        let (r, _, _) = run_race_keyed([Some(1); 16], [false; 16], keys).await;
        // (It stops once 10 can't agree, cancelling the rest.)
        assert!(r.ok.len() < 10 && !r.bad.is_empty(), "{:?}", r.bad);
        let got = why(fetch_failed(&"ab".repeat(16), &c, &r), "dev15").unwrap();
        assert_eq!(got.cause, RepairFailure::Block);
        let mut n = named(&got);
        n.sort();
        let mut bad: Vec<String> = r.bad.iter().map(|(i, _, _)| format!("dev{i:02}")).collect();
        bad.sort();
        assert_eq!(n, bad);
    }

    /// R5-F4: a stripe refused on every piece that came is the block's own
    /// doing, even with some holders never asked.
    #[tokio::test(start_paused = true)]
    async fn a_block_refused_on_every_piece_is_given_back_as_the_blocks() {
        let (info, pieces, _) = encoded(999, &EncodeOptions::default());
        let sent: Vec<Vec<u8>> = pieces.iter().map(|p| reforged(p, |f| f.stripe_len = 2)).collect();
        let dir = tempfile::tempdir().unwrap();
        let (r, _) = race_real(&info, &sent, [Some(1); 16], dir.path()).await;
        assert!(r.ok.is_empty() && !r.bad.is_empty());
        let devs = sixteen();
        let c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let got = why(fetch_failed(&hex::encode(info.block_id), &c, &r), "dev99").unwrap();
        assert_eq!(got.cause, RepairFailure::Block);
        assert_eq!(got.devices.len(), r.bad.len());
    }

    /// This device's own pieces never name it, and a piece of its own that
    /// fails a check isn't counted against the block.
    #[tokio::test(start_paused = true)]
    async fn this_device_never_names_itself_as_a_holder_at_fault() {
        let devs = sixteen();
        let mut c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        c[3].local = true;
        let mut keys = [0u8; 16];
        keys[3] = 1;
        let mut fail = [false; 16];
        for f in &mut fail[10..] {
            *f = true;
        }
        let (r, _, _) = run_race_keyed([Some(1); 16], fail, keys).await;
        let e = fetch_failed(&"ab".repeat(16), &c, &r);
        assert_eq!(donor_fault(&e).map(|f| f.pieces.len()), Some(1), "the fetch itself still names it");
        let got = why(e, "dev03").unwrap();
        assert_eq!((got.cause, got.devices.len()), (RepairFailure::Donors, 0));
        // Its own piece refused among a split that would otherwise be the
        // block's: still counted as possibly good, so not the block's.
        let mut keys = [0u8; 16];
        keys[3] = 1;
        keys[10..].fill(1);
        let (r, _, _) = run_race_keyed([Some(1); 16], [false; 16], keys).await;
        assert_eq!(r.ok.len(), 9);
        let mut c = block(&devs.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let got = why(fetch_failed(&"ab".repeat(16), &c, &r), "dev15").unwrap();
        assert_eq!(got.cause, RepairFailure::Block, "control: anyone else's refused piece is");
        c[3].local = true;
        let got = why(fetch_failed(&"ab".repeat(16), &c, &r), "dev03").unwrap();
        assert_eq!(got.cause, RepairFailure::Donors);
        assert!(!got.devices.contains(&"dev03".to_string()), "{:?}", got.devices);
    }

    /// Failures that aren't the fetch are this device's; a step the
    /// coordinator refused isn't given back at all (it knows already).
    #[test]
    fn other_failures_are_local_and_refusals_are_not_given_back() {
        assert_eq!(why(anyhow!("No space left on device"), "me").unwrap().cause, RepairFailure::Local);
        let refused = crate::coord::Refused {
            method: "POST".into(),
            path: "/v0/blocks/ab/repair".into(),
            status: 400,
            msg: "piece 3: hash differs from the one recorded".into(),
            body: Vec::new(),
        };
        assert!(why(anyhow::Error::new(refused), "me").is_none());
        assert!(why(anyhow::Error::new(OverCap("over the cap".into())), "me").is_none());
    }

    /// How a donor of [`Lab`] answers.
    const SERVES: u8 = 0;
    const CLOSES: u8 = 1;
    /// Keeps the connection open and never answers.
    const SILENT: u8 = 2;

    /// A block on 16 donors, and a coordinator that says where it is.
    struct Lab {
        store: NetworkStore,
        block: BlockId,
        plain: Vec<u8>,
        modes: Vec<Arc<std::sync::atomic::AtomicU8>>,
        /// Requests for the block's place, and pieces served.
        asked: Arc<std::sync::atomic::AtomicUsize>,
        told: Arc<Mutex<Vec<bool>>>,
        _tmp: tempfile::TempDir,
    }

    /// `without`: these donors don't have their piece.
    async fn lab(without: std::ops::Range<u8>) -> Lab {
        use iroh::endpoint::{RelayMode, presets};
        use sparepact_protocol::auth::{DeviceKey, HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE};
        let tmp = tempfile::tempdir().unwrap();
        let (info, pieces, plain) = encoded(200_000, &EncodeOptions::default());
        let id = hex::encode(info.block_id);
        let (mut modes, mut places) = (Vec::new(), Vec::new());
        for (i, piece) in pieces.iter().enumerate() {
            let key = DeviceKey::generate();
            let dir = tmp.path().join(format!("donor{i}"));
            fs::create_dir_all(dir.join(&id)).unwrap();
            if !without.contains(&(i as u8)) {
                fs::write(dir.join(&id).join(format!("{i:02}.piece")), piece).unwrap();
            }
            let ep = Endpoint::builder(presets::N0)
                .relay_mode(RelayMode::Disabled)
                .secret_key(iroh::SecretKey::from_bytes(&key.to_bytes()))
                .alpns(vec![PIECE_ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let ports = ep.bound_sockets().into_iter().filter(|s| s.is_ipv4()).map(|s| format!("127.0.0.1:{}", s.port()));
            let dial = DialInfo { relay_url: None, direct_addrs: ports.collect() };
            places.push(PieceLocation { dial, ..located(&info, i as u8, &key.device_id()) });
            let donor = Arc::new(PieceStore::open(vec![crate::locations::LocationConfig::new(dir, 10_000_000)], key).unwrap());
            let mode = Arc::new(std::sync::atomic::AtomicU8::new(SERVES));
            modes.push(mode.clone());
            tokio::spawn(async move {
                while let Some(incoming) = ep.accept().await {
                    let (donor, mode) = (donor.clone(), mode.clone());
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.accept().unwrap().await else { return };
                        match mode.load(Ordering::Relaxed) {
                            CLOSES => conn.close(0u32.into(), b"away"),
                            SILENT => drop(conn.closed().await),
                            _ => donor.serve(conn).await,
                        }
                    });
                }
            });
        }
        let place = BlockLocation { block_id: id, kind: WireKind::Data, piece_len: info.piece_len, created_at: 1, pieces: places, range: None, footer_digest: None };
        let key = Arc::new(DeviceKey::generate());
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (k, n) = (key.clone(), asked.clone());
        let app = axum::Router::new().fallback(move |u: axum::http::Uri, h: axum::http::HeaderMap| {
            let (k, n, reply) = (k.clone(), n.clone(), serde_json::to_vec(&place).unwrap());
            async move {
                n.fetch_add(1, Ordering::Relaxed);
                let get = |n: &str| h.get(n).unwrap().to_str().unwrap().to_string();
                let sig = k.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), "GET", u.path_and_query().unwrap().as_str(), 200, &reply);
                ([(HDR_RESPONSE_SIGNATURE, sig)], reply)
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let coord = Coordinator::new(&base, DeviceKey::generate()).with_pinned(Some(key.device_id()));
        let ep = Endpoint::builder(presets::N0).relay_mode(RelayMode::Disabled).bind().await.unwrap();
        let store = NetworkStore::new(Handle::current(), Arc::new(coord), ep, tmp.path().join("tmp"), None).unwrap();
        Lab { store, block: info.block_id, plain, modes, asked, told: Arc::default(), _tmp: tmp }
    }

    impl Lab {
        fn set(&self, donors: std::ops::Range<usize>, mode: u8) {
            self.modes[donors].iter().for_each(|m| m.store(mode, Ordering::Relaxed));
        }

        fn patient(&self, total_ms: u64) {
            let told = self.told.clone();
            self.store.be_patient_for(crate::patience::tests::quick(total_ms), move |w| told.lock().unwrap().push(w));
        }

        /// Reads the block as a restore does.
        async fn read(&self) -> Result<Vec<u8>> {
            let (store, id) = (NetworkStore { inner: self.store.inner.clone() }, self.block);
            let read = tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                store.get_block(&MasterKey::from_bytes([7u8; 32]), &id, &mut out).map(|_| out)
            });
            tokio::time::timeout(Duration::from_secs(60), read).await.expect("it ends").unwrap()
        }

        fn asked(&self) -> usize {
            self.asked.swap(0, Ordering::Relaxed)
        }
    }

    /// Seven of 16 donors stand still for longer than a try lasts, then
    /// answer again: the restore waits and goes on, and says so meanwhile.
    /// The nine pieces that came aren't fetched twice.
    #[tokio::test(flavor = "multi_thread")]
    async fn donors_that_stand_still_are_asked_again() {
        for mode in [CLOSES, SILENT] {
            let l = lab(0..0).await;
            l.patient(30_000);
            l.set(0..7, mode);
            let modes = l.modes[..7].to_vec();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                modes.iter().for_each(|m| m.store(SERVES, Ordering::Relaxed));
            });
            assert!(l.read().await.unwrap() == l.plain, "mode {mode}");
            assert!(l.asked() > 1, "fresh tickets for every try");
            let told = l.told.lock().unwrap().clone();
            assert!(told.first() == Some(&true) && told.last() == Some(&false), "{told:?}");
            let pieces = l.store.stats().pieces_down;
            assert!((10..=16).contains(&pieces), "mode {mode}: {pieces} pieces fetched");
        }
    }

    /// Donors that never answer: it ends when the time is over, and says
    /// what happened and how to go on. Another block doesn't wait again.
    #[tokio::test(flavor = "multi_thread")]
    async fn donors_that_never_answer_end_the_restore() {
        for mode in [CLOSES, SILENT] {
            let l = lab(0..0).await;
            l.patient(1_500);
            l.set(0..7, mode);
            let t = Instant::now();
            let e = format!("{:#}", l.read().await.unwrap_err());
            assert!(e.contains(crate::patience::GAVE_UP) && t.elapsed() >= Duration::from_millis(1_500), "{e}");
            assert!(e.contains(if mode == CLOSES { "of 16 pieces could be fetched" } else { "nothing came for" }), "{e}");
            assert_eq!(l.told.lock().unwrap().last(), Some(&false));
            l.asked();
            assert!(l.read().await.is_err());
            assert_eq!(l.asked(), 1);
        }
    }

    /// Pieces that are really gone: it fails at once, with the message as
    /// before, also when other donors are away besides.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_is_not_waited_out() {
        for away in [0, 3] {
            let l = lab(0..7).await;
            l.patient(30_000);
            l.set(7..7 + away, CLOSES);
            let e = format!("{:#}", l.read().await.unwrap_err());
            assert!(e.contains("piece(s): piece not held here") && !e.contains(crate::patience::GAVE_UP), "{e}");
            // With others away it may take a second look to know.
            assert!(l.asked() <= if away == 0 { 1 } else { 4 }, "{away} away");
        }
    }

    /// Backups, prune, repack and repair don't wait: one try, as before.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_restore_waits() {
        let l = lab(0..0).await;
        l.set(0..7, CLOSES);
        let e = format!("{:#}", l.read().await.unwrap_err());
        assert!(e.contains("of 16 pieces could be fetched") && !e.contains(crate::patience::GAVE_UP), "{e}");
        assert_eq!(l.asked(), 1);
    }
}

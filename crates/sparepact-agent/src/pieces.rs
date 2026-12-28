//! The piece protocol over iroh (ALPN `sparepact/piece/0`): owners store
//! pieces on donors and fetch them back.
//!
//! Each request is one bidirectional stream:
//!
//! ```text
//! request:  op (1 byte) | header length (u32 LE) | header JSON | [piece bytes for STORE]
//! response: reply length (u32 LE) | reply JSON | [piece bytes for FETCH]
//! ```
//!
//! FETCH_RANGE (docs/research/ranged-fetch.md) answers with the piece's
//! footer, then payload bytes `start..end`, under a range ticket.
//!
//! A donor streams an incoming piece to a temp file, checks it fully
//! (`verify_piece`: footer, payload hash, length) against what the owner
//! claimed, and only then moves it into place and signs a receipt. Storing
//! the same piece twice is harmless.
//!
//! Every request carries a ticket signed by the coordinator: STORE a
//! placement ticket for that piece, hash and length on this donor; FETCH and
//! FETCH_RANGE a fetch ticket bound to the asking endpoint. A donor refuses
//! anything without one, and everything until it knows the coordinator's key.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sparepact_core::{
    keys::random_bytes,
    piece::{FOOTER_LEN, verify_piece},
    suite::TOTAL_SHARDS,
};
use sparepact_protocol::{
    HeldPiece, Ticket,
    auth::{DeviceKey, verify_fetch_range_ticket, verify_fetch_ticket, verify_store_ticket},
    is_hex_id,
};

use crate::{
    limits::{self, Dir, Lane},
    locations::{Location, LocationConfig, Locations},
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
};

pub const PIECE_ALPN: &[u8] = b"sparepact/piece/0";
const OP_STORE: u8 = 1;
const OP_FETCH: u8 = 2;
const OP_FETCH_RANGE: u8 = 3;
const MAX_FRAME: usize = 64 * 1024;
const MAX_PIECE: u64 = 1 << 30;

/// Connection close codes: this donor serves enough connections already;
/// this connection made way for a new one, having never made a request
/// with a valid ticket (decision D17).
const CLOSE_BUSY: u32 = 1;
const CLOSE_EVICTED: u32 = 2;
/// How long an owner waits for a donor to acknowledge a stored piece's last
/// bytes, to time the store (security audit run 2, R2-F8).
const ACK_WAIT: Duration = Duration::from_secs(30);
/// Stream stop codes: this donor already holds the piece being sent, or
/// holds a different one at its address.
const STOP_HELD: u32 = 1;
const STOP_REFUSED: u32 = 2;

/// What a donor holds at the address a STORE names.
enum Held {
    Nothing,
    /// Exactly the piece described, intact.
    Same,
    /// An intact piece with another fingerprint or length.
    Other,
    /// A copy that is damaged, missing from disk or misfiled.
    Broken,
}

/// Time limits and caps for serving other devices (security audit run 2,
/// R2-F3 and R2-F5). Pieces can be up to 1 GiB and an owner's uplink a few
/// hundred kbps, so a STORE has no total deadline; it must keep moving.
/// Only time spent waiting for the owner's bytes counts, never this
/// device's own download limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeRules {
    /// A STORE that gets no bytes for this long is dropped.
    pub stall: Duration,
    /// After this long waiting for a STORE's bytes, they must have come at
    /// `min_rate` bytes per second or better on average.
    pub grace: Duration,
    pub min_rate: u64,
    /// A request's op and header must arrive within this (they are sent
    /// together, before any piece bytes).
    pub header: Duration,
    /// Connections served at once, in all and per device.
    pub conns: usize,
    pub conns_per_peer: usize,
}

impl Default for ServeRules {
    /// An owner's own uploads keep at least 15% of its upload limit, which
    /// can't go below 1 Mbps, while it serves others: about 18 kB/s for up
    /// to ~50 piece streams at once (3 blocks of 16, plus moves), in 64 KiB
    /// chunks. That is ~360 B/s and a chunk every few minutes per stream at
    /// worst, so 128 B/s after 5 minutes, and no 5-minute gap. An owner
    /// keeps one connection per donor and dials a few more at most (moves,
    /// a retry, a restore).
    fn default() -> Self {
        Self {
            stall: Duration::from_secs(300),
            grace: Duration::from_secs(300),
            min_rate: 128,
            header: Duration::from_secs(30),
            conns: 1024,
            conns_per_peer: 32,
        }
    }
}

/// A connection being served.
struct Seated {
    remote: String,
    conn: Connection,
    /// It has made a request with a valid coordinator ticket: a seat that
    /// cost a real placement or fetch ticket, never evicted.
    verified: Arc<AtomicBool>,
}

/// Connections being served, oldest first, and how many per device.
#[derive(Default)]
struct Serving {
    seats: BTreeMap<u64, Seated>,
    per: HashMap<String, usize>,
    next: u64,
}

impl Serving {
    /// Takes a connection off the books (closed, or evicted).
    fn remove(&mut self, seq: u64) -> Option<Seated> {
        let s = self.seats.remove(&seq)?;
        if let Some(c) = self.per.get_mut(&s.remote) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per.remove(&s.remote);
            }
        }
        Some(s)
    }
}

type ServingMap = Arc<Mutex<Serving>>;

/// Holds a connection's seat in [`PieceStore::serving`] while it is served.
struct Seat {
    map: ServingMap,
    seq: u64,
    verified: Arc<AtomicBool>,
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(self.seq);
    }
}

enum Request {
    Store(StoreHeader),
    Fetch(FetchHeader),
    Range(FetchRangeHeader),
}

async fn read_request(recv: &mut RecvStream) -> Result<Request> {
    let mut op = [0u8; 1];
    recv.read_exact(&mut op).await?;
    Ok(match op[0] {
        OP_STORE => Request::Store(read_frame(recv).await?),
        OP_FETCH => Request::Fetch(read_frame(recv).await?),
        OP_FETCH_RANGE => Request::Range(read_frame(recv).await?),
        other => bail!("unknown op {other}"),
    })
}

/// A STORE being received, so a second one for the same piece doesn't
/// reserve its space again (R2-F3).
struct Receiving {
    remote: String,
    id: u64,
    cancel: Arc<tokio::sync::Notify>,
}

type ReceivingMap = Arc<Mutex<HashMap<(String, u8), Receiving>>>;

/// Holds a piece's place in [`PieceStore::receiving`] while its STORE runs.
struct ReceiveSlot {
    map: ReceivingMap,
    key: (String, u8),
    id: u64,
    cancel: Arc<tokio::sync::Notify>,
}

impl Drop for ReceiveSlot {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap();
        if map.get(&self.key).is_some_and(|r| r.id == self.id) {
            map.remove(&self.key);
        }
    }
}

/// A piece file's time in whole seconds: when it was stored.
fn file_time(m: &std::fs::Metadata) -> i64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

static RECEIVE_IDS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreHeader {
    pub block_id: String,
    pub index: u8,
    /// BLAKE3 of the payload (hex), as recorded in the piece's footer.
    pub piece_hash: String,
    /// Whole piece file: payload + footer.
    pub piece_len: u64,
    /// The coordinator's permission for this donor to store this piece.
    #[serde(default)]
    pub ticket: Option<Ticket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FetchHeader {
    block_id: String,
    index: u8,
    /// The coordinator's permission for the connected endpoint to fetch it.
    #[serde(default)]
    ticket: Option<Ticket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FetchRangeHeader {
    block_id: String,
    index: u8,
    /// Payload bytes `start..end` (the footer always comes too).
    start: u64,
    end: u64,
    /// The coordinator's range ticket for exactly this range.
    #[serde(default)]
    ticket: Option<Ticket>,
}

/// One piece transfer, measured by the side that started it
/// (docs/research/bandwidth-limits.md §5).
#[derive(Clone, Debug, PartialEq)]
pub struct Transfer {
    /// The other device.
    pub device: String,
    /// `Up`: this device sent the piece (a store); `Down`: it received it.
    pub dir: Dir,
    pub bytes: u64,
    pub ms: u64,
    /// Through a relay rather than a direct path.
    pub relayed: bool,
    /// Piece transfers this process had going when it started, itself included.
    pub concurrent: usize,
    /// When this transfer ended a stretch of time in which this process had
    /// transfers going with that device in that direction: the stretch's
    /// length (else 0). Summed, it's the time the device was busy for us.
    pub busy_ms: u64,
    /// This device's own limit applied, so the speed says less about the other side.
    pub limited: bool,
}

impl Transfer {
    pub fn mbps(&self) -> f64 {
        self.bytes as f64 * 8.0 / 1000.0 / self.ms.max(1) as f64
    }
}

static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Bytes of fetches cut short (a spare that lost the race and was
/// cancelled, or a failure part way), since the process started.
pub static CUT_SHORT_BYTES: AtomicU64 = AtomicU64::new(0);

/// Per device and direction: transfers going, and since when (the start of
/// the current busy stretch, or of what's left of it).
static BUSY: Mutex<BTreeMap<(String, bool), (usize, Instant)>> = Mutex::new(BTreeMap::new());

/// Counts a transfer as in flight for as long as it lives.
struct Flight {
    started: Instant,
    concurrent: usize,
    key: (String, bool),
    /// A fetch's progress, to report it with what arrived if it's cut short
    /// (fetch-fastest-10.md: only finished ones counted would make a slow
    /// donor, whose pieces are the ones cancelled, look faster than it is).
    cut: Option<Cut>,
}

struct Cut {
    conn: Connection,
    lane: Lane,
    got: u64,
}

impl Flight {
    fn start(conn: &Connection, dir: Dir) -> Self {
        let key = (hex::encode(conn.remote_id().as_bytes()), dir == Dir::Up);
        let now = Instant::now();
        BUSY.lock().unwrap().entry(key.clone()).and_modify(|e| e.0 += 1).or_insert((1, now));
        Self { started: now, concurrent: IN_FLIGHT.fetch_add(1, Ordering::Relaxed) + 1, key, cut: None }
    }

    /// A fetch: reported with its bytes so far if it doesn't finish.
    fn fetching(mut self, conn: &Connection, lane: Lane) -> Self {
        self.cut = Some(Cut { conn: conn.clone(), lane, got: 0 });
        self
    }

    fn progress(&mut self, n: usize) {
        if let Some(c) = &mut self.cut {
            c.got += n as u64;
        }
    }

    fn done(&mut self, conn: &Connection, dir: Dir, lane: Lane, bytes: u64) -> Transfer {
        self.cut = None;
        let t = self.transfer(conn, dir, lane, bytes);
        crate::transfers::note_kind(
            conn,
            match dir {
                Dir::Up => sparepact_protocol::transfer_kind::STORE,
                Dir::Down => sparepact_protocol::transfer_kind::FETCH,
            },
        );
        crate::transfers::record(&t);
        t
    }

    fn transfer(&self, conn: &Connection, dir: Dir, lane: Lane, bytes: u64) -> Transfer {
        // The busy stretch so far is this transfer's to report; a transfer
        // still going reports the rest.
        let busy_ms = {
            let mut busy = BUSY.lock().unwrap();
            busy.get_mut(&self.key).map_or(0, |(_, since)| {
                let now = Instant::now();
                let ms = now.duration_since(*since).as_millis() as u64;
                *since = now;
                ms
            })
        };
        Transfer {
            device: self.key.0.clone(),
            dir,
            bytes,
            ms: self.started.elapsed().as_millis() as u64,
            relayed: conn.paths().iter().any(|p| p.is_selected() && p.is_relay()),
            concurrent: self.concurrent,
            busy_ms,
            limited: lane != Lane::Free && limits::limited(dir),
        }
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        if let Some(c) = self.cut.take()
            && c.got > 0
        {
            crate::transfers::record(&self.transfer(&c.conn, Dir::Down, c.lane, c.got));
            CUT_SHORT_BYTES.fetch_add(c.got, Ordering::Relaxed);
        }
        IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
        let mut busy = BUSY.lock().unwrap();
        if let Some(e) = busy.get_mut(&self.key) {
            e.0 -= 1;
            if e.0 == 0 {
                busy.remove(&self.key);
            }
        }
    }
}

/// A piece its holder sent that failed a check (its footer, hash or
/// length): the holder's doing, or the block owner's, not this device's
/// (security audit run 2, R2-F1). Fetchers find it in an error's chain.
#[derive(Debug)]
pub struct BadPiece {
    pub index: u8,
    pub why: String,
}

impl std::fmt::Display for BadPiece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "piece {}: {}", self.index, self.why)
    }
}

impl std::error::Error for BadPiece {}

/// Whether `e` is (or was caused by) a piece that failed a check.
pub fn is_bad_piece(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<BadPiece>())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Reply {
    error: Option<String>,
    receipt: Option<String>,
    len: Option<u64>,
}

async fn write_frame<T: Serialize>(send: &mut SendStream, v: &T) -> Result<()> {
    let bytes = serde_json::to_vec(v)?;
    send.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

async fn read_frame<T: DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        bail!("frame of {len} bytes is too large");
    }
    // Grown as bytes come, not sized by what the peer claims (R2-F5).
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < len {
        let want = (len - buf.len()).min(chunk.len());
        let Some(n) = recv.read(&mut chunk[..want]).await? else { bail!("stream ended inside a frame") };
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(serde_json::from_slice(&buf)?)
}

fn check_addr(block_id: &str, index: u8) -> Result<()> {
    if !is_hex_id(block_id, 16) || index as usize >= TOTAL_SHARDS {
        bail!("invalid piece address");
    }
    Ok(())
}

/// Pieces this device holds for others, spread over its storage locations
/// (see [`crate::locations`]).
pub struct PieceStore {
    locs: Mutex<Locations>,
    cfgs: Vec<LocationConfig>,
    key: DeviceKey,
    /// The coordinator's public key. When known, every STORE and FETCH needs
    /// a ticket it signed (docs/research/exposing-the-coordinator.md C, D).
    coordinator_key: RwLock<Option<String>>,
    /// Without a known key, refuse STORE and FETCH rather than serve them
    /// unchecked: the download cap relies on fetch tickets
    /// (docs/research/download-caps.md). Only tests without tickets leave it off.
    require_tickets: bool,
    rules: ServeRules,
    /// STOREs being received, by piece: one at a time each (R2-F3).
    receiving: ReceivingMap,
    serving: ServingMap,
}

impl PieceStore {
    pub fn open(cfgs: Vec<LocationConfig>, key: DeviceKey) -> Result<Self> {
        let locs = Locations::open(&cfgs);
        Ok(Self {
            locs: Mutex::new(locs),
            cfgs,
            key,
            coordinator_key: RwLock::new(None),
            require_tickets: false,
            rules: ServeRules::default(),
            receiving: ReceivingMap::default(),
            serving: ServingMap::default(),
        })
    }

    /// Other limits than [`ServeRules::default`] (tests use short ones).
    pub fn with_rules(mut self, rules: ServeRules) -> Self {
        self.rules = rules;
        self
    }

    /// Require the coordinator's tickets for every STORE and FETCH.
    pub fn with_coordinator_key(self, key: Option<String>) -> Self {
        *self.coordinator_key.write().unwrap() = key;
        self
    }

    /// Refuse every STORE and FETCH until the coordinator's key is known.
    pub fn requiring_tickets(mut self) -> Self {
        self.require_tickets = true;
        self
    }

    /// The coordinator's key, once pinned after startup.
    pub fn set_coordinator_key(&self, key: String) {
        *self.coordinator_key.write().unwrap() = Some(key);
    }

    pub fn knows_coordinator_key(&self) -> bool {
        self.coordinator_key.read().unwrap().is_some()
    }

    /// The key to check tickets with; `Err` when tickets are required but the
    /// key isn't known yet, `Ok(None)` when tickets aren't checked (tests).
    fn ticket_key(&self) -> std::result::Result<Option<String>, String> {
        match self.coordinator_key.read().unwrap().clone() {
            Some(k) => Ok(Some(k)),
            None if self.require_tickets => {
                Err("this donor doesn't know the coordinator's key yet, so it can't check tickets".into())
            }
            None => Ok(None),
        }
    }

    pub fn used(&self) -> u64 {
        self.locs.lock().unwrap().used()
    }

    pub fn free(&self) -> u64 {
        self.locs.lock().unwrap().free()
    }

    pub fn offered(&self) -> u64 {
        self.locs.lock().unwrap().offered()
    }

    /// Space set on all locations, and of that on ones that are offline.
    pub fn shared(&self) -> (u64, u64) {
        self.locs.lock().unwrap().shared()
    }

    /// See [`Locations::share`].
    pub fn share(&self, lost_bytes: u64) -> sparepact_protocol::ShareReport {
        self.locs.lock().unwrap().share(lost_bytes)
    }

    /// See [`Locations::mark`].
    pub fn mark(&self, own: &Path) -> Vec<(PathBuf, String)> {
        self.locs.lock().unwrap().mark(own)
    }

    pub fn locations(&self) -> Vec<Location> {
        self.locs.lock().unwrap().locations().to_vec()
    }

    /// Notices drives that disappeared or came back, and reservation files
    /// that were deleted or altered. Returns what changed, for the log.
    pub fn refresh(&self) -> Vec<String> {
        self.locs.lock().unwrap().refresh(&self.cfgs)
    }

    /// What this device really holds, for reconcile: every piece it knows of
    /// on an online storage location that is still on disk, with its file
    /// time as when it was stored, plus since when a location has been
    /// offline. Pieces gone from disk (deleted by hand, removed by cleanup or
    /// antivirus software) are forgotten here, which gives their space back to
    /// the reservation, and left out so the coordinator counts them lost.
    /// Returns (held, forgotten, offline_since).
    pub fn reconcile_inventory(&self) -> (Vec<HeldPiece>, usize, Option<i64>) {
        let (entries, offline_since) = {
            let l = self.locs.lock().unwrap();
            (l.inventory(), l.offline_since())
        };
        let mut held = Vec::with_capacity(entries.len());
        let mut gone = Vec::new();
        for (block_id, index, path) in entries {
            match std::fs::metadata(&path) {
                Ok(m) => {
                    held.push(HeldPiece { block_id, index, stored_at: file_time(&m) });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => gone.push((block_id, index)),
                // Unreadable for some other reason: still list it, and let
                // storage checks find out whether it can be served.
                Err(_) => held.push(HeldPiece { block_id, index, stored_at: 0 }),
            }
        }
        for (b, i) in &gone {
            let _ = self.delete(b, *i);
        }
        (held, gone.len(), offline_since)
    }

    /// Where a held piece's file is, and its size (None if not held here).
    pub fn piece_file(&self, block_id: &str, index: u8) -> Result<Option<(PathBuf, u64)>> {
        self.locate(block_id, index)
    }

    /// Gives all donated space back: the device has left the network.
    pub fn release_reservations(&self) -> Vec<String> {
        self.locs.lock().unwrap().release_reservations()
    }

    fn locate(&self, block_id: &str, index: u8) -> Result<Option<(PathBuf, u64)>> {
        self.locs.lock().unwrap().locate(block_id, index)
    }

    /// Deletes a piece (on the coordinator's instruction). Missing is fine.
    pub fn delete(&self, block_id: &str, index: u8) -> Result<()> {
        check_addr(block_id, index)?;
        self.locs.lock().unwrap().delete(block_id, index)
    }

    /// Deletes a piece a reconcile listed with file time `stored_at`, unless
    /// it was stored (or vouched for) again since: the coordinator's answer
    /// was about the copy it was told of (roadmap P11.1). Returns whether
    /// it is gone.
    pub fn delete_listed(&self, block_id: &str, index: u8, stored_at: i64) -> Result<bool> {
        check_addr(block_id, index)?;
        let mut locs = self.locs.lock().unwrap();
        if let Some((path, _)) = locs.locate(block_id, index)?
            && std::fs::metadata(&path).is_ok_and(|m| file_time(&m) > stored_at)
        {
            return Ok(false);
        }
        locs.delete(block_id, index)?;
        Ok(true)
    }

    /// Makes a held piece's file time now, because this device is about to
    /// sign for it again: a reconcile listing taken before the new receipt
    /// must not get it deleted. False if it is no longer here.
    fn renew(&self, block_id: &str, index: u8) -> Result<bool> {
        let locs = self.locs.lock().unwrap();
        let Some((path, _)) = locs.locate(block_id, index)? else { return Ok(false) };
        let set = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(std::time::SystemTime::now()));
        match set {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => {
                tracing::warn!("couldn't renew the file time of piece {}/{index}: {e}", crate::short(block_id));
                Ok(true)
            }
        }
    }

    /// Storage check: bytes `offset..offset+len` of a held piece's payload
    /// with the bao proof linking them to the piece hash (DESIGN.md §5). The
    /// hash tree is rebuilt from the piece each time, so proving costs no
    /// extra disk. Fails if the piece isn't held here.
    pub fn prove(&self, block_id: &str, index: u8, offset: u64, len: u64) -> Result<Vec<u8>> {
        use std::io::{Cursor, Read};
        check_addr(block_id, index)?;
        let Some((path, _)) = self.locate(block_id, index)? else { bail!("piece not held here") };
        // A drive unplugged since the last refresh is unavailable, not missing.
        let mut bytes = std::fs::read(&path).map_err(|_| match self.locs.lock().unwrap().vanished(block_id, index) {
            Some(offline) => anyhow::Error::from(offline),
            None => anyhow!("piece not held here"),
        })?;
        let payload_len = bytes.len().checked_sub(sparepact_core::piece::FOOTER_LEN).context("piece too short")?;
        bytes.truncate(payload_len);
        if offset.checked_add(len).is_none_or(|end| end > payload_len as u64) {
            bail!("challenge range is outside the piece");
        }
        let (outboard, _) = bao::encode::outboard(&bytes);
        let mut proof = Vec::new();
        bao::encode::SliceExtractor::new_outboard(Cursor::new(&bytes), Cursor::new(&outboard), offset, len)
            .read_to_end(&mut proof)?;
        Ok(proof)
    }

    /// A seat for a connection from `remote`, unless that device already
    /// has its fill of connections (R2-F5). When every seat is taken, the
    /// oldest connection that never made a ticketed request makes way
    /// (decision D17: unticketed seats are free to take, so refusing when
    /// full would let anyone lock honest owners out); if all are
    /// ticketed, the new one is refused.
    fn seat(&self, remote: &str, conn: &Connection) -> Option<Seat> {
        let mut s = self.serving.lock().unwrap();
        if s.per.get(remote).copied().unwrap_or(0) >= self.rules.conns_per_peer {
            return None;
        }
        if s.seats.len() >= self.rules.conns {
            let oldest = s.seats.iter().find(|(_, c)| !c.verified.load(Ordering::Relaxed)).map(|(seq, _)| *seq);
            let evicted = s.remove(oldest?)?;
            evicted.conn.close(CLOSE_EVICTED.into(), b"evicted: too many connections");
        }
        let (seq, verified) = (s.next, Arc::new(AtomicBool::new(false)));
        s.next += 1;
        *s.per.entry(remote.to_string()).or_default() += 1;
        s.seats.insert(seq, Seated { remote: remote.to_string(), conn: conn.clone(), verified: verified.clone() });
        Some(Seat { map: self.serving.clone(), seq, verified })
    }

    /// Serves one peer connection until it closes.
    pub async fn serve(self: Arc<Self>, conn: Connection) {
        // Authenticated by iroh's handshake: who is really on the other end.
        let remote = hex::encode(conn.remote_id().as_bytes());
        let Some(seat) = self.seat(&remote, &conn) else {
            conn.close(CLOSE_BUSY.into(), b"too many connections");
            return;
        };
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(_) => return, // peer closed
            };
            let store = self.clone();
            let (remote, verified) = (remote.clone(), seat.verified.clone());
            tokio::spawn(async move {
                let reply = match store.handle(&mut send, &mut recv, &remote, &verified).await {
                    Ok(None) => return,
                    Ok(Some(r)) => r,
                    Err(e) => Reply { error: Some(crate::locations::said_outside(&e)), ..Default::default() },
                };
                if write_frame(&mut send, &reply).await.is_ok() {
                    let _ = send.finish();
                }
            });
        }
    }

    /// Returns a reply to send, or `None` if the handler already replied.
    async fn handle(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        remote: &str,
        verified: &AtomicBool,
    ) -> Result<Option<Reply>> {
        // A peer that opens a stream and sends nothing (or half a header)
        // used to hold its task and buffer as long as it liked (R2-F5).
        let wait = self.rules.header;
        let request = tokio::time::timeout(wait, read_request(recv))
            .await
            .map_err(|_| anyhow!("no request within {} s", wait.as_secs()))??;
        match request {
            Request::Store(h) => {
                let receipt = self.store(&h, recv, remote, verified).await?;
                Ok(Some(Reply { receipt: Some(receipt), ..Default::default() }))
            }
            Request::Fetch(h) => {
                self.fetch(&h, send, remote, verified).await?;
                Ok(None)
            }
            Request::Range(h) => {
                self.fetch_range(&h, send, remote, verified).await?;
                Ok(None)
            }
        }
    }

    /// Takes the piece's place among the STOREs being received (R2-F3): a
    /// ticket is good for one upload at a time, not one per stream. The same
    /// device again replaces its earlier upload, which is stale (a retry on
    /// a new connection while the old one hasn't timed out here yet);
    /// another device is refused while it runs.
    fn begin_receiving(&self, h: &StoreHeader, remote: &str) -> Result<ReceiveSlot> {
        let key = (h.block_id.clone(), h.index);
        let mut map = self.receiving.lock().unwrap();
        if let Some(r) = map.get(&key) {
            if r.remote != remote {
                bail!("piece {} is already being stored here", h.index);
            }
            r.cancel.notify_one();
        }
        let (id, cancel) = (RECEIVE_IDS.fetch_add(1, Ordering::Relaxed), Arc::new(tokio::sync::Notify::new()));
        map.insert(key.clone(), Receiving { remote: remote.to_string(), id, cancel: cancel.clone() });
        Ok(ReceiveSlot { map: self.receiving.clone(), key, id, cancel })
    }

    async fn store(&self, h: &StoreHeader, recv: &mut RecvStream, remote: &str, verified: &AtomicBool) -> Result<String> {
        check_addr(&h.block_id, h.index)?;
        if !is_hex_id(&h.piece_hash, 32) || h.piece_len == 0 || h.piece_len > MAX_PIECE {
            bail!("invalid store request");
        }
        if let Some(coord) = &self.ticket_key().map_err(|e| anyhow!(e))? {
            let ticket = h.ticket.as_ref().ok_or_else(|| anyhow!("no store ticket from the coordinator"))?;
            verify_store_ticket(
                coord,
                &h.block_id,
                h.index,
                &self.key.device_id(),
                &h.piece_hash,
                h.piece_len,
                ticket,
                now(),
            )
            .map_err(|e| anyhow!("store ticket refused: {e}"))?;
            verified.store(true, Ordering::Relaxed);
        }
        let slot = self.begin_receiving(h, remote)?;
        // Signed over the ticket's nonce (checked with the ticket above), so
        // it is good for this placement or move only (roadmap P11.1). An
        // older owner or coordinator sends none: the old form.
        let receipt = || match h.ticket.as_ref().and_then(|t| t.nonce.as_deref()) {
            Some(nonce) => self.key.sign_bound_receipt(&h.block_id, h.index, &h.piece_hash, h.piece_len, nonce),
            None => self.key.sign_receipt(&h.block_id, h.index, &h.piece_hash, h.piece_len),
        };
        match self.held(h).await? {
            Held::Nothing => {}
            // Deleted since it was checked: received like any other.
            Held::Same if !self.renew(&h.block_id, h.index)? => {}
            Held::Same => {
                // Already have exactly this piece: stop the stream rather than
                // read whatever follows, unbounded and unpaced (security audit
                // run 2, R2-F6). Owners read this reply after a stopped send.
                let _ = recv.stop(STOP_HELD.into());
                return Ok(receipt());
            }
            // An intact piece with another fingerprint is never replaced:
            // honest re-stores (a retry, a repair, a move) carry the same
            // bytes (security audit run 2, R2-F7).
            Held::Other => {
                let _ = recv.stop(STOP_REFUSED.into());
                bail!("a different piece is already held here for this block and index");
            }
            // A damaged or missing copy is replaced once the new one is in
            // (commit_store gives its space back), and kept if that fails.
            Held::Broken => {}
        }
        let (i, tmp, dest) = {
            let mut locs = self.locs.lock().unwrap();
            let i = locs.begin_store(h.piece_len)?;
            (i, locs.tmp_dir(i).join(hex::encode(random_bytes::<8>())), locs.piece_path(i, &h.block_id, h.index))
        };
        let result = self.receive(h, recv, &tmp, &dest, &slot.cancel).await;
        let mut locs = self.locs.lock().unwrap();
        match result {
            Ok(()) => {
                locs.commit_store(i, &h.block_id, h.index, h.piece_len);
                Ok(receipt())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                locs.abort_store(i, h.piece_len);
                Err(e)
            }
        }
    }

    /// Receives a piece into `tmp`, checks it and moves it to `dest`. A
    /// stream that stalls or crawls (see [`ServeRules`]) or is replaced by
    /// a newer upload of the piece (`cancel`) ends here, which gives back
    /// its space, temp file and handle (R2-F3).
    async fn receive(
        &self,
        h: &StoreHeader,
        recv: &mut RecvStream,
        tmp: &Path,
        dest: &Path,
        cancel: &tokio::sync::Notify,
    ) -> Result<()> {
        let rules = self.rules;
        let mut file = fs::File::create(tmp).await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        // Time spent waiting for the owner's bytes, not in `limits::take`.
        let mut waited = Duration::ZERO;
        loop {
            let asked = Instant::now();
            let read = tokio::select! {
                r = recv.read(&mut buf) => r?,
                _ = tokio::time::sleep(rules.stall) => bail!("piece stalled: nothing came for {} s", rules.stall.as_secs()),
                _ = cancel.notified() => bail!("piece replaced by a newer upload of it from the same device"),
            };
            waited += asked.elapsed();
            let Some(n) = read else { break };
            got += n as u64;
            if got > h.piece_len {
                bail!("piece is longer than announced");
            }
            if waited >= rules.grace && got < rules.min_rate.saturating_mul(waited.as_secs()) {
                bail!("piece coming too slowly ({got} bytes in {} s)", waited.as_secs());
            }
            file.write_all(&buf[..n]).await?;
            // Reading slower makes QUIC slow the sender down.
            limits::take(Dir::Down, Lane::Others, n).await;
        }
        if got != h.piece_len {
            bail!("piece is shorter than announced ({got} of {} bytes)", h.piece_len);
        }
        file.sync_all().await?;
        drop(file);
        self.check(tmp, h).await?;
        fs::create_dir_all(dest.parent().unwrap()).await?;
        fs::rename(tmp, dest).await?;
        Ok(())
    }

    /// What this device holds at the address a STORE names.
    async fn held(&self, h: &StoreHeader) -> Result<Held> {
        let Some((path, len)) = self.locate(&h.block_id, h.index)? else { return Ok(Held::Nothing) };
        let footer = tokio::task::spawn_blocking(move || verify_piece(&mut std::fs::File::open(path)?)).await?;
        Ok(match footer {
            Ok(f) if hex::encode(f.block_id) == h.block_id && f.index == h.index => {
                let same = f.payload_hash.to_hex().as_str() == h.piece_hash && len == h.piece_len;
                if same { Held::Same } else { Held::Other }
            }
            _ => Held::Broken,
        })
    }

    /// The piece on disk must be intact and be exactly the piece described.
    async fn check(&self, path: &Path, h: &StoreHeader) -> Result<()> {
        let path = path.to_path_buf();
        let footer = tokio::task::spawn_blocking(move || verify_piece(&mut std::fs::File::open(path)?))
            .await?
            .map_err(|e| anyhow!("piece rejected: {e}"))?;
        if hex::encode(footer.block_id) != h.block_id || footer.index != h.index {
            bail!("piece rejected: it belongs to a different block or index");
        }
        if footer.payload_hash.to_hex().as_str() != h.piece_hash {
            bail!("piece rejected: fingerprint doesn't match");
        }
        // Only what fetchers accept (security audit run 5, R5-F4; P9.2).
        if let Some(why) = crate::netstore::stripe_refusal(&footer, crate::netstore::NETWORK_STRIPE_LEN) {
            bail!("piece rejected: {why}");
        }
        Ok(())
    }

    async fn fetch(&self, h: &FetchHeader, send: &mut SendStream, remote: &str, verified: &AtomicBool) -> Result<()> {
        check_addr(&h.block_id, h.index)?;
        let allowed = self.ticket_key().and_then(|coord| match coord {
            None => Ok(()),
            Some(coord) => h.ticket.as_ref().map_or(Err("no fetch ticket from the coordinator".to_string()), |t| {
                verify_fetch_ticket(&coord, &h.block_id, h.index, &self.key.device_id(), remote, t, now())
                    .map(|()| verified.store(true, Ordering::Relaxed))
                    .map_err(|e| format!("fetch ticket refused: {e}"))
            }),
        });
        if let Err(why) = allowed {
            write_frame(send, &Reply { error: Some(why), ..Default::default() }).await?;
            send.finish()?;
            return Ok(());
        }
        let opened = match self.locate(&h.block_id, h.index) {
            Ok(Some((path, _))) => fs::File::open(&path).await.ok(),
            _ => None,
        };
        let mut file = match opened {
            Some(f) => f,
            None => {
                write_frame(send, &Reply { error: Some("piece not held here".into()), ..Default::default() }).await?;
                send.finish()?;
                return Ok(());
            }
        };
        let len = file.metadata().await?.len();
        write_frame(send, &Reply { len: Some(len), ..Default::default() }).await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            limits::take(Dir::Up, Lane::Others, n).await;
            send.write_all(&buf[..n]).await?;
        }
        send.finish()?;
        Ok(())
    }

    async fn fetch_range(
        &self,
        h: &FetchRangeHeader,
        send: &mut SendStream,
        remote: &str,
        verified: &AtomicBool,
    ) -> Result<()> {
        check_addr(&h.block_id, h.index)?;
        let refuse = |why: String| Reply { error: Some(why), ..Default::default() };
        let allowed = self.ticket_key().and_then(|coord| match coord {
            None => Ok(()),
            Some(coord) => h.ticket.as_ref().map_or(Err("no range ticket from the coordinator".to_string()), |t| {
                verify_fetch_range_ticket(&coord, &h.block_id, h.index, &self.key.device_id(), remote, h.start, h.end, t, now())
                    .map(|()| verified.store(true, Ordering::Relaxed))
                    .map_err(|e| format!("range ticket refused: {e}"))
            }),
        });
        let reply = match allowed {
            Err(why) => Err(refuse(why)),
            Ok(()) => match self.read_range(&h.block_id, h.index, h.start, h.end).await {
                Ok(r) => Ok(r),
                Err(e) => Err(refuse(crate::locations::said_outside(&e))),
            },
        };
        let (footer, mut file) = match reply {
            Ok(r) => r,
            Err(r) => {
                write_frame(send, &r).await?;
                send.finish()?;
                return Ok(());
            }
        };
        write_frame(send, &Reply { len: Some(FOOTER_LEN as u64 + h.end - h.start), ..Default::default() }).await?;
        send.write_all(&footer).await?;
        let mut left = h.end - h.start;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..want]).await?;
            limits::take(Dir::Up, Lane::Others, want).await;
            send.write_all(&buf[..want]).await?;
            left -= want as u64;
        }
        send.finish()?;
        Ok(())
    }

    /// A held piece's footer, and its file positioned at payload byte `start`.
    pub async fn read_range(&self, block_id: &str, index: u8, start: u64, end: u64) -> Result<([u8; FOOTER_LEN], fs::File)> {
        use tokio::io::AsyncSeekExt;
        let Some((path, len)) = self.locate(block_id, index)? else { bail!("piece not held here") };
        let payload = len.checked_sub(FOOTER_LEN as u64).context("piece too short")?;
        if start > end || end > payload {
            bail!("range {start}..{end} is outside the piece ({payload} bytes)");
        }
        let mut file = fs::File::open(&path).await.map_err(|_| anyhow!("piece not held here"))?;
        let mut footer = [0u8; FOOTER_LEN];
        file.seek(std::io::SeekFrom::Start(payload)).await?;
        file.read_exact(&mut footer).await?;
        file.seek(std::io::SeekFrom::Start(start)).await?;
        Ok((footer, file))
    }
}

/// Owner side: send a piece file; returns the donor's signed receipt and
/// how the transfer went.
pub async fn store_piece(conn: &Connection, h: &StoreHeader, file: &Path, lane: Lane) -> Result<(String, Transfer)> {
    let mut flight = Flight::start(conn, Dir::Up);
    let (mut send, mut recv) = conn.open_bi().await?;
    let sent: Result<()> = async {
        send.write_all(&[OP_STORE]).await?;
        write_frame(&mut send, h).await?;
        let mut f = fs::File::open(file).await.with_context(|| format!("opening {}", file.display()))?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            limits::take(Dir::Up, lane, n).await;
            send.write_all(&buf[..n]).await?;
            if lane == Lane::Own {
                limits::count_own_sent(n);
            }
        }
        send.finish()?;
        Ok(())
    }
    .await;
    // A donor that refuses (e.g. no space) replies and stops reading while we
    // may still be sending: read its reason rather than report the stopped
    // stream.
    let sent_all = sent.is_ok();
    let reply: Reply = match (sent, read_frame(&mut recv).await) {
        (_, Ok(r)) => r,
        (Err(e), Err(_)) => return Err(e),
        (Ok(()), Err(e)) => return Err(e),
    };
    match (reply.error, reply.receipt) {
        (Some(e), _) => bail!("donor refused piece {}: {e}", h.index),
        (None, Some(r)) => {
            // Timed to the donor's acknowledgement of every byte, not to its
            // receipt, which it may send before it has the piece (security
            // audit run 2, R2-F8). Not delivered (stopped: it had the piece
            // already, or refused it): not measured.
            let acked = sent_all && matches!(tokio::time::timeout(ACK_WAIT, send.stopped()).await, Ok(Ok(None)));
            let transfer = if acked { flight.done(conn, Dir::Up, lane, h.piece_len) } else { unmeasured(conn) };
            Ok((r, transfer))
        }
        (None, None) => bail!("donor sent no receipt"),
    }
}

/// A store that isn't measured: no bytes, no time, so nothing is reported.
fn unmeasured(conn: &Connection) -> Transfer {
    Transfer {
        device: hex::encode(conn.remote_id().as_bytes()),
        dir: Dir::Up,
        bytes: 0,
        ms: 0,
        relayed: false,
        concurrent: 0,
        busy_ms: 0,
        limited: false,
    }
}

/// Owner side: fetch a piece into `dest`, with the coordinator's fetch
/// ticket for this endpoint. `piece_len` is the length the coordinator
/// recorded for the block's pieces: the donor must announce exactly that,
/// or nothing is written (security audit run 2, R2-F4). Returns how the
/// transfer went.
pub async fn fetch_piece(
    conn: &Connection,
    block_id: &str,
    index: u8,
    piece_len: u64,
    ticket: Option<&Ticket>,
    dest: &Path,
    lane: Lane,
) -> Result<Transfer> {
    let mut flight = Flight::start(conn, Dir::Down).fetching(conn, lane);
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[OP_FETCH]).await?;
    write_frame(&mut send, &FetchHeader { block_id: block_id.to_string(), index, ticket: ticket.cloned() }).await?;
    send.finish()?;
    let reply: Reply = read_frame(&mut recv).await?;
    if let Some(e) = reply.error {
        bail!("piece {index}: {e}");
    }
    let len = reply.len.context("donor sent no length")?;
    if len > MAX_PIECE {
        bail!("piece {index} too large");
    }
    if len != piece_len {
        let why = format!("donor announced {len} bytes, the record says {piece_len}");
        return Err(BadPiece { index, why }.into());
    }
    let mut file = fs::File::create(dest).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0u64;
    while let Some(n) = recv.read(&mut buf).await? {
        got += n as u64;
        if got > len {
            bail!("piece {index}: more data than announced");
        }
        file.write_all(&buf[..n]).await?;
        flight.progress(n);
        limits::take(Dir::Down, lane, n).await;
        if lane != Lane::Others {
            limits::count_own_received(n);
        }
    }
    if got != len {
        bail!("piece {index}: stream ended early ({got} of {len} bytes)");
    }
    let transfer = flight.done(conn, Dir::Down, lane, len);
    file.sync_all().await?;
    Ok(transfer)
}

/// Owner side: fetch payload bytes `start..end` of a piece under a range
/// ticket, appending them to `dest`. Returns the piece's footer (unchecked:
/// the caller compares it with the coordinator's record) and the transfer.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_piece_range(
    conn: &Connection,
    block_id: &str,
    index: u8,
    start: u64,
    end: u64,
    ticket: Option<&Ticket>,
    dest: &Path,
    lane: Lane,
) -> Result<([u8; FOOTER_LEN], Transfer)> {
    let mut flight = Flight::start(conn, Dir::Down).fetching(conn, lane);
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[OP_FETCH_RANGE]).await?;
    let h = FetchRangeHeader { block_id: block_id.to_string(), index, start, end, ticket: ticket.cloned() };
    write_frame(&mut send, &h).await?;
    send.finish()?;
    let reply: Reply = read_frame(&mut recv).await.map_err(|e| anyhow!("piece {index}: no answer to a range fetch ({e:#})"))?;
    if let Some(e) = reply.error {
        if e == format!("unknown op {OP_FETCH_RANGE}") {
            bail!("piece {index}: its holder can't send part of a piece");
        }
        bail!("piece {index}: {e}");
    }
    let len = reply.len.context("donor sent no length")?;
    if len != FOOTER_LEN as u64 + end - start {
        bail!("piece {index}: donor announced {len} bytes for a range of {}", end - start);
    }
    let mut footer = [0u8; FOOTER_LEN];
    recv.read_exact(&mut footer).await.map_err(|e| anyhow!("piece {index}: {e}"))?;
    let mut file = fs::OpenOptions::new().create(true).append(true).open(dest).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = FOOTER_LEN as u64;
    while let Some(n) = recv.read(&mut buf).await? {
        got += n as u64;
        if got > len {
            bail!("piece {index}: more data than announced");
        }
        file.write_all(&buf[..n]).await?;
        flight.progress(n);
        limits::take(Dir::Down, lane, n).await;
        if lane != Lane::Others {
            limits::count_own_received(n);
        }
    }
    if got != len {
        bail!("piece {index}: stream ended early ({got} of {len} bytes)");
    }
    let transfer = flight.done(conn, Dir::Down, lane, len);
    file.sync_all().await?;
    Ok((footer, transfer))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

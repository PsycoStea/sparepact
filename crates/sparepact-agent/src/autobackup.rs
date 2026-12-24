//! Automatic backups (docs/research/automatic-backups.md): the folders this
//! device backs up, the schedule run by the background service, checkpoints
//! during long runs, the daily prune, and per-folder status.
//!
//! The service checks every folder every `backup_interval_secs` (1 h by
//! default) and uploads only if something changed (an unchanged folder writes
//! nothing). A failed run is retried after 5 min, 15 min, then hourly. Prune
//! runs at most once a day, keeping replaced versions for 14 days, 30 at ★3+.

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_backup::{
    BackupOptions, BackupStats, PruneStats, RepackOptions, RepackStats, Repo, SnapshotHeader, SnapshotRef, backup,
    hold::{self, Pending, pending},
    prune, repack,
    repo::source_tag,
};
use tracing::{info, warn};

use crate::{
    cache::BlockCache,
    coord::Coordinator,
    ephemeral_endpoint,
    journal::Journal,
    limits::Lane,
    netstore::{CoordIndex, NetStats, NetworkStore},
    state::{Lock, State},
};

/// Local cache of this account's tree blocks (folder lists).
const TREE_CACHE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_INTERVAL_SECS: u64 = 3600;
/// Checkpoints during a long run (§3).
const CHECKPOINT_BYTES: u64 = 2_000_000_000;
const CHECKPOINT_SECS: u64 = 900;
/// Retries after a failed run, then hourly.
const RETRY_SECS: [i64; 2] = [300, 900];
const PRUNE_EVERY_SECS: i64 = 86_400;
/// No good backup for this long: warn.
const STALE_SECS: i64 = 86_400;

/// A folder this device backs up (in `config.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderConfig {
    pub path: PathBuf,
    /// Glob patterns left out, besides the built-in list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<String>,
    /// Leave out the built-in junk list (OS files, caches, temp, build output).
    #[serde(default = "yes")]
    pub builtin_skips: bool,
}

fn yes() -> bool {
    true
}

pub fn options(f: &FolderConfig) -> BackupOptions {
    BackupOptions {
        skip: f.skip.clone(),
        builtin_skips: f.builtin_skips,
        // Lab knob `SPAREPACT_LAB_CHECKPOINT_MB`: checkpoint more often, to
        // test that no checkpoint refers to a block still uploading.
        checkpoint_bytes: std::env::var("SPAREPACT_LAB_CHECKPOINT_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map_or(CHECKPOINT_BYTES, |mb| mb.max(1) * 1_000_000),
        checkpoint_secs: CHECKPOINT_SECS,
        ..Default::default()
    }
}

/// Level-3 compression slower than this (MB/s on one core, [`compress_speed`])
/// makes backups use level 1 (docs/research/algorithm-suite.md).
const SLOW_CPU_MB_S: f64 = 50.0;

/// The zstd level this device writes blocks at: 1 on a slow processor, where
/// level 3 limits the whole backup (a Pi Zero 2 W compresses at about 15
/// MB/s at 3 and 44 at 1), else the suite's default. Readers decode any
/// level, so nothing records it. Measured once per process; call it from a
/// blocking thread (it takes about 0.3 s on a Pi).
pub fn zstd_level() -> i32 {
    static LEVEL: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| {
        // Lab knob `SPAREPACT_LAB_ZSTD_LEVEL`: force a level.
        if let Some(l) = std::env::var("SPAREPACT_LAB_ZSTD_LEVEL").ok().and_then(|v| v.parse().ok()) {
            return l;
        }
        let mb_s = compress_speed();
        let level = level_for(mb_s);
        info!(mb_s = format!("{mb_s:.0}"), level, "compression level for this processor");
        level
    })
}

fn level_for(mb_s: f64) -> i32 {
    if mb_s < SLOW_CPU_MB_S { 1 } else { sparepact_core::suite::DEFAULT_ZSTD_LEVEL }
}

/// MB/s compressing 4 MB like a typical backup (text, code and
/// incompressible bytes, in 1 MB frames as blocks are written) at level 3,
/// the better of two runs.
fn compress_speed() -> f64 {
    let mut sample = Vec::with_capacity(4 << 20);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    const WORDS: [&str; 16] = [
        "the", "backup", "fn", "return", "folder", "let", "file", "if", "piece", "{", "}", "self", "0x1f", "error", "=", ";",
    ];
    while sample.len() < 4 << 20 {
        if sample.len() % (1 << 20) < 3 << 18 {
            let w = WORDS[(next() % 16) as usize];
            sample.extend_from_slice(w.as_bytes());
            sample.push(if next() % 8 == 0 { b'\n' } else { b' ' });
        } else {
            sample.extend_from_slice(&next().to_le_bytes());
        }
    }
    sample.truncate(4 << 20);
    let level = sparepact_core::suite::DEFAULT_ZSTD_LEVEL;
    (0..2)
        .map(|_| {
            let t = Instant::now();
            for f in sample.chunks(1 << 20) {
                std::hint::black_box(zstd::bulk::compress(f, level).unwrap_or_default());
            }
            sample.len() as f64 / t.elapsed().as_secs_f64().max(1e-9) / 1e6
        })
        .fold(0.0, f64::max)
}

/// The folders whose latest snapshot a backup of `path` looks in for
/// content already stored (research/account-dedup.md): this device's other
/// folders. Only this device snapshots them, under the same lock.
pub fn dedup_also(folders: &[FolderConfig], path: &Path) -> Vec<PathBuf> {
    folders.iter().filter(|f| f.path != path).map(|f| f.path.clone()).collect()
}

/// What happened to a folder's backups (in `backups.json`, by path).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FolderStatus {
    pub last_ok: Option<i64>,
    pub last_try: Option<i64>,
    pub last_error: Option<String>,
    /// Failed runs in a row.
    pub failures: u32,
    pub next_run: Option<i64>,
    pub last_snapshot: Option<String>,
    pub files: u64,
    pub bytes: u64,
    pub skipped: usize,
    /// Of `skipped`: online-only files, left in the cloud.
    #[serde(default)]
    pub online_only: usize,
    pub excluded: u64,
    /// Last time a stale or failing warning was logged.
    #[serde(default)]
    pub warned_at: Option<i64>,
    /// Small changes held back by the last automatic run, not backed up yet.
    #[serde(default)]
    pub waiting: Option<Waiting>,
}

/// Small changes an automatic run held back (research/small-changes.md).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Waiting {
    pub files: u64,
    pub bytes: u64,
    /// Removed files and folders, and folders whose details changed.
    #[serde(default)]
    pub other: u64,
    /// Backs up by then at the latest.
    pub by: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Statuses {
    pub folders: BTreeMap<String, FolderStatus>,
    pub last_prune: Option<i64>,
}

impl Statuses {
    fn path(state: &State) -> PathBuf {
        state.dir.join("backups.json")
    }

    pub fn load(state: &State) -> Self {
        fs::read(Self::path(state)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, state: &State) -> Result<()> {
        let tmp = state.dir.join("backups.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(tmp, Self::path(state))?;
        Ok(())
    }
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// The key a folder's status is stored under.
pub fn folder_key(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A path as shown to people: Windows' long-path form (`\\?\C:\x`, what
/// `canonicalize` returns there) without its prefix.
pub fn shown_path(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => s.strip_prefix(r"\\?\").map_or(s.clone(), str::to_string),
    }
}

/// Whether `given` (as typed, or copied from `status`) names the folder
/// `stored`: the same path, or the same once Windows' prefix is dropped (a
/// folder that's gone can't be canonicalized back to it).
fn same_folder(stored: &Path, given: &Path) -> bool {
    stored == given || shown_path(stored) == shown_path(given)
}

/// The account's repository on the network, with its own endpoint (close it
/// when done).
/// `lane`: `Own` for backups and pruning, `Free` for restores the user
/// started (bandwidth-limits.md decision 2).
pub async fn open_repo(state: &State, lane: Lane) -> Result<(Repo<NetworkStore, CoordIndex>, iroh::Endpoint)> {
    if !state.config.can_backup {
        bail!("this device is donate-only");
    }
    let ep = ephemeral_endpoint().await?;
    Ok((repo_on(state, ep.clone(), lane)?, ep))
}

/// The account's backups, reached through an endpoint that's already online.
pub fn repo_on(state: &State, ep: iroh::Endpoint, lane: Lane) -> Result<Repo<NetworkStore, CoordIndex>> {
    if !state.config.can_backup {
        bail!("this device is donate-only");
    }
    let coord = Arc::new(Coordinator::for_state(state)?);
    let rt = tokio::runtime::Handle::current();
    let cache = BlockCache::open(state.dir.join("cache"), TREE_CACHE_BYTES)?;
    // Everything this repository commits is journaled, so a restored
    // coordinator database can be filled in again (piece-map-recovery.md).
    let journal = Arc::new(Journal::new(&state.dir));
    let store = NetworkStore::new(rt.clone(), coord.clone(), ep, state.tmp_dir(), Some(cache))?
        .with_lane(lane)
        .with_journal(journal.clone());
    let uploads = store.uploads();
    Ok(Repo::new(store, CoordIndex::new(rt, coord).with_uploads(uploads).with_journal(journal)))
}

pub struct RunResult {
    pub snapshot: SnapshotRef,
    pub header: SnapshotHeader,
    pub stats: BackupStats,
    pub net: NetStats,
    /// When the run took the lock, and how long it ran from there.
    pub started: i64,
    pub elapsed: Duration,
}

/// A backup running in this process now, automatic or started from the
/// app, for the app's live progress. The CLI's `backup` runs in a process
/// of its own and doesn't show here.
#[derive(Clone)]
pub struct Running {
    pub folder: PathBuf,
    /// Its place among this device's folders, from 1.
    pub nth: usize,
    pub of: usize,
    pub started: i64,
    pub progress: Arc<sparepact_backup::BackupProgress>,
    /// The folder's total at its last good backup: how far this run is.
    pub last_bytes: Option<u64>,
    /// Bytes of this device's pieces sent, and queued to send, since the
    /// run began.
    sent: Arc<dyn Fn() -> u64 + Send + Sync>,
    queued: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Running {
    /// Bytes uploaded by this run so far.
    pub fn sent(&self) -> u64 {
        (self.sent)()
    }

    pub fn queued(&self) -> u64 {
        (self.queued)()
    }

    /// A run with these numbers so far, for tests.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn test(folder: &str, nth: usize, of: usize, last_bytes: Option<u64>, files: u64, bytes: u64, sent: u64, queued: u64) -> Self {
        let progress = Arc::new(sparepact_backup::BackupProgress::default());
        progress.files.store(files, std::sync::atomic::Ordering::Relaxed);
        progress.bytes.store(bytes, std::sync::atomic::Ordering::Relaxed);
        Running { folder: folder.into(), nth, of, started: 0, progress, last_bytes, sent: Arc::new(move || sent), queued: Arc::new(move || queued) }
    }
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// The backup running now, if any.
pub fn running() -> Option<Running> {
    RUNNING.lock().unwrap().clone()
}

/// Clears [`running`] however the run ends (done, failed, or stopped).
struct RunningGuard;

impl Drop for RunningGuard {
    fn drop(&mut self) {
        *RUNNING.lock().unwrap() = None;
    }
}

/// Backs up one folder now (holding the device's backup lock). If another
/// backup or cleanup holds it, waits for it, calling `waiting` once.
pub async fn run_folder(state: &State, f: &FolderConfig, waiting: &(dyn Fn() + Sync)) -> Result<RunResult> {
    match run_or_hold(state, f, false, None, Some(waiting)).await? {
        Outcome::Done(r) => Ok(*r),
        Outcome::Held(_) => unreachable!("only held when asked to"),
    }
}

/// The backup lock, waiting while another backup or cleanup on this device
/// holds it. `waiting` is called once, when it first has to wait. While it
/// waits it keeps `lock.wanted` fresh, so the service lets it go before its
/// next folder or cleanup rather than taking the lock straight back.
async fn lock_waiting(state: &State, waiting: &(dyn Fn() + Sync)) -> Result<Lock> {
    let wanted = state.dir.join("lock.wanted");
    let mut told = false;
    loop {
        match state.lock("backup") {
            Err(e) if busy_err(&e) => {
                if !told {
                    waiting();
                    told = true;
                }
                let _ = fs::write(&wanted, b"");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            r => {
                if told {
                    let _ = fs::remove_file(&wanted);
                }
                return r;
            }
        }
    }
}

/// A manual run is waiting for the lock (touched within the last 10 s; a
/// waiter that was killed goes stale).
fn manual_waiting(state: &State) -> bool {
    fs::metadata(state.dir.join("lock.wanted"))
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|d| d < Duration::from_secs(10)))
}

/// An automatic run: done, or held back because its changes are small.
pub enum Outcome {
    Done(Box<RunResult>),
    Held(Pending),
}

/// Backs up one folder, or with `may_hold`, first checks by metadata how much
/// changed and holds small changes back (research/small-changes.md).
/// `confirmed`: the folder's last good run here (`last_ok`), which no
/// pending change can be older than. `waiting`: wait for a busy lock (a
/// manual run) rather than fail.
pub async fn run_or_hold(
    state: &State,
    f: &FolderConfig,
    may_hold: bool,
    confirmed: Option<i64>,
    waiting: Option<&(dyn Fn() + Sync)>,
) -> Result<Outcome> {
    if !f.path.is_dir() {
        // An unplugged drive or a removed folder is reported, never backed
        // up as empty.
        bail!("folder not found: {} (missing or on a drive that isn't connected)", f.path.display());
    }
    // The lock first: a busy one returns (or waits) before any connection is
    // opened.
    let lock = match waiting {
        Some(w) => lock_waiting(state, w).await?,
        None => state.lock("backup")?,
    };
    let (started, timer) = (now(), Instant::now());
    let (repo, ep) = open_repo(state, Lane::Own).await?;
    let key = state.master_key()?;
    let (folder, mut opts) = (f.path.clone(), options(f));
    opts.dedup_also = dedup_also(&state.config.folders, &f.path);
    opts.device = Some(state.config.device_id.clone());
    let recovery = (Journal::new(&state.dir), Coordinator::for_state(state)?);
    let rt = tokio::runtime::Handle::current();
    let nth = state.config.folders.iter().position(|x| x.path == f.path).map_or(1, |i| i + 1);
    let of = state.config.folders.len().max(nth);
    let last = Statuses::load(state).folders.get(&folder_key(&f.path)).filter(|s| s.last_ok.is_some()).map(|s| s.bytes);
    let (repo, result) = tokio::task::spawn_blocking(move || {
        let _lock = lock;
        opts.encode.zstd_level = zstd_level();
        // After a coordinator database restore, claim what it lacks first, so
        // the run finds its parent snapshot and doesn't start over.
        crate::claim::try_claim(&repo, &key, &recovery.0, &recovery.1, &rt);
        if may_hold {
            match pending(&repo, &key, &folder, &opts) {
                Ok(p) => {
                    let p = p.confirmed_at(confirmed);
                    if hold::hold(&p, now()) {
                        return (repo, Ok(Err(p)));
                    }
                }
                // Can't tell: back up, as before holding existed.
                Err(e) => warn!(folder = %folder.display(), "checking for small changes: {e:#}"),
            }
        }
        let progress = Arc::new(sparepact_backup::BackupProgress::default());
        opts.progress = Some(progress.clone());
        let (sent_at, queued_at) = (crate::limits::own_sent(), crate::limits::own_queued());
        *RUNNING.lock().unwrap() =
            Some(Running {
                folder: folder.clone(),
                nth,
                of,
                started: now(),
                progress,
                last_bytes: last,
                sent: Arc::new(move || crate::limits::own_sent().saturating_sub(sent_at)),
                queued: Arc::new(move || crate::limits::own_queued().saturating_sub(queued_at)),
            });
        // Held to the end of this closure: past the uploads below, and never
        // cleared while the work still runs.
        let _running = RunningGuard;
        let r = backup(&repo, &key, &folder, &opts, now());
        // Blocks may still be uploading (an early return saves no snapshot,
        // so nothing else waited): finish them before reporting.
        let drained = repo.store().wait_uploads();
        let r = r.and_then(|ok| drained.map(|()| ok));
        (repo, r.map(Ok))
    })
    .await?;
    let net = repo.store().stats();
    ep.close().await;
    match result? {
        Ok((snapshot, header, stats)) => {
            Ok(Outcome::Done(Box::new(RunResult { snapshot, header, stats, net, started, elapsed: timer.elapsed() })))
        }
        Err(p) => Ok(Outcome::Held(p)),
    }
}

/// Prune now, keeping replaced versions for `keep_days`, then repack
/// mostly-deleted blocks (research/repack.md). Repack is separate: when it
/// can't run, prune has still done its work. Also counts the folders whose
/// backups this device could delete (`None` when the account's devices
/// can't be listed).
pub async fn prune_now(
    state: &State,
    keep_days: i64,
    standing: Option<&sparepact_protocol::Standing>,
) -> Result<(PruneStats, Result<RepackStats>, Option<usize>)> {
    let lock = state.lock("prune")?;
    let devices = account_devices(state).await.ok();
    let (repo, ep) = open_repo(state, Lane::Own).await?;
    let key = state.master_key()?;
    let waits = repack_waits_for(state).await;
    let journal = Journal::new(&state.dir);
    let mut opts = repack_options(state, &key);
    opts.headroom = standing.map(repack_headroom);
    // Owned for the blocking task: the folders as they are now.
    let st = State::load(&state.dir)?;
    let p = tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let (p, r) = prune_and_repack(&repo, &key, keep_days, &opts, waits, &journal)?;
        let n = devices.and_then(|d| count_forgettable(&repo, &key, &st, &d).ok());
        Ok((p, r, n))
    })
    .await?;
    ep.close().await;
    p
}

/// Prune, then repack; the journal forgets what they removed. Holds no lock
/// itself: the caller has the backup/prune lock.
fn prune_and_repack(
    repo: &Repo<NetworkStore, CoordIndex>,
    key: &sparepact_core::MasterKey,
    keep_days: i64,
    opts: &RepackOptions,
    waits: Result<Option<String>>,
    journal: &Journal,
) -> Result<(PruneStats, Result<RepackStats>)> {
    let p = prune(repo, key, keep_days * 86_400, now())?;
    let r = run_repack(repo, key, opts, waits);
    if let Err(e) = journal.compact() {
        warn!("couldn't compact the commit journal: {e:#}");
    }
    Ok((p, r))
}

/// What a cleanup left alone because backup details couldn't be read just
/// now (security audit run 5, R5-F2), for the activity list. `None` when
/// everything could be read.
pub fn prune_trouble(p: &PruneStats) -> Option<String> {
    if p.headers_unreadable == 0 {
        return None;
    }
    let folders = match p.folders_unreadable {
        0 => String::new(),
        n => format!(", and kept every version of {n} folder(s)"),
    };
    Some(format!(
        "Cleanup couldn't read {} backup version(s) just now, so it deleted no stored data{folders}. It tries again tomorrow.",
        p.headers_unreadable
    ))
}

/// Days of replaced versions the cleanup keeps: the account's retention, or
/// none when over the allowance past the grace period (credit.md decision
/// 4: only every folder's latest backup is kept).
pub fn prune_days(st: Option<&sparepact_protocol::Standing>) -> i64 {
    if trimming(st) { 0 } else { keep_days(st.map_or(1, |s| s.stars)) }
}

/// Over the allowance past the grace period, with credit enforced. Never
/// when the coordinator only shows the allowance (it then sends no
/// grace_ends either; this guards against one that does).
fn trimming(st: Option<&sparepact_protocol::Standing>) -> bool {
    st.is_some_and(|s| s.credit_enforced != Some(false) && s.grace_ends.is_some_and(|g| g <= now()) && s.used_bytes > s.allowance_bytes)
}

/// The account's current devices (a removed one isn't listed).
pub async fn account_devices(state: &State) -> Result<HashSet<String>> {
    Ok(device_ids(&device_list(state).await?))
}

async fn device_list(state: &State) -> Result<sparepact_protocol::DeviceList> {
    let coord = Coordinator::for_state(state)?;
    coord.get("/v0/devices").await.context("listing the account's devices")
}

fn device_ids(list: &sparepact_protocol::DeviceList) -> HashSet<String> {
    list.devices.iter().map(|d| d.device_id.clone()).collect()
}

/// The account's current devices, for deleting a folder's backups; refuses
/// while a device that backs up runs an agent from before 0.2.25: those copy
/// from another device's snapshots without pinning (`REPACK_PEERS_FROM`,
/// the same rule as repack's), and every snapshot a delete takes is another
/// device's to them.
pub async fn forget_devices(state: &State) -> Result<HashSet<String>> {
    forget_devices_in(&device_list(state).await?, &state.config.device_id)
}

fn forget_devices_in(list: &sparepact_protocol::DeviceList, me: &str) -> Result<HashSet<String>> {
    if let Some(why) = peer_too_old(list, me, "deleting backups") {
        bail!("{why}");
    }
    Ok(device_ids(list))
}

/// Versions kept by the cleanup after a delete: the account's retention,
/// or the longest when the standing isn't known (never delete what the
/// daily cleanup would keep).
pub fn forget_keep_days(st: Option<&sparepact_protocol::Standing>) -> i64 {
    match st {
        Some(_) => prune_days(st),
        None => LONGEST_KEEP_DAYS,
    }
}

/// The last count of folders this device could delete, in its own file:
/// the service keeps `backups.json` in memory and would write over it.
const FORGETTABLE_FILE: &str = "forgettable.json";

pub fn save_forgettable(dir: &Path, n: usize) {
    if let Err(e) = fs::write(dir.join(FORGETTABLE_FILE), n.to_string()) {
        warn!("couldn't save the count of deletable folders: {e}");
    }
}

pub fn load_forgettable(dir: &Path) -> Option<usize> {
    fs::read_to_string(dir.join(FORGETTABLE_FILE)).ok()?.trim().parse().ok()
}

/// Why this device won't delete a folder's backups
/// (research/delete-folder-backups.md). A backup reuses its own device's
/// latest snapshot of a folder, and an unmarked one of the same path,
/// without pinning them: deleting one under another device's running backup
/// would leave its new version pointing at deleted blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CantForget {
    /// This device still backs the folder up.
    BackedUpHere,
    /// Another of the account's current devices made it (its ID).
    OtherDevice(String),
    /// Made before agents noted the device: any device backing up the path
    /// may reuse it.
    Unmarked,
}

/// Whether this device may delete the backups `device` made of `source`:
/// only its own folders it no longer backs up, and removed devices'
/// folders. `devices`: the account's current devices.
pub fn may_forget(state: &State, source: &str, device: Option<&str>, devices: &HashSet<String>) -> Result<(), CantForget> {
    match device {
        None => Err(CantForget::Unmarked),
        Some(d) if d == state.config.device_id => {
            if backed_up_here(state, source) { Err(CantForget::BackedUpHere) } else { Ok(()) }
        }
        Some(d) if devices.contains(d) => Err(CantForget::OtherDevice(d.to_string())),
        Some(_) => Ok(()),
    }
}

/// A configured folder is `source` as its backups name it (canonical; on
/// Windows with or without the `\\?\` prefix, as when its drive is away).
fn backed_up_here(state: &State, source: &str) -> bool {
    let bare = |p: &str| p.strip_prefix(r"\\?\").unwrap_or(p).to_string();
    state.config.folders.iter().any(|f| {
        let p = f.path.canonicalize().unwrap_or_else(|_| f.path.clone());
        bare(&p.to_string_lossy()) == bare(source) || bare(&f.path.to_string_lossy()) == bare(source)
    })
}

/// How many backed-up folders (path and device) this device could delete.
pub fn forgettable<'a>(state: &State, headers: impl IntoIterator<Item = &'a SnapshotHeader>, devices: &HashSet<String>) -> usize {
    let mut seen: HashSet<(&str, Option<&str>)> = HashSet::new();
    for h in headers {
        if may_forget(state, &h.source, h.device.as_deref(), devices).is_ok() {
            seen.insert((&h.source, h.device.as_deref()));
        }
    }
    seen.len()
}

fn count_forgettable(
    repo: &Repo<NetworkStore, CoordIndex>,
    key: &sparepact_core::MasterKey,
    state: &State,
    devices: &HashSet<String>,
) -> Result<usize> {
    let headers: Vec<SnapshotHeader> = repo.snapshots()?.iter().filter_map(|r| repo.load_header(key, r).ok()).collect();
    Ok(forgettable(state, &headers, devices))
}

/// What deleting a folder's backups did.
pub struct Forgot {
    /// The folder, as its backups name it, and the device that made them.
    pub source: String,
    pub device: Option<String>,
    pub versions: usize,
    pub prune: PruneStats,
    pub repack: Result<RepackStats>,
}

/// Deletes every version of the folder `snapshot` belongs to (its path and
/// the device that made it), then cleans up at once so the space comes back
/// (research/delete-folder-backups.md, decisions 1 and 2). Checked again
/// here, under the backup/prune lock, against the folders configured now and
/// the account's devices listed now; a device list that can't be fetched,
/// or a backing-up device on an agent from before 0.2.25, refuses.
pub async fn forget_folder_now(state: &State, snapshot: &str, standing: Option<&sparepact_protocol::Standing>) -> Result<Forgot> {
    let devices = forget_devices(state).await?;
    let lock = state.lock("prune").map_err(|_| anyhow::anyhow!("a backup or cleanup is running on this device; try again when it has finished"))?;
    // The folders as they are now, not as when the page was drawn.
    let fresh = State::load(&state.dir)?;
    let (repo, ep) = open_repo(&fresh, Lane::Own).await?;
    let key = fresh.master_key()?;
    // Every backing-up device is new enough (checked above), so repack may run.
    let waits = Ok(None);
    let journal = Journal::new(&fresh.dir);
    let mut opts = repack_options(&fresh, &key);
    opts.headroom = standing.map(repack_headroom);
    let keep = forget_keep_days(standing);
    let id = snapshot.to_string();
    let r = tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let h = repo.load_header(&key, &repo.find(&id)?)?;
        if let Err(why) = may_forget(&fresh, &h.source, h.device.as_deref(), &devices) {
            bail!("{}", cant_forget_text(&why, None));
        }
        let versions = sparepact_backup::forget_folder(&repo, &key, &h.source, h.device.as_deref())?;
        let (prune, repack) = prune_and_repack(&repo, &key, keep, &opts, waits, &journal)?;
        if let Ok(n) = count_forgettable(&repo, &key, &fresh, &devices) {
            save_forgettable(&fresh.dir, n);
        }
        Ok(Forgot { source: h.source, device: h.device, versions, prune, repack })
    })
    .await?;
    ep.close().await;
    r
}

/// Why not, in plain words; `name`: the other device's name when known.
pub fn cant_forget_text(why: &CantForget, name: Option<&str>) -> String {
    match why {
        CantForget::BackedUpHere => "this computer still backs up this folder; stop backing it up first (the Folders page, or `sparepact-agent folder remove`)".into(),
        CantForget::OtherDevice(id) => {
            let who = name.map_or_else(|| format!("device {}", id.get(..8).unwrap_or(id)), str::to_string);
            format!("{who} backs this folder up; delete it from {who}, or remove {who} from the account")
        }
        CantForget::Unmarked => {
            "backups made before Sparepact noted which computer made them can't be deleted yet: another of your computers may still build on them".into()
        }
    }
}

/// Repack after prune, never failing it: a panic is reported like an error,
/// and uploads a stopped run began are let finish (prune deletes a block
/// that never got used, after the grace period).
pub fn run_repack(
    repo: &Repo<crate::netstore::NetworkStore, crate::netstore::CoordIndex>,
    key: &sparepact_core::MasterKey,
    opts: &RepackOptions,
    waits: Result<Option<String>>,
) -> Result<RepackStats> {
    match waits {
        Ok(Some(why)) => return Ok(RepackStats { skipped: Some(why), ..RepackStats::default() }),
        Ok(None) => {}
        Err(e) => return Err(e.context("checking the account's other devices")),
    }
    let mut opts = opts.clone();
    opts.encode.zstd_level = zstd_level();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| repack(repo, key, &opts, now())))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("repack stopped unexpectedly")));
    let drained = repo.store().wait_uploads();
    r.and_then(|s| drained.map(|()| s))
}

/// Repack covers this device's folders, as it names itself in its snapshots.
pub fn repack_options(state: &State, key: &sparepact_core::MasterKey) -> RepackOptions {
    let tags = state
        .config
        .folders
        .iter()
        .map(|f| source_tag(key, &f.path.canonicalize().unwrap_or_else(|_| f.path.clone()).to_string_lossy()))
        .collect();
    RepackOptions::new(state.config.device_id.clone(), tags)
}

/// The first agent whose backups never copy from snapshots another device
/// wrote without pinning the blocks first (research/repack.md,
/// research/cross-device-dedup.md). Until every device of the account that
/// backs up runs it, one of them could be copying from blocks repack deletes.
pub const REPACK_PEERS_FROM: &str = "0.2.25";

/// How far a repack may take the account over its allowance (the
/// coordinator's `REPACK_OVERDRAFT`).
const REPACK_OVERDRAFT: u64 = 80 << 20;

pub fn repack_headroom(st: &sparepact_protocol::Standing) -> u64 {
    (st.allowance_bytes + REPACK_OVERDRAFT).saturating_sub(st.used_bytes)
}

/// Why repack must wait for another device of the account, if it must.
pub async fn repack_waits_for(state: &State) -> Result<Option<String>> {
    let coord = crate::coord::Coordinator::for_state(state)?;
    let list: sparepact_protocol::DeviceList = coord.get("/v0/devices").await?;
    Ok(peer_too_old(&list, &state.config.device_id, "repack"))
}

fn peer_too_old(list: &sparepact_protocol::DeviceList, me: &str, what: &str) -> Option<String> {
    let needed = crate::update::parse_version(REPACK_PEERS_FROM)?;
    let d = list.devices.iter().find(|d| {
        d.device_id != me
            && d.can_backup
            && !d.client_version.as_deref().and_then(crate::update::parse_version).is_some_and(|v| v >= needed)
    })?;
    Some(format!(
        "{} runs Sparepact {} and backs up too; {what} waits until it runs {REPACK_PEERS_FROM} or later",
        d.name,
        d.client_version.as_deref().unwrap_or("(version not known yet)")
    ))
}

/// One line on what a repack did, or why it didn't.
pub fn repack_line(s: &RepackStats) -> String {
    match &s.skipped {
        Some(why) if s.snapshots_swapped == 0 => format!("nothing repacked: {why}"),
        Some(why) => format!("repack pointed {} snapshot(s) at new blocks but stopped: {why}", s.snapshots_swapped),
        // Merging frees few bytes: what changes is how many blocks, each 16
        // pieces, the network holds (research/merge-small-blocks.md).
        None if s.merged => format!(
            "merged {} small block(s) into {}: {} fewer pieces on the network (uploaded {:.1} MB)",
            s.blocks_deleted,
            s.blocks_written,
            s.blocks_deleted.saturating_sub(s.blocks_written) * sparepact_core::suite::TOTAL_SHARDS,
            s.stored_written as f64 / 1e6
        ),
        None => format!(
            "repacked {} block(s): wrote {:.1} MB, freed {:.1} MB",
            s.blocks_repacked,
            s.stored_written as f64 / 1e6,
            s.stored_freed as f64 / 1e6
        ),
    }
}

/// Days of replaced versions kept: 14, or 30 at ★3+ (DESIGN.md §6).
pub fn keep_days(stars: u8) -> i64 {
    if stars >= 3 { LONGEST_KEEP_DAYS } else { 14 }
}

/// The longest retention any account has.
pub const LONGEST_KEEP_DAYS: i64 = 30;

/// Records a run's outcome and when the next one is due. A good run counts
/// from when it `started`: a change made while it ran may not be in it, and
/// small changes are held counting from `last_ok` (research/small-changes.md).
pub fn record(st: &mut FolderStatus, outcome: &Result<RunResult>, started: i64, t: i64, interval: u64) {
    st.last_try = Some(t);
    match outcome {
        Ok(r) => {
            st.last_ok = Some(started.min(t));
            st.last_error = None;
            st.failures = 0;
            st.waiting = None;
            st.next_run = Some(t + interval as i64);
            st.last_snapshot = Some(r.snapshot.id.clone());
            st.files = r.stats.files;
            st.bytes = r.stats.bytes;
            st.skipped = r.stats.skipped;
            st.online_only = r.stats.online_only;
            st.excluded = r.stats.excluded;
        }
        Err(e) => {
            st.last_error = Some(plain(e));
            st.failures += 1;
            st.waiting = None;
            let wait = RETRY_SECS.get(st.failures as usize - 1).copied().unwrap_or(3600);
            st.next_run = Some(t + wait);
        }
    }
}

/// A line in the activity list for a run's outcome: a backup that changed
/// something, or the first failure of a streak (not every retry). A run that
/// found nothing new, or that waited for another backup, says nothing.
fn activity_for(dir: &Path, folder: &Path, outcome: &Result<RunResult>, failures: u32) {
    let name = folder.file_name().map_or_else(|| folder.display().to_string(), |n| n.to_string_lossy().into_owned());
    match outcome {
        Ok(r) if r.stats.new_snapshot => {
            let changed = r.stats.packed_files;
            let text = if changed > 0 { format!("Backed up {changed} changed file{} in {name}", if changed == 1 { "" } else { "s" }) } else { format!("Backed up {name}") };
            crate::activity::note(dir, crate::activity::BACKUP, &text);
        }
        Err(e) if !busy_err(e) && failures == 1 => {
            crate::activity::note(dir, crate::activity::WARN, &format!("{name} couldn't back up: {}", plain(e)));
        }
        _ => {}
    }
}

/// Records an automatic run that held small changes back: checked, but not
/// a good backup (`last_ok` stays). It looks again after the interval, or
/// when the changes are due, whichever comes first.
pub fn record_held(st: &mut FolderStatus, p: &Pending, t: i64, interval: u64) {
    st.last_try = Some(t);
    st.last_error = None;
    st.failures = 0;
    let by = p.due_by().unwrap_or(t).max(t + 60);
    st.next_run = Some((t + interval as i64).min(by));
    // A file added or removed also changes its folder: folders count only
    // when nothing else changed.
    let folders = if p.files + p.removed == 0 { p.folders } else { 0 };
    st.waiting = Some(Waiting { files: p.files, bytes: p.bytes, other: p.removed + folders, by });
}

/// Another backup or prune on this device holds the lock: not a failure.
fn busy<T>(outcome: &Result<T>) -> bool {
    outcome.as_ref().err().is_some_and(busy_err)
}

fn busy_err(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("another backup or prune is running")
}

/// Common failures in plain words.
pub fn plain(e: &anyhow::Error) -> String {
    let s = format!("{e:#}");
    if s.contains("over your allowance") {
        let detail = s.split("over your allowance: ").nth(1).unwrap_or("").split(';').next().unwrap_or("");
        format!("over your allowance ({detail}): donate more space or free some up to back up more")
    } else if s.contains("new backups are paused") {
        "new backups are paused: this account has a strike for lost data (details on the app's Home page or in `sparepact-agent status`)".into()
    } else if s.contains("confirm your email address") {
        "new backups wait until you confirm your email address: open the app's Home page, or run `sparepact-agent email`".into()
    } else if s.contains("the network is nearly full") {
        "the network is nearly full: new backups wait until there is room again (what is backed up already is safe)".into()
    } else if s.contains("placed") && s.contains("of") || s.contains("503") {
        // Only the count ("placed 10 of 16"), not the request behind it.
        let placed = s.find("placed ").map(|i| s[i..].split([';', ')', '(']).next().unwrap_or("").trim().to_string());
        match placed {
            Some(p) if !p.is_empty() => format!("not enough donors online to store the backup right now ({p})"),
            _ => "not enough donors online to store the backup right now".into(),
        }
    } else if s.contains("another backup or prune is running") {
        "another backup or cleanup was running on this device; try again in a few minutes".into()
    } else if s.contains(sparepact_backup::backup::UNREADABLE_FOLDER) {
        let why = if cfg!(target_os = "macos") {
            "macOS may be asking for permission again: allow sparepact-agent in System Settings, Privacy & Security, Files and Folders"
        } else {
            "check that this computer's user can still open it"
        };
        format!("Sparepact can't read this folder, so it wasn't backed up ({why}); earlier backups are kept")
    } else {
        s
    }
}

/// The account's standing as last seen at check-in (stars set retention;
/// credit can mean trimming).
pub type SharedStanding = Arc<Mutex<Option<sparepact_protocol::Standing>>>;

/// The background service's backup loop (backup devices only).
pub async fn scheduler(dir: PathBuf, standing: SharedStanding) {
    // Let the service settle (first check-in, reconcile) before the first run.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let mut last_claim: Option<std::time::Instant> = None;
    loop {
        if last_claim.is_none_or(|t| t.elapsed() >= CLAIM_EVERY) {
            last_claim = Some(std::time::Instant::now());
            if let Err(e) = claim_if_recovering(&dir).await {
                warn!("recovery: {e:#}");
            }
        }
        if let Err(e) = tick(&dir, &standing).await {
            warn!("automatic backup: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// How often the service looks for recovery mode, apart from each backup run.
const CLAIM_EVERY: Duration = Duration::from_secs(600);

/// Re-registers this device's journaled backups if the coordinator is in
/// recovery mode (piece-map-recovery.md). Cheap otherwise: one health request
/// and a look at the journal, no connection to donors.
async fn claim_if_recovering(dir: &Path) -> Result<()> {
    let state = State::load(dir).context("reading this device's state")?;
    if !state.config.can_backup {
        return Ok(());
    }
    let coord = Coordinator::for_state(&state)?;
    if coord.health().await?.recovery_until.is_none_or(|u| u <= now()) || Journal::new(&state.dir).live().is_empty() {
        return Ok(());
    }
    // A backup or prune running now claims for itself (or next time).
    let Ok(lock) = state.lock("backup") else { return Ok(()) };
    let (repo, ep) = open_repo(&state, Lane::Own).await?;
    let (key, journal, rt) = (state.master_key()?, Journal::new(&state.dir), tokio::runtime::Handle::current());
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        crate::claim::try_claim(&repo, &key, &journal, &coord, &rt);
    })
    .await?;
    ep.close().await;
    Ok(())
}

async fn tick(dir: &Path, standing: &SharedStanding) -> Result<()> {
    let mut ran = false;
    let mut seen = HashSet::new();
    let (state, mut statuses) = loop {
        // Re-read before each folder: `folder add` may have changed the list
        // during the pass, and a manual run may have recorded its outcome.
        let state = State::load(dir).context("reading this device's state")?;
        let interval = state.config.backup_interval_secs.unwrap_or(DEFAULT_INTERVAL_SECS);
        let mut statuses = Statuses::load(&state);
        statuses.folders.retain(|k, _| state.config.folders.iter().any(|f| folder_key(&f.path) == *k));
        // Also done when it's set, but this pass's save would undo that.
        apply_interval(&mut statuses, interval);
        if manual_waiting(&state) {
            // Its folders go first; the rest of this pass at the next look.
            info!("a manual backup is waiting: it goes first");
            return Ok(());
        }
        let Some(f) = next_folder(&state.config.folders, &statuses, &seen).cloned() else { break (state, statuses) };
        seen.insert(f.path.clone());
        let f = &f;
        let key = folder_key(&f.path);
        let t = now();
        let due = statuses.folders.get(&key).and_then(|s| s.next_run).is_none_or(|n| n <= t);
        if due {
            info!(folder = %f.path.display(), "automatic backup: checking for changes");
            // A shorter interval than the default asks for frequent backups:
            // its small changes aren't held.
            let confirmed = statuses.folders.get(&key).and_then(|s| s.last_ok);
            let outcome = match run_or_hold(&state, f, interval >= DEFAULT_INTERVAL_SECS, confirmed, None).await {
                Ok(Outcome::Held(p)) => {
                    let st = statuses.folders.entry(key.clone()).or_default();
                    record_held(st, &p, now(), interval);
                    info!(
                        folder = %f.path.display(), files = p.files, bytes = p.bytes, removed = p.removed, folders = p.folders,
                        "small changes held back (backed up within {} h, or once 4 MB has changed)",
                        hold::HOLD_SECS / 3600
                    );
                    statuses.save(&state)?;
                    continue;
                }
                Ok(Outcome::Done(r)) => Ok(*r),
                Err(e) => Err(e),
            };
            let busy = busy(&outcome);
            let st = statuses.folders.entry(key.clone()).or_default();
            if busy {
                // A manual run holds the lock: try again shortly, not a failure.
                st.next_run = Some(now() + 120);
            } else {
                record(st, &outcome, t, now(), interval);
                ran |= outcome.is_ok();
                activity_for(&state.dir, &f.path, &outcome, st.failures);
            }
            match &outcome {
                Ok(r) if r.stats.new_snapshot => {
                    info!(
                        folder = %f.path.display(), snapshot = %r.snapshot.id, files = r.stats.files,
                        packed_bytes = r.stats.packed_bytes, excluded = r.stats.excluded, checkpoints = r.stats.checkpoints,
                        from_other_folders = r.stats.deduplicated_other, from_earlier_backups = r.stats.deduplicated_history,
                        from_other_devices = r.stats.deduplicated_device,
                        reused_bytes = r.stats.reused_bytes,
                        "automatic backup done"
                    );
                    if r.net.pieces_replaced > 0 {
                        info!(
                            folder = %f.path.display(),
                            "{} piece(s) sent to another donor: theirs couldn't be reached", r.net.pieces_replaced
                        );
                    }
                    for line in r.net.speeds.summary() {
                        info!(folder = %f.path.display(), "speed: {line}");
                    }
                }
                Ok(_) => info!(folder = %f.path.display(), "automatic backup: no changes"),
                Err(_) if busy => {}
                Err(e) => warn!(folder = %f.path.display(), "automatic backup failed: {}", plain(e)),
            }
            statuses.save(&state)?;
        }
        // Warnings: stale, or failing three times in a row; at most hourly.
        let t = now();
        let st = statuses.folders.entry(key).or_default();
        let stale = st.last_ok.is_none_or(|ok| t - ok > STALE_SECS) && st.last_try.is_some();
        if (stale || st.failures >= 3) && st.warned_at.is_none_or(|w| t - w >= 3600) {
            warn!(
                folder = %f.path.display(),
                last_ok = st.last_ok.map_or("never".into(), |ok| format!("{} h ago", (t - ok) / 3600)),
                failures = st.failures,
                "this folder hasn't been backed up recently: {}",
                st.last_error.as_deref().unwrap_or("see earlier errors")
            );
            st.warned_at = Some(t);
            statuses.save(&state)?;
        }
    };
    // Daily prune, after a successful run. Over the allowance past the grace
    // period (credit.md decision 4): keep no old versions or deleted files,
    // only every folder's latest backup.
    let st = standing.lock().unwrap().clone();
    let trimming = trimming(st.as_ref());
    if (ran || trimming) && statuses.last_prune.is_none_or(|p| now() - p >= PRUNE_EVERY_SECS) && !manual_waiting(&state) {
        let days = prune_days(st.as_ref());
        if trimming {
            warn!("over the allowance past the grace period: trimming old versions and deleted files (latest backups are kept)");
        }
        match prune_now(&state, days, st.as_ref()).await {
            Ok((p, r, forgettable)) => {
                if let Some(n) = forgettable {
                    save_forgettable(&state.dir, n);
                }
                info!(
                    keep_days = days, snapshots_removed = p.snapshots_removed, blocks_removed = p.blocks_removed,
                    blocks_in_use = p.blocks_pinned, "cleanup done"
                );
                if let Some(line) = prune_trouble(&p) {
                    warn!(
                        headers_unreadable = p.headers_unreadable, folders_kept_whole = p.folders_unreadable,
                        "cleanup: {line}"
                    );
                    crate::activity::note(&state.dir, crate::activity::WARN, &line);
                }
                match r {
                    Ok(s) => {
                        info!("{}", repack_line(&s));
                        for w in &s.warnings {
                            warn!("repack: {w}");
                        }
                    }
                    Err(e) => warn!("repack failed (nothing lost; it tries again tomorrow): {e:#}"),
                }
                statuses.last_prune = Some(now());
                statuses.save(&state)?;
            }
            Err(e) => warn!("cleanup failed: {e:#}"),
        }
    }
    Ok(())
}

/// The next folder for this pass: one never tried before goes first (a new
/// folder is backed up within a minute, not after the others), then the
/// configured order.
fn next_folder<'a>(folders: &'a [FolderConfig], statuses: &Statuses, seen: &HashSet<PathBuf>) -> Option<&'a FolderConfig> {
    let left = || folders.iter().filter(|f| !seen.contains(&f.path));
    left()
        .find(|f| statuses.folders.get(&folder_key(&f.path)).is_none_or(|s| s.last_try.is_none()))
        .or_else(|| left().next())
}

/// Adds a folder to back up (canonical path; no overlaps). Saves the config.
pub fn add_folder(state: &mut State, path: &Path, skip: Vec<String>, builtin_skips: bool) -> Result<PathBuf> {
    if !state.config.can_backup {
        bail!("this device is donate-only: it doesn't back up folders");
    }
    let path = path.canonicalize().with_context(|| format!("opening {}", path.display()))?;
    if !path.is_dir() {
        bail!("{} is not a folder", path.display());
    }
    if state.config.folders.iter().any(|f| f.path == path) {
        bail!("{} is already backed up", path.display());
    }
    if let Some(f) = state.config.folders.iter().find(|f| path.starts_with(&f.path) || f.path.starts_with(&path)) {
        bail!("{} overlaps {} (already backed up); back up one or the other", path.display(), f.path.display());
    }
    state.config.folders.push(FolderConfig { path: path.clone(), skip, builtin_skips });
    state.save_config()?;
    Ok(path)
}

/// Stops backing a folder up (its backups stay until they expire).
pub fn remove_folder(state: &mut State, path: &Path) -> Result<()> {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let before = state.config.folders.len();
    state.config.folders.retain(|f| !same_folder(&f.path, &path));
    if state.config.folders.len() == before {
        bail!("{} isn't backed up", path.display());
    }
    state.save_config()
}

/// Adds (or with `remove`, removes) a folder's skip pattern; or switches the
/// built-in list. Returns the folder's own patterns.
pub fn set_skip(state: &mut State, path: &Path, pattern: Option<&str>, remove: bool, builtin: Option<bool>) -> Result<Vec<String>> {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let Some(f) = state.config.folders.iter_mut().find(|f| same_folder(&f.path, &path)) else {
        bail!("{} isn't backed up", path.display());
    };
    if let Some(p) = pattern.map(str::trim).filter(|p| !p.is_empty()) {
        if remove {
            f.skip.retain(|x| x != p);
        } else if !f.skip.iter().any(|x| x == p) {
            f.skip.push(p.to_string());
        }
    }
    if let Some(b) = builtin {
        f.builtin_skips = b;
    }
    let out = f.skip.clone();
    state.save_config()?;
    Ok(out)
}

/// How often the service checks the folders (15 min to 24 h).
pub fn set_interval(state: &mut State, minutes: u64) -> Result<()> {
    if !(15..=1440).contains(&minutes) {
        bail!("choose 15 to 1440 minutes");
    }
    state.config.backup_interval_secs = Some(minutes * 60);
    state.save_config()?;
    let mut statuses = Statuses::load(state);
    apply_interval(&mut statuses, minutes * 60);
    statuses.save(state)
}

/// A shorter interval applies from each folder's last run, not from when
/// the old one would have been due.
fn apply_interval(statuses: &mut Statuses, interval: u64) {
    for st in statuses.folders.values_mut() {
        if let (Some(next), Some(last)) = (st.next_run, st.last_try) {
            st.next_run = Some(next.min(last + interval as i64));
        }
    }
}

/// Backs these folders up now, one after the other, recording each outcome
/// for configured folders. A folder that finds another backup or cleanup
/// running waits for it; `waiting` is told which (once per folder).
pub async fn run_now(
    state: &State,
    folders: &[FolderConfig],
    waiting: &(dyn Fn(&Path) + Sync),
) -> Vec<(PathBuf, Result<RunResult>)> {
    let interval = state.config.backup_interval_secs.unwrap_or(DEFAULT_INTERVAL_SECS);
    let mut out = Vec::new();
    for f in folders {
        let outcome = run_folder(state, f, &|| waiting(&f.path)).await;
        if state.config.folders.iter().any(|c| c.path == f.path) {
            let t = now();
            let started = outcome.as_ref().map_or(t, |r| r.started);
            let mut statuses = Statuses::load(state);
            let st = statuses.folders.entry(folder_key(&f.path)).or_default();
            record(st, &outcome, started, t, interval);
            activity_for(&state.dir, &f.path, &outcome, st.failures);
            if let Err(e) = statuses.save(state) {
                warn!("saving backup status: {e:#}");
            }
        }
        out.push((f.path.clone(), outcome));
    }
    out
}

/// "waiting: 2 small changes (15 KB), backed up within 3 h 20 min", for
/// `status` and the app.
pub fn waiting_line(w: &Waiting, t: i64) -> String {
    let left = (w.by - t).max(0);
    let within = if left < 3600 {
        format!("{} min", (left + 59) / 60)
    } else {
        format!("{} h {} min", left / 3600, (left % 3600) / 60)
    };
    let size = if w.bytes < 1_000_000 { format!("{} KB", w.bytes.div_ceil(1000)) } else { format!("{:.1} MB", w.bytes as f64 / 1e6) };
    format!(
        "waiting: {} small change{} ({size}), backed up within {within}, or sooner if more changes",
        w.files + w.other,
        if w.files + w.other == 1 { "" } else { "s" }
    )
}

/// Status lines for `sparepact-agent status`.
pub fn describe(state: &State, t: i64) -> Vec<String> {
    let statuses = Statuses::load(state);
    let ago = |s: i64| {
        let d = t - s;
        if d < 3600 { format!("{} min ago", d / 60) } else if d < 172_800 { format!("{} h ago", d / 3600) } else { format!("{} days ago", d / 86_400) }
    };
    let mut out = Vec::new();
    if state.config.folders.is_empty() {
        if state.config.can_backup {
            out.push("no folders to back up yet: sparepact-agent folder add <folder>".into());
        }
        return out;
    }
    for f in &state.config.folders {
        let st = statuses.folders.get(&folder_key(&f.path)).cloned().unwrap_or_default();
        let mut line = format!(
            "  {}  last good backup {}",
            shown_path(&f.path),
            st.last_ok.map_or("never".to_string(), ago)
        );
        if st.last_ok.is_some() {
            let files = if st.files == 1 { "1 file".to_string() } else { format!("{} files", st.files) };
            line.push_str(&format!(", {files} ({})", crate::app::size_text(st.bytes).replace('\u{a0}', " ")));
            if st.online_only > 0 {
                line.push_str(&format!(", {} online-only left in the cloud", st.online_only));
            }
            if st.skipped > st.online_only {
                line.push_str(&format!(", {} skipped (unreadable, or not backed up: see the backup's list)", st.skipped - st.online_only));
            }
        }
        if let Some(n) = st.next_run {
            line.push_str(&format!(", next {}", if n <= t { "now".to_string() } else { format!("in {} min", (n - t + 59) / 60) }));
        }
        out.push(line);
        if let Some(w) = &st.waiting {
            out.push(format!("    {}", waiting_line(w, t)));
        }
        if let Some(e) = &st.last_error {
            out.push(format!("! {}: {e}", f.path.display()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_cleanup_that_couldnt_read_a_header_says_so() {
        let mut p = sparepact_backup::PruneStats { snapshots_removed: 3, blocks_removed: 2, ..Default::default() };
        assert_eq!(super::prune_trouble(&p), None, "a clean run adds no line");
        p.headers_unreadable = 1;
        p.folders_unreadable = 1;
        let line = super::prune_trouble(&p).unwrap();
        assert!(line.contains("couldn't read 1 backup version(s)") && line.contains("deleted no stored data"), "{line}");
        assert!(line.contains("kept every version of 1 folder(s)"), "{line}");
        // A kept older version alone: folders still prune, blocks wait.
        p.folders_unreadable = 0;
        assert!(!super::prune_trouble(&p).unwrap().contains("folder"));
    }

    #[test]
    fn a_failure_streak_logs_once_and_a_busy_lock_never() {
        let d = std::env::temp_dir().join(format!("sp-act-streak-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let docs = std::path::Path::new("/home/maya/Documents");
        // First failure: one line saying which folder and why.
        super::activity_for(&d, docs, &Err(anyhow::anyhow!("no access")), 1);
        let first = crate::activity::recent(&d, 10, Vec::new);
        assert_eq!(first.len(), 1);
        assert!(first[0].text.starts_with("Documents couldn't back up") && first[0].kind == crate::activity::WARN, "{:?}", first[0]);
        // The retries after it say nothing, and a held lock is not a failure.
        super::activity_for(&d, docs, &Err(anyhow::anyhow!("no access")), 2);
        super::activity_for(&d, docs, &Err(anyhow::anyhow!("another backup or prune is running")), 1);
        assert_eq!(crate::activity::recent(&d, 10, Vec::new).len(), 1, "no spam, no busy line");
        std::fs::remove_dir_all(&d).ok();
    }

    use super::*;

    #[test]
    fn a_merge_is_reported_in_pieces_not_bytes() {
        let s = RepackStats { merged: true, blocks_deleted: 9, blocks_written: 2, stored_written: 18_300_000, ..RepackStats::default() };
        assert_eq!(repack_line(&s), "merged 9 small block(s) into 2: 112 fewer pieces on the network (uploaded 18.3 MB)");
        let r = RepackStats { blocks_repacked: 2, stored_written: 9_000_000, stored_freed: 68_700_000, ..RepackStats::default() };
        assert_eq!(repack_line(&r), "repacked 2 block(s): wrote 9.0 MB, freed 68.7 MB");
    }

    /// Repack waits for every other device that backs up to run a version
    /// that never copies from another device's snapshots.
    #[test]
    fn repack_waits_for_older_devices_that_back_up() {
        let dev = |id: &str, backup: bool, v: Option<&str>| {
            serde_json::json!({ "device_id": id, "name": format!("pc-{id}"), "platform": "linux", "can_backup": backup,
                "can_donate": true, "created_at": 0, "last_seen": null, "uptime_pct": 100, "client_version": v })
        };
        let list = |ds: Vec<serde_json::Value>| -> sparepact_protocol::DeviceList {
            serde_json::from_value(serde_json::json!({ "devices": ds })).unwrap()
        };
        let old_me = dev("me", true, Some("0.2.20"));
        assert_eq!(peer_too_old(&list(vec![old_me.clone(), dev("b", false, Some("0.2.1"))]), "me", "repack"), None, "only devices that back up count");
        assert_eq!(peer_too_old(&list(vec![old_me.clone(), dev("b", true, Some("0.2.25"))]), "me", "repack"), None);
        assert_eq!(peer_too_old(&list(vec![old_me.clone(), dev("b", true, Some("0.3.0"))]), "me", "repack"), None);
        for v in [Some("0.2.24"), None, Some("test")] {
            let why = peer_too_old(&list(vec![old_me.clone(), dev("b", true, v)]), "me", "repack").expect("waits");
            assert!(why.starts_with("pc-b runs Sparepact"), "{why}");
        }
        // Deleting a folder's backups waits for the same devices, and names them.
        let e = forget_devices_in(&list(vec![old_me.clone(), dev("b", true, Some("0.2.24"))]), "me").unwrap_err();
        assert!(e.to_string().contains("deleting backups waits until it runs 0.2.25"), "{e}");
        assert!(forget_devices_in(&list(vec![old_me.clone(), dev("b", true, None)]), "me").is_err(), "version not known yet");
        let ok = forget_devices_in(&list(vec![old_me.clone(), dev("b", true, Some("0.2.36"))]), "me").unwrap();
        assert!(ok.contains("b") && ok.contains("me"));
    }

    #[test]
    fn failures_back_off_then_retry_hourly_and_success_resets() {
        let mut st = FolderStatus::default();
        let err: Result<RunResult> = Err(anyhow::anyhow!("boom"));
        let waits: Vec<i64> = (0..4)
            .map(|_| {
                record(&mut st, &err, 1000, 1000, 3600);
                st.next_run.unwrap() - 1000
            })
            .collect();
        assert_eq!(waits, [300, 900, 3600, 3600]);
        assert_eq!(st.failures, 4);
        assert!(st.last_ok.is_none() && st.last_error.as_deref() == Some("boom"));
    }

    #[test]
    fn a_held_run_is_checked_but_not_a_good_backup() {
        let mut st = FolderStatus { last_ok: Some(500), failures: 2, ..Default::default() };
        let p = Pending { files: 2, bytes: 15_000, since: Some(1000), ..Default::default() };
        record_held(&mut st, &p, 2000, 3600);
        assert_eq!((st.last_ok, st.last_try, st.failures), (Some(500), Some(2000), 0));
        assert_eq!(st.next_run, Some(5600), "looks again after the interval");
        assert_eq!(st.waiting, Some(Waiting { files: 2, bytes: 15_000, other: 0, by: 1000 + hold::HOLD_SECS }));
        // Due before the next interval: looks again then.
        record_held(&mut st, &p, 1000 + hold::HOLD_SECS - 600, 3600);
        assert_eq!(st.next_run, Some(1000 + hold::HOLD_SECS));
        assert_eq!(
            waiting_line(st.waiting.as_ref().unwrap(), 1000 + hold::HOLD_SECS - 600),
            "waiting: 2 small changes (15 KB), backed up within 10 min, or sooner if more changes"
        );
        assert_eq!(
            waiting_line(&Waiting { files: 1, bytes: 120, other: 0, by: 20_000 }, 7_400),
            "waiting: 1 small change (1 KB), backed up within 3 h 30 min, or sooner if more changes"
        );
        // A removal inside a subfolder changes the subfolder too: one change.
        let mut st2 = FolderStatus::default();
        record_held(&mut st2, &Pending { removed: 1, folders: 1, since: Some(1000), ..Default::default() }, 2000, 3600);
        assert_eq!(st2.waiting.as_ref().map(|w| w.files + w.other), Some(1));
        record_held(&mut st2, &Pending { folders: 2, since: Some(1000), ..Default::default() }, 2000, 3600);
        assert_eq!(st2.waiting.as_ref().map(|w| w.files + w.other), Some(2), "folder-only changes count");
        // The backup that follows clears it.
        let ok: Result<RunResult> = Ok(RunResult {
            snapshot: SnapshotRef {
                id: "s".into(),
                created: 1,
                source_tag: "t".into(),
                header: sparepact_backup::NodeRef { block: "b".into(), offset: 0, len: 0, hash: "h".into() },
            },
            header: SnapshotHeader {
                format: 1,
                id: "s".into(),
                created: 1,
                source: "/x".into(),
                parent: None,
                root: sparepact_backup::NodeRef { block: "b".into(), offset: 0, len: 0, hash: "h".into() },
                files: 0,
                dirs: 0,
                bytes: 0,
                skipped: Vec::new(),
                partial: false,
                device: None,
            },
            stats: BackupStats::default(),
            net: NetStats::default(),
            started: 1,
            elapsed: Duration::ZERO,
        });
        record(&mut st, &ok, 20_000, 20_000, 3600);
        assert!(st.waiting.is_none() && st.last_ok == Some(20_000));
        // A three-hour run counts from its start (a change made while it ran
        // may not be in it); the next run is timed from its end.
        record(&mut st, &ok, 30_000, 30_000 + 3 * 3600, 3600);
        assert_eq!((st.last_ok, st.next_run), (Some(30_000), Some(30_000 + 4 * 3600)));
    }

    #[test]
    fn a_manual_run_that_finds_another_running_is_not_a_failure() {
        let e: Result<()> = Err(anyhow::anyhow!("another backup or prune is running (123 backup)"));
        assert!(busy(&e));
        assert!(!busy(&Err::<(), _>(anyhow::anyhow!("boom"))));
        assert!(!busy(&Ok(())));
    }

    #[tokio::test]
    async fn a_manual_run_waits_for_the_lock() {
        let t = tempfile::tempdir().unwrap();
        let state = State::create(t.path(), crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        let held = state.lock("prune").unwrap();
        let told = std::sync::atomic::AtomicUsize::new(0);
        let tell = || {
            told.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        };
        let wait = lock_waiting(&state, &tell);
        tokio::pin!(wait);
        assert!(tokio::time::timeout(Duration::from_secs(5), &mut wait).await.is_err(), "waits while held");
        assert!(manual_waiting(&state), "the service can see it waiting");
        drop(held);
        let lock = tokio::time::timeout(Duration::from_secs(5), wait).await.expect("takes it once free").unwrap();
        assert_eq!(told.load(std::sync::atomic::Ordering::SeqCst), 1, "told once");
        assert!(!manual_waiting(&state), "no longer waiting");
        assert!(state.lock("backup").is_err(), "and holds it");
        drop(lock);
    }

    #[test]
    fn a_new_folder_goes_first_then_the_configured_order() {
        let f = |p: &str| FolderConfig { path: PathBuf::from(p), skip: Vec::new(), builtin_skips: true };
        let folders = [f("/a"), f("/b"), f("/new")];
        let mut statuses = Statuses::default();
        for k in ["/a", "/b"] {
            statuses.folders.insert(k.into(), FolderStatus { last_try: Some(10_000), ..Default::default() });
        }
        let mut seen = HashSet::new();
        let mut order = Vec::new();
        while let Some(next) = next_folder(&folders, &statuses, &seen) {
            seen.insert(next.path.clone());
            order.push(next.path.to_string_lossy().into_owned());
        }
        assert_eq!(order, ["/new", "/a", "/b"]);
    }

    #[test]
    fn a_folder_is_found_by_the_path_status_shows() {
        let t = tempfile::tempdir().unwrap();
        let mut state = State::create(t.path(), crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        let f = |p: &str| FolderConfig { path: PathBuf::from(p), skip: Vec::new(), builtin_skips: true };
        state.config.folders = vec![f(r"\\?\C:\Users\Ann\Documents"), f(r"\\?\UNC\nas\photos")];
        assert_eq!(shown_path(&state.config.folders[0].path), r"C:\Users\Ann\Documents");
        assert_eq!(shown_path(&state.config.folders[1].path), r"\\nas\photos");
        // Gone from the disk, so not canonicalized: still matched by the shown form.
        assert_eq!(set_skip(&mut state, Path::new(r"C:\Users\Ann\Documents"), Some("*.iso"), false, None).unwrap(), ["*.iso"]);
        remove_folder(&mut state, Path::new(r"\\nas\photos")).unwrap();
        remove_folder(&mut state, Path::new(r"C:\Users\Ann\Documents")).unwrap();
        assert!(state.config.folders.is_empty());
        assert!(remove_folder(&mut state, Path::new(r"C:\Users\Ann\Documents")).is_err());
    }

    #[test]
    fn a_shorter_interval_applies_from_the_last_run() {
        let t = tempfile::tempdir().unwrap();
        let mut state = State::create(t.path(), crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        let mut statuses = Statuses::default();
        statuses.folders.insert("a".into(), FolderStatus { last_try: Some(10_000), next_run: Some(10_000 + 86_400), ..Default::default() });
        statuses.folders.insert("b".into(), FolderStatus { last_try: Some(10_000), next_run: Some(10_100), ..Default::default() });
        statuses.save(&state).unwrap();
        set_interval(&mut state, 30).unwrap();
        let s = Statuses::load(&state);
        assert_eq!(s.folders["a"].next_run, Some(10_000 + 1800));
        assert_eq!(s.folders["b"].next_run, Some(10_100), "an earlier time stays");
        assert_eq!(state.config.backup_interval_secs, Some(1800));
    }

    #[test]
    fn a_folder_looks_in_this_devices_other_folders() {
        let f = |p: &str| FolderConfig { path: PathBuf::from(p), skip: Vec::new(), builtin_skips: true };
        let folders = [f("/home/me/Documents"), f("/home/me/Photos"), f("/mnt/usb/Archive")];
        assert_eq!(
            dedup_also(&folders, Path::new("/home/me/Photos")),
            [PathBuf::from("/home/me/Documents"), PathBuf::from("/mnt/usb/Archive")]
        );
        // A one-off backup of a folder not in the list looks in all of them.
        assert_eq!(dedup_also(&folders, Path::new("/tmp/once")).len(), 3);
    }

    #[test]
    fn retention_follows_stars() {
        assert_eq!((keep_days(1), keep_days(2), keep_days(3), keep_days(5)), (14, 14, 30, 30));
    }

    #[test]
    fn a_slow_processor_compresses_at_level_1() {
        assert_eq!(level_for(15.0), 1, "a Pi Zero 2 W");
        assert_eq!(level_for(49.9), 1);
        assert_eq!(level_for(50.0), 3);
        assert_eq!(level_for(250.0), 3, "Intel and AMD");
    }

    /// Calibrates [`compress_speed`]'s sample against a real corpus:
    /// `cargo test --release -p sparepact-agent compress_speed_of_this_machine -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn compress_speed_of_this_machine() {
        println!("sample at level 3: {:.0} MB/s -> level {}", compress_speed(), level_for(compress_speed()));
    }

    #[test]
    fn folder_config_defaults_to_the_builtin_skip_list() {
        let f: FolderConfig = serde_json::from_str(r#"{"path":"/home/me/Documents"}"#).unwrap();
        assert!(f.builtin_skips && f.skip.is_empty());
        let o = options(&f);
        assert!(o.builtin_skips && o.checkpoint_bytes > 0 && o.checkpoint_secs > 0);
        assert!(o.dedup_history && o.dedup_devices, "earlier and other devices' backups are searched");
        // An older config without folders still loads.
        let c: crate::state::Config = serde_json::from_str(
            r#"{"coordinator":"c","account_id":"a","device_id":"d","name":"n","can_backup":true,"can_donate":false,"offered_bytes":0}"#,
        )
        .unwrap();
        assert!(c.folders.is_empty() && c.backup_interval_secs.is_none());
    }

    #[test]
    fn over_the_allowance_in_plain_words() {
        let e = anyhow::anyhow!("coordinator: POST /v0/placements -> 403: over your allowance: backups use 4.80 GB of 5.00 GB; donate more space");
        assert_eq!(plain(&e), "over your allowance (backups use 4.80 GB of 5.00 GB): donate more space or free some up to back up more");
    }

    #[test]
    fn a_full_network_in_plain_words() {
        let e = anyhow::anyhow!("coordinator: POST /v0/placements -> 503 Service Unavailable: the network is nearly full: new blocks wait until there is more room; what is stored already is safe");
        assert!(plain(&e).starts_with("the network is nearly full"), "{}", plain(&e));
        // Any other 503 still means donors.
        assert!(plain(&anyhow::anyhow!("coordinator: POST /v0/placements -> 503: placed 9 of 16")).starts_with("not enough donors"));
    }

    #[test]
    fn common_errors_in_plain_words() {
        let e = anyhow::anyhow!("coordinator: POST /v0/placements -> 403: new backups are paused: this account has a strike");
        assert!(plain(&e).starts_with("new backups are paused"));
        let e = anyhow::anyhow!("another backup or prune is running (123 backup)");
        assert!(plain(&e).contains("try again in a few minutes"));
        let e = anyhow::anyhow!("{} (Permission denied (os error 13))", sparepact_backup::backup::UNREADABLE_FOLDER);
        assert!(plain(&e).starts_with("Sparepact can't read this folder, so it wasn't backed up ("), "{}", plain(&e));
        assert!(plain(&e).ends_with("earlier backups are kept"));
    }

    fn header(source: &str, device: Option<&str>) -> SnapshotHeader {
        let mut h: SnapshotHeader = serde_json::from_value(serde_json::json!({
            "format": 1, "id": "x", "created": 1, "source": source, "parent": null,
            "root": {"block": "b", "offset": 0, "len": 0, "hash": "h"},
            "files": 1, "dirs": 1, "bytes": 1, "skipped": []
        }))
        .unwrap();
        h.device = device.map(str::to_string);
        h
    }

    /// Only this device's folders it no longer backs up and removed devices'
    /// folders may be deleted (research/delete-folder-backups.md): a backup
    /// reuses its own device's and unmarked snapshots without pinning.
    #[test]
    fn only_folders_nothing_can_build_on_may_be_deleted() {
        let t = tempfile::tempdir().unwrap();
        let kept = t.path().join("kept");
        fs::create_dir_all(&kept).unwrap();
        let mut state = State::create(&t.path().join("state"), crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        state.config.folders = vec![FolderConfig { path: kept.clone(), skip: Vec::new(), builtin_skips: true }];
        let me = state.config.device_id.clone();
        let kept_src = kept.canonicalize().unwrap().to_string_lossy().into_owned();
        // Windows canonical paths carry the prefix already: test both forms.
        let plain_src = kept_src.strip_prefix(r"\\?\").unwrap_or(&kept_src).to_string();
        let devices: HashSet<String> = [me.clone(), "laptop".to_string()].into();
        let may = |src: &str, dev: Option<&str>| may_forget(&state, src, dev, &devices);

        assert_eq!(may(&kept_src, Some(&me)), Err(CantForget::BackedUpHere));
        // With and without the Windows prefix (a backup names it, the config
        // may not, as when its drive is away).
        assert_eq!(may(&plain_src, Some(&me)), Err(CantForget::BackedUpHere));
        assert_eq!(may(&format!(r"\\?\{plain_src}"), Some(&me)), Err(CantForget::BackedUpHere));
        assert_eq!(may("/home/me/Gone", Some(&me)), Ok(()));
        assert_eq!(may("/home/me/Gone", Some("laptop")), Err(CantForget::OtherDevice("laptop".into())));
        assert_eq!(may("/home/me/Gone", Some("removed")), Ok(()));
        assert_eq!(may("/home/me/Gone", None), Err(CantForget::Unmarked));

        let headers = [
            header("/home/me/Gone", Some(&me)),
            header("/home/me/Gone", Some(&me)),
            header(&kept_src, Some(&me)),
            header("/home/me/Gone", Some("laptop")),
            header("/home/me/Gone", Some("removed")),
            header("/home/me/Old", None),
        ];
        // Folders, not versions: this device's Gone and the removed device's.
        assert_eq!(forgettable(&state, &headers, &devices), 2);
        assert!(cant_forget_text(&CantForget::OtherDevice("laptop-1234567".into()), Some("Old laptop")).starts_with("Old laptop backs this folder up"));
    }

    /// The cleanup after a delete never keeps less than the daily one would:
    /// the longest retention when the standing isn't known.
    #[test]
    fn a_delete_cleans_up_with_the_accounts_retention_or_the_longest() {
        assert_eq!(forget_keep_days(None), LONGEST_KEEP_DAYS);
        let st = |stars| sparepact_protocol::Standing { stars, ..Default::default() };
        assert_eq!(forget_keep_days(Some(&st(1))), 14);
        assert_eq!(forget_keep_days(Some(&st(3))), 30);
        let t = tempfile::tempdir().unwrap();
        assert_eq!(load_forgettable(t.path()), None);
        save_forgettable(t.path(), 3);
        assert_eq!(load_forgettable(t.path()), Some(3));
    }
}

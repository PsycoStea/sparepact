//! Measured piece transfers, reported to the coordinator with the check-ins
//! (docs/research/bandwidth-limits.md §5). Owners report what they measured
//! for each donor; donors never report their own speed. Transfers this
//! device's own limits slowed down say little about the other side and are
//! left out.
//!
//! The service sends what it measured itself. A one-off command (a backup
//! or restore run by hand) leaves its measurements in `transfers.jsonl` for
//! the service's next check-in.
//!
//! Connections are counted too (docs/research/router-types.md): did each
//! one this device opened ever go direct, and how long that took. A
//! connection can last hours and carry fetches and stores, so it's counted
//! once, when it closes, in that hour, under the kind of its first transfer.
//! One that carried no transfer isn't counted.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::Mutex,
    time::Instant,
};

use futures::StreamExt;
use iroh::endpoint::{Connection, PathEvent};
use sparepact_protocol::{MAX_TRANSFER_REPORTS, TransferReport, transfer_kind};

use crate::{limits::Dir, pieces::Transfer};

type Key = (String, &'static str, i64);

static PENDING: Mutex<BTreeMap<Key, TransferReport>> = Mutex::new(BTreeMap::new());

/// Bounds memory if the coordinator can't be reached for a long time.
const MAX_PENDING: usize = 10_000;
const FILE: &str = "transfers.jsonl";
const SENDING: &str = "transfers.sending";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn kind_key(kind: &str) -> &'static str {
    if kind == transfer_kind::STORE { transfer_kind::STORE } else { transfer_kind::FETCH }
}

fn add(map: &mut BTreeMap<Key, TransferReport>, r: TransferReport) {
    let key = (r.device_id.clone(), kind_key(&r.kind), r.hour);
    if map.len() >= MAX_PENDING && !map.contains_key(&key) {
        return;
    }
    match map.get_mut(&key) {
        Some(s) => {
            s.transfers += r.transfers;
            s.bytes += r.bytes;
            s.ms += r.ms;
            s.relayed += r.relayed;
            s.concurrent += r.concurrent;
            s.busy_ms += r.busy_ms;
            s.conns += r.conns;
            s.conns_direct += r.conns_direct;
            s.direct_after_ms += r.direct_after_ms;
        }
        None => {
            map.insert(key, r);
        }
    }
}

/// Counts a transfer this device started (called by the piece protocol).
pub fn record(t: &Transfer) {
    if t.limited || t.ms == 0 {
        return;
    }
    let kind = match t.dir {
        Dir::Down => transfer_kind::FETCH,
        Dir::Up => transfer_kind::STORE,
    };
    add(
        &mut PENDING.lock().unwrap(),
        TransferReport {
            device_id: t.device.clone(),
            kind: kind.into(),
            hour: now() / 3600,
            transfers: 1,
            bytes: t.bytes,
            ms: t.ms,
            relayed: u32::from(t.relayed),
            concurrent: t.concurrent as u64,
            busy_ms: t.busy_ms,
            conns: 0,
            conns_direct: 0,
            direct_after_ms: 0,
        },
    );
}

/// A connection this device opened, until it closes.
struct Watched {
    device: String,
    kind: Option<&'static str>,
    started: Instant,
    direct_after_ms: Option<u64>,
}

/// Open connections by `Connection::stable_id`.
static CONNS: Mutex<Option<HashMap<usize, Watched>>> = Mutex::new(None);

fn with_conns<R>(f: impl FnOnce(&mut HashMap<usize, Watched>) -> R) -> R {
    f(CONNS.lock().unwrap().get_or_insert_with(HashMap::new))
}

fn direct_now(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| p.is_selected() && !p.is_relay())
}

fn mark_direct(id: usize) {
    with_conns(|c| {
        if let Some(w) = c.get_mut(&id)
            && w.direct_after_ms.is_none()
        {
            w.direct_after_ms = Some(w.started.elapsed().as_millis() as u64);
        }
    });
}

/// Counts a connection this device just opened: whether it goes direct,
/// until it closes. Needs a tokio runtime.
pub fn watch(conn: &Connection) {
    let id = conn.stable_id();
    with_conns(|c| {
        c.insert(
            id,
            Watched {
                device: hex::encode(conn.remote_id().as_bytes()),
                kind: None,
                started: Instant::now(),
                direct_after_ms: direct_now(conn).then_some(0),
            },
        )
    });
    // The event stream doesn't keep the connection open, and ends when it closes.
    let mut events = conn.path_events();
    let weak = conn.weak_handle();
    tokio::spawn(async move {
        while let Some(ev) = events.next().await {
            match ev {
                PathEvent::Selected { remote_addr, .. } if remote_addr.is_ip() => mark_direct(id),
                PathEvent::Lagged { .. } if weak.upgrade().is_some_and(|c| direct_now(&c)) => mark_direct(id),
                _ => {}
            }
        }
        finish(id);
    });
}

/// The first transfer on a connection decides its kind.
pub fn note_kind(conn: &Connection, kind: &'static str) {
    with_conns(|c| {
        if let Some(w) = c.get_mut(&conn.stable_id())
            && w.kind.is_none()
        {
            w.kind = Some(kind);
        }
    });
}

fn report_conn(w: Watched) {
    let Some(kind) = w.kind else { return };
    add(
        &mut PENDING.lock().unwrap(),
        TransferReport {
            device_id: w.device,
            kind: kind.into(),
            hour: now() / 3600,
            transfers: 0,
            bytes: 0,
            ms: 0,
            relayed: 0,
            concurrent: 0,
            busy_ms: 0,
            conns: 1,
            conns_direct: u32::from(w.direct_after_ms.is_some()),
            direct_after_ms: w.direct_after_ms.unwrap_or(0),
        },
    );
}

fn finish(id: usize) {
    if let Some(w) = with_conns(|c| c.remove(&id)) {
        report_conn(w);
    }
}

/// A one-off command is ending: its connections close with it.
fn finish_all() {
    let all: Vec<Watched> = with_conns(|c| c.drain().map(|(_, w)| w).collect());
    for w in all {
        report_conn(w);
    }
}

fn take_pending() -> Vec<TransferReport> {
    std::mem::take(&mut *PENDING.lock().unwrap()).into_values().collect()
}

fn append(dir: &Path, reports: &[TransferReport]) -> std::io::Result<()> {
    if reports.is_empty() {
        return Ok(());
    }
    let mut buf = Vec::new();
    for r in reports {
        serde_json::to_writer(&mut buf, r)?;
        buf.push(b'\n');
    }
    OpenOptions::new().create(true).append(true).open(dir.join(FILE))?.write_all(&buf)
}

/// A one-off command leaves what it measured for the service.
pub fn save(dir: &Path) {
    finish_all();
    if dir.join("config.json").exists() {
        let _ = append(dir, &take_pending());
    }
}

/// For a check-in: what this process measured, plus what other processes
/// left. At most `MAX_TRANSFER_REPORTS`, the newest; the rest stay for the next.
pub fn take(dir: &Path) -> Vec<TransferReport> {
    let mut map = BTreeMap::new();
    for r in take_pending() {
        add(&mut map, r);
    }
    // Leftovers from a check-in that didn't finish, then the file.
    let sending = dir.join(SENDING);
    let mut text = fs::read_to_string(&sending).unwrap_or_default();
    let _ = fs::remove_file(&sending);
    if fs::rename(dir.join(FILE), &sending).is_ok() {
        text.push_str(&fs::read_to_string(&sending).unwrap_or_default());
        let _ = fs::remove_file(&sending);
    }
    for line in text.lines() {
        if let Ok(r) = serde_json::from_str::<TransferReport>(line) {
            add(&mut map, r);
        }
    }
    let mut all: Vec<TransferReport> = map.into_values().collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.hour));
    if all.len() > MAX_TRANSFER_REPORTS {
        let rest = all.split_off(MAX_TRANSFER_REPORTS);
        let _ = append(dir, &rest);
    }
    all
}

/// The check-in failed: keep them for the next one.
pub fn put_back(dir: &Path, reports: Vec<TransferReport>) {
    let _ = append(dir, &reports);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(device: &str, dir: Dir, bytes: u64, ms: u64, limited: bool) -> Transfer {
        Transfer { device: device.into(), dir, bytes, ms, relayed: false, concurrent: 2, busy_ms: ms / 2, limited }
    }

    #[test]
    fn measured_transfers_add_up_and_wait_for_a_check_in() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("config.json"), "{}").unwrap();
        // Other tests' transfers go into the same list.
        let take = |dir: &Path| -> Vec<TransferReport> { take(dir).into_iter().filter(|r| r.device_id.len() == 2).collect() };
        record(&t("aa", Dir::Down, 1000, 10, false));
        record(&t("aa", Dir::Down, 3000, 30, false));
        record(&t("aa", Dir::Up, 500, 5, false));
        record(&t("bb", Dir::Down, 9999, 1, true)); // slowed by our own limit: left out
        // A one-off command saves them; the service picks them up, with its own.
        save(tmp.path());
        record(&t("aa", Dir::Down, 1000, 10, false));
        let r = take(tmp.path());
        assert_eq!(r.len(), 2, "{r:?}");
        let fetch = r.iter().find(|r| r.kind == "fetch").unwrap();
        assert_eq!((fetch.transfers, fetch.bytes, fetch.ms, fetch.concurrent, fetch.busy_ms), (3, 5000, 50, 6, 25));
        assert!(take(tmp.path()).is_empty(), "sent once");
        // A failed check-in keeps them.
        put_back(tmp.path(), r);
        assert_eq!(take(tmp.path()).len(), 2);
    }
}

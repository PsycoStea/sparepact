//! Measured piece transfers, reported to the coordinator with the check-ins
//! (docs/research/bandwidth-limits.md §5). Owners report what they measured
//! for each donor; donors never report their own speed. Transfers this
//! device's own limits slowed down say little about the other side and are
//! left out.
//!
//! The service sends what it measured itself. A one-off command (a backup
//! or restore run by hand) leaves its measurements in `transfers.jsonl` for
//! the service's next check-in.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::Mutex,
};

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
        },
    );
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

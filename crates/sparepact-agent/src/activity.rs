//! A short list of what Sparepact did on this device, for Home's "Recent
//! activity" and the Log screen (design/DESIGN.md, Round 4).
//!
//! One JSON line per event in `activity.jsonl` in the state folder. Only
//! names the app already shows go in (a folder, a device, the file or folder
//! chosen in a restore); never keys or file contents. The list is kept short: past [`TRIM_AT`] bytes the oldest lines are
//! dropped, leaving the newest [`KEEP`].
//!
//! The writers all run in the service's own process (the backup loop and the
//! app's pages), so a process-wide lock keeps a trim from racing an append.
//! A device that upgraded has no file yet: [`recent`] starts it from what the
//! per-folder status already records, so Home isn't empty.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};

const FILE: &str = "activity.jsonl";
/// Lines kept after a trim.
const KEEP: usize = 200;
/// The file size that triggers a trim.
const TRIM_AT: u64 = 64 * 1024;

static LOCK: Mutex<()> = Mutex::new(());

/// What kind of thing happened: picks the icon and the colour of the line.
pub const BACKUP: &str = "backup";
pub const WARN: &str = "warn";
pub const RESTORE: &str = "restore";
pub const DEVICE: &str = "device";
pub const KIT: &str = "kit";
pub const FOLDER: &str = "folder";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub at: i64,
    pub kind: String,
    /// Plain text (escaped when drawn).
    pub text: String,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Adds an event now. Best effort: a list that can't be written must never
/// fail a backup.
pub fn note(dir: &Path, kind: &str, text: &str) {
    let _ = must_note(dir, kind, text);
}

/// [`note`], for what the user must be able to read before it is done.
pub fn must_note(dir: &Path, kind: &str, text: &str) -> std::io::Result<()> {
    append(dir, &Event { at: now(), kind: kind.into(), text: text.into() })
}

fn append(dir: &Path, e: &Event) -> std::io::Result<()> {
    let mut line = serde_json::to_string(e)?;
    line.push('\n');
    let _guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let p = path(dir);
    // One write call per line, so a crash leaves at most one cut line, which
    // `read` skips.
    let wrote = std::fs::OpenOptions::new().create(true).append(true).open(&p).and_then(|mut f| f.write_all(line.as_bytes()));
    if wrote.is_ok() && std::fs::metadata(&p).is_ok_and(|m| m.len() > TRIM_AT) {
        trim(&p);
    }
    wrote
}

/// Keeps the newest [`KEEP`] lines (a temporary file, then a rename).
fn trim(p: &Path) {
    let Ok(text) = std::fs::read_to_string(p) else { return };
    let lines: Vec<&str> = text.lines().collect();
    let keep = &lines[lines.len().saturating_sub(KEEP)..];
    let tmp = p.with_extension("jsonl.tmp");
    let mut body = keep.join("\n");
    body.push('\n');
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, p);
    }
}

fn read(p: &Path) -> Vec<Event> {
    let Ok(text) = std::fs::read_to_string(p) else { return Vec::new() };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// The newest `n` events, newest first. `seed` is what an upgraded device
/// starts with, as (time, text) pairs; it is written once, when there is no
/// file yet.
pub fn recent(dir: &Path, n: usize, seed: impl FnOnce() -> Vec<(i64, String)>) -> Vec<Event> {
    let p = path(dir);
    if !p.exists() {
        let mut first = seed();
        first.sort_by_key(|(at, _)| *at);
        for (at, text) in first {
            let _ = append(dir, &Event { at, kind: BACKUP.into(), text });
        }
    }
    let mut all = read(&p);
    all.reverse();
    all.truncate(n);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!("sp-activity-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn newest_first_and_capped() {
        let d = tmp();
        for i in 0..5 {
            let _ = append(&d, &Event { at: 100 + i, kind: BACKUP.into(), text: format!("e{i}") });
        }
        let r = recent(&d, 3, Vec::new);
        assert_eq!(r.iter().map(|e| e.text.as_str()).collect::<Vec<_>>(), ["e4", "e3", "e2"]);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn trims_to_the_newest_lines() {
        let d = tmp();
        let text = "x".repeat(80);
        for i in 0..2000 {
            let _ = append(&d, &Event { at: i, kind: BACKUP.into(), text: format!("{i} {text}") });
        }
        let size = std::fs::metadata(path(&d)).unwrap().len();
        assert!(size <= TRIM_AT + 200, "kept growing: {size}");
        let all = read(&path(&d));
        assert!(all.len() >= KEEP && all.len() < 2000, "trimmed to about the newest {KEEP}: {}", all.len());
        assert_eq!(all.last().unwrap().at, 1999, "the newest line survives a trim");
        assert!(all.windows(2).all(|w| w[0].at < w[1].at), "order kept");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_cut_line_is_skipped_not_fatal() {
        let d = tmp();
        let _ = append(&d, &Event { at: 1, kind: BACKUP.into(), text: "ok".into() });
        let mut f = std::fs::OpenOptions::new().append(true).open(path(&d)).unwrap();
        f.write_all(b"{\"at\":2,\"kind\":\"bac").unwrap();
        let r = recent(&d, 10, Vec::new);
        assert_eq!(r.len(), 1);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn an_upgraded_device_starts_from_its_statuses_once() {
        let d = tmp();
        let r = recent(&d, 10, || vec![(10, "Backed up Documents".into()), (20, "Backed up Pictures".into())]);
        assert_eq!(r[0].text, "Backed up Pictures");
        // The second look doesn't seed again, even with a seed on offer.
        let r2 = recent(&d, 10, || vec![(30, "Backed up Desktop".into())]);
        assert_eq!(r2.len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }
}

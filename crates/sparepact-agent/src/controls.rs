//! What an admin set on this device from the coordinator (account control
//! P2b-2, docs/research/account-control-p2b.md): a speed cap, and a move to
//! another account. Both arrive in the (signed) check-in reply.
//!
//! The cap is kept in `controls.json`, a file only the service writes: the
//! user's own limits live in `config.json`, which the app and the `limits`
//! command rewrite, so writing the cap there could lose either change. The
//! limiter reads both every 15 seconds ([`crate::limits::start`]).
//!
//! A move changes the device's account in `config.json` (once) and, for a
//! device that backed up, turns its backups off: its backups are encrypted
//! with the old account's key and stay with the old account. Then the
//! service restarts, so everything that reads the config starts again on
//! the new one.

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sparepact_protocol::{DeviceRoles, SpeedCap};
use tracing::{info, warn};

use crate::{
    limits::Rate,
    state::State,
    state_file::{self, Content},
};

pub const FILE: &str = "controls.json";

/// A move by an admin, kept to tell the user.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Moved {
    pub at: i64,
    pub from_account: String,
    pub to_account: String,
    /// It backed up before: its backups stay with the old account.
    pub had_backups: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Controls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_cap: Option<SpeedCap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved: Option<Moved>,
}

impl Controls {
    pub fn load(dir: &Path) -> Controls {
        Self::read(dir).unwrap_or_default()
    }

    /// An error: it can't be read now. A limit that was set still counts, and
    /// nothing may be written over it.
    pub fn read(dir: &Path) -> std::io::Result<Controls> {
        Ok(if let Content::Good(c) = state_file::read(&dir.join(FILE))? { c } else { Controls::default() })
    }

    fn save(&self, dir: &Path) -> Result<()> {
        Ok(state_file::replace(&dir.join(FILE), &serde_json::to_vec_pretty(self)?)?)
    }

    /// The cap as a rate, while it lasts.
    pub fn cap_rate(&self, now: i64) -> Option<Rate> {
        let c = self.speed_cap.as_ref().filter(|c| c.until.is_none_or(|u| u > now))?;
        Some(Rate { up_kbps: c.up_kbps, down_kbps: c.down_kbps })
    }
}

/// What the service should do after a check-in.
#[derive(Debug, PartialEq, Eq)]
pub enum After {
    Nothing,
    /// The config changed (a move): restart to start again on it.
    Restart,
}

/// Applies the check-in's cap and device record. A move is written once:
/// after the restart the account matches and nothing more happens. A move
/// that can't be written (the config can't be saved) is retried at the next
/// check-in rather than restarting.
pub fn after_checkin(dir: &Path, cap: Option<&SpeedCap>, device: Option<&DeviceRoles>, now: i64) -> After {
    let mut c = match Controls::read(dir) {
        Ok(c) => c,
        Err(e) => {
            // The next check-in says it all again.
            warn!("{e}");
            return After::Nothing;
        }
    };
    if c.speed_cap.as_ref() != cap {
        match cap {
            Some(k) => info!(
                up = %crate::limits::mbps(k.up_kbps),
                down = %crate::limits::mbps(k.down_kbps),
                reason = %k.reason,
                "Sparepact limits this device's speed"
            ),
            None => info!("Sparepact's speed limit on this device ended"),
        }
        c.speed_cap = cap.cloned();
        if let Err(e) = c.save(dir) {
            warn!("saving the speed limit from Sparepact: {e:#}");
        }
        crate::limits::set_cap(c.cap_rate(now));
    }
    let Some(d) = device else { return After::Nothing };
    let Ok(state) = State::load(dir) else { return After::Nothing };
    if d.account_id == state.config.account_id || d.account_id.is_empty() {
        return After::Nothing;
    }
    let had_backups = state.config.can_backup;
    let from = state.config.account_id.clone();
    // Changed in the config as saved now (the app may have changed it).
    if let Err(e) = state.update_saved_config(|cfg| {
        cfg.account_id = d.account_id.clone();
        cfg.can_backup = cfg.can_backup && d.can_backup;
    }) {
        warn!("Sparepact moved this device to another account, but its settings couldn't be saved: {e:#}");
        return After::Nothing;
    }
    c.moved = Some(Moved { at: now, from_account: from.clone(), to_account: d.account_id.clone(), had_backups: had_backups && !d.can_backup });
    if let Err(e) = c.save(dir) {
        warn!("saving the move: {e:#}");
    }
    warn!(from = %short(&from), to = %short(&d.account_id), "{}", moved_line(c.moved.as_ref().unwrap()));
    After::Restart
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// The move in plain words (status, the app's Home, the log).
pub fn moved_line(m: &Moved) -> String {
    if m.had_backups {
        format!(
            "Sparepact moved this device to another account ({}). Backups are off: its earlier backups stay with the old account ({}).",
            short(&m.to_account),
            short(&m.from_account)
        )
    } else {
        format!("Sparepact moved this device to another account ({}). It shares space for that account now.", short(&m.to_account))
    }
}

/// The cap in plain words, while it lasts.
pub fn cap_line(c: &Controls, now: i64) -> Option<String> {
    let k = c.speed_cap.as_ref().filter(|k| k.until.is_none_or(|u| u > now))?;
    let dirs: Vec<String> = [("upload", k.up_kbps), ("download", k.down_kbps)]
        .iter()
        .filter_map(|(d, v)| v.map(|v| format!("{d} {}", crate::limits::mbps(Some(v)))))
        .collect();
    let until = k.until.map_or(String::new(), |u| format!(" for {}", crate::standing::days(u - now)));
    let why = if k.reason.is_empty() { String::new() } else { format!(": {}", k.reason) };
    Some(format!("Limited by Sparepact to {}{until}{why}", dirs.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device_in(dir: &Path, account: &str, backup: bool) {
        let cfg = format!(
            r#"{{"coordinator":"c","account_id":"{account}","device_id":"d","name":"n","can_backup":{backup},"can_donate":true,"offered_bytes":0}}"#
        );
        std::fs::write(dir.join("config.json"), cfg).unwrap();
    }

    fn roles(account: &str, backup: bool) -> DeviceRoles {
        DeviceRoles { account_id: account.into(), can_backup: backup, can_donate: true }
    }

    /// In use by another program: the limit isn't forgotten, and nothing is
    /// written over it.
    #[cfg(unix)]
    #[test]
    fn controls_in_use_are_kept() {
        use crate::state_file::tests::lock;
        let d = tempfile::tempdir().unwrap();
        device_in(d.path(), "aaaaaaaa11", true);
        let file = d.path().join(FILE);
        let cap = SpeedCap { up_kbps: Some(9), down_kbps: None, until: None, reason: "x".into() };
        Controls { speed_cap: Some(cap.clone()), moved: None }.save(d.path()).unwrap();
        let was = std::fs::read(&file).unwrap();
        lock(&file, true);
        let r = after_checkin(d.path(), Some(&SpeedCap { up_kbps: Some(8), ..cap.clone() }), Some(&roles("bbbbbbbb22", false)), 20);
        lock(&file, false);
        assert_eq!((std::fs::read(&file).unwrap(), r), (was, After::Nothing));
        assert_eq!(after_checkin(d.path(), Some(&cap), Some(&roles("bbbbbbbb22", false)), 30), After::Restart, "at the next check-in");
    }

    #[test]
    fn a_move_changes_the_account_once_and_turns_backups_off() {
        let d = tempfile::tempdir().unwrap();
        device_in(d.path(), "aaaaaaaa11", true);
        // Same account: nothing to do (also after the restart).
        assert_eq!(after_checkin(d.path(), None, Some(&roles("aaaaaaaa11", true)), 10), After::Nothing);
        assert_eq!(after_checkin(d.path(), None, Some(&roles("bbbbbbbb22", false)), 20), After::Restart);
        let s = State::load(d.path()).unwrap();
        assert_eq!((s.config.account_id.as_str(), s.config.can_backup), ("bbbbbbbb22", false));
        let m = Controls::load(d.path()).moved.unwrap();
        assert!(m.had_backups && moved_line(&m).contains("Backups are off"), "{m:?}");
        assert_eq!(after_checkin(d.path(), None, Some(&roles("bbbbbbbb22", false)), 30), After::Nothing, "once");
        // Older coordinators send no record: nothing changes.
        assert_eq!(after_checkin(d.path(), None, None, 40), After::Nothing);
    }

    #[test]
    fn a_donate_only_move_says_so_without_backups() {
        let d = tempfile::tempdir().unwrap();
        device_in(d.path(), "aaaaaaaa11", false);
        assert_eq!(after_checkin(d.path(), None, Some(&roles("bbbbbbbb22", false)), 20), After::Restart);
        let m = Controls::load(d.path()).moved.unwrap();
        assert!(!m.had_backups && moved_line(&m).contains("shares space for that account"), "{m:?}");
    }

    #[test]
    fn a_cap_is_kept_until_it_ends_or_is_lifted() {
        let d = tempfile::tempdir().unwrap();
        device_in(d.path(), "a", false);
        let cap = SpeedCap { up_kbps: Some(5_000), down_kbps: None, until: Some(100), reason: "AR-1".into() };
        after_checkin(d.path(), Some(&cap), None, 10);
        let c = Controls::load(d.path());
        assert_eq!(c.cap_rate(50), Some(Rate { up_kbps: Some(5_000), down_kbps: None }));
        assert_eq!(c.cap_rate(100), None, "ended");
        assert!(cap_line(&c, 50).unwrap().starts_with("Limited by Sparepact to upload 5 Mbps"));
        after_checkin(d.path(), None, None, 20);
        assert_eq!(Controls::load(d.path()).speed_cap, None, "lifted");
    }
}

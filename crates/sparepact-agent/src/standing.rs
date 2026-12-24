//! An account's standing (stars, strikes, warnings, pauses) in plain words,
//! for `status` and the service log (docs/research/stars-and-penalties.md §6).

use sparepact_protocol::Standing;

/// The account's pending changes from the service's last check-in (the
/// check-in reply carries them). This process's memory only: the tray's
/// status reads the pending deletion from here instead of asking the
/// coordinator every few seconds. `None` before the first check-in.
static LAST_PENDING: std::sync::Mutex<Option<Vec<sparepact_protocol::PendingChange>>> = std::sync::Mutex::new(None);

pub fn remember_pending(list: &[sparepact_protocol::PendingChange]) {
    *LAST_PENDING.lock().unwrap() = Some(list.to_vec());
}

/// The account's deletion, if the last check-in said one is pending.
pub fn pending_deletion() -> Option<sparepact_protocol::PendingChange> {
    LAST_PENDING.lock().unwrap().as_ref()?.iter().find(|p| p.kind == sparepact_protocol::change::DELETE_ACCOUNT).cloned()
}

pub(crate) fn days(secs: i64) -> String {
    let d = secs.max(0) as f64 / 86_400.0;
    if d >= 1.0 { format!("{d:.0} days") } else { format!("{:.0} hours", secs.max(0) as f64 / 3600.0) }
}

/// A size for reading: MB below a gigabyte, so small backups don't show 0.00 GB.
pub fn size(b: u64) -> String {
    match b {
        0 => "0 GB".into(),
        1..1_000_000 => "under 1 MB".into(),
        1_000_000..1_000_000_000 => format!("{:.0} MB", b as f64 / 1e6),
        _ => format!("{:.2} GB", b as f64 / 1e9),
    }
}

/// While a new device's donated space still ramps up: backups above today's
/// allowance but within what it grows to are building up, not over
/// (docs/research/allowance-ramp.md). The full allowance and when the ramp
/// ends.
pub fn building(st: &Standing) -> Option<(u64, i64)> {
    let (full, ends) = (st.allowance_full_bytes?, st.ramp_ends_at?);
    (st.over_since.is_none() && st.used_bytes > st.allowance_bytes && st.used_bytes <= full).then_some((full, ends))
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// A warning in words, by where it comes from: an uptime one lifts if
/// uptime recovers; one from Sparepact becomes a strike unless Sparepact
/// clears it (account-control.md P1).
pub fn warning_text(w: &sparepact_protocol::StarWarning, now: i64) -> String {
    match (w.uptime(), w.by_sparepact()) {
        (false, _) => format!("{}: a strike in {} (★{}) unless Sparepact clears it first", w.reason, days(w.at - now), w.drops_to),
        (true, true) => format!(
            "{}: drops to ★{} in {}; the uptime part lifts if it recovers, the warning from Sparepact only if Sparepact clears it",
            w.reason,
            w.drops_to,
            days(w.at - now)
        ),
        (true, false) => format!("{}: drops to ★{} in {} unless it recovers", w.reason, w.drops_to, days(w.at - now)),
    }
}

/// The network is nearly full (docs/research/storage-rules.md): nothing the
/// account did, and nothing it can fix by itself.
pub const NETWORK_FULL: &str =
    "the network is nearly full: new backups wait until there is room again (what you have backed up is safe, and restores work)";

/// One headline plus the things holding the account back, each a line.
pub fn describe(st: &Standing, this_device: &str, now: i64) -> Vec<String> {
    let stars = "★".repeat(usize::from(st.stars.clamp(1, 5)));
    let mut out = vec![if st.donating {
        let uptime = if st.uptime_unknown {
            "uptime not known yet: new devices count after their first day".to_string()
        } else {
            format!("uptime {}%", st.uptime_pct)
        };
        format!("{stars} (★{} earned, {uptime}): up to {} backup devices, ratio {}", st.earned, st.backup_device_limit, st.ratio)
    } else {
        format!("{stars} (not donating: donate space to earn stars)")
    }];
    if let Some(p) = &st.pinned {
        let until = p.until.map_or(String::new(), |u| format!(" for {}", days(u - now)));
        out.push(format!("stars set by Sparepact{until}: they don't grow or drop by themselves meanwhile (strikes still count)"));
    }
    if st.used_bytes > 0 || st.allowance_bytes > 0 {
        let mut line = format!("Backups: {} of {}", size(st.used_bytes), size(st.allowance_bytes));
        if st.credited_bytes > 0 {
            line.push_str(&format!(" (donated space earning credit {}, ratio {})", size(st.credited_bytes), st.ratio));
        }
        if st.bonus_bytes > 0 {
            line.push_str(&format!(", incl. a {} bonus", size(st.bonus_bytes)));
        }
        out.push(line);
    } else if !st.donating {
        out.push("Backups: no allowance yet: donate space (or ask the admin) to back up".into());
    }
    if let Some((full, ends)) = building(st) {
        out.push(format!(
            "allowance building up: up to {} in {} as donated space counts in; {}",
            size(full),
            days(ends - now),
            if st.credit_enforced == Some(false) { "backups carry on" } else { "new backups above it wait until it has grown" }
        ));
    }
    if st.over_since.is_some() && st.credit_enforced == Some(false) {
        out.push("over the allowance, not enforced yet: backups carry on and nothing is trimmed; donate more space to stay within it".into());
    }
    if let Some(g) = st.grace_ends {
        out.push(if g > now {
            format!(
                "! over the allowance: new backups are paused; old versions and deleted files are trimmed in {} unless you donate more or free some up",
                days(g - now)
            )
        } else {
            "! over the allowance for the whole grace period: old versions and deleted files are being trimmed (latest backups are kept)".into()
        });
    }
    if st.download_cap_bytes > 0 {
        let mut line = format!("Downloads: {} of {} in the last 30 days", size(st.downloaded_bytes), size(st.download_cap_bytes));
        if st.download_extra_bytes > 0 {
            line.push_str(&format!(", incl. {} extra", size(st.download_extra_bytes)));
        }
        out.push(line);
        if let Some(w) = download_warning(st, now) {
            out.push(format!("! {w}"));
        }
    }
    if !st.strikes.is_empty() {
        let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(", wearing off in {} if no new one", days(c - now)));
        out.push(format!("! {} strike(s) for lost data{clear}", st.strikes.len()));
        for s in &st.strikes {
            let who = if s.device_id == this_device { "this device".to_string() } else { format!("device {}", short(&s.device_id)) };
            out.push(format!("    {who}: {}", s.reason));
        }
    }
    if st.network_full_since.is_some() {
        out.push(format!("! {NETWORK_FULL}"));
    }
    if st.frozen {
        out.push("! new backups are paused until the strike wears off (restores and donating carry on)".into());
    }
    if let Some(w) = &st.warning {
        out.push(format!("! {}", warning_text(w, now)));
    }
    for p in &st.backups_paused {
        let who = if p.device_id == this_device { "this device".to_string() } else { format!("device {}", short(&p.device_id)) };
        let until = p.until.map_or(" until it's lifted".to_string(), |u| format!(" for {}", days(u - now)));
        out.push(format!("! new backups from {who} are paused by Sparepact{until}: {} (restores carry on)", p.reason));
    }
    for p in &st.paused {
        let who = if p.device_id == this_device { "this device".to_string() } else { format!("device {}", short(&p.device_id)) };
        let until = p.until.map_or_else(|| open_pause(p).to_string(), |u| format!("for {}", days(u - now)));
        out.push(format!("! {who} gets no new pieces {until}: {}", p.reason));
    }
    out
}

/// A donating pause with no end, in words: one Sparepact set lasts until
/// it's lifted (account-control-p3.md D4), the checks' own until they're
/// answered again.
pub(crate) fn open_pause(p: &sparepact_protocol::PausedDevice) -> &'static str {
    if p.by_sparepact { "until Sparepact lifts it" } else { "until its checks are answered again" }
}

/// At 80% of the download cap or more: a warning in plain words
/// (download-caps.md §4).
pub fn download_warning(st: &Standing, now: i64) -> Option<String> {
    let cap = st.download_cap_bytes;
    if cap == 0 || st.downloaded_bytes * 5 < cap * 4 {
        return None;
    }
    let more = st.download_frees_at.map_or(String::new(), |f| format!("; more becomes available in {}", days(f - now)));
    Some(if st.downloaded_bytes >= cap {
        format!("download cap reached: restoring file data is refused for now (backups carry on){more}")
    } else {
        format!("{} of {} downloaded in 30 days: near the download cap{more}", size(st.downloaded_bytes), size(cap))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::{PausedDevice, Strike};

    #[test]
    fn plain_words_for_a_troubled_account() {
        let st = Standing {
            stars: 1,
            earned: 1,
            donating: true,
            uptime_pct: 80,
            strikes: vec![Strike { device_id: "aaaaaaaabbbb".into(), at: 0, reason: "lost data (2 of 6 extra checks missing)".into() }],
            strikes_clear_at: Some(30 * 86_400),
            frozen: true,
            paused: vec![PausedDevice { device_id: "me".into(), until: None, reason: "missed or late storage checks".into(), by_sparepact: false }],
            backup_device_limit: 3,
            ratio: "2:1".into(),
            ..Default::default()
        };
        let lines = describe(&st, "me", 0);
        assert!(lines[0].starts_with("★ (★1 earned, uptime 80%)"), "{}", lines[0]);
        assert!(lines.iter().any(|l| l.contains("1 strike(s)") && l.contains("30 days")));
        assert!(lines.iter().any(|l| l.contains("device aaaaaaaa")));
        assert!(lines.iter().any(|l| l.contains("new backups are paused")));
        assert!(lines.iter().any(|l| l.starts_with("! this device gets no new pieces until")));
    }

    #[test]
    fn unknown_uptime_is_not_shown_as_zero() {
        let st = Standing { stars: 1, earned: 1, donating: true, uptime_unknown: true, backup_device_limit: 1, ratio: "1:1".into(), ..Default::default() };
        let line = &describe(&st, "me", 0)[0];
        assert_eq!(line, "★ (★1 earned, uptime not known yet: new devices count after their first day): up to 1 backup devices, ratio 1:1");
        // An older coordinator doesn't send the field: the uptime is shown.
        let old: Standing = serde_json::from_value(serde_json::json!({
            "stars": 1, "earned": 1, "donating": true, "donating_since": null, "uptime_pct": 0, "strikes": [],
            "strikes_clear_at": null, "warning": null, "frozen": false, "paused": [], "backup_device_limit": 1, "ratio": "1:1"
        }))
        .unwrap();
        assert!(!old.uptime_unknown);
        assert!(describe(&old, "me", 0)[0].contains("uptime 0%"));
    }

    #[test]
    fn credit_in_plain_words() {
        let mut st = Standing {
            stars: 1,
            earned: 1,
            donating: true,
            ratio: "2:1".into(),
            used_bytes: 3_200_000_000,
            allowance_bytes: 5_000_000_000,
            credited_bytes: 10_000_000_000,
            ..Default::default()
        };
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l == "Backups: 3.20 GB of 5.00 GB (donated space earning credit 10.00 GB, ratio 2:1)"), "{lines:?}");
        st.used_bytes = 6_000_000_000;
        st.over_since = Some(0);
        st.grace_ends = Some(30 * 86_400);
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l.starts_with("! over the allowance: new backups are paused") && l.contains("30 days")));
        // Only shown (enforcement off): no pause claimed, nothing trimmed.
        let shown = Standing { credit_enforced: Some(false), grace_ends: None, ..st.clone() };
        let lines = describe(&shown, "me", 0);
        assert!(lines.iter().any(|l| l.starts_with("over the allowance, not enforced yet")) && !lines.iter().any(|l| l.contains("paused")), "{lines:?}");
        let lines = describe(&Standing { donating: false, ..Default::default() }, "me", 0);
        assert!(lines.iter().any(|l| l.contains("no allowance yet")));
    }

    #[test]
    fn a_full_network_is_said_and_is_nobodys_fault() {
        let st = Standing { stars: 2, donating: true, ratio: "2:1".into(), network_full_since: Some(5), ..Default::default() };
        let lines = describe(&st, "me", 10);
        assert!(lines.iter().any(|l| l.contains("the network is nearly full") && l.contains("safe")), "{lines:?}");
        let calm = describe(&Standing { network_full_since: None, ..st }, "me", 10);
        assert!(!calm.iter().any(|l| l.contains("full")), "{calm:?}");
    }

    #[test]
    fn a_new_allowance_is_building_up_not_over() {
        let st = Standing {
            donating: true,
            ratio: "2:1".into(),
            used_bytes: 4_000_000_000,
            allowance_bytes: 700_000_000,
            allowance_full_bytes: Some(4_750_000_000),
            ramp_ends_at: Some(12 * 86_400),
            credit_enforced: Some(false),
            ..Default::default()
        };
        assert_eq!(building(&st), Some((4_750_000_000, 12 * 86_400)));
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l == "allowance building up: up to 4.75 GB in 12 days as donated space counts in; backups carry on"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("over the allowance")), "{lines:?}");
        let enforced = Standing { credit_enforced: Some(true), ..st.clone() };
        assert!(describe(&enforced, "me", 0).iter().any(|l| l.ends_with("new backups above it wait until it has grown")));
        // Within today's allowance, over the full figure, or no ramp sent: not building.
        assert_eq!(building(&Standing { used_bytes: 600_000_000, ..st.clone() }), None);
        assert_eq!(building(&Standing { used_bytes: 5_000_000_000, over_since: Some(0), ..st.clone() }), None);
        assert_eq!(building(&Standing { used_bytes: 5_000_000_000, ..st.clone() }), None);
        assert_eq!(building(&Standing { ramp_ends_at: None, ..st.clone() }), None);
    }

    #[test]
    fn download_cap_in_plain_words() {
        let mut st = Standing { downloaded_bytes: 1_000_000_000, download_cap_bytes: 5_000_000_000, ..Default::default() };
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l == "Downloads: 1.00 GB of 5.00 GB in the last 30 days"), "{lines:?}");
        assert!(download_warning(&st, 0).is_none());
        st.downloaded_bytes = 4_000_000_000;
        st.download_frees_at = Some(3 * 86_400);
        let w = download_warning(&st, 0).unwrap();
        assert!(w.contains("near the download cap") && w.contains("3 days"), "{w}");
        st.downloaded_bytes = 5_000_000_000;
        st.download_extra_bytes = 1_000_000_000;
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l.ends_with("incl. 1.00 GB extra")));
        assert!(lines.iter().any(|l| l.starts_with("! download cap reached")));
    }

    #[test]
    fn sparepacts_own_warnings_pins_and_backup_pauses_read_as_such() {
        use sparepact_protocol::{PausedDevice, Pinned, StarWarning, WARNING_BOTH, WARNING_SPAREPACT};
        let mut st: Standing = serde_json::from_value(serde_json::json!({
            "stars": 3, "earned": 3, "donating": true, "donating_since": 0, "uptime_pct": 99, "strikes": [],
            "strikes_clear_at": null, "warning": null, "frozen": false, "paused": [], "backup_device_limit": 4, "ratio": "2:1"
        }))
        .unwrap();
        let day = 86_400;
        st.warning = Some(StarWarning { drops_to: 2, at: 5 * day, reason: "Warning from Sparepact (AR-10)".into(), source: Some(WARNING_SPAREPACT.into()) });
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l.contains("AR-10): a strike in") && !l.contains("unless it recovers")), "{lines:?}");
        st.warning.as_mut().unwrap().source = Some(WARNING_BOTH.into());
        assert!(describe(&st, "me", 0).iter().any(|l| l.contains("the uptime part lifts if it recovers")));
        st.warning.as_mut().unwrap().source = None;
        assert!(describe(&st, "me", 0).iter().any(|l| l.ends_with("unless it recovers")), "older coordinators: uptime");
        st.warning = None;
        st.pinned = Some(Pinned { until: Some(3 * day) });
        st.backups_paused = vec![PausedDevice { device_id: "me".into(), until: Some(2 * day), reason: "AR-2".into(), by_sparepact: true }];
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l.starts_with("stars set by Sparepact for 3 days")), "{lines:?}");
        assert!(lines.iter().any(|l| l == "! new backups from this device are paused by Sparepact for 2 days: AR-2 (restores carry on)"), "{lines:?}");
        // Open-ended (from 0.2.44): until it's lifted, never "its checks".
        st.backups_paused[0].until = None;
        st.paused = vec![PausedDevice { device_id: "me".into(), until: None, reason: "paused by Sparepact: AR-3".into(), by_sparepact: true }];
        let lines = describe(&st, "me", 0);
        assert!(lines.iter().any(|l| l == "! new backups from this device are paused by Sparepact until it's lifted: AR-2 (restores carry on)"), "{lines:?}");
        assert!(lines.iter().any(|l| l == "! this device gets no new pieces until Sparepact lifts it: paused by Sparepact: AR-3"), "{lines:?}");
        st.paused[0].by_sparepact = false;
        assert!(describe(&st, "me", 0).iter().any(|l| l.ends_with("until its checks are answered again: paused by Sparepact: AR-3")));
    }
}

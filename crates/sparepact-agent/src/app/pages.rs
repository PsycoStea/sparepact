//! The app's screens (docs/research/app.md §3): Home, Folders, Restore,
//! Donating, Devices and Setup. Each calls the same library functions as the
//! commands, so the app and the CLI can't disagree.

use std::{
    collections::HashMap,
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::{
    Form,
    extract::{Path as UrlPath, Query, State as AxState},
    response::Response,
};
use serde::{Deserialize, de::DeserializeOwned};
use sparepact_backup::{Conflict, Keep, Kind, Node, SnapshotHeader, TreeReader, restore::utc, restore_choosing, scan};
use sparepact_protocol::{AccountStatus, DeviceList, LeaveStatus, LinkCode, PendingChange, RecoveryCodeSet, SetRecoveryCode, Standing, change};

use super::{Asking, Ctx, Job, Me, esc, html, level_name, see_other, shell, shell_bare, star_row};
use crate::{
    account_actions,
    autobackup,
    coord::Coordinator,
    donate::{self, LocationChange},
    limits::{self, Days, Rate},
    locations::{Locations, Reservation},
    recovery::Kit,
    setup::{self, NewDevice},
    standing::size,
    state::State,
};

const COORD_TIMEOUT: Duration = Duration::from_secs(8);

fn now() -> i64 {
    autobackup::now()
}

fn gb(b: u64) -> f64 {
    b as f64 / 1e9
}


fn ago(t: i64, at: i64) -> String {
    let d = (t - at).max(0);
    if d < 90 {
        "just now".into()
    } else if d < 3600 {
        format!("{} min ago", d / 60)
    } else if d < 172_800 {
        format!("{} h ago", d / 3600)
    } else {
        format!("{} days ago", d / 86_400)
    }
}

/// UTC "YYYY-MM-DD HH:MM" (no time-zone database needed).
pub fn when(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn load(ctx: &Ctx) -> Option<State> {
    setup::is_set_up(&ctx.dir).then(|| State::load(&ctx.dir).ok()).flatten()
}

fn coordinator(state: &State) -> Result<Coordinator> {
    Ok(Coordinator::new(&state.config.coordinator, state.device_key()?))
}

async fn coord_get<T: DeserializeOwned>(state: &State, path: &str) -> Result<T> {
    let c = coordinator(state)?;
    tokio::time::timeout(COORD_TIMEOUT, c.get(path)).await.context("the coordinator didn't answer in time")?
}

fn page(me: &Me, state: &State, title: &str, active: &str, inner: &str) -> Response {
    page_with(me, state, me.standing.as_ref(), title, active, inner)
}

/// [`page`] with a standing fresher than the service's last check-in. A
/// device that has left has no stars to show.
fn page_with(me: &Me, state: &State, standing: Option<&Standing>, title: &str, active: &str, inner: &str) -> Response {
    let standing = standing.filter(|_| state.config.left_at.is_none());
    html(shell(title, active, me, &state.config.name, state.config.can_backup, standing, inner))
}

/// A size as the app writes it (design/content.md): MB under a gigabyte, one
/// decimal under 100 GB, none above.
fn size_text(b: u64) -> String {
    let g = b as f64 / 1e9;
    match b {
        0 => "0\u{a0}GB".into(),
        1..1_000_000 => "under 1\u{a0}MB".into(),
        1_000_000..1_000_000_000 => format!("{:.0}\u{a0}MB", b as f64 / 1e6),
        _ if g < 100.0 => format!("{g:.1}\u{a0}GB"),
        _ => format!("{g:.0}\u{a0}GB"),
    }
}

/// A folder as Home names it: its last part.
fn folder_name(p: &Path) -> String {
    p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// "Back up 1 GB for every 2 GB donated" from a ratio like "2:1".
fn ratio_text(ratio: &str) -> String {
    let give = ratio.split(':').next().unwrap_or(ratio).trim();
    format!("Back up 1\u{a0}GB for every {}\u{a0}GB donated", esc(give))
}

/// The verdict's icon: the headline stays in the text colour, this carries
/// ok or bad.
fn mark(kind: &str) -> String {
    let inner = match kind {
        "ok" => r#"<path d="m12.5 20.5 5 5 10-11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
        "bad" => r#"<path d="M20 11v11M20 28v.5" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/>"#,
        "live" => r#"<path d="M20 27V13m-6 6 6-6 6 6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>"#,
        _ => r#"<path d="M20 13v14M13 20h14" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/>"#,
    };
    format!(
        r#"<svg class="mark mark-{kind} {kind}" viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="18" fill="none" stroke="currentColor" stroke-width="2"/>{inner}</svg>"#
    )
}

/// A state as a dot and coloured words.
fn st_tag(kind: &str, text: &str) -> String {
    format!(r#"<span class="st {kind}"><span class="dot"></span>{text}</span>"#)
}

/// A card for something that needs attention: `kind` is bad or warn,
/// `act` a link or form (HTML), `meta` HTML.
fn attention(kind: &str, title: &str, meta: &str, act: &str) -> String {
    let meta = if meta.is_empty() { String::new() } else { format!(r#"<p class="meta">{meta}</p>"#) };
    format!(r#"<div class="card"><div class="card-h"><p class="card-t {kind}">{}</p>{act}</div>{meta}</div>"#, esc(title))
}

fn link_button(href: &str, text: &str) -> String {
    format!(r#"<a class="button plain" href="{href}">{text}</a>"#)
}

/// Refuses a stale or forged form; otherwise runs `ok`.
macro_rules! checked {
    ($ctx:expr, $me:expr, $csrf:expr) => {
        if !$ctx.csrf_ok(&$me, &$csrf) {
            return html(shell_bare("Sparepact", "<p>That form is out of date. Go back and reload the page.</p>"));
        }
    };
}


fn csrf_input(me: &Me) -> String {
    format!(r#"<input type="hidden" name="csrf" value="{}">"#, esc(&me.csrf))
}

fn pending_text(p: &PendingChange, me: &str, t: i64) -> String {
    let short = |id: &str| id.get(..8).unwrap_or(id).to_string();
    let what = match p.kind.as_str() {
        change::REMOVE_DEVICE => {
            let d = p.device_id.as_deref().unwrap_or("?");
            if d == me { "remove <b>this device</b>".to_string() } else { format!("remove device {}", short(d)) }
        }
        change::NEW_RECOVERY_CODE => "replace the recovery kit".into(),
        change::DELETE_ACCOUNT => r#"<b class="bad">delete the account</b> and everything backed up"#.into(),
        k => esc(k),
    };
    let left = (p.effective_at - t).max(0);
    let by = if p.requested_by == me { "this device".to_string() } else { format!("device {}", short(&p.requested_by)) };
    format!("{what}, asked by {by}, in {:.0} h", left as f64 / 3600.0)
}

fn pending_rows(me: &Me, list: &[PendingChange], this: &str, t: i64) -> String {
    let mut h = String::new();
    for p in list {
        let cancel = if p.device_id.as_deref() == Some(this) {
            r#"<span class="muted">(only another device can cancel its own removal)</span>"#.to_string()
        } else {
            format!(
                r#"<form class="inline" method="post" action="/pending/cancel" onsubmit="return confirm('Cancel this change?')">{}<input type="hidden" name="id" value="{}"><button class="plain">Cancel</button></form>"#,
                csrf_input(me),
                esc(&p.id)
            )
        };
        write!(h, r#"<div class="card"><span class="warn">Pending:</span> {} {cancel}</div>"#, pending_text(p, this, t)).unwrap();
    }
    h
}

// ------------------------------------------------------------------ home

pub async fn home(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let cfg = &state.config;
    let left = cfg.left_at.is_some();
    // A device that has left was removed: the coordinator no longer answers it.
    let acct = if left { None } else { Some(coord_get::<AccountStatus>(&state, "/v0/account").await) };
    let leaving = match &acct {
        Some(Ok(_)) => coord_get::<DeviceList>(&state, "/v0/devices")
            .await
            .is_ok_and(|l| l.devices.iter().any(|d| d.device_id == cfg.device_id && d.leaving_since.is_some())),
        _ => false,
    };
    let account = acct.as_ref().and_then(|a| a.as_ref().ok());
    let standing = account.and_then(|a| a.standing.clone()).or_else(|| me.standing.clone());
    let statuses = autobackup::Statuses::load(&state);
    let folder = |f: &autobackup::FolderConfig| statuses.folders.get(&autobackup::folder_key(&f.path)).cloned().unwrap_or_default();
    let locs = cfg.can_donate.then(|| Locations::open(&state.donation_locations()));
    let job = ctx.job.lock().unwrap().clone();
    let running = job.as_ref().filter(|j| j.finished.is_none());

    // Problems, most serious first (design/content.md "Home: what wins the
    // verdict"); the first is the headline, the rest are cards.
    let mut bad: Vec<Problem> = Vec::new();
    if left {
        bad.push(Problem::new("This device has left the network", "You can turn Sparepact off or uninstall it.", ""));
    }
    if let Some(p) = account.and_then(|a| a.pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT)) {
        let title = format!("Account to be deleted on {} UTC", when(p.effective_at));
        bad.push(Problem::new(&title, "Everything backed up is deleted then. Any of your devices can cancel it.", &link_button("/devices", "Cancel it")));
    }
    if let Some(st) = &standing {
        if st.frozen {
            let title = "New backups are paused";
            bad.push(Problem::new(title, "A storage check failed with only one star left. Backups resume when the strike wears off; restores and donating carry on.", &link_button("/stars", "Details")));
        } else if let Some(g) = st.grace_ends {
            let title = "Over the backup allowance";
            let meta = if g > t {
                format!("New backups are paused. Old versions and deleted files are trimmed {} unless you donate more or free some up.", in_days(g - t))
            } else {
                "Old versions and deleted files are being trimmed; every folder's latest backup is kept.".into()
            };
            bad.push(Problem { verdict: "New backups are paused".into(), ..Problem::new(title, &esc(&meta), &link_button("/donating", "Donate more")) });
        }
    }
    let failed: Vec<_> = cfg.folders.iter().filter(|f| folder(f).last_error.is_some()).collect();
    for f in &failed {
        let st = folder(f);
        let title = format!("{} couldn't back up", folder_name(&f.path));
        let verdict = if failed.len() > 1 { format!("{} folders couldn't back up", failed.len()) } else { title.clone() };
        bad.push(Problem { verdict, ..Problem::new(&title, &esc(&capital(st.last_error.as_deref().unwrap_or(""))), &link_button("/folders", "Folders")) });
    }
    for l in locs.iter().flat_map(|l| l.locations()).filter(|l| !l.online) {
        let title = format!("Donating paused: {} is offline", l.dir.display());
        bad.push(Problem::new(&title, &esc(&capital(l.problem.as_deref().unwrap_or(""))), &link_button("/donating", "Donating")));
    }

    // Needs attention, never the headline.
    let mut warn = String::new();
    if let Some(st) = &standing {
        if let Some(w) = &st.warning {
            let meta = format!("{}: the account drops to {} {} unless it recovers. Keep your donating devices on and connected.", capital(&w.reason), level_name(w.drops_to), in_days(w.at - t));
            warn.push_str(&attention("warn", "A star is at risk", &esc(&meta), &link_button("/stars", "Details")));
        }
        if !st.strikes.is_empty() && !st.frozen {
            let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(" It wears off {} if no new one comes.", in_days(c - t)));
            warn.push_str(&attention("warn", &format!("{} strike for lost data", st.strikes.len()), &esc(&format!("One star less while it lasts.{clear}")), &link_button("/stars", "Details")));
        }
        for p in &st.paused {
            let who = if p.device_id == cfg.device_id { "This device".to_string() } else { format!("Device {}", p.device_id.get(..8).unwrap_or(&p.device_id)) };
            let until = p.until.map_or("until its checks are answered again".to_string(), |u| format!("for {}", in_days(u - t).trim_start_matches("in ")));
            warn.push_str(&attention("warn", &format!("{who} gets no new pieces"), &esc(&format!("{} {until}.", capital(&p.reason))), ""));
        }
        if let Some(w) = crate::standing::download_warning(st, t) {
            warn.push_str(&attention("warn", "Near the download limit", &esc(&capital(&w)), ""));
        }
    }
    if account.is_some_and(|a| !a.has_recovery_code) {
        warn.push_str(&attention("warn", "No recovery kit yet", "It's the only way back in if every device is lost.", &link_button("/devices", "Make one")));
    }
    for p in account.iter().flat_map(|a| a.pending.iter()).filter(|p| p.kind != change::DELETE_ACCOUNT) {
        let cancel = if p.device_id.as_deref() == Some(cfg.device_id.as_str()) {
            String::new()
        } else {
            format!(
                r#"<form method="post" action="/pending/cancel" onsubmit="return confirm('Cancel this change?')">{}<input type="hidden" name="id" value="{}"><button class="plain">Cancel</button></form>"#,
                csrf_input(&me),
                esc(&p.id)
            )
        };
        warn.push_str(&attention("warn", "Account change pending", &capital(&pending_text(p, &cfg.device_id, t)), &cancel));
    }
    if leaving {
        warn.push_str(&attention("warn", "This device is leaving the network", "Its pieces are being moved to other donors. Keep it on until that's done.", &link_button("/devices", "Progress")));
    }
    if let Some(Err(e)) = &acct {
        let title = if crate::coord::unreachable(e) { "Can't reach Sparepact's server".to_string() } else { format!("Couldn't get this account's details: {}", crate::coord::plain(e)) };
        warn.push_str(&attention("warn", &title, "Backups and donating carry on and catch up later.", ""));
    }
    for l in crate::update::describe(&state.dir, &cfg.updates, &cfg.coordinator, t) {
        if let Some(w) = l.strip_prefix("! ") {
            warn.push_str(&attention("warn", "Update problem", &esc(&capital(w)), &link_button("/devices", "Updates")));
        }
    }

    // The verdict.
    let backups = cfg.can_backup && !left;
    // Refused by the coordinator: offering "Back up now" would only fail.
    let refused = standing.as_ref().is_some_and(|st| st.frozen || st.over_since.is_some() || st.grace_ends.is_some());
    let never: Vec<_> = cfg.folders.iter().filter(|f| folder(f).last_ok.is_none()).collect();
    let last_ok = cfg.folders.iter().filter_map(|f| folder(f).last_ok).max();
    let next_run = cfg.folders.iter().filter_map(|f| folder(f).next_run).min();
    let next_text = next_run.map(|n| if n <= t { "next one now".to_string() } else { format!("next in {}\u{a0}min", (n - t + 59) / 60) });
    // A headline naming one problem takes its explanation and button; one
    // summing up several ("2 folders couldn't back up") leaves them the cards.
    let lead = bad.first().filter(|p| p.verdict == p.title);
    let (kind, headline, sub) = if let Some(p) = bad.first() {
        ("bad", p.verdict.clone(), lead.map(|p| p.meta.clone()).unwrap_or_default())
    } else if let Some(j) = running {
        let v = if j.title == "Back up now" { "Backing up now".to_string() } else { format!("{}: running", j.title) };
        ("live", v, format!(r#"Started {}. <a href="/job">See progress</a>"#, ago(t, j.started)))
    } else if backups && cfg.folders.is_empty() {
        ("none", "Choose what to back up".into(), "Add a folder and its first backup starts right away.".into())
    } else if backups && !never.is_empty() {
        let names: Vec<_> = never.iter().map(|f| folder_name(&f.path)).collect();
        ("none", format!("First backup of {} on its way", names.join(", ")), next_text.as_deref().map(capital).unwrap_or_default())
    } else if backups {
        let v = match cfg.folders.as_slice() {
            [one] => format!("{} backed up", folder_name(&one.path)),
            all => format!("All {} folders backed up", all.len()),
        };
        let sub = [last_ok.map(|l| format!("Last backup {}", ago(t, l))), next_text.clone()].into_iter().flatten().collect::<Vec<_>>().join(" · ");
        ("ok", v, sub)
    } else if let Some(l) = &locs {
        ("ok", format!("Donating {}", size_text(l.offered())), format!("Holding {} of other people's pieces", size_text(l.used())))
    } else {
        ("ok", "Sparepact is running".into(), String::new())
    };
    let mut acts = String::new();
    if backups && cfg.folders.is_empty() {
        acts.push_str(r#"<a class="button" href="/folders">Add folder</a>"#);
    } else if running.is_some() {
        acts.push_str(&link_button("/job", "See progress"));
    } else if backups && !refused {
        write!(acts, r#"<form method="post" action="/backup-now">{}<button>Back up now</button></form>"#, csrf_input(&me)).unwrap();
    }
    if let Some(p) = lead {
        acts.push_str(&p.act);
    }
    let mut h = format!(
        r#"<div class="hero">{}<div><h1>{}</h1>{}{}</div></div>"#,
        mark(kind),
        esc(&headline),
        if sub.is_empty() { String::new() } else { format!(r#"<p class="sub">{sub}</p>"#) },
        if acts.is_empty() { String::new() } else { format!(r#"<div class="acts">{acts}</div>"#) }
    );

    // Left: problems, then what needs attention, then the folders.
    let mut stack: String = bad.iter().skip(usize::from(lead.is_some())).map(|p| attention("bad", &p.title, &p.meta, &p.act)).collect();
    stack.push_str(&warn);
    if backups && !cfg.folders.is_empty() {
        stack.push_str(r#"<section class="sec"><h2>Folders</h2><div class="group">"#);
        for f in &cfg.folders {
            let st = folder(f);
            let status = if st.last_error.is_some() {
                format!("{}{}", st_tag("bad", "Couldn't back up"), st.last_try.map_or(String::new(), |l| format!(r#"<span class="muted">· {}</span>"#, ago(t, l))))
            } else if let Some(ok) = st.last_ok {
                let waiting = if st.waiting.is_some() { " · changes waiting" } else { "" };
                format!(r#"{}<span class="muted">{}{waiting}</span>"#, st_tag("ok", "Backed up"), ago(t, ok))
            } else {
                st_tag("muted", "Not backed up yet")
            };
            write!(
                stack,
                r#"<div class="item folder"><div class="item-main item-title" title="{}">{}</div><div class="item-size num">{}</div><div class="item-st">{status}</div></div>"#,
                esc(&f.path.display().to_string()),
                esc(&folder_name(&f.path)),
                if st.last_ok.is_some() { size_text(st.bytes) } else { String::new() }
            )
            .unwrap();
        }
        stack.push_str("</div></section>");
    }
    if let Some(j) = job.as_ref().filter(|j| j.finished.is_some()) {
        write!(stack, r#"<div class="card"><div class="card-h"><p class="card-t">Last task: {}</p>{}</div><p class="meta">{}</p></div>"#, esc(&j.title), link_button("/job", "Details"), job_state(j)).unwrap();
    }

    // Right: give and take, the detail one level down.
    let mut bal = String::new();
    if let Some(st) = standing.as_ref().filter(|s| backups && (s.used_bytes > 0 || s.allowance_bytes > 0)) {
        let p = if st.allowance_bytes > 0 { (st.used_bytes as f64 / st.allowance_bytes as f64).min(1.0) } else { 1.0 };
        write!(bal, r#"<div class="bal"><div class="item-title">Backups</div><div class="item-sub num">{} of {} allowance</div><div class="bar"><i style="transform:scaleX({p:.4})"></i></div></div>"#, size_text(st.used_bytes), size_text(st.allowance_bytes)).unwrap();
    }
    if let Some(l) = &locs {
        let p = if l.offered() > 0 { (l.used() as f64 / l.offered() as f64).min(1.0) } else { 0.0 };
        write!(bal, r#"<div class="bal"><div class="item-title">Donating</div><div class="item-sub num">{} held of {} offered</div><div class="bar"><i style="transform:scaleX({p:.4})"></i></div></div>"#, size_text(l.used()), size_text(l.offered())).unwrap();
    }
    let mut details = String::new();
    let row = |title: &str, val: &str| format!(r#"<div class="item"><div class="item-main">{title}</div><div class="item-val">{val}</div></div>"#);
    if let Some(st) = &standing {
        if st.donating {
            details.push_str(&row("Uptime, 30 days", &if st.uptime_unknown { "not known yet".into() } else { format!(r#"<span class="num">{}%</span>"#, st.uptime_pct) }));
        }
        details.push_str(&row("Allowance", &ratio_text(&st.ratio)));
        details.push_str(&row("Backup devices", &format!(r#"<span class="num">up to {}</span>"#, st.backup_device_limit)));
        if st.download_cap_bytes > 0 {
            details.push_str(&row("Downloads, 30 days", &format!(r#"<span class="num">{} of {}</span>"#, size_text(st.downloaded_bytes), size_text(st.download_cap_bytes))));
        }
    }
    if cfg.can_donate {
        details.push_str(&row("Repair duty", if cfg.repair_duty { "On" } else { "Off" }));
    }
    if !cfg.limits.is_default() {
        details.push_str(&row(r#"<a href="/speed">Speed</a>"#, &esc(&capital(&limits::describe_now(&cfg.limits, cfg.can_donate)))));
    }
    for l in crate::update::describe(&state.dir, &cfg.updates, &cfg.coordinator, t).iter().filter(|l| !l.starts_with("! ")) {
        details.push_str(&format!(r#"<div class="item"><div class="item-main item-sub">{}</div></div>"#, esc(&capital(l))));
    }
    let side = if bal.is_empty() && details.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="card"><div class="card-label">Give and take</div>{bal}<details class="more"><summary>Details</summary><div class="group">{details}</div></details></div>"#)
    };
    write!(h, r#"<div class="cols"><div class="stack">{stack}</div><div>{side}</div></div>"#).unwrap();
    page_with(&me, &state, standing.as_ref(), "Home", "/", &h)
}

/// Something wrong, for Home: the headline it gives as the verdict, and its
/// card (title, explanation and button as HTML).
struct Problem {
    verdict: String,
    title: String,
    meta: String,
    act: String,
}

impl Problem {
    fn new(title: &str, meta: &str, act: &str) -> Self {
        Problem { verdict: title.into(), title: title.into(), meta: meta.into(), act: act.into() }
    }
}

/// "in 6 days", "in 5 hours".
fn in_days(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 86_400 { format!("in {} days", (s + 43_200) / 86_400) } else { format!("in {} hours", (s + 1800) / 3600) }
}

// ------------------------------------------------------------------ stars

/// The account's stars: the level and what it gives up front, how stars are
/// lost one level down. Reached from the badge, not the menu.
pub async fn stars(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let mut h = String::from(r#"<div class="starpage"><h1>Stars</h1>"#);
    let Some(st) = me.standing.clone().filter(|_| state.config.left_at.is_none()) else {
        h.push_str(r#"<div class="card"><p class="meta">Stars show here after this device's first check-in with Sparepact's server.</p></div></div>"#);
        return page(&me, &state, "Stars", "/stars", &h);
    };
    let n = st.stars.clamp(1, 5);
    if let Some(w) = &st.warning {
        let meta = format!("{}: the account drops to {} {} unless it recovers. Keep your donating devices on and connected.", capital(&w.reason), level_name(w.drops_to), in_days(w.at - t));
        h.push_str(&attention("warn", "A star is at risk", &esc(&meta), ""));
    }
    let since = st.donating_since.map(|s| (t - s).max(0) / 86_400);
    let about = if !st.donating {
        r#"No device on this account donates space, so stars can't grow. <a href="/donating">Donate space</a> to start."#.to_string()
    } else {
        let up = if st.uptime_unknown { "uptime not known yet".to_string() } else { format!("{}% uptime over the last 30 days", st.uptime_pct) };
        match since {
            Some(d) => format!(r#"Donating for <span class="num">{d}</span> days, {up}"#),
            None => capital(&up),
        }
    };
    write!(
        h,
        r#"<div class="card"><div class="card-h"><p class="card-t"><span class="lvl">{}</span></p>{}</div><p class="meta">{about}</p>"#,
        level_name(n),
        star_row(n)
    )
    .unwrap();
    if st.earned > n {
        let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(" until the strike wears off {}", in_days(c - t)));
        write!(h, r#"<p class="meta warn">Earned {}: a strike takes a star away{clear}.</p>"#, level_name(st.earned)).unwrap();
    }
    write!(
        h,
        r#"<h2>What you have now</h2><ul class="plain"><li>Up to {} backup devices</li><li>Deleted files kept {} days</li><li>{}</li></ul></div>"#,
        st.backup_device_limit,
        autobackup::keep_days(n),
        ratio_text(&st.ratio)
    )
    .unwrap();
    let lost = [
        ("Uptime falls below your level", "Uptime is measured over the last 30 days, across all of the account's donating devices. When it drops below what your level needs, the stars badge and Home show a warning and you have 7 days to bring it back up. If it is still low after 7 days, the account drops one star. The star returns as soon as uptime is back above the line."),
        ("A storage check fails", "Donors are checked regularly to prove they still hold the pieces they were given. If pieces are missing or damaged, the account gets a strike and drops one star straight away, with no warning. The star returns after 30 days without another strike. A second strike within those 30 days removes that device from donating."),
        ("A strike at one star", "With one star there is no star to take, so new backups pause until the strike wears off. Restores and donating carry on as normal."),
        ("No donating device for 30 days", "If none of the account's devices donate for 30 days in a row, the days donating start again from zero and the account climbs again from Newcomer."),
        ("What never costs a star", "A computer that is switched off or a drive that is unplugged is not a failed check. If Sparepact finds lost pieces itself and reports them, that device gets no new pieces for 7 days instead of a strike."),
    ];
    h.push_str(r#"<details class="more"><summary>Details</summary><div class="card lost"><p class="card-t">How stars are lost</p>"#);
    for (title, text) in lost {
        write!(h, r#"<div class="item"><div class="item-main"><div class="item-title">{title}</div><p class="lost-text">{text}</p></div></div>"#).unwrap();
    }
    h.push_str("</div></details></div>");
    page(&me, &state, "Stars", "/stars", &h)
}

fn job_state(j: &Job) -> &'static str {
    match (j.finished, j.ok) {
        (None, _) => "running…",
        (Some(_), Some(true)) => "done",
        _ => "finished with problems",
    }
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
}

/// Starts a job unless one is running.
fn start_job(ctx: &Ctx, title: &str, fut: impl std::future::Future<Output = (bool, Vec<String>)> + Send + 'static) -> bool {
    {
        let mut job = ctx.job.lock().unwrap();
        if job.as_ref().is_some_and(|j| j.finished.is_none()) {
            return false;
        }
        *job = Some(Job { title: title.into(), started: now(), ..Default::default() });
    }
    let ctx = ctx.clone();
    tokio::spawn(async move {
        // An update waits while this runs.
        let busy = crate::update::JobGuard::new();
        let (ok, lines) = fut.await;
        drop(busy);
        if let Some(j) = ctx.job.lock().unwrap().as_mut() {
            j.finished = Some(now());
            j.ok = Some(ok);
            j.lines = lines;
        }
    });
    true
}

pub async fn backup_now(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let folders = state.config.folders.clone();
    let job = ctx.clone();
    let started = start_job(&ctx, "Back up now", async move {
        let mut ok = true;
        let mut lines = Vec::new();
        // Shown while the task runs; the results replace it.
        let waiting = |p: &Path| {
            if let Some(j) = job.job.lock().unwrap().as_mut() {
                j.lines.push(format!("{}: waiting for another backup or cleanup on this device to finish…", p.display()));
            }
        };
        for (path, r) in autobackup::run_now(&state, &folders, &waiting).await {
            match r {
                Ok(r) if r.stats.new_snapshot => {
                    lines.push(format!(
                        "{}: backed up {} files ({}), {} new or changed",
                        path.display(),
                        r.stats.files,
                        size(r.stats.bytes),
                        r.stats.packed_files
                    ));
                    lines.extend(r.net.speeds.summary().into_iter().map(|l| format!("speed: {l}")));
                }
                Ok(_) => lines.push(format!("{}: no changes", path.display())),
                Err(e) => {
                    ok = false;
                    lines.push(format!("{}: FAILED: {}", path.display(), autobackup::plain(&e)));
                }
            }
        }
        (ok, lines)
    });
    if !started {
        ctx.flash(&me, "A task is already running.".into());
    }
    see_other("/job")
}

pub async fn job(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let j = ctx.job.lock().unwrap().clone();
    let mut h = String::from("<h1>Task</h1>");
    match j {
        None => h.push_str(r#"<div class="card muted">Nothing has run yet.</div>"#),
        Some(j) => {
            let asking = ctx.asking.lock().unwrap().as_ref().map(|a| conflicts_form(&me, a));
            let state = if asking.is_some() { "waiting for your choices" } else { job_state(&j) };
            write!(h, r#"<div class="card"><b>{}</b> · started {} · {state}"#, esc(&j.title), ago(t, j.started)).unwrap();
            if let Some(form) = asking {
                // No refresh: it would lose the choices being made.
                h.push_str(&form);
            } else if j.finished.is_none() {
                write!(h, r#"<p class="muted">Running for {} s. This page refreshes itself.</p><meta http-equiv="refresh" content="3">"#, t - j.started).unwrap();
            }
            for l in &j.lines {
                let class = if l.contains("FAILED") || l.contains("failed") { "bad" } else { "" };
                write!(h, r#"<div class="{class}">{}</div>"#, esc(l)).unwrap();
            }
            h.push_str("</div>");
        }
    }
    page(&me, &state, "Task", "", &h)
}

/// Conflicts shown one per row; the rest get one answer.
const CONFLICT_ROWS: usize = 200;

/// The restore's conflicts with a choice for each (restore-every-os.md,
/// decision 2). "Keep both" is ticked: nothing is replaced unless chosen.
fn conflicts_form(me: &Me, a: &Asking) -> String {
    let n = a.conflicts.len();
    let mut h = format!(
        r#"<form method="post" action="/job/choose">{}<p><b>{n} file{} of the backup {} a name another file already has in {}.</b> Nothing has been written yet. Choose what to keep: nothing is replaced unless you choose so.</p>
<table><tr><th>File</th><th>From the backup</th><th>The other</th><th>Keep</th></tr>"#,
        csrf_input(me),
        if n == 1 { "" } else { "s" },
        if n == 1 { "has" } else { "have" },
        esc(&a.dest.display().to_string())
    );
    let side = |size_b: u64, t: Option<i64>, other: Option<i64>| {
        let newer = if t.zip(other).is_some_and(|(t, o)| t > o) { " (newer)" } else { "" };
        // Finer than `size`: two files being compared can be close.
        format!("{}, {}{newer}", sparepact_backup::ask::size(size_b), t.map_or("modified at an unknown time".into(), |t| format!("modified {}", utc(t))))
    };
    for (i, c) in a.conflicts.iter().enumerate().take(CONFLICT_ROWS) {
        let (this, other) = (side(c.size, Some(c.modified), c.other_modified), side(c.other_size, c.other_modified, Some(c.modified)));
        let both = esc(&format!("{:?}", c.both_name));
        let radio = |v: &str, label: String| {
            format!(r#"<label><input type="radio" name="k{i}" value="{v}"{}> {label}</label><br>"#, if v == "b" { " checked" } else { "" })
        };
        if c.in_backup {
            let (p, o) = c.labels();
            let (p, o) = (esc(&p), esc(&o));
            write!(
                h,
                r#"<tr><td>{p}<br><span class="muted">and {o}: both in the backup, one name on this disk</span></td><td>{this}</td><td>{o}: {other}</td><td>{}{}{}</td></tr>"#,
                radio("t", p.clone()),
                radio("o", o.clone()),
                radio("b", format!("both ({p} as {both})")),
            )
            .unwrap();
        } else {
            write!(
                h,
                r#"<tr><td>{p}</td><td>{this}</td><td>already there: {other}</td><td>{}{}{}</td></tr>"#,
                radio("t", "the backup's (replaces the one there)".into()),
                radio("o", "the one there".into()),
                radio("b", format!("both (the backup's as {both})")),
                p = esc(&c.path),
            )
            .unwrap();
        }
    }
    h.push_str("</table>");
    if n > CONFLICT_ROWS {
        write!(
            h,
            r#"<p>The other {}: <select name="rest"><option value="b">keep both</option><option value="t">the backup's</option><option value="o">the ones there</option></select></p>"#,
            n - CONFLICT_ROWS
        )
        .unwrap();
    }
    // The first button is the one Enter presses.
    h.push_str(r#"<div class="row"><button>Restore with these choices</button> <button name="cancel" value="1">Cancel the restore</button></div>"#);
    if a.conflicts.iter().filter(|c| !c.in_backup).count() > 1 {
        h.push_str(
            r#"<p class="muted">Or the same for every file already there:</p><div class="row"><button name="all" value="t">Replace them all with the backup's</button> <button name="all" value="o">Keep all the ones there</button> <button name="all" value="b">Keep both for all</button></div>"#,
        );
    }
    h.push_str("</form>");
    h
}

pub async fn job_choose(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<HashMap<String, String>>) -> Response {
    checked!(ctx, me, f.get("csrf").cloned().unwrap_or_default());
    let Some(a) = ctx.asking.lock().unwrap().take() else { return see_other("/job") };
    if f.contains_key("cancel") {
        let _ = a.reply.send(None);
        return see_other("/job");
    }
    let pick = |v: Option<&String>| match v.map(String::as_str) {
        Some("t") => Keep::This,
        Some("o") => Keep::Other,
        _ => Keep::Both,
    };
    let all = f.get("all");
    let keep = a
        .conflicts
        .iter()
        .enumerate()
        .map(|(i, c)| match all {
            Some(_) if !c.in_backup => pick(all),
            _ if i < CONFLICT_ROWS => pick(f.get(&format!("k{i}"))),
            _ => pick(f.get("rest")),
        })
        .collect();
    let _ = a.reply.send(Some(keep));
    see_other("/job")
}

/// Puts a restore's conflicts on the task page and waits for the answers.
/// Unanswered after an hour, the restore is cancelled: the user started it
/// here, and may want to choose differently.
fn ask_on_page(ctx: &Ctx, dest: &Path, conflicts: &[Conflict]) -> Result<Vec<Keep>, &'static str> {
    let (tx, rx) = std::sync::mpsc::channel();
    *ctx.asking.lock().unwrap() = Some(Asking { dest: dest.to_path_buf(), conflicts: conflicts.to_vec(), reply: tx });
    let r = rx.recv_timeout(Duration::from_secs(3600));
    *ctx.asking.lock().unwrap() = None;
    match r {
        Ok(Some(keep)) => Ok(keep),
        Ok(None) => Err("Cancelled before anything was written: nothing was restored."),
        Err(_) => Err("No choices made within an hour: cancelled, nothing was restored."),
    }
}

// --------------------------------------------------------------- folders

#[derive(Deserialize)]
pub struct PickQuery {
    #[serde(default)]
    pick: String,
}

pub async fn folders(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<PickQuery>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let mut h = String::from("<h1>Folders</h1>");
    if !state.config.can_backup {
        h.push_str(r#"<div class="card">This device only donates space; it doesn't back up its own folders.</div>"#);
        return page(&me, &state, "Folders", "/folders", &h);
    }
    let every = state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60;
    for f in &state.config.folders {
        let p = esc(&f.path.display().to_string());
        write!(h, r#"<div class="card"><b>{p}</b>"#).unwrap();
        let own = if f.skip.is_empty() { "none".to_string() } else { f.skip.iter().map(|s| format!("<code>{}</code>", esc(s))).collect::<Vec<_>>().join(" ") };
        write!(h, r#"<div>Your skip patterns: {own}</div>"#).unwrap();
        write!(
            h,
            r#"<div class="muted">Built-in junk list ({}): {}</div>"#,
            if f.builtin_skips { "on" } else { "off" },
            esc(&sparepact_backup::backup::BUILTIN_SKIPS.join(" "))
        )
        .unwrap();
        write!(
            h,
            r#"<div class="row"><form class="inline" method="post" action="/folders/skip">{c}<input type="hidden" name="path" value="{p}"><input type="text" name="pattern" placeholder="e.g. *.iso or Videos/Raw" required> <button class="plain" name="op" value="add">Skip this</button> <button class="plain" name="op" value="remove">Stop skipping</button></form>
<form class="inline" method="post" action="/folders/skip">{c}<input type="hidden" name="path" value="{p}"><input type="hidden" name="pattern" value=""><button class="plain" name="op" value="{toggle}">{toggle_label}</button></form>
<form class="inline" method="post" action="/folders/remove" onsubmit="return confirm('Stop backing up this folder? Its older versions expire as usual; its latest backup stays restorable and keeps counting toward your allowance.')">{c}<input type="hidden" name="path" value="{p}"><button class="plain">Stop backing up</button></form></div></div>"#,
            c = csrf_input(&me),
            toggle = if f.builtin_skips { "builtin-off" } else { "builtin-on" },
            toggle_label = if f.builtin_skips { "Turn the built-in list off" } else { "Turn the built-in list on" },
        )
        .unwrap();
    }
    write!(
        h,
        r#"<h2>Add a folder</h2><form class="card" method="post" action="/folders/add">{c}
<div class="row"><input type="text" name="path" value="{pick}" placeholder="/home/you/Documents" style="width:28em" required> <a href="/browse?then=/folders">Browse…</a></div>
<div class="row"><input type="text" name="skip" placeholder="skip patterns, comma-separated (optional)" style="width:28em"></div>
<label><input type="checkbox" name="builtin" value="1" checked> leave out junk (caches, temp files, build output)</label>
<div><button>Add folder</button></div></form>
<h2>How often</h2><form class="card row" method="post" action="/folders/every">{c}Check every <input type="number" name="minutes" min="15" max="1440" value="{every}" style="width:6em"> minutes; only changes are uploaded. <button class="plain">Save</button>
<p class="muted">Small changes (under 4 MB) wait up to 4 hours, so the network isn't filled with tiny pieces; Back up now sends them straight away. Checking more often than every 60 minutes sends them every time.</p></form>"#,
        c = csrf_input(&me),
        pick = esc(&q.pick),
    )
    .unwrap();
    page(&me, &state, "Folders", "/folders", &h)
}

#[derive(Deserialize)]
pub struct FolderAdd {
    csrf: String,
    path: String,
    #[serde(default)]
    skip: String,
    builtin: Option<String>,
}

pub async fn folder_add(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<FolderAdd>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let skip: Vec<String> = f.skip.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let msg = match autobackup::add_folder(&mut state, Path::new(f.path.trim()), skip, f.builtin.is_some()) {
        Ok(p) => format!("Added {}. It's backed up within a minute, then on schedule.", esc(&p.display().to_string())),
        Err(e) => format!("Not added: {}", esc(&crate::coord::plain(&e))),
    };
    ctx.flash(&me, msg);
    see_other("/folders")
}

#[derive(Deserialize)]
pub struct PathForm {
    csrf: String,
    path: String,
}

pub async fn folder_remove(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<PathForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let msg = match autobackup::remove_folder(&mut state, Path::new(&f.path)) {
        Ok(()) => format!(
            "Stopped backing up {}. Its older versions expire as usual; its latest backup stays restorable and keeps counting toward your allowance.",
            esc(&f.path)
        ),
        Err(e) => format!("Not removed: {}", esc(&crate::coord::plain(&e))),
    };
    ctx.flash(&me, msg);
    see_other("/folders")
}

#[derive(Deserialize)]
pub struct SkipForm {
    csrf: String,
    path: String,
    #[serde(default)]
    pattern: String,
    op: String,
}

pub async fn folder_skip(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SkipForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let (pattern, remove, builtin) = match f.op.as_str() {
        "add" => (Some(f.pattern.as_str()), false, None),
        "remove" => (Some(f.pattern.as_str()), true, None),
        "builtin-on" => (None, false, Some(true)),
        "builtin-off" => (None, false, Some(false)),
        _ => return see_other("/folders"),
    };
    if let Err(e) = autobackup::set_skip(&mut state, Path::new(&f.path), pattern, remove, builtin) {
        ctx.flash(&me, format!("Not changed: {}", esc(&crate::coord::plain(&e))));
    }
    see_other("/folders")
}

#[derive(Deserialize)]
pub struct EveryForm {
    csrf: String,
    minutes: String,
}

pub async fn folder_every(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<EveryForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let msg = match f.minutes.trim().parse().map_err(anyhow::Error::from).and_then(|m| autobackup::set_interval(&mut state, m)) {
        Ok(()) => "Saved.".to_string(),
        Err(e) => format!("Not saved: {}", esc(&crate::coord::plain(&e))),
    };
    ctx.flash(&me, msg);
    see_other("/folders")
}

// ---------------------------------------------------------- folder browser

#[derive(Deserialize)]
pub struct BrowseQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    then: String,
}

/// Lists folders so one can be chosen (the browser can't tell a page the
/// paths its own file picker sees).
pub async fn browse(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<BrowseQuery>) -> Response {
    // The return address must be one of ours.
    let then = if q.then.starts_with('/') && !q.then.starts_with("//") { q.then.clone() } else { "/".to_string() };
    let start = if q.path.is_empty() { dirs::home_dir().unwrap_or_else(|| PathBuf::from("/")) } else { PathBuf::from(&q.path) };
    let mut h = format!("<h1>Choose a folder</h1><p><b>{}</b></p>", esc(&start.display().to_string()));
    let sep = if then.contains('?') { '&' } else { '?' };
    write!(h, r#"<p><a class="button" href="{}{sep}pick={}">Choose this folder</a> <a href="{}">Cancel</a></p>"#, esc(&then), urlenc(&start.display().to_string()), esc(&then)).unwrap();
    h.push_str(r#"<div class="card">"#);
    if let Some(parent) = start.parent() {
        write!(h, r#"<div><a href="/browse?path={}&then={}">⬆ Up</a></div>"#, urlenc(&parent.display().to_string()), urlenc(&then)).unwrap();
    }
    match std::fs::read_dir(&start) {
        Ok(rd) => {
            let mut dirs: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.is_dir()).collect();
            dirs.sort();
            for d in dirs.iter().take(500) {
                let name = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                write!(h, r#"<div>📁 <a href="/browse?path={}&then={}">{}</a></div>"#, urlenc(&d.display().to_string()), urlenc(&then), esc(&name)).unwrap();
            }
        }
        Err(e) => write!(h, r#"<div class="warn">Can't open it: {}</div>"#, esc(&e.to_string())).unwrap(),
    }
    h.push_str("</div>");
    match load(&ctx) {
        Some(state) => page(&me, &state, "Choose a folder", "", &h),
        None => html(shell_bare("Choose a folder", &h)),
    }
}

// --------------------------------------------------------------- restore

async fn with_repo<T: Send + 'static>(
    ctx: &Ctx,
    state: &State,
    f: impl FnOnce(&sparepact_backup::Repo<crate::netstore::NetworkStore, crate::netstore::CoordIndex>, &sparepact_core::MasterKey) -> Result<T> + Send + 'static,
) -> Result<T> {
    let ep = ctx
        .endpoint
        .get_or_try_init(|| async {
            let ep = crate::ephemeral_endpoint().await?;
            // Kept for the app's life: new relays and tokens must reach it.
            crate::relays::track(&ep);
            anyhow::Ok(ep)
        })
        .await?
        .clone();
    // Browsing and restores the user started: full speed (bandwidth-limits.md decision 2).
    let repo = autobackup::repo_on(state, ep, crate::limits::Lane::Free)?;
    let key = state.master_key()?;
    tokio::task::spawn_blocking(move || f(&repo, &key)).await?
}

pub async fn restore_list(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let mut h = String::from("<h1>Restore</h1>");
    if !state.config.can_backup {
        h.push_str(r#"<div class="card">This device only donates space; it holds no key to restore with.</div>"#);
        return page(&me, &state, "Restore", "/restore", &h);
    }
    let list = with_repo(&ctx, &state, |repo, key| {
        let mut out = Vec::new();
        for r in repo.snapshots()? {
            if let Ok(hd) = repo.load_header(key, &r) {
                out.push((r.id.clone(), hd));
            }
        }
        Ok(out)
    })
    .await;
    match list {
        Err(e) => write!(h, r#"<div class="card warn">Can't list backups right now: {}</div>"#, esc(&crate::coord::plain(&e))).unwrap(),
        Ok(list) if list.is_empty() => h.push_str(r#"<div class="card">No backups yet.</div>"#),
        Ok(mut list) => {
            list.sort_by(|a, b| a.1.source.cmp(&b.1.source).then(b.1.created.cmp(&a.1.created)));
            let mut current = String::new();
            for (id, hd) in &list {
                if hd.source != current {
                    if !current.is_empty() {
                        h.push_str("</table></div>");
                    }
                    current = hd.source.clone();
                    write!(h, r#"<h2>{}</h2><div class="card"><table><tr><th>Backed up (UTC)</th><th class="num">Files</th><th class="num">Size</th><th></th></tr>"#, esc(&current)).unwrap();
                }
                write!(
                    h,
                    r#"<tr><td><a href="/restore/{}">{}</a>{}</td><td class="num">{}</td><td class="num">{}</td><td><a href="/restore/{}">browse</a></td></tr>"#,
                    esc(id),
                    when(hd.created),
                    if hd.partial { r#" <span class="warn">(partial: an unfinished backup)</span>"# } else { "" },
                    hd.files,
                    size(hd.bytes),
                    esc(id)
                )
                .unwrap();
            }
            h.push_str("</table></div>");
        }
    }
    page(&me, &state, "Restore", "/restore", &h)
}

#[derive(Deserialize)]
pub struct BrowseSnap {
    #[serde(default)]
    path: String,
    #[serde(default)]
    item: String,
    #[serde(default)]
    pick: String,
}

/// The node at `path` ("" for the root) of a snapshot.
fn node_at(reader: &mut TreeReader, h: &SnapshotHeader, path: &str) -> Result<Node> {
    let mut node: Node = reader.read(&h.root)?;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        let e = node.entries.iter().find(|e| e.name == part && e.kind == Kind::Dir).with_context(|| format!("no folder {part}"))?;
        let sub = e.subtree.clone().context("folder without contents")?;
        node = reader.read(&sub)?;
    }
    Ok(node)
}

fn default_dest(h: &SnapshotHeader) -> PathBuf {
    let base = Path::new(&h.source).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "backup".into());
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Sparepact restores")
        .join(format!("{base} {}", when(h.created).replace(':', "")))
}

pub async fn restore_browse(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>, Query(q): Query<BrowseSnap>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let path = q.path.trim_matches('/').to_string();
    let p2 = path.clone();
    let id2 = id.clone();
    let r = with_repo(&ctx, &state, move |repo, key| {
        let hd = repo.load_header(key, &repo.find(&id2)?)?;
        let node = node_at(&mut TreeReader::new(repo.store(), key), &hd, &p2)?;
        Ok((hd, node))
    })
    .await;
    let (hd, node) = match r {
        Ok(x) => x,
        Err(e) => {
            let h = format!(r#"<h1>Restore</h1><div class="card warn">Can't open that backup: {}</div><a href="/restore">Back</a>"#, esc(&crate::coord::plain(&e)));
            return page(&me, &state, "Restore", "/restore", &h);
        }
    };
    let item = if q.item.is_empty() { path.clone() } else { q.item.trim_matches('/').to_string() };
    let shown = if item.is_empty() { "everything".to_string() } else { item.clone() };
    let dest = if q.pick.is_empty() { default_dest(&hd).display().to_string() } else { q.pick.clone() };
    let here = format!("/restore/{}?path={}&item={}", urlenc(&id), urlenc(&path), urlenc(&item));
    let mut h = format!(
        r#"<h1>Restore</h1><p><a href="/restore">All backups</a> · <b>{}</b> backed up {} UTC{}</p>
<form class="card" method="post" action="/restore/{}">{}<input type="hidden" name="item" value="{}">
<div>Restore <b>{}</b> to:</div><div class="row"><input type="text" name="dest" value="{}" style="width:30em" required> <a href="/browse?then={}">Browse…</a></div>
<label><input type="checkbox" name="overwrite" value="1"> I'm sure: write into a folder that already has files, or into the original folder</label>
<div><button>Restore</button></div></form>"#,
        esc(&hd.source),
        when(hd.created),
        if hd.partial { r#" <span class="warn">(partial)</span>"# } else { "" },
        esc(&id),
        csrf_input(&me),
        esc(&item),
        esc(&shown),
        esc(&dest),
        urlenc(&here),
    );
    // What the restore costs against the download cap (download-caps.md §4):
    // known for everything and for one file; a folder's size isn't listed.
    let estimate = if item.is_empty() {
        Some(hd.bytes)
    } else {
        node.entries.iter().find(|e| e.kind == Kind::File && item == if path.is_empty() { e.name.clone() } else { format!("{path}/{}", e.name) }).map(|e| e.size)
    };
    if let Ok(AccountStatus { standing: Some(st), .. }) = coord_get::<AccountStatus>(&state, "/v0/account").await {
        h.push_str(&download_note(&st, estimate, now()));
    }
    h.push_str(r#"<div class="card"><table><tr><th>Name</th><th class="num">Size</th><th></th></tr>"#);
    if !path.is_empty() {
        let up = path.rsplit_once('/').map_or(String::new(), |(a, _)| a.to_string());
        write!(h, r#"<tr><td colspan="3"><a href="/restore/{}?path={}">⬆ Up</a></td></tr>"#, urlenc(&id), urlenc(&up)).unwrap();
    }
    for e in &node.entries {
        let child = if path.is_empty() { e.name.clone() } else { format!("{path}/{}", e.name) };
        let pick = format!(r#"<a href="/restore/{}?path={}&item={}">restore this</a>"#, urlenc(&id), urlenc(&path), urlenc(&child));
        match e.kind {
            Kind::Dir => write!(h, r#"<tr><td>📁 <a href="/restore/{}?path={}">{}</a></td><td></td><td>{pick}</td></tr>"#, urlenc(&id), urlenc(&child), esc(&e.name)).unwrap(),
            Kind::File => match &e.link {
                Some(l) => write!(h, r#"<tr><td>{} → {}</td><td class="num">link</td><td>{pick}</td></tr>"#, esc(&e.name), esc(&l.target)).unwrap(),
                None => write!(h, r#"<tr><td>{}</td><td class="num">{}</td><td>{pick}</td></tr>"#, esc(&e.name), size(e.size)).unwrap(),
            },
        }
    }
    h.push_str("</table></div>");
    page(&me, &state, "Restore", "/restore", &h)
}

/// "This restore is about 12 GB; 40 GB of downloads left in the last 30 days."
/// Restores fetch whole blocks (up to 64 MB each) and compressed, so the
/// size of the files is an estimate.
fn download_note(st: &sparepact_protocol::Standing, estimate: Option<u64>, t: i64) -> String {
    if st.download_cap_bytes == 0 {
        return String::new();
    }
    let left = st.download_cap_bytes.saturating_sub(st.downloaded_bytes);
    let mut text = match estimate {
        Some(b) => format!("This restore is about {}; {} of downloads left in the last 30 days.", size(b), size(left)),
        None => format!("{} of downloads left in the last 30 days.", size(left)),
    };
    let short = estimate.is_some_and(|b| b > left);
    if let Some(w) = crate::standing::download_warning(st, t) {
        text = format!("{text} {}", capitalise(&w));
    } else if short {
        text.push_str(" That isn't enough for all of it: the restore stops when the cap is reached.");
    }
    let class = if short || left == 0 { "card warn" } else { "card" };
    format!(r#"<div class="{class}">{}</div>"#, esc(&text))
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

#[derive(Deserialize)]
pub struct RestoreForm {
    csrf: String,
    #[serde(default)]
    item: String,
    dest: String,
    overwrite: Option<String>,
}

/// Whether restoring into `dest` needs the explicit "I'm sure": it already
/// has files, or it's (inside) the folder that was backed up.
pub fn needs_confirm(dest: &Path, source: &Path) -> bool {
    let has_files = std::fs::read_dir(dest).is_ok_and(|mut d| d.next().is_some());
    has_files || dest.starts_with(source) || source.starts_with(dest)
}

pub async fn restore_start(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>, Form(f): Form<RestoreForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let dest = PathBuf::from(f.dest.trim());
    // Back to the same item with what was typed, after a refusal.
    let back = format!(
        "/restore/{}?path={}&item={}&pick={}",
        urlenc(&id),
        urlenc(f.item.rsplit_once('/').map_or("", |(a, _)| a)),
        urlenc(&f.item),
        urlenc(f.dest.trim())
    );
    if !dest.is_absolute() {
        ctx.flash(&me, "Give a full folder path to restore to.".into());
        return see_other(&back);
    }
    let id2 = id.clone();
    let source = match with_repo(&ctx, &state, move |repo, key| Ok(repo.load_header(key, &repo.find(&id2)?)?.source)).await {
        Ok(s) => PathBuf::from(s),
        Err(e) => {
            ctx.flash(&me, format!("Can't open that backup: {}", esc(&crate::coord::plain(&e))));
            return see_other(&back);
        }
    };
    if needs_confirm(&dest, &source) && f.overwrite.is_none() {
        ctx.flash(&me, format!(
            "Not restored: {} already has files or is the original folder. Choose an empty folder, or tick \"I'm sure\".",
            esc(&dest.display().to_string())
        ));
        return see_other(&back);
    }
    let item = f.item.trim_matches('/').to_string();
    let title = format!("Restore {} to {}", if item.is_empty() { "everything" } else { &item }, dest.display());
    let ctx2 = ctx.clone();
    let started = start_job(&ctx, &title, async move {
        let ctx3 = ctx2.clone();
        let r = with_repo(&ctx2, &state, move |repo, key| {
            let hd = repo.load_header(key, &repo.find(&id)?)?;
            let inc = (!item.is_empty()).then_some(item.as_str());
            // Conflicts are found and answered before anything is written.
            let scan = scan(repo, key, &hd, &dest, inc)?;
            let keep = match scan.conflicts.is_empty() {
                true => Vec::new(),
                false => match ask_on_page(&ctx3, &dest, &scan.conflicts) {
                    Ok(k) => k,
                    Err(why) => return Ok(Err(why)),
                },
            };
            restore_choosing(repo, key, &hd, &dest, inc, &scan, &keep).map(|s| Ok((s, dest, repo.store().stats().speeds)))
        })
        .await;
        match r {
            Ok(Ok((s, dest, speeds))) => {
                let mut lines =
                    vec![format!("restored {} files ({}) and {} folders to {}", s.files, size(s.bytes), s.dirs, dest.display())];
                lines.extend(speeds.summary().into_iter().map(|l| format!("speed: {l}")));
                lines.extend(s.lines());
                (s.failed.is_empty(), lines)
            }
            Ok(Err(why)) => (true, vec![why.to_string()]),
            Err(e) => (false, vec![format!("FAILED: {e:#}")]),
        }
    });
    if !started {
        ctx.flash(&me, "A task is already running; try again when it's done.".into());
        return see_other(&back);
    }
    see_other("/job")
}

// -------------------------------------------------------------- donating

pub async fn donating(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<PickQuery>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let mut h = String::from("<h1>Donating</h1>");
    if !state.config.can_donate {
        h.push_str(r#"<div class="card">This device was set up to back up only; it doesn't donate space.</div>"#);
        return page(&me, &state, "Donating", "/donating", &h);
    }
    let locs = Locations::open(&state.donation_locations());
    write!(h, r#"<div class="card">Donating <b>{}</b>, holding {} of other people's (encrypted) pieces, {} free.</div>"#, size(locs.offered()), size(locs.used()), size(locs.free())).unwrap();
    h.push_str(r#"<div class="card"><table><tr><th>Where</th><th class="num">Donating</th><th class="num">Holding</th><th>State</th><th></th></tr>"#);
    let c = csrf_input(&me);
    for l in locs.locations() {
        let p = esc(&l.dir.display().to_string());
        let state_txt = if !l.online {
            format!(r#"<span class="bad">offline</span> {}"#, esc(l.problem.as_deref().unwrap_or("")))
        } else {
            match &l.reservation {
                Reservation::Held(r) => format!("space set aside ({} free)", size(*r)),
                Reservation::QuotaOnly(why) => format!("quota only ({})", esc(why)),
            }
        };
        write!(
            h,
            r#"<tr><td>{p}</td><td class="num">{}</td><td class="num">{}</td><td>{state_txt}</td><td>
<form class="inline" method="post" action="/donating/location">{c}<input type="hidden" name="op" value="set"><input type="hidden" name="path" value="{p}"><input type="number" name="gb" step="any" min="0" value="{:.2}" style="width:6em"> GB <button class="plain">Change</button></form>
<form class="inline" method="post" action="/donating/location" onsubmit="return confirm('Stop using this place? Its pieces move to your other places first.')">{c}<input type="hidden" name="op" value="remove"><input type="hidden" name="path" value="{p}"><button class="plain">Remove</button></form></td></tr>"#,
            size(l.quota),
            size(l.used),
            gb(l.quota)
        )
        .unwrap();
    }
    h.push_str("</table></div>");
    write!(
        h,
        r#"<h2>Donate space on another drive</h2><form class="card" method="post" action="/donating/location">{c}<input type="hidden" name="op" value="add">
<div class="row"><input type="text" name="path" value="{}" placeholder="/mnt/bigdisk/sparepact" style="width:24em" required> <a href="/browse?then=/donating">Browse…</a> <input type="number" name="gb" step="any" min="1" placeholder="GB" style="width:6em" required> GB <button>Add</button></div>
<p class="muted">Changes pause this device's work for a moment while they're applied.</p></form>
<h2>Repair duty</h2><form class="card row" method="post" action="/donating/repair-duty">{c}
Help rebuild other people's backups when their owners are away (uses some bandwidth; you never see their files). Now <b>{}</b>.
<button class="plain" name="on" value="{}">{}</button></form>"#,
        esc(&q.pick),
        if state.config.repair_duty { "on" } else { "off" },
        if state.config.repair_duty { "0" } else { "1" },
        if state.config.repair_duty { "Turn off" } else { "Turn on" },
    )
    .unwrap();
    page(&me, &state, "Donating", "/donating", &h)
}

#[derive(Deserialize)]
pub struct LocationForm {
    csrf: String,
    op: String,
    path: String,
    #[serde(default)]
    gb: String,
}

pub async fn donating_location(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<LocationForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let path = PathBuf::from(f.path.trim());
    let size: f64 = f.gb.trim().parse().unwrap_or(0.0);
    let change = match f.op.as_str() {
        "add" => LocationChange::Add { path, gb: size },
        "set" => LocationChange::Set { path, gb: size },
        "remove" => LocationChange::Remove { path },
        _ => return see_other("/donating"),
    };
    let msg = match ctx.ctl.apply(Box::new(move |st| donate::change(st, change))).await {
        Ok(m) => esc(&m),
        Err(e) => format!("Not changed: {}", esc(&crate::coord::plain(&e))),
    };
    ctx.flash(&me, msg);
    see_other("/donating")
}

#[derive(Deserialize)]
pub struct DutyForm {
    csrf: String,
    on: String,
}

pub async fn donating_repair_duty(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<DutyForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let on = f.on == "1";
    let r = ctx
        .ctl
        .apply(Box::new(move |st| {
            if !st.config.can_donate {
                bail!("this device doesn't donate space");
            }
            st.config.repair_duty = on;
            st.save_config()?;
            Ok(format!("repair duty is now {}", if on { "on" } else { "off" }))
        }))
        .await;
    ctx.flash(&me, match r {
        Ok(m) => esc(&m),
        Err(e) => format!("Not changed: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/donating")
}

/// This version and what's available (`update::describe`), as HTML.
fn update_lines(state: &State, t: i64) -> String {
    let mut h = String::new();
    for line in crate::update::describe(&state.dir, &state.config.updates, &state.config.coordinator, t) {
        match line.strip_prefix("! ") {
            Some(w) => write!(h, r#"<div class="warn">{}</div>"#, esc(w)).unwrap(),
            None => write!(h, "<div>{}</div>", esc(&capital(&line))).unwrap(),
        }
    }
    h
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

#[derive(Deserialize)]
pub struct UpdatesForm {
    csrf: String,
    auto: String,
}

pub async fn updates(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<UpdatesForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let auto = f.auto == "1";
    let r = ctx
        .ctl
        .apply(Box::new(move |st| {
            st.config.updates = if auto { crate::update::Mode::Auto } else { crate::update::Mode::Notify };
            st.save_config()?;
            Ok(if auto { "new versions now install themselves".into() } else { "new versions are now only announced".into() })
        }))
        .await;
    ctx.flash(&me, match r {
        Ok(m) => esc(&m),
        Err(e) => format!("Not changed: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

// ----------------------------------------------------------------- speed

/// How fast a donating device serves pieces, as other accounts measured it,
/// and its limits now.
fn serving(d: &sparepact_protocol::DeviceSummary) -> String {
    if !d.can_donate {
        return String::new();
    }
    let speed = d.serve_kbps.map_or("not measured yet".to_string(), |k| format!("typically {}", limits::mbps(Some(k))));
    match d.limits {
        Some(l) if l.up_kbps.is_some() || l.down_kbps.is_some() => {
            format!("{speed} (limited now: {})", limits::rate_text(Rate { up_kbps: l.up_kbps, down_kbps: l.down_kbps }))
        }
        _ => speed,
    }
}

/// A limit as a form value: blank for unlimited.
fn mbps_value(k: Option<u32>) -> String {
    limits::mbps(k).trim_end_matches(" Mbps").replace("unlimited", "")
}

pub async fn speed(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let c = csrf_input(&me);
    let (l, donating) = (&state.config.limits, state.config.can_donate);
    let mut h = String::from("<h1>Speed</h1>");
    write!(h, r#"<div class="card"><b>Now:</b> {}.</div>"#, esc(&limits::describe_now(l, donating))).unwrap();
    h.push_str(if state.config.can_backup {
        r#"<p>One upload and one download limit for all of Sparepact's traffic on this computer: your backups, donating and repair. Restores you start always run at full speed.</p>"#
    } else {
        r#"<p>One upload and one download limit for all of Sparepact's traffic on this computer: donating and repair.</p>"#
    });
    if donating {
        write!(
            h,
            r#"<p class="muted">Limits slow down other people's restores and backups that need this computer, so they can't go below 1 Mbps, or 2 Mbps while it donates{}. Serving speed is shown so you can see how you help others restore. It affects which devices get new pieces, not your stars.</p>"#,
            if state.config.can_backup { "; other people's transfers go first and your backups use the rest" } else { "" }
        )
        .unwrap();
        let measured = coord_get::<DeviceList>(&state, "/v0/devices")
            .await
            .ok()
            .and_then(|l| l.devices.into_iter().find(|d| d.device_id == state.config.device_id))
            .and_then(|d| d.serve_kbps);
        write!(
            h,
            r#"<div class="card">How fast other people get this computer's pieces: <b>{}</b>{}.</div>"#,
            measured.map_or("not measured yet".to_string(), |k| format!("typically {}", limits::mbps(Some(k)))),
            if measured.is_some() { " (measured by their devices over the last 30 days)" } else { "" }
        )
        .unwrap();
    }
    write!(
        h,
        r#"<h2>Normal limits</h2><form class="card" method="post" action="/speed/normal">{c}
<div class="row"><label>Upload <input type="text" inputmode="decimal" name="up" value="{}" placeholder="unlimited" style="width:7em"> Mbps</label>
<label>Download <input type="text" inputmode="decimal" name="down" value="{}" placeholder="unlimited" style="width:7em"> Mbps</label></div>
<p class="muted">Blank means unlimited. They apply whenever no time rule does.</p><button>Save</button></form>"#,
        esc(&mbps_value(l.normal.up_kbps)),
        esc(&mbps_value(l.normal.down_kbps))
    )
    .unwrap();
    h.push_str("<h2>Time rules</h2>");
    if l.rules.is_empty() {
        h.push_str(r#"<div class="card muted">No time rules: the normal limits apply all the time.</div>"#);
    } else {
        h.push_str(r#"<div class="card"><table><tr><th>#</th><th>When</th><th>Limits</th><th></th></tr>"#);
        for (i, r) in l.rules.iter().enumerate() {
            let when = format!("{} {:02}:{:02}–{:02}:{:02}", r.days.label(), r.from / 60, r.from % 60, r.to / 60, r.to % 60);
            write!(
                h,
                r#"<tr><td>{n}</td><td>{}</td><td>{}</td><td><form class="inline" method="post" action="/speed/rule/remove">{c}<input type="hidden" name="n" value="{n}"><button class="plain">Remove</button></form></td></tr>"#,
                esc(&when),
                esc(&limits::rate_text(r.rate)),
                n = i + 1
            )
            .unwrap();
        }
        h.push_str(r#"</table><p class="muted">The first rule that matches wins.</p></div>"#);
    }
    if l.rules.len() < limits::MAX_RULES {
        let days: String = Days::ALL.iter().map(|d| format!(r#"<option value="{}">{}</option>"#, d.key(), d.label())).collect();
        write!(
            h,
            r#"<form class="card" method="post" action="/speed/rule/add">{c}
<div class="row"><label>On <select name="days">{days}</select></label> <label>from <input type="time" name="from" value="07:00" required></label> <label>to <input type="time" name="to" value="18:00" required></label></div>
<div class="row"><label>Upload <input type="text" inputmode="decimal" name="up" placeholder="unlimited" style="width:7em"> Mbps</label>
<label>Download <input type="text" inputmode="decimal" name="down" placeholder="unlimited" style="width:7em"> Mbps</label></div>
<p class="muted">A rule that ends before it starts runs overnight (22:00 to 06:00).</p><button>Add rule</button></form>"#
        )
        .unwrap();
    }
    page(&me, &state, "Speed", "/speed", &h)
}

#[derive(Deserialize)]
pub struct NormalForm {
    csrf: String,
    #[serde(default)]
    up: String,
    #[serde(default)]
    down: String,
}

pub async fn speed_normal(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<NormalForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let r = (|| {
        let rate = Rate { up_kbps: limits::parse_mbps(&f.up)?, down_kbps: limits::parse_mbps(&f.down)? };
        limits::set_normal(&mut state, rate)
    })();
    ctx.flash(&me, match r {
        Ok(m) => esc(&m),
        Err(e) => format!("Not saved: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/speed")
}

#[derive(Deserialize)]
pub struct RuleForm {
    csrf: String,
    days: String,
    from: String,
    to: String,
    #[serde(default)]
    up: String,
    #[serde(default)]
    down: String,
}

pub async fn speed_rule_add(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<RuleForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    let r = (|| {
        let rate = Rate { up_kbps: limits::parse_mbps(&f.up)?, down_kbps: limits::parse_mbps(&f.down)? };
        limits::add_rule(&mut state, Days::parse(&f.days)?, &f.from, &f.to, rate)
    })();
    ctx.flash(&me, match r {
        Ok(m) => esc(&m),
        Err(e) => format!("Not added: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/speed")
}

#[derive(Deserialize)]
pub struct RuleRemoveForm {
    csrf: String,
    n: usize,
}

pub async fn speed_rule_remove(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<RuleRemoveForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    ctx.flash(&me, match limits::remove_rule(&mut state, f.n) {
        Ok(m) => esc(&m),
        Err(e) => format!("Not removed: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/speed")
}

// --------------------------------------------------------------- devices

pub async fn devices(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let this = state.config.device_id.clone();
    let mut h = String::from("<h1>Devices</h1>");
    if let Some(at) = state.config.left_at {
        // Removed from the account: the coordinator no longer answers this device.
        write!(
            h,
            r#"<div class="card">This device left the network on {} UTC. You can turn Sparepact off or uninstall it. Its pieces were moved to other donors first.</div>"#,
            when(at)
        )
        .unwrap();
        return page(&me, &state, "Devices", "/devices", &h);
    }
    let c = csrf_input(&me);
    let mut devices_list: Option<DeviceList> = None;
    match coord_get::<DeviceList>(&state, "/v0/devices").await {
        Ok(list) => {
            h.push_str(r#"<div class="card"><table><tr><th>Device</th><th>Does</th><th>Last seen</th><th class="num">Uptime</th><th>Serving speed</th><th></th></tr>"#);
            for d in &list.devices {
                let does = match (d.can_backup, d.can_donate) {
                    (true, true) => "backs up + donates",
                    (true, false) => "backs up",
                    _ => "donates",
                };
                let action = if d.device_id == this {
                    r#"<span class="muted">this device</span>"#.to_string()
                } else {
                    format!(
                        r#"<form class="inline" method="post" action="/devices/remove" onsubmit="return confirm('Remove {n}? A device that backs up is removed after 24 hours; your other devices can cancel that.')">{c}<input type="hidden" name="id" value="{}"><button class="plain">Remove</button></form>"#,
                        esc(&d.device_id),
                        n = esc(&d.name)
                    )
                };
                write!(
                    h,
                    r#"<tr><td>{} <span class="muted">{} {}</span></td><td>{does}</td><td>{}</td><td class="num">{}%</td><td>{}</td><td>{action}</td></tr>"#,
                    esc(&d.name),
                    esc(&d.platform),
                    esc(&d.client_version.as_deref().map_or(String::new(), |v| format!("v{v}"))),
                    d.last_seen.map_or("never".to_string(), |s| ago(t, s)),
                    d.uptime_pct,
                    esc(&serving(d))
                )
                .unwrap();
            }
            h.push_str("</table></div>");
            devices_list = Some(list);
        }
        Err(e) => write!(h, r#"<div class="card warn">Can't list this account's devices right now: {}</div>"#, esc(&crate::coord::plain(&e))).unwrap(),
    }
    let mut pending: Vec<PendingChange> = Vec::new();
    // Unknown counts as having one: "replaces" is the careful wording.
    let mut has_kit = true;
    if let Ok(a) = coord_get::<AccountStatus>(&state, "/v0/account").await {
        h.push_str(&pending_rows(&me, &a.pending, &this, t));
        has_kit = a.has_recovery_code;
        pending = a.pending;
    }
    let (kit_confirm, kit_button) = if has_kit {
        ("Make a new recovery kit? It replaces your old one after 24 hours.", "Make a new recovery kit")
    } else {
        ("Make your recovery kit? It takes effect at once.", "Make your recovery kit")
    };
    write!(
        h,
        r#"<h2>Add a device</h2><form class="card" method="post" action="/devices/link-code">{c}<p>Get a code to enter on the new device (valid 10 minutes). A device that backs up also needs your recovery kit.</p><button>Get a code</button></form>
<h2>Recovery kit</h2><form class="card" method="post" action="/kit" onsubmit="return confirm('{kit_confirm}')">{c}<p>One line of text that gets you back into your account, and decrypts your backups, if every device is lost. Keep it in a password manager or on paper.</p><button class="plain">{kit_button}</button></form>"#
    )
    .unwrap();
    h.push_str(r#"<h2>Updates</h2><div class="card">"#);
    h.push_str(&update_lines(&state, t));
    let auto = state.config.updates == crate::update::Mode::Auto;
    write!(
        h,
        r#"<form class="row" method="post" action="/updates">{c}New versions on this device: <b>{}</b>. <button class="plain" name="auto" value="{}">{}</button></form></div>"#,
        if auto { "install themselves" } else { "just tell me" },
        if auto { "0" } else { "1" },
        if auto { "Just tell me instead" } else { "Install them automatically" },
    )
    .unwrap();
    write!(
        h,
        r#"<h2>Log</h2><div class="card">What Sparepact on this device has been doing, for when something looks wrong: <a href="/log">show the log</a>.</div>"#
    )
    .unwrap();
    // Only while this device is leaving: how many pieces are still here.
    let leaving = match devices_list.as_ref().and_then(|l| l.devices.iter().find(|d| d.device_id == this)) {
        Some(d) if d.leaving_since.is_some() => async {
            let c = coordinator(&state)?;
            coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::leave_status(&c, &this)).await)
        }
        .await
        .ok(),
        _ => None,
    };
    h.push_str(&account_section(&me, &state, devices_list.as_ref(), &pending, leaving.as_ref()));
    page(&me, &state, "Devices", "/devices", &h)
}

/// "Leave properly" and "Delete the account" (docs/research/app-leave-delete.md).
/// `leaving` is set while this device is moving its pieces away.
fn account_section(me: &Me, state: &State, list: Option<&DeviceList>, pending: &[PendingChange], leaving: Option<&LeaveStatus>) -> String {
    let c = csrf_input(me);
    let this = &state.config.device_id;
    let mut h = String::from("<h2>Leave or delete</h2>");
    // Leave properly.
    if let Some(s) = leaving {
        write!(
            h,
            r#"<div class="card"><p><b>This device is leaving.</b> {} pieces ({:.2} GB) still to move. Keep this computer on and Sparepact running while its pieces move to other donors. This page refreshes itself.</p><meta http-equiv="refresh" content="30"><form class="row" method="post" action="/leave/cancel">{c}<button class="plain">Stay on as a donor</button></form></div>"#,
            s.pieces_left,
            s.bytes_left as f64 / 1e9
        )
        .unwrap();
    } else if list.is_some_and(|l| l.devices.iter().any(|d| d.device_id == *this && d.leaving_since.is_some())) {
        // Leaving, but the progress call failed this time.
        write!(
            h,
            r#"<div class="card"><b>This device is leaving.</b> Keep it on and Sparepact running while its pieces move to other donors.<form class="row" method="post" action="/leave/cancel">{c}<button class="plain">Stay on as a donor</button></form></div>"#
        )
        .unwrap();
    } else {
        // Only said when the device list is known: "your only device" must not be a guess.
        let note = list
            .and_then(|l| {
                let others = l.devices.iter().filter(|d| d.can_backup && d.device_id != *this).count();
                account_actions::leave_note(state.config.can_backup, others)
            })
            .map_or(String::new(), |n| format!("<p>{}</p>", esc(n)));
        write!(
            h,
            r#"<div class="card"><p><b>Leave properly.</b> Take this device off the network. Its pieces are copied to other donors first, so nobody loses anything and your credit is kept. This can take a long time (about 9 days per TB over a 10 Mbit/s line). Keep this computer on and Sparepact running until it's done.</p>{note}<form method="post" action="/leave" onsubmit="return confirm('Take this device off the network? Its pieces are moved first, which can take days.')">{c}<button class="plain">Leave properly</button></form></div>"#
        )
        .unwrap();
    }
    // Delete the account.
    let deleting = pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT);
    if let Some(p) = deleting {
        write!(
            h,
            r#"<div class="card"><p><b class="bad">Your account will be deleted on {} UTC</b>, with everything backed up. Until then everything works as normal.</p><form class="row" method="post" action="/delete-account/cancel">{c}<button>Cancel the deletion</button></form></div>"#,
            when(p.effective_at)
        )
        .unwrap();
    } else if state.config.can_backup {
        write!(
            h,
            r#"<div class="card"><p><b>Delete your account.</b> Deletes your account and everything you have backed up, for good, after 7 days. Until then everything works as normal and any of your devices can cancel. Your donating devices start moving other people's pieces away now.</p><p><a href="/restore">Restore what you want to keep first</a>.</p><form method="post" action="/delete-account">{c}<p><label>Type <b>{w}</b> to confirm: <input name="word" pattern="{w}" required autocomplete="off"></label></p><p><label><input type="checkbox" name="understood" value="1" required> I understand my backups are deleted for good</label></p><button class="plain">Delete my account</button></form></div>"#,
            w = account_actions::DELETE_WORD
        )
        .unwrap();
    } else {
        h.push_str(r#"<div class="card muted">To delete your account, use a device that backs up.</div>"#);
    }
    h
}

fn coord_timeout<T>(r: Result<Result<T>, tokio::time::error::Elapsed>) -> Result<T> {
    r.map_err(|_| anyhow::anyhow!("the coordinator didn't answer in time"))?
}

pub async fn leave_start(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<LeaveStatus> = async {
        let c = coordinator(&state)?;
        coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::leave_start(&c, &state.config.device_id)).await)
    }
    .await;
    ctx.flash(&me, match r {
        Ok(s) => format!(
            "Leaving has started: {} pieces ({:.2} GB) to move. Keep this computer on and Sparepact running until it's done.",
            s.pieces_left,
            s.bytes_left as f64 / 1e9
        ),
        Err(e) => format!("Not started: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

pub async fn leave_cancel(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<LeaveStatus> = async {
        let c = coordinator(&state)?;
        coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::leave_cancel(&c, &state.config.device_id)).await)
    }
    .await;
    ctx.flash(&me, match r {
        Ok(_) => "This device stays on as a donor.".into(),
        Err(e) => format!("Not cancelled: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

#[derive(Deserialize)]
pub struct DeleteForm {
    csrf: String,
    #[serde(default)]
    word: String,
    #[serde(default)]
    understood: String,
}

pub async fn delete_account(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<DeleteForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    if !state.config.can_backup {
        ctx.flash(&me, "Not deleted: delete your account from a device that backs up.".into());
        return see_other("/devices");
    }
    // The page asks for both too; the check that counts is here.
    if !account_actions::delete_confirmed(&f.word, !f.understood.is_empty()) {
        ctx.flash(&me, format!("Not deleted: type {} and tick the box.", account_actions::DELETE_WORD));
        return see_other("/devices");
    }
    let r: Result<PendingChange> = async {
        let c = coordinator(&state)?;
        coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::delete_start(&c)).await)
    }
    .await;
    ctx.flash(&me, match r {
        Ok(p) => format!(
            "Your account will be deleted on {} UTC, with everything backed up. Until then everything works as normal; you can cancel here or from any of your devices.",
            when(p.effective_at)
        ),
        Err(e) => format!("Not deleted: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

pub async fn delete_account_cancel(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<()> = async {
        let c = coordinator(&state)?;
        coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::delete_cancel(&c)).await)
    }
    .await;
    ctx.flash(&me, match r {
        Ok(()) => "The deletion is cancelled. Your account stays.".into(),
        Err(e) => format!("Not cancelled: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

/// How much of `agent.log` the log page shows.
const LOG_LINES: usize = 200;

/// `GET /log`: the end of this device's `agent.log` (`run --log-file`).
pub async fn log(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let path = ctx.dir.join("agent.log");
    let mut h = String::from("<h1>Log</h1>");
    match log_tail(&path, LOG_LINES) {
        Ok(lines) => {
            // A log nothing writes to any more (the service logs elsewhere now)
            // shouldn't pass for a current one.
            let written = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or("at an unknown time".to_string(), |d| ago(now(), d.as_secs() as i64));
            write!(
                h,
                r#"<p class="muted">The last {} lines of <code>{}</code> (last written {}), newest at the bottom. Reload for newer ones.</p><div class="card"><pre class="log">{}</pre></div>"#,
                lines.len(),
                esc(&path.display().to_string()),
                esc(&written),
                esc(&lines.join("\n"))
            )
            .unwrap();
        }
        Err(_) => write!(
            h,
            r#"<div class="card">This device keeps no <code>{}</code>: its service sends the log somewhere else (<code>docker logs</code> for Docker, <code>journalctl</code> for a systemd service).</div>"#,
            esc(&path.display().to_string())
        )
        .unwrap(),
    }
    page(&me, &state, "Log", "/devices", &h)
}

/// The last `n` lines of a log, reading only its end (the file can be 10 MB).
fn log_tail(path: &Path, n: usize) -> std::io::Result<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(64 * 1024);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    // Started mid-file: the first line is probably cut.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    Ok(lines[lines.len().saturating_sub(n)..].iter().map(|l| l.to_string()).collect())
}

pub async fn link_code(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<LinkCode> = async {
        let c = coordinator(&state)?;
        tokio::time::timeout(COORD_TIMEOUT, c.send::<(), _>("POST", "/v0/link-codes", None)).await.context("the coordinator didn't answer in time")?
    }
    .await;
    ctx.flash(&me, match r {
        Ok(code) => format!(
            r#"Code for the new device: <span class="code">{}</span> (valid 10 minutes, once). On the new device choose "Add this computer to your account"; a device that backs up also needs your recovery kit."#,
            esc(&code.code)
        ),
        Err(e) => format!("No code: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

#[derive(Deserialize)]
pub struct IdForm {
    csrf: String,
    id: String,
}

pub async fn device_remove(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<IdForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    if f.id == state.config.device_id {
        ctx.flash(&me, r#"To take this device off the network, use "Leave properly" at the bottom of this page: it moves this device's pieces first."#.into());
        return see_other("/devices");
    }
    let r: Result<Option<PendingChange>> = async {
        let c = coordinator(&state)?;
        tokio::time::timeout(COORD_TIMEOUT, c.send_maybe::<(), PendingChange>("DELETE", &format!("/v0/devices/{}", f.id), None))
            .await
            .context("the coordinator didn't answer in time")?
    }
    .await;
    ctx.flash(&me, match r {
        Ok(None) => "Removed.".into(),
        Ok(Some(_)) => "It's a device that backs up: it's removed in 24 hours, unless one of your other devices cancels.".into(),
        Err(e) => format!("Not removed: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

pub async fn pending_cancel(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<IdForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<()> = async {
        let c = coordinator(&state)?;
        tokio::time::timeout(COORD_TIMEOUT, c.send_empty::<()>("DELETE", &format!("/v0/pending/{}", f.id), None))
            .await
            .context("the coordinator didn't answer in time")?
    }
    .await;
    ctx.flash(&me, match r {
        Ok(()) => "Cancelled.".into(),
        Err(e) => format!("Not cancelled: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/")
}

fn kit_page(kit: &Kit, intro: &str, done_action: Option<&str>, me_csrf: Option<&str>) -> String {
    let backs_up = kit.master.is_some();
    let next = match (done_action, me_csrf) {
        (Some(action), Some(csrf)) => format!(
            r#"<form method="post" action="{action}"><input type="hidden" name="csrf" value="{}"><label><input type="checkbox" name="saved" value="1" required> I've saved my recovery kit somewhere safe</label><div><button>Continue</button></div></form>"#,
            esc(csrf)
        ),
        _ => r#"<p><a href="/devices">I've saved it</a></p>"#.into(),
    };
    format!(
        r#"<h1>Your recovery kit</h1><p>{intro}</p><div class="card"><div class="code" id="kit">{}</div><button type="button" class="plain" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('kit').textContent)">Copy</button></div>
<div class="card warn">This is shown <b>only now</b>. Save it in a password manager or on paper. {}Anyone who has it can do the same, so keep it private.</div>{next}"#,
        esc(&kit.encode()),
        if backs_up { "If every device is lost, it gets you back in and decrypts your backups; without it nobody can. " } else { "If every device is lost, it gets you back into your account. " },
    )
}

pub async fn new_kit(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r: Result<(Kit, RecoveryCodeSet)> = async {
        let master = if state.config.can_backup { Some(state.master_key()?) } else { None };
        let kit = Kit::new(master);
        let c = coordinator(&state)?;
        let set = tokio::time::timeout(
            COORD_TIMEOUT,
            c.send::<_, RecoveryCodeSet>("POST", "/v0/recovery-code", Some(&SetRecoveryCode { recovery_code: kit.code_hex() })),
        )
        .await
        .context("the coordinator didn't answer in time")??;
        Ok((kit, set))
    }
    .await;
    match r {
        Ok((kit, set)) => {
            let intro = if set.pending.is_some() {
                "It replaces your old kit in 24 hours (your other devices can cancel that). Until then the old one still works, so keep both."
            } else {
                "It's in effect now."
            };
            page(&me, &state, "Recovery kit", "/devices", &kit_page(&kit, intro, None, None))
        }
        Err(e) => {
            ctx.flash(&me, format!("No new kit: {}", esc(&crate::coord::plain(&e))));
            see_other("/devices")
        }
    }
}

// ----------------------------------------------------------------- setup

pub async fn setup(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    if setup::is_set_up(&ctx.dir) {
        return see_other("/");
    }
    let c = csrf_input(&me);
    let coord = setup::DEFAULT_COORDINATOR;
    let name = esc(&setup::default_name());
    let device = format!(
        r#"<div class="row"><label>This device's name <input type="text" name="name" value="{name}" required maxlength="100"></label></div>
<label><input type="checkbox" name="backup" value="1" checked> back up folders on this device</label>
<div class="row"><label>Donate <input type="number" name="donate_gb" step="any" min="0" value="0" style="width:6em"> GB of this computer's space</label></div>"#
    );
    // Another coordinator (a test or self-hosted one): like `init --coordinator`.
    let advanced = format!(
        r#"<details><summary class="muted">Advanced</summary><div class="row"><label>Coordinator <input type="text" name="coordinator" value="{coord}" required style="width:24em"></label></div></details>"#
    );
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    let inner = format!(
        r#"{flash}<h1>Set up Sparepact</h1><p>Sparepact backs your folders up, encrypted, onto other people's spare disk space, in return for some of yours.</p>
<h2>New here: create an account</h2><form class="card" method="post" action="/setup/create">{c}
<div class="row"><label>Email <input type="text" name="email" required></label> <label>Invite code <input type="text" name="invite" placeholder="SPKT-…"></label></div>{device}
{advanced}<div><button>Create account</button></div></form>
<h2>Add this computer to your account</h2><form class="card" method="post" action="/setup/join">{c}
<div class="row"><label>Code from one of your devices <input type="text" name="code" inputmode="numeric" required style="width:8em"></label></div>
<div class="row"><label>Recovery kit (needed to back up) <input type="text" name="kit" placeholder="SPR1-…" style="width:30em"></label></div>{device}
{advanced}<div><button>Join</button></div></form>
<h2>Lost every device: recover</h2><form class="card" method="post" action="/setup/recover">{c}
<div class="row"><label>Recovery kit <input type="text" name="kit" placeholder="SPR1-…" style="width:30em" required></label></div>
<label><input type="checkbox" name="keep_devices" value="1"> keep my other devices (only if they're not lost or stolen)</label>{device}
{advanced}<div><button>Recover</button></div></form>"#
    );
    html(shell_bare("Set up Sparepact", &inner))
}

#[derive(Deserialize)]
pub struct SetupForm {
    csrf: String,
    coordinator: String,
    name: String,
    backup: Option<String>,
    #[serde(default)]
    donate_gb: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    invite: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    kit: String,
    keep_devices: Option<String>,
}

impl SetupForm {
    fn device(&self) -> NewDevice {
        let gb: f64 = self.donate_gb.trim().parse().unwrap_or(0.0);
        NewDevice { name: self.name.clone(), can_backup: self.backup.is_some(), donate_bytes: (gb.max(0.0) * 1e9) as u64 }
    }

    fn coordinator(&self) -> &str {
        let c = self.coordinator.trim();
        if c.is_empty() { setup::DEFAULT_COORDINATOR } else { c }
    }
}

fn setup_failed(ctx: &Ctx, me: &Me, e: anyhow::Error) -> Response {
    ctx.flash(me, format!("Not set up: {}", esc(&crate::coord::plain(&e))));
    see_other("/setup")
}

pub async fn setup_create(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/");
    }
    let invite = Some(f.invite.trim().to_string()).filter(|s| !s.is_empty());
    match setup::create(&ctx.dir, f.coordinator(), &f.email, invite, &f.device()).await {
        Ok(r) => match r.kit {
            Some(kit) => html(shell_bare("Your recovery kit", &kit_page(&kit, "Your account is ready.", Some("/setup/done"), Some(&me.csrf)))),
            None => {
                ctx.ctl.setup_done().await;
                see_other("/")
            }
        },
        Err(e) => setup_failed(&ctx, &me, e),
    }
}

pub async fn setup_join(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/");
    }
    let master = if f.kit.trim().is_empty() {
        None
    } else {
        match Kit::decode(&f.kit) {
            Ok(k) => k.master,
            Err(e) => return setup_failed(&ctx, &me, e),
        }
    };
    match setup::join(&ctx.dir, f.coordinator(), &f.code, master, &f.device()).await {
        Ok(_) => {
            ctx.ctl.setup_done().await;
            ctx.flash(&me, "This device has joined your account.".into());
            see_other("/")
        }
        Err(e) => setup_failed(&ctx, &me, e),
    }
}

pub async fn setup_recover(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/");
    }
    match setup::recover(&ctx.dir, f.coordinator(), &f.kit, f.keep_devices.is_some(), &f.device()).await {
        Ok(r) => {
            let intro = format!(
                "You're back in{}. Your old recovery kit no longer works; this is the new one.",
                if r.removed > 0 { format!(" ({} lost device(s) removed)", r.removed) } else { String::new() }
            );
            match r.kit {
                Some(kit) => html(shell_bare("Your recovery kit", &kit_page(&kit, &intro, Some("/setup/done"), Some(&me.csrf)))),
                None => {
                    ctx.ctl.setup_done().await;
                    see_other("/")
                }
            }
        }
        Err(e) => setup_failed(&ctx, &me, e),
    }
}

#[derive(Deserialize)]
pub struct DoneForm {
    csrf: String,
    saved: Option<String>,
}

pub async fn setup_done(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<DoneForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if f.saved.is_none() {
        return html(shell_bare("Sparepact", "<p>Please save your recovery kit first, then tick the box.</p>"));
    }
    ctx.ctl.setup_done().await;
    see_other("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_cost_against_the_download_cap() {
        let mut st = sparepact_protocol::Standing { downloaded_bytes: 2_000_000_000, download_cap_bytes: 10_000_000_000, ..Default::default() };
        let n = download_note(&st, Some(3_000_000_000), 0);
        assert!(n.contains("This restore is about 3.00 GB; 8.00 GB of downloads left") && n.contains(r#"class="card""#), "{n}");
        let n = download_note(&st, Some(9_000_000_000), 0);
        assert!(n.contains("isn&#39;t enough") && n.contains("card warn"), "{n}");
        assert!(download_note(&st, None, 0).starts_with(r#"<div class="card">8.00 GB of downloads left"#));
        st.downloaded_bytes = 10_000_000_000;
        assert!(download_note(&st, None, 0).contains("Download cap reached"));
        assert_eq!(download_note(&sparepact_protocol::Standing::default(), Some(1), 0), "");
    }

    #[test]
    fn dates_and_overwrite_guard() {
        assert_eq!(when(0), "1970-01-01 00:00");
        assert_eq!([size(0), size(5), size(4_800_000), size(2_345_000_000)], ["0 GB", "under 1 MB", "5 MB", "2.35 GB"]);
        assert_eq!(when(1_791_457_879), "2026-10-08 11:11");
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let src = tmp.path().join("docs");
        std::fs::create_dir_all(src.join("x")).unwrap();
        assert!(!needs_confirm(&empty, &src));
        assert!(!needs_confirm(&tmp.path().join("new"), &src), "a folder that doesn't exist yet");
        assert!(needs_confirm(&src, &src), "the original");
        assert!(needs_confirm(&src.join("x"), &src), "inside the original");
        std::fs::write(empty.join("f"), b"x").unwrap();
        assert!(needs_confirm(&empty, &src), "has files");
        assert_eq!(urlenc("a b/ç"), "a%20b%2F%C3%A7");
    }
}

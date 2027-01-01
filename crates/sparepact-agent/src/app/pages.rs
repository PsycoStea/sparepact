//! The app's screens (docs/research/app.md §3): Home, Folders, Restore,
//! Donating, Devices and Setup. Each calls the same library functions as the
//! commands, so the app and the CLI can't disagree.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::{
    Form,
    extract::{Path as UrlPath, Query, State as AxState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, de::DeserializeOwned};
use sparepact_backup::{Conflict, Entry, Keep, Kind, Node, RestoreProgress, SnapshotHeader, TreeReader, restore_choosing_watched, scan};
use sparepact_protocol::{AccountStatus, DeviceList, EmailStatus, LeaveStatus, LinkCode, PendingChange, RecoveryCodeSet, Standing, change};

use super::{Asking, Ctx, Job, Me, RestoreJob, esc, html, level_name, see_other, shell, shell_bare, svg};
use crate::{
    account_actions,
    autobackup::{self, shown_path},
    coord::Coordinator,
    donate::{self, LocationChange},
    limits::{self, Days, Rate},
    locations::{Locations, Reservation},
    recovery::Kit,
    setup::{self, Flow, NewDevice, Step},
    shortfall::{self, Preview},
    standing::size,
    state::State,
};

const COORD_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) fn now() -> i64 {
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

/// The device, once it's set up and setup's steps are done (until then
/// every page leads back to setup).
fn load(ctx: &Ctx) -> Option<State> {
    (setup::is_set_up(&ctx.dir) && setup::pending_step(&ctx.dir).is_none()).then(|| State::load(&ctx.dir).ok()).flatten()
}

fn coordinator(state: &State) -> Result<Coordinator> {
    Coordinator::for_state(state)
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

/// Headline and text for a device that has left: on its own, or removed by
/// Sparepact with a signed instruction (account-control.md P2a).
fn removal_text(dir: &std::path::Path) -> (String, String) {
    match crate::removal::load(dir) {
        Some(r) if r.kind == sparepact_protocol::removal_kind::ACCOUNT_DELETED => (
            "This device's account was deleted".into(),
            format!(
                "Sparepact deleted the data this device stored for other people, and this account's keys, on {} UTC. \
                 Your own files were not touched. {}",
                when(r.removed_at),
                finish(dir)
            ),
        ),
        Some(r) => (
            "This device was removed from its account".into(),
            format!(
                "Removed on {} UTC. Sparepact deleted the data this device stored for other people. \
                 Your own files and this account's key folder were not touched. {}",
                when(r.removed_at),
                finish(dir)
            ),
        ),
        None => ("This device has left the network".into(), "You can turn Sparepact off or uninstall it.".into()),
    }
}

/// The removal notice's last sentence: Sparepact's uninstaller is on it
/// (it was handed the request), or how to remove this setup (P3 D3).
fn finish(dir: &std::path::Path) -> String {
    if dir.join(sparepact_protocol::uninstall::REQUEST_FILE).exists() {
        "Sparepact is removing itself from this device.".into()
    } else {
        format!("Uninstall Sparepact to finish. {}", crate::uninstall::how_to_remove())
    }
}

/// A size as the app writes it (design/content.md): MB under a gigabyte, one
/// decimal under 100 GB, none above.
pub(crate) fn size_text(b: u64) -> String {
    let g = b as f64 / 1e9;
    match b {
        0 => "0\u{a0}GB".into(),
        1..1_000_000 => "under 1\u{a0}MB".into(),
        1_000_000..1_000_000_000 => format!("{:.0}\u{a0}MB", b as f64 / 1e6),
        _ if g < 100.0 => format!("{g:.1}\u{a0}GB"),
        _ if g < 1000.0 => format!("{g:.0}\u{a0}GB"),
        _ if g < 100_000.0 => format!("{:.1}\u{a0}TB", g / 1000.0),
        _ => format!("{:.0}\u{a0}TB", g / 1000.0),
    }
}

/// "1 file", "12,345 files", with the number in tabular figures.
fn files_text(n: u64) -> String {
    format!(r#"<span class="num">{}</span> {}"#, count(n), if n == 1 { "file" } else { "files" })
}

/// A folder as Home names it: its last part.
fn folder_name(p: &Path) -> String {
    p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// "Back up 1 GB for every 2 GB donated" from a ratio like "2:1".
fn ratio_text(ratio: &str) -> String {
    let give = ratio.split(':').next().unwrap_or(ratio).trim();
    format!("Back up 1\u{a0}GB for every {}\u{a0}GB shared", esc(give))
}

/// The verdict's icon: the headline stays in the text colour, this carries
/// ok or bad.
fn mark(kind: &str) -> String {
    let inner = match kind {
        "ok" => r#"<path d="m12.5 20.5 5 5 10-11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
        "bad" => r#"<path d="M20 11v11M20 28v.5" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/>"#,
        "live" => r#"<path d="M20 27V13m-6 6 6-6 6 6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>"#,
        "down" => r#"<path d="M20 13v14m-6-6 6 6 6-6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>"#,
        "warn" => r#"<path d="M20 11v11M20 28v.5" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/>"#,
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

/// A card for something that needs attention: `kind` is bad, warn or empty
/// (just news), `act` a link or form (HTML), `meta` HTML. The title stays in
/// the text colour; the verdict's icon beside it carries warn or bad. The
/// action comes after the explanation, so Tab meets a link in the text first;
/// on wide screens CSS shows it top right.
fn attention(kind: &str, title: &str, meta: &str, act: &str) -> String {
    let meta = if meta.is_empty() { String::new() } else { format!(r#"<p class="meta">{meta}</p>"#) };
    let icon = if kind.is_empty() { String::new() } else { mark(kind) };
    let act = if act.is_empty() { String::new() } else { format!(r#"<div class="card-act">{act}</div>"#) };
    format!(r#"<div class="card attn"><p class="card-t">{icon}{}</p>{meta}{act}</div>"#, esc(title))
}

/// A page's title and its actions.
fn head(title: &str, acts: &str) -> String {
    let acts = if acts.is_empty() { String::new() } else { format!(r#"<div class="acts">{acts}</div>"#) };
    format!(r#"<div class="pagehead"><h1>{}</h1>{acts}</div>"#, esc(title))
}

/// A plain card with one line of text (HTML).
fn note(text: &str) -> String {
    format!(r#"<div class="card"><p class="meta">{text}</p></div>"#)
}

/// A count with thousands separators: 18,311.
fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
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
    // From the coordinator: any text (roadmap P16.3).
    let short = |id: &str| esc(crate::short(id));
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

/// Pending account changes (not the deletion, which has its own card), each
/// a card with Cancel where this device may cancel it.
fn pending_rows(me: &Me, list: &[PendingChange], this: &str, t: i64) -> String {
    let mut h = String::new();
    for p in list.iter().filter(|p| p.kind != change::DELETE_ACCOUNT) {
        let cancel = if p.device_id.as_deref() == Some(this) {
            String::new()
        } else {
            format!(
                r#"<form method="post" action="/pending/cancel" data-confirm="Cancel this change?" data-confirm-yes="Cancel the change" data-confirm-no="Keep it">{}<input type="hidden" name="id" value="{}"><button class="plain">Cancel</button></form>"#,
                csrf_input(me),
                esc(&p.id)
            )
        };
        let meta = if cancel.is_empty() { format!("{}. Only another device can cancel its own removal.", capital(&pending_text(p, this, t))) } else { capital(&pending_text(p, this, t)) };
        h.push_str(&attention("warn", "Account change pending", &meta, &cancel));
    }
    h
}

/// Asks for the code that proves the account's address, where warnings go.
fn email_card(me: &Me, e: &EmailStatus, can_backup: bool) -> String {
    let csrf = csrf_input(me);
    let why = if e.required && can_backup { "New backups wait until it's confirmed." } else { "It's how Sparepact warns you before anything happens to your backups." };
    format!(
        r#"<div class="card attn"><p class="card-t">{icon}Confirm your email address</p><div class="meta"><p>We send a six-digit code to <b>{hint}</b>. {why}</p>
<form method="post" action="/email/code">{csrf}<div class="formacts"><button class="plain">Send me a code</button></div></form>
<form method="post" action="/email/confirm">{csrf}<div class="field"><label class="stack">Code from the email <input class="short" type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required></label></div><div class="formacts"><button>Confirm</button></div></form>
<details class="more"><summary>Wrong address?</summary><form method="post" action="/email/change">{csrf}<div class="field"><label class="stack">Correct address <input class="wide" type="email" name="email" maxlength="254" autocomplete="email" required></label></div><div class="formacts"><button class="plain">Change it and send a code</button></div></form></details></div></div>"#,
        icon = mark("warn"),
        hint = esc(&e.hint),
    )
}

#[derive(Deserialize)]
pub struct EmailCodeForm {
    csrf: String,
    code: String,
}

#[derive(Deserialize)]
pub struct EmailChangeForm {
    csrf: String,
    email: String,
}

fn code_sent(s: &sparepact_protocol::EmailCodeSent) -> String {
    format!("Code sent to {}. It can take a minute; look in the spam folder too.", esc(&s.hint))
}

pub async fn email_code(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let r = email_call(&ctx, |c| async move { crate::account_actions::email_code(&c).await }).await;
    ctx.flash(&me, r.map_or_else(|e| format!("No code sent: {}", esc(&crate::coord::plain(&e))), |s| code_sent(&s)));
    see_other("/")
}

pub async fn email_confirm(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<EmailCodeForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let r = email_call(&ctx, |c| async move { crate::account_actions::email_confirm(&c, &f.code).await }).await;
    ctx.flash(&me, r.map_or_else(|e| format!("Not confirmed: {}", esc(&crate::coord::plain(&e))), |()| "Email address confirmed.".into()));
    see_other("/")
}

pub async fn email_change(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<EmailChangeForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let r = email_call(&ctx, |c| async move {
        crate::account_actions::email_change(&c, &f.email).await?;
        crate::account_actions::email_code(&c).await
    })
    .await;
    ctx.flash(&me, r.map_or_else(|e| format!("Not changed, or no code sent: {}", esc(&crate::coord::plain(&e))), |s| code_sent(&s)));
    see_other("/")
}

/// One email call to the coordinator, with the app's usual time limit.
async fn email_call<T, F>(ctx: &Ctx, call: impl FnOnce(Coordinator) -> F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    let state = load(ctx).ok_or_else(|| anyhow::anyhow!("this device isn't set up"))?;
    tokio::time::timeout(COORD_TIMEOUT, call(Coordinator::for_state(&state)?)).await.map_err(|_| anyhow::anyhow!("Sparepact's server didn't answer in time"))?
}

// ------------------------------------------------------------------ home

/// Refused by the coordinator: offering "Back up now" would only fail.
fn refused(standing: Option<&Standing>) -> bool {
    standing.is_some_and(|st| st.frozen || (st.credit_enforced != Some(false) && (st.over_since.is_some() || st.grace_ends.is_some())))
}

/// What decides Home's verdict, none of it asked of the coordinator, so
/// the tray (`/tray.json`) builds the same verdict the page does.
struct VerdictIn<'a> {
    state: &'a State,
    standing: Option<&'a Standing>,
    /// The account's pending deletion (the page: from the coordinator; the
    /// tray: from the last check-in).
    deleting: Option<&'a PendingChange>,
    statuses: &'a autobackup::Statuses,
    locs: Option<&'a Locations>,
    /// Cards for what no longer fits the space shared, with their buttons
    /// (the tray needs none).
    short: &'a [Problem],
    /// A backup going on right now (none on a device that doesn't back up).
    live: Option<&'a autobackup::Running>,
    /// A task the app started that hasn't finished.
    running: Option<&'a Job>,
    t: i64,
}

impl VerdictIn<'_> {
    fn folder(&self, f: &autobackup::FolderConfig) -> autobackup::FolderStatus {
        self.statuses.folders.get(&autobackup::folder_key(&f.path)).cloned().unwrap_or_default()
    }
}

/// Problems, most serious first (design/content.md "Home: what wins the
/// verdict"); the first is the headline, the rest are cards.
fn problems(v: &VerdictIn<'_>) -> Vec<Problem> {
    let (state, cfg, t) = (v.state, &v.state.config, v.t);
    let mut bad: Vec<Problem> = Vec::new();
    if cfg.left_at.is_some() {
        let (title, text) = removal_text(&state.dir);
        bad.push(Problem::new(&title, &text, ""));
    }
    if let Some(text) = autobackup::trouble(state) {
        bad.push(Problem::new("Sparepact can't read its own notes", &esc(&text), ""));
    }
    if let Some(p) = v.deleting {
        let title = format!("Account to be deleted on {}", local_when(p.effective_at));
        bad.push(Problem::new(&title, "Everything backed up is deleted then. Any of your devices can cancel it.", &link_button("/devices", "Cancel it")));
    }
    bad.extend(v.short.iter().cloned());
    if let Some(st) = v.standing {
        if st.frozen {
            let title = "New backups are paused";
            bad.push(Problem::new(title, "A storage check failed with only Level 1 left. Backups resume when the strike wears off; restores and sharing carry on.", &link_button("/stars", "Details")));
        } else if let Some(g) = st.grace_ends {
            let title = "Over the backup allowance";
            let forget = forget_pointer(autobackup::load_forgettable(&state.dir));
            // While a case is open nothing is trimmed: its own card says
            // what happens, and when.
            let meta = if shortfall::may_be_open(&state.dir) {
                "New backups are paused until you share more space or free some up.".into()
            } else if g > t {
                format!("New backups are paused. Old versions and deleted files are trimmed {} unless you share more space or free some up.", in_days(g - t))
            } else {
                "Old versions and deleted files are being trimmed; every folder's latest backup is kept.".into()
            };
            bad.push(Problem { verdict: "New backups are paused".into(), ..Problem::new(title, &format!("{}{forget}", esc(&meta)), &link_button("/donating", "Share more space")) });
        }
    }
    let failed: Vec<_> = cfg.folders.iter().filter(|f| v.folder(f).last_error.is_some()).collect();
    for f in &failed {
        let st = v.folder(f);
        let title = format!("{} couldn't back up", folder_name(&f.path));
        let verdict = if failed.len() > 1 { format!("{} folders couldn't back up", failed.len()) } else { title.clone() };
        bad.push(Problem { verdict, ..Problem::new(&title, &esc(&capital(st.last_error.as_deref().unwrap_or(""))), &link_button("/folders", "Check the folder")) });
    }
    for l in v.locs.iter().flat_map(|l| l.locations()).filter(|l| !l.online) {
        let title = format!("Sharing paused: {} is offline", l.dir.display());
        bad.push(Problem::new(&title, &esc(&capital(l.problem.as_deref().unwrap_or(""))), &link_button("/donating", "Space you share")));
    }
    bad
}

/// The cases of sharing less than the backup needs, as cards.
fn short_problems(cases: &[sparepact_protocol::Shortfall], buttons: &dyn Fn(&sparepact_protocol::Shortfall) -> String) -> Vec<Problem> {
    let texts = shortfall::describe_all(cases, now(), &local_when);
    cases.iter().zip(texts).map(|(c, (title, text))| Problem::new(&title, &esc(&text), &buttons(c))).collect()
}

/// What the user can do about it here. Choosing what to keep needs the
/// folders' names, which only a computer that backs up can read.
fn short_buttons(me: &Me, state: &State, c: &sparepact_protocol::Shortfall) -> String {
    let mut h = link_button("/donating", "Share more space");
    if c.state == sparepact_protocol::shortfall::SETTLING {
        return h;
    }
    if c.keep_bytes > 0 && state.config.can_backup && state.master_key_path().exists() {
        h.push_str(&link_button("/keep", "Choose what to keep"));
    }
    if c.can_dispute {
        write!(
            h,
            r#"<form method="post" action="/not-me" data-confirm="Didn't you or anyone on your account change this? Then we wait longer. It works once. Check your devices next, and remove any you don't recognise." data-confirm-yes="It wasn't me" data-confirm-no="Go back">{}<input type="hidden" name="id" value="{}"><button class="plain">It wasn't me</button></form>"#,
            csrf_input(me),
            esc(&c.id)
        )
        .unwrap();
    }
    h
}

/// The open cases, fresh, or as of the last check-in.
async fn open_cases(state: &State) -> Vec<sparepact_protocol::Shortfall> {
    match coord_get::<AccountStatus>(state, "/v0/account").await {
        Ok(a) => shortfall::shown(&a.shortfalls),
        Err(_) => shortfall::Noted::load(&state.dir).shown(),
    }
}

pub async fn not_me(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<IdForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let r = async {
        let c = open_cases(&state).await.into_iter().find(|c| c.id == f.id).context("that isn't open any more")?;
        let coord = coordinator(&state)?;
        tokio::time::timeout(COORD_TIMEOUT, shortfall::not_me(&coord, &state.dir, &c)).await.context("the coordinator didn't answer in time")?
    }
    .await;
    ctx.flash(&me, match r {
        Ok(first) => format!("Thanks. {} Check your devices below, and remove any you don't recognise.", esc(&shortfall::not_before(first, autobackup::now(), &local_when))),
        Err(e) => format!("Not sent: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/devices")
}

/// A computer as [`device_label`] says it: its rank, name and what to add.
type Labels<'a> = dyn Fn(&Option<String>) -> (u8, String, String) + 'a;

/// A folder on the "what to keep" page.
struct KeepRow {
    tag: String,
    source: String,
    bytes: u64,
    /// The computers that back it up, or did.
    from: Vec<Option<String>>,
}

/// "Choose what to keep": every backed-up folder of the account, by tag.
pub async fn keep_page(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let cases = open_cases(&state).await;
    if cases.is_empty() {
        return see_other("/");
    }
    let list = with_repo(&ctx, &state, |repo, key| {
        let mut rows: std::collections::BTreeMap<String, KeepRow> = Default::default();
        let mut left = LeftOut::default();
        for r in repo.snapshots()? {
            match repo.load_header(key, &r) {
                Ok(h) => {
                    let row = rows.entry(r.source_tag.clone()).or_insert_with(|| KeepRow { tag: r.source_tag, source: String::new(), bytes: 0, from: vec![] });
                    (row.source, row.bytes) = (h.source, h.bytes);
                    if !row.from.contains(&h.device) {
                        row.from.push(h.device);
                    }
                }
                Err(e) => left.add(&e),
            }
        }
        Ok((rows.into_values().collect::<Vec<_>>(), left))
    })
    .await;
    let h = match list {
        Err(e) => format!("{}{}", head("Choose what to keep", ""), note(&format!("Your folders can't be listed right now: {}", esc(&crate::coord::plain(&e))))),
        Ok((rows, left)) => {
            let names = device_names(&ctx, &state).await;
            let this = &state.config.device_id;
            let from = |d: &Option<String>| device_label(d.as_deref(), this, &state.config.name, names.as_ref());
            // Every case is planned with its own choice: one choice for all.
            let kept: HashSet<&String> = cases.iter().flat_map(|c| &c.keep_last).collect();
            format!("{}{}{}", head("Choose what to keep", ""), left.cards(), keep_form(&me, &kept, rows, &from))
        }
    };
    page(&me, &state, "Choose what to keep", "", &h)
}

/// Tags kept already that this computer can't name stay chosen. `from`: a
/// computer's rank, name and what to add about it.
fn keep_form(me: &Me, kept: &HashSet<&String>, mut rows: Vec<KeepRow>, from: &Labels) -> String {
    rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.source.cmp(&b.source)));
    let mut h = String::new();
    write!(
        h,
        r#"<form class="card" method="post" action="/keep">{}<p class="meta">What you choose is deleted last, after older versions and all your other folders. It may still not all fit: to keep everything, share more space.</p>"#,
        csrf_input(me)
    )
    .unwrap();
    for r in &rows {
        let on = if kept.contains(&r.tag) { " checked" } else { "" };
        let who: Vec<String> = r
            .from
            .iter()
            .map(|d| {
                let (_, name, sub) = from(d);
                if sub.is_empty() { name } else { format!("{name} ({sub})") }
            })
            .collect();
        write!(
            h,
            r#"<div class="field"><label><input type="checkbox" name="tag" value="{}"{on}> {} <span class="muted">{} · {}</span></label></div>"#,
            esc(&r.tag),
            esc(&shown_path(Path::new(&r.source))),
            size_text(r.bytes),
            esc(&who.join(", "))
        )
        .unwrap();
    }
    for t in kept.iter().filter(|t| !rows.iter().any(|r| r.tag == ***t)) {
        write!(h, r#"<input type="hidden" name="tag" value="{}">"#, esc(t)).unwrap();
    }
    h.push_str(r#"<div class="formacts"><button>Save</button><a class="button plain" href="/">Go back</a></div></form>"#);
    h
}

pub async fn keep_save(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<Vec<(String, String)>>) -> Response {
    let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    checked!(ctx, me, get("csrf"));
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let tags: Vec<String> = f.iter().filter(|(k, _)| k == "tag").map(|(_, v)| v.clone()).collect();
    let cases = open_cases(&state).await;
    if cases.is_empty() {
        ctx.flash(&me, "Not saved: that isn't open any more.".into());
        return see_other("/");
    }
    let r = match coordinator(&state) {
        Ok(c) => tokio::time::timeout(COORD_TIMEOUT, shortfall::keep_everywhere(&c, &state.dir, &cases, &tags))
            .await
            .unwrap_or_else(|_| Err("Not saved, please try again: Sparepact's server didn't answer in time".into())),
        Err(e) => Err(format!("Not saved: {e:#}")),
    };
    match r {
        Ok(()) => {
            ctx.flash(&me, "Saved. What you chose goes last.".into());
            see_other("/")
        }
        Err(why) => {
            ctx.flash(&me, esc(&why));
            see_other("/keep")
        }
    }
}

pub async fn folder_resume(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<PathForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(mut state) = load(&ctx) else { return see_other("/setup") };
    ctx.flash(&me, match autobackup::resume_folder(&mut state, Path::new(&f.path)) {
        Ok(p) => format!("{} is backed up again, within a minute.", esc(&folder_name(&p))),
        Err(e) => format!("Not changed: {}", esc(&crate::coord::plain(&e))),
    });
    see_other("/folders")
}

/// Asks the coordinator what sharing less would mean, within the app's usual
/// time limit.
async fn ask_preview(state: &State, device: &str, set: Option<u64>, lost: u64) -> Preview {
    let Ok(c) = coordinator(state) else { return Preview::Unknown };
    tokio::time::timeout(COORD_TIMEOUT, shortfall::preview(&c, device, set, lost)).await.unwrap_or(Preview::Unknown)
}

/// The page between "share less" and doing it, or `None` when the backup
/// still fits. `again`: the form's fields (name, value), sent again with
/// `sure`.
fn sure_page(me: &Me, state: &State, p: &Preview, action: &str, again: &[(&str, &str)], back: &str) -> Option<Response> {
    let (title, text) = p.question(me.standing.as_ref())?;
    let mut h = head(title, "");
    write!(h, r#"<div class="card"><p>{}</p><form method="post" action="{action}">{}<input type="hidden" name="sure" value="1">"#, esc(&text), csrf_input(me)).unwrap();
    for (k, v) in again {
        write!(h, r#"<input type="hidden" name="{k}" value="{}">"#, esc(v)).unwrap();
    }
    write!(h, r#"<div class="formacts"><button class="plain dng">Share less anyway</button><a class="button" href="{back}">Go back</a></div></form></div>"#).unwrap();
    let folders = p.folders(state);
    if !folders.is_empty() {
        h.push_str(r#"<section class="sec"><h2>Backed up from this computer</h2><div class="group">"#);
        for (name, bytes, may) in folders {
            let tag = if may { st_tag("warn", "May be deleted") } else { String::new() };
            write!(h, r#"<div class="item"><div class="item-main"><div class="item-title">{}</div><div class="item-sub">{}</div></div><div class="item-val">{tag}</div></div>"#, esc(&name), size_text(bytes)).unwrap();
        }
        h.push_str("</div></section>");
        if h.contains("May be deleted") {
            h.push_str(&note(Preview::OTHERS_TOO));
        }
    }
    Some(page(me, state, title, "", &h))
}

/// The verdict: its kind (ok, live, bad, none), the headline, and the line
/// under it (HTML).
fn verdict(v: &VerdictIn<'_>, bad: &[Problem]) -> (&'static str, String, String) {
    let (cfg, t) = (&v.state.config, v.t);
    let backups = cfg.can_backup && cfg.left_at.is_none();
    let active = autobackup::active(&cfg.folders);
    let never: Vec<_> = active.iter().filter(|f| v.folder(f).last_ok.is_none()).collect();
    let last_ok = cfg.folders.iter().filter_map(|f| v.folder(f).last_ok).max();
    let next_run = cfg.folders.iter().filter_map(|f| v.folder(f).next_run).min();
    let next_text = next_run.map(|n| if n <= t { "next one now".to_string() } else { format!("next in {}\u{a0}min", (n - t + 59) / 60) });
    let lead = bad.first().filter(|p| p.verdict == p.title);
    if let Some(p) = bad.first() {
        ("bad", p.verdict.clone(), lead.map(|p| p.meta.clone()).unwrap_or_default())
    } else if let Some(r) = v.live {
        let place = if r.of > 1 { format!("Folder {} of {} · started {}", r.nth, r.of, ago(t, r.started)) } else { format!("Started {}", ago(t, r.started)) };
        ("live", format!("Backing up {}", folder_name(&r.folder)), place)
    } else if let Some(j) = v.running {
        let v = if j.title == "Back up now" { "Backing up now".to_string() } else { format!("{}: running", j.title) };
        ("live", v, format!(r#"Started {}. <a href="/job">See progress</a>"#, ago(t, j.started)))
    } else if backups && cfg.folders.is_empty() {
        ("none", "Choose what to back up".into(), "Add a folder and its first backup starts right away.".into())
    } else if backups && active.is_empty() {
        ("none", "No folder is backed up any more".into(), r#"Their backups no longer fit the space you share. <a href="/folders">Back one up again</a>"#.into())
    } else if backups && !never.is_empty() {
        let names: Vec<_> = never.iter().map(|f| folder_name(&f.path)).collect();
        ("none", format!("First backup of {} on its way", names.join(", ")), next_text.as_deref().map(capital).unwrap_or_default())
    } else if backups && active.len() < cfg.folders.len() {
        let out: Vec<_> = cfg.folders.iter().filter(|f| f.paused_by_rule.is_some()).map(|f| folder_name(&f.path)).collect();
        (
            "none",
            format!("{} of {} folders backed up", active.len(), cfg.folders.len()),
            format!(r#"{} no longer fit the space you share. <a href="/folders">Back up again</a>"#, esc(&out.join(", "))),
        )
    } else if backups {
        let v = match active.as_slice() {
            [one] => format!("{} backed up", folder_name(&one.path)),
            all => format!("All {} folders backed up", all.len()),
        };
        let sub = [last_ok.map(|l| format!("Last backup {}", ago(t, l))), next_text.clone()].into_iter().flatten().collect::<Vec<_>>().join(" · ");
        ("ok", v, sub)
    } else if let Some(l) = v.locs {
        ("ok", format!("Sharing {}", size_text(l.offered())), format!("Holding {} of other people's data", size_like(l.used(), l.offered())))
    } else {
        ("ok", "Sparepact is running".into(), String::new())
    }
}

/// "in 48 min", "in 1 h 48 min" (a duration ahead).
fn in_time(secs: i64) -> String {
    let m = (secs.max(0) + 59) / 60;
    if m < 60 { format!("in {m}\u{a0}min") } else { format!("in {} h {} min", m / 60, m % 60) }
}

/// The give-and-take ring, the same on Home and on Space you share:
/// `used` of `of`, as a share of the circle (100 at most; nothing offered
/// is an empty ring).
pub(crate) fn ring(used: u64, of: u64) -> String {
    let pct = if of == 0 { 0 } else { (u128::from(used) * 100 / u128::from(of)).min(100) as u64 };
    let off = 264.0 * (1.0 - pct as f64 / 100.0);
    format!(
        r#"<div class="ringw" role="img" aria-label="{pct}% used"><svg viewBox="0 0 100 100" aria-hidden="true"><circle class="t" cx="50" cy="50" r="42"/><circle class="v" cx="50" cy="50" r="42" stroke-dasharray="264" stroke-dashoffset="{off:.0}" transform="rotate(-90 50 50)"/></svg><div class="mid"><b class="num">{pct}%</b>used</div></div>"#
    )
}

/// The same ring for days counted toward the next level.
fn ring_days(got: i64, of: i64) -> String {
    let pct = if of <= 0 { 100 } else { (got.max(0) * 100 / of).min(100) };
    let off = 264.0 * (1.0 - pct as f64 / 100.0);
    format!(
        r#"<div class="ringw" role="img" aria-label="{got} of {of} days"><svg viewBox="0 0 100 100" aria-hidden="true"><circle class="t" cx="50" cy="50" r="42"/><circle class="v" cx="50" cy="50" r="42" stroke-dasharray="264" stroke-dashoffset="{off:.0}" transform="rotate(-90 50 50)"/></svg><div class="mid"><b class="num">{got}</b>of {of} days</div></div>"#
    )
}

/// The activity list as rows (Home shows a few, the Log screen all of them).
fn activity_rows(events: &[crate::activity::Event], t: i64) -> String {
    use crate::activity as a;
    if events.is_empty() {
        return r#"<p class="meta">Nothing yet. What Sparepact does shows up here.</p>"#.into();
    }
    let mut h = String::new();
    for e in events {
        let icon = match e.kind.as_str() {
            a::WARN => r#"<path d="M12 4 2.5 20h19z"/><path d="M12 10v4.5M12 17.5v.01"/>"#,
            a::RESTORE => r#"<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4v4h4"/><path d="M12 8v4l3 2"/>"#,
            a::FOLDER => r#"<path d="M3 6.5h6l2 2h10V19H3z"/>"#,
            a::KIT => r#"<circle cx="8" cy="15" r="3.5"/><path d="M10.5 12.5 19 4M16 7l3 3"/>"#,
            a::DEVICE => r#"<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>"#,
            _ => r#"<path d="m5 12.5 4.5 4.5L19 7.5"/>"#,
        };
        write!(h, r#"<div class="row2">{}<div class="nm">{}</div><span class="when">{}</span></div>"#, svg(icon), esc(&e.text), ago(t, e.at)).unwrap();
    }
    h
}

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
    let locs = cfg.can_donate.then(|| state.view_locations());
    let job = ctx.job.lock().unwrap().clone();
    let running = job.as_ref().filter(|j| j.finished.is_none());
    // A backup going on right now, automatic or from the app.
    let live = autobackup::running().filter(|_| cfg.can_backup && !left);
    let deleting = account.and_then(|a| a.pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT));
    // Fresh from the coordinator, or as of the last check-in.
    let cases = account.map_or_else(|| shortfall::Noted::load(&state.dir).shown(), |a| shortfall::shown(&a.shortfalls));
    let short = if left { Vec::new() } else { short_problems(&cases, &|c| short_buttons(&me, &state, c)) };
    let vin = VerdictIn { state: &state, standing: standing.as_ref(), deleting, statuses: &statuses, locs: locs.as_ref(), short: &short, live: live.as_ref(), running, t };
    let bad = problems(&vin);

    // Needs attention, never the headline.
    let mut warn = String::new();
    // Moved to another account by Sparepact: said for 30 days.
    if let Some(m) = crate::controls::Controls::load(&state.dir).moved.filter(|m| t - m.at < 30 * 86_400) {
        warn.push_str(&attention("warn", "Moved to another account", &esc(&crate::controls::moved_line(&m)), ""));
    }
    if let Some(st) = &standing {
        if let Some(w) = &st.warning {
            warn.push_str(&attention("warn", "A level is at risk", &esc(&warning_meta(w, t)), &link_button("/stars", "Details")));
        }
        for p in st.backups_paused.iter().filter(|p| p.device_id == cfg.device_id) {
            let until = p.until.map_or(" until it's lifted".to_string(), |u| format!(" for {}", in_days(u - t).trim_start_matches("in ")));
            let meta = format!("New backups from this device are paused by Sparepact{until}: {}. Restores carry on.", p.reason);
            warn.push_str(&attention("warn", "Backups paused by Sparepact", &esc(&meta), ""));
        }
        if !st.strikes.is_empty() && !st.frozen {
            let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(" It wears off {} if no new one comes.", in_days(c - t)));
            warn.push_str(&attention("warn", &format!("{} strike for lost data", st.strikes.len()), &esc(&format!("One level less while it lasts.{clear}")), &link_button("/stars", "Details")));
        }
        for p in &st.paused {
            let who = if p.device_id == cfg.device_id { "This device".to_string() } else { format!("Device {}", p.device_id.get(..8).unwrap_or(&p.device_id)) };
            let until = p.until.map_or_else(|| crate::standing::open_pause(p).to_string(), |u| format!("for {}", in_days(u - t).trim_start_matches("in ")));
            warn.push_str(&attention("warn", &format!("{who} gets no new data"), &esc(&format!("{} {until}.", capital(&p.reason))), ""));
        }
        if st.network_full_since.is_some() && cfg.can_backup {
            warn.push_str(&attention("warn", "The network is nearly full", "New backups wait until there is room again. What you have backed up is safe, and restores work.", ""));
        }
        if let Some(w) = crate::standing::download_warning(st, t) {
            warn.push_str(&attention("warn", "Near the download limit", &esc(&capital(&w)), ""));
        }
        // A new device's donated space still counting in: not over, and not amber.
        if let Some((full, ends)) = crate::standing::building(st) {
            // Nothing yet (a device's first day): no "is 0 GB now".
            let now = if st.allowance_bytes > 0 { format!(" is {} now and", size_text(st.allowance_bytes)) } else { String::new() };
            let meta = format!(
                "Using {}. Your allowance{now} grows to up to {} {} as your shared space counts in. {}",
                size_text(st.used_bytes),
                size_text(full),
                in_days(ends - t),
                if st.credit_enforced == Some(false) { "Backups carry on." } else { "New backups above it wait until it has grown." }
            );
            warn.push_str(&attention("", "Allowance building up", &esc(&meta), ""));
        }
        // Over, but the coordinator only shows the allowance: backups carry on.
        if st.over_since.is_some() && st.credit_enforced == Some(false) {
            let meta = format!(
                "Using {} of {}. Backups carry on for now and nothing is trimmed; share more space to stay within it.{}",
                size_like(st.used_bytes, st.allowance_bytes),
                size_like(st.allowance_bytes, st.used_bytes),
                forget_pointer(autobackup::load_forgettable(&state.dir))
            );
            warn.push_str(&attention("warn", "Over the backup allowance", &meta, &link_button("/donating", "Share more space")));
        }
    }
    let no_kit = account.is_some_and(|a| !a.has_recovery_code);
    if let Some(a) = account {
        warn.push_str(&pending_rows(&me, &a.pending, &cfg.device_id, t));
        if let Some(e) = a.email.as_ref().filter(|e| !e.confirmed) {
            warn.push_str(&email_card(&me, e, cfg.can_backup));
        }
    }
    if leaving {
        warn.push_str(&attention("warn", "This device is leaving the network", "Its data is being moved to other devices. Keep it on until that's done.", &link_button("/devices", "Progress")));
    }
    if let Some(Err(e)) = &acct {
        let title = if crate::coord::unreachable(e) { "Can't reach Sparepact's server".to_string() } else { format!("Couldn't get this account's details: {}", crate::coord::plain(e)) };
        warn.push_str(&attention("warn", &title, "Backups and sharing carry on and catch up later.", ""));
    }
    for l in crate::update::describe(&state.dir, &cfg.updates, &cfg.coordinator, t) {
        if let Some(w) = l.strip_prefix("! ") {
            warn.push_str(&attention("warn", "Update problem", &esc(&capital(w)), &link_button("/devices", "Updates")));
        }
    }

    // The verdict.
    let backups = cfg.can_backup && !left;
    // Refused by the coordinator: offering "Back up now" would only fail.
    let refused = refused(standing.as_ref());
    // A headline naming one problem takes its explanation and button; one
    // summing up several ("2 folders couldn't back up") leaves them the cards.
    let lead = bad.first().filter(|p| p.verdict == p.title);
    let (kind, headline, sub) = verdict(&vin, &bad);
    let mut acts = String::new();
    if backups && cfg.folders.is_empty() {
        acts.push_str(r#"<a class="button" href="/folders">Add folder</a>"#);
    } else if running.is_some() {
        acts.push_str(&link_button("/job", "See progress"));
    } else if backups && !refused {
        if kind == "ok" {
            acts.push_str(&link_button("/restore", "Restore a file"));
        }
        write!(acts, r#"<form method="post" action="/backup-now">{}<button>Back up now</button></form>"#, csrf_input(&me)).unwrap();
    }
    if let Some(p) = lead {
        acts.push_str(&p.act);
    }
    // All well: say so first and keep the fact under it ("All 3 folders
    // backed up"), decided with the user 2026-11-26.
    let last_ok = cfg.folders.iter().filter_map(|f| folder(f).last_ok).max();
    let (h1, sub) = if kind == "ok" && backups {
        let facts: Vec<String> = [Some(headline.clone()), last_ok.map(|l| format!("Last backup {}", ago(t, l)))].into_iter().flatten().collect();
        ("Your files are safe".to_string(), esc(&facts.join(" · ")))
    } else {
        (esc(&headline), sub)
    };
    let protected: u64 = cfg.folders.iter().map(&folder).filter(|st| st.last_ok.is_some()).map(|st| st.bytes).sum();
    let next_run = cfg.folders.iter().filter_map(|f| folder(f).next_run).min();
    let mut stats = String::new();
    if backups && !cfg.folders.is_empty() {
        if protected > 0 {
            write!(stats, r#"<div>Protected<b class="num">{}</b></div>"#, size_text(protected)).unwrap();
        }
        if let Some(n) = next_run {
            write!(stats, r#"<div>Next backup<b class="num">{}</b></div>"#, if n <= t { "now".to_string() } else { in_time(n - t) }).unwrap();
        }
    }
    let badge_icon = svg(match kind {
        "ok" => r#"<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z"/>"#,
        "bad" => r#"<path d="M12 4 2.5 20h19z"/><path d="M12 10v4.5M12 17.5v.01"/>"#,
        "live" => r#"<path d="M12 18V6m-5 5 5-5 5 5"/>"#,
        _ => r#"<path d="M12 6v12M6 12h12"/>"#,
    });
    // After a watched backup ends the page reloads; the headline arrives
    // instead of swapping in place (once: the flag is the live script's).
    let hero = format!(
        r#"<div class="card tmhero"><span class="badge {kind}">{badge_icon}</span><div><h1>{h1}</h1>{}{}</div>{}</div>{ARRIVED_JS}"#,
        if sub.is_empty() { String::new() } else { format!(r#"<p class="sub">{sub}</p>"#) },
        if acts.is_empty() { String::new() } else { format!(r#"<div class="acts">{acts}</div>"#) },
        if stats.is_empty() { String::new() } else { format!(r#"<div class="stats">{stats}</div>"#) },
    );

    // Left: the verdict, problems, what needs attention, folders, activity.
    let mut stack = hero;
    stack.extend(bad.iter().skip(usize::from(lead.is_some())).map(|p| attention("bad", &p.title, &p.meta, &p.act)));
    if let Some(r) = &live {
        stack.push_str(&live_card(r));
    }
    if no_kit {
        stack.push_str(r#"<div class="card kit"><div class="tx"><b>No recovery kit yet</b><span>Your spare house key: the only way back in if every device is lost.</span></div><a class="button" href="/devices">Make one</a></div>"#);
    }
    stack.push_str(&warn);
    if backups && !cfg.folders.is_empty() {
        stack.push_str(r#"<section class="sec"><div class="hd"><h2>Folders</h2><a class="lnk" href="/folders">Add folder</a></div>"#);
        for f in &cfg.folders {
            let st = folder(f);
            let status = if f.paused_by_rule.is_some() {
                format!(r#"{}<span class="muted"><a href="/folders">Why?</a></span>"#, st_tag("warn", "Not backed up"))
            } else if live.as_ref().is_some_and(|r| r.folder == f.path) {
                st_tag("live", "Backing up")
            } else if st.last_error.is_some() {
                format!("{}{}", st_tag("bad", "Couldn't back up"), st.last_try.map_or(String::new(), |l| format!(r#"<span class="muted">{}</span>"#, ago(t, l))))
            } else if let Some(ok) = st.last_ok {
                let waiting = if st.waiting.is_some() { " · changes waiting" } else { "" };
                format!(r#"{}<span class="muted">{}{waiting}</span>"#, st_tag("ok", "Backed up"), ago(t, ok))
            } else {
                st_tag("muted", "Not backed up yet")
            };
            let shown = shown_path(&f.path);
            let size = if st.last_ok.is_some() { format!(" · {}", size_text(st.bytes)) } else { String::new() };
            write!(
                stack,
                r#"<div class="row2">{}<div class="nm"><b>{}</b><span>{}{size}</span></div><div class="stv">{status}</div></div>"#,
                svg(r#"<path d="M3 6.5h6l2 2h10V19H3z"/>"#),
                esc(&folder_name(&f.path)),
                esc(&shown),
            )
            .unwrap();
        }
        stack.push_str("</section>");
    }
    if backups || cfg.can_donate {
        let seed = || -> Vec<(i64, String)> {
            cfg.folders.iter().filter_map(|f| folder(f).last_ok.map(|ok| (ok, format!("Backed up {}", folder_name(&f.path))))).collect()
        };
        let events = crate::activity::recent(&state.dir, 5, seed);
        stack.push_str(r#"<section class="sec"><div class="hd"><h2>Recent activity</h2><a class="lnk" href="/log">Open log ›</a></div>"#);
        stack.push_str(&activity_rows(&events, t));
        stack.push_str("</section>");
    }
    if let Some(j) = job.as_ref().filter(|j| j.finished.is_some()) {
        write!(stack, r#"<div class="card"><div class="card-h"><p class="card-t">Last task: {}</p>{}</div><p class="meta">{}</p></div>"#, esc(&j.title), link_button("/job", "Details"), job_state(j)).unwrap();
    }

    // Right: give and take (one ring, the same on Space you share), the
    // detail one level down, then the quick actions.
    let mut fair = String::new();
    let over = standing.as_ref().is_some_and(|st| st.over_since.is_some() || st.grace_ends.is_some());
    let building = standing.as_ref().is_some_and(|st| crate::standing::building(st).is_some());
    let allowance_line = standing.as_ref().filter(|s| backups && (s.used_bytes > 0 || s.allowance_bytes > 0)).map(|st| {
        format!("Backups use {} of {} allowance{}", size_like(st.used_bytes, st.allowance_bytes), size_like(st.allowance_bytes, st.used_bytes), if building { ", building up" } else { "" })
    });
    let ring_lines = match (&locs, standing.as_ref().filter(|s| backups && s.allowance_bytes > 0)) {
        (Some(l), st) if l.offered() > 0 => {
            let backed = st.map_or(String::new(), |st| format!("<div><b>{}</b> backed up</div>", size_text(st.used_bytes)));
            Some((l.used(), l.offered(), format!("{backed}<div><b>{}</b> held for others</div><div><b>{}</b> offered</div>", size_text(l.used()), size_text(l.offered()))))
        }
        (_, Some(st)) => Some((st.used_bytes, st.allowance_bytes, format!("<div><b>{}</b> backed up</div><div><b>{}</b> allowance</div>", size_text(st.used_bytes), size_text(st.allowance_bytes)))),
        _ => None,
    };
    if let Some((used, of, lines)) = ring_lines {
        // A verdict only with the account's standing in hand and a device that
        // backs up: without them the ring says what it knows and nothing more.
        let head = if standing.is_none() || !backups {
            String::new()
        } else {
            let t = if over { "Over the backup allowance" } else if building { "Your allowance is building up" } else { "You're all square" };
            format!("<b>{t}</b>")
        };
        write!(
            fair,
            r#"<div class="hd"><h2>Fair share</h2><a class="lnk" href="/donating">Details ›</a></div>{head}{}<div class="fairc">{}<div class="lines">{lines}</div></div>"#,
            allowance_line.as_deref().map_or(String::new(), |l| format!(r#"<p class="meta">{}</p>"#, esc(l))),
            ring(used, of),
        )
        .unwrap();
    } else if let Some(l) = allowance_line {
        write!(fair, r#"<div class="hd"><h2>Fair share</h2></div><p class="meta">{}</p>"#, esc(&l)).unwrap();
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
            details.push_str(&row("Downloads, 30 days", &format!(r#"<span class="num">{} of {}</span>"#, size_like(st.downloaded_bytes, st.download_cap_bytes), size_like(st.download_cap_bytes, st.downloaded_bytes))));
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
    let mut side = String::new();
    if !fair.is_empty() || !details.is_empty() {
        let more = if details.is_empty() { String::new() } else { format!(r#"<details class="more"><summary>Details</summary><div class="group">{details}</div></details>"#) };
        write!(side, r#"<div class="card">{fair}{more}</div>"#).unwrap();
    }
    let qrow = |href: &str, icon: &str, text: &str| format!(r#"<a class="qrow" href="{href}">{}<span>{text}</span>{}</a>"#, svg(icon), svg(r#"<path d="m9 6 6 6-6 6"/>"#));
    let mut quick = String::new();
    if backups {
        quick.push_str(&qrow("/restore", r#"<circle cx="11" cy="11" r="6"/><path d="m20 20-4.5-4.5"/>"#, "Find a lost file"));
        quick.push_str(&qrow("/folders", r#"<path d="M12 5v14M5 12h14"/>"#, "Add a folder"));
    }
    quick.push_str(&qrow("/devices", r#"<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>"#, "Add another computer"));
    write!(side, r#"<div class="card"><div class="hd"><h2>Quick actions</h2></div>{quick}</div>"#).unwrap();
    let mut h = format!(r#"<div class="grid2"><div class="col">{stack}</div><div class="col">{side}</div></div>"#);
    if live.is_some() {
        h.push_str(LIVE_JS);
    }
    page_with(&me, &state, standing.as_ref(), "Home", "/", &h)
}

/// What a running backup has done so far, for Home and `/live`, in two
/// plain phases. Checking: about how far the walk is against the folder's
/// total at its last backup (a first backup has nothing to compare with).
/// Sending, once checking is done and only uploads are left: what has been
/// sent of what was queued, which is exact then. Under 100% until it ends.
struct LiveNow {
    sending: bool,
    pct: Option<u64>,
    files: u64,
    bytes: u64,
    last_bytes: Option<u64>,
    sent: u64,
    queued: u64,
}

fn live_now(r: &autobackup::Running) -> LiveNow {
    let (files, bytes) = r.progress.get();
    let (sent, queued) = (r.sent(), r.queued());
    let sending = r.progress.is_checked() && queued > sent;
    let pct = if sending {
        Some((sent.saturating_mul(100) / queued).min(99))
    } else {
        r.last_bytes.filter(|&l| l > 0).map(|l| (bytes.saturating_mul(100) / l).min(99))
    };
    LiveNow { sending, pct, files, bytes, last_bytes: r.last_bytes, sent, queued }
}

fn checked_text(n: &LiveNow) -> String {
    match (n.sending, n.pct, n.last_bytes) {
        (true, _, _) => format!("checked; sending the last {}", size_text(n.queued - n.sent)),
        (false, Some(_), Some(l)) => format!("about, {} of {} checked", size_like(n.bytes.min(l), l), size_like(l, n.bytes)),
        _ => format!("checked, {} files", count(n.files)),
    }
}

fn sent_label(n: &LiveNow) -> String {
    if n.queued > 0 { format!("sent of {} so far", size_text(n.queued.max(n.sent))) } else { "sent".into() }
}

/// The running backup's card: the one moving bar on the page (the accent).
fn live_card(r: &autobackup::Running) -> String {
    let n = live_now(r);
    let (big, bar) = match n.pct {
        Some(p) => (format!("{p}%"), format!(r#"<div class="bar live"><i data-live="bar" style="transform:scaleX({:.2})"></i></div>"#, p as f64 / 100.0)),
        None => (size_text(n.bytes), String::new()),
    };
    format!(
        r#"<div class="card" id="live" data-folder="{}" data-pct="{}"><div class="card-h"><p class="card-t">{}</p>{}</div>{bar}
<div class="nums"><div><b class="num" data-live="big">{big}</b><span data-live="checked">{}</span></div><div><b class="num" data-live="sent">{}</b><span data-live="sentlabel">{}</span></div><div><b class="num" data-live="mbps">–</b><span>Mbps up</span></div></div></div>"#,
        esc(&r.folder.display().to_string()),
        u8::from(n.pct.is_some()),
        esc(&folder_name(&r.folder)),
        if r.of > 1 { format!(r#"<span class="muted">{} of {}</span>"#, r.nth, r.of) } else { String::new() },
        checked_text(&n),
        size_text(n.sent),
        sent_label(&n),
    )
}

/// `GET /live`: the running backup as JSON, for the script on Home. Reads
/// only this process's memory: polling never reaches the coordinator.
pub async fn live(AxState(_ctx): AxState<Ctx>, _me: Me) -> Response {
    let body = match autobackup::running() {
        None => serde_json::json!({ "running": false }),
        Some(r) => {
            let n = live_now(&r);
            serde_json::json!({
                "running": true,
                "folder": r.folder.display().to_string(),
                "nth": r.nth,
                "of": r.of,
                "started": r.started,
                "files": n.files,
                "bytes": n.bytes,
                "last_bytes": n.last_bytes,
                "pct": n.pct,
                "sent": n.sent,
                "big": n.pct.map_or_else(|| size_text(n.bytes), |p| format!("{p}%")),
                "checked": checked_text(&n),
                "sent_text": size_text(n.sent),
                "sent_label": sent_label(&n),
                "queued": n.queued,
            })
        }
    };
    axum::response::IntoResponse::into_response(([(axum::http::header::CONTENT_TYPE, "application/json"), (axum::http::header::CACHE_CONTROL, "no-store")], body.to_string()))
}

/// Updates the running backup's numbers in place every 2 s while the tab is
/// visible; the upload speed is worked out here over the last 30 s (bytes
/// arrive a block at a time). When the run ends or moves to the next folder
/// the page reloads once, so the headline follows.
/// The scripts of the pages here.
pub(super) const SCRIPTS: [&str; 7] = [ARRIVED_JS, LIVE_JS, RESTORE_JS, RESTORE_LIVE_JS, KIT_JS, FOLDERS_JS, DONATE_JS];

/// After a watched backup: Home's headline arrives (once).
const ARRIVED_JS: &str = r#"<script>try{if(sessionStorage.getItem('sp.done')){sessionStorage.removeItem('sp.done');document.currentScript.previousElementSibling.classList.add('arrived')}}catch(e){}</script>"#;

const LIVE_JS: &str = r#"<script>
(() => {
  const card = document.getElementById('live');
  if (!card) return;
  const q = k => card.querySelector('[data-live="' + k + '"]');
  const seen = [];
  const b0 = q('bar');
  let last = b0 ? parseFloat((b0.style.transform.match(/[\d.]+/) || ['0'])[0]) : 0;
  let timer;
  const mbps = () => {
    if (seen.length < 2) return null;
    const [t0, b0] = seen[0], [t1, b1] = seen[seen.length - 1];
    if (t1 - t0 < 8000) return null;
    const v = (b1 - b0) * 8 / ((t1 - t0) / 1000) / 1e6;
    return v >= 10 ? Math.round(v) : v.toFixed(1);
  };
  async function tick() {
    if (!document.hidden) {
      try {
        const d = await (await fetch('/live', { cache: 'no-store' })).json();
        if (!d.running) { try { sessionStorage.setItem('sp.done', '1'); } catch (e) {} location.reload(); return; }
        if (d.folder !== card.dataset.folder || (d.pct !== null) !== (card.dataset.pct === '1')) { location.reload(); return; }
        q('big').textContent = d.big;
        q('checked').textContent = d.checked;
        q('sent').textContent = d.sent_text;
        q('sentlabel').textContent = d.sent_label;
        const bar = q('bar');
        if (bar && d.pct !== null) {
          // Moves for the whole poll; a drop (checking done, sending starts) jumps.
          const s = d.pct / 100;
          bar.style.transition = s < last ? 'none' : '';
          bar.style.transform = 'scaleX(' + s + ')';
          last = s;
        }
        const now = Date.now();
        seen.push([now, d.sent]);
        while (seen.length > 1 && now - seen[0][0] > 30000) seen.shift();
        const v = mbps();
        if (v !== null) q('mbps').textContent = v;
      } catch (e) {}
    }
    timer = setTimeout(tick, 2000);
  }
  timer = setTimeout(tick, 2000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { clearTimeout(timer); tick(); } });
})();
</script>"#;

/// Something wrong, for Home: the headline it gives as the verdict, and its
/// card (title, explanation and button as HTML).
#[derive(Clone)]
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
/// A warning in words by where it comes from (account-control-p2b.md): an
/// uptime one lifts with uptime; one from Sparepact ends in a strike unless
/// Sparepact clears it, whatever the uptime.
fn warning_meta(w: &sparepact_protocol::StarWarning, t: i64) -> String {
    match (w.uptime(), w.by_sparepact()) {
        (false, _) => format!(
            "{}: it becomes a strike {} (one level less, {}) unless Sparepact clears it first.",
            capital(&w.reason),
            in_days(w.at - t),
            level_name(w.drops_to)
        ),
        (true, true) => format!(
            "{}: the account drops to {} {}. Keeping your devices that share space on and connected lifts the uptime part; the warning from Sparepact stays until Sparepact clears it.",
            capital(&w.reason),
            level_name(w.drops_to),
            in_days(w.at - t)
        ),
        (true, false) => format!(
            "{}: the account drops to {} {} unless it recovers. Keep your devices that share space on and connected.",
            capital(&w.reason),
            level_name(w.drops_to),
            in_days(w.at - t)
        ),
    }
}

fn in_days(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 86_400 { format!("in {} days", (s + 43_200) / 86_400) } else { format!("in {} hours", (s + 1800) / 3600) }
}

// ------------------------------------------------------------------ stars

/// The account's stars: the next star and what it adds up front; all levels
/// and how stars are lost one level down. Reached from the badge, not the
/// menu. The numbers are the coordinator's (`Standing::levels`); one that
/// doesn't send them gets the current level only.
pub async fn stars(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let mut h = String::new();
    let Some(st) = me.standing.clone().filter(|_| state.config.left_at.is_none()) else {
        let h = format!(r#"{}<div class="card"><p class="meta">Your level shows here after this device's first check-in with Sparepact's server.</p></div>"#, head("Level", ""));
        return page(&me, &state, "Level", "/stars", &h);
    };
    let n = st.stars.clamp(1, 5);
    if let Some(w) = &st.warning {
        h.push_str(&attention("warn", "A level is at risk", &esc(&warning_meta(w, t)), ""));
    }
    let table = st.levels.as_ref().filter(|tb| tb.levels.len() == 5 && tb.day_secs > 0);
    let day = table.map_or(86_400, |tb| tb.day_secs);
    let days = st.donating_since.map_or(0, |s| (t - s).max(0) / day);
    let uptime = (!st.uptime_unknown).then_some(st.uptime_pct);
    let now_list = format!(
        r#"<h2>What you have now</h2><ul class="plain"><li>Up to {} backup devices</li><li>Deleted files kept {} days</li><li>{}</li></ul>"#,
        st.backup_device_limit,
        autobackup::keep_days(n),
        ratio_text(&st.ratio)
    );
    // The next level counts from the earned level: a strike only hides one.
    let earned = st.earned.clamp(1, 5);
    let next = table.and_then(|tb| tb.levels.get(usize::from(earned)));
    let strike_note = if st.earned > n {
        let clear = st.strikes_clear_at.map_or(String::new(), |c| format!(" until the strike wears off {}", in_days(c - t)));
        format!(r#"<p class="meta warn">Earned {}: a strike takes a level away{clear}.</p>"#, level_name(st.earned))
    } else {
        String::new()
    };
    if let Some(p) = &st.pinned {
        let until = p.until.map_or("until Sparepact changes it".to_string(), |u| format!("until {}", local_when(u)));
        write!(
            h,
            r#"<div class="card"><div class="card-h"><p class="card-t">Level {n} · <span class="lvl">{}</span></p></div><p class="meta">Set by Sparepact {}. Levels don't grow or drop by themselves meanwhile; strikes still count.</p>{strike_note}{now_list}</div>"#,
            level_name(n),
            esc(&until)
        )
        .unwrap();
    } else if !st.donating {
        write!(
            h,
            r#"<div class="card"><div class="card-h"><p class="card-t">Level {n} · <span class="lvl">{}</span></p></div><p class="meta">No device on this account shares space, so levels can't grow. <a href="/donating">Share space</a> to start.</p>{now_list}</div>"#,
            level_name(n)
        )
        .unwrap();
    } else if let (Some(tb), Some(nx)) = (table, next) {
        let cur = &tb.levels[usize::from(earned) - 1];
        let left = (nx.days - days).max(0);
        let low = uptime.is_some_and(|u| u < nx.uptime_pct);
        let name = level_name(nx.stars);
        let title = if low {
            format!(r#"Next level: <span class="lvl">{name}</span>, once uptime is back at <span class="num">{}%</span>"#, nx.uptime_pct)
        } else {
            format!(r#"Next level: <span class="lvl">{name}</span> in <span class="num">{left}</span>{}"#, if left == 1 { "\u{a0}day" } else { "\u{a0}days" })
        };
        let up_line = match uptime {
            Some(u) if low => format!("Uptime is {u}%; {name} needs {}% or more", nx.uptime_pct),
            Some(u) => format!("Keep uptime at {}% or more (now {u}%)", nx.uptime_pct),
            None => format!("Keep uptime at {}% or more (not known yet: new devices count after their first day)", nx.uptime_pct),
        };
        let mut adds = Vec::new();
        if nx.backup_devices > cur.backup_devices {
            adds.push(format!(r#"{} backup devices <span class="muted">(now {})</span>"#, nx.backup_devices, cur.backup_devices));
        }
        if autobackup::keep_days(nx.stars) > autobackup::keep_days(cur.stars) {
            adds.push(format!(r#"Deleted files kept {} days <span class="muted">(now {})</span>"#, autobackup::keep_days(nx.stars), autobackup::keep_days(cur.stars)));
        }
        if nx.ratio != cur.ratio {
            adds.push("More backup per GB shared".into());
        }
        let adds = if adds.is_empty() { String::new() } else { format!(r#"<h2>Adds</h2><ul class="plain">{}</ul>"#, adds.iter().map(|a| format!("<li>{a}</li>")).collect::<String>()) };
        let got = days.min(nx.days);
        write!(
            h,
            r#"<div class="card next"><div class="fairc" style="margin:0">{}<div class="lines"><div class="big">{title}</div><div class="num">{got} of {} days sharing space</div><div class="num">{}</div></div></div>{strike_note}{adds}{now_list}</div>"#,
            ring_days(got, nx.days),
            nx.days,
            esc(&up_line)
        )
        .unwrap();
    } else {
        // The top level, or a coordinator that doesn't send the table.
        let top = table.is_some();
        let about = match (top, uptime, table) {
            (true, Some(u), Some(tb)) => format!("Keep uptime at {}% or more to stay here (now {u}%)", tb.levels[4].uptime_pct),
            (_, Some(u), _) => format!("Sharing space for {days} days, {u}% uptime over the last 30 days"),
            (_, None, _) => format!("Sharing space for {days} days, uptime not known yet"),
        };
        write!(
            h,
            r#"<div class="card"><div class="card-h"><p class="card-t">Level {n} · <span class="lvl">{}</span>{}</p></div><p class="meta num">{}</p>{strike_note}{now_list}</div>"#,
            level_name(n),
            if top { ", the top level" } else { "" },
            esc(&about)
        )
        .unwrap();
    }

    // Every level, and how levels are lost.
    let mut ladder = String::new();
    if let Some(tb) = table {
        ladder.push_str(r#"<div class="card ladder"><h2>All levels</h2>"#);
        for (i, l) in tb.levels.iter().enumerate() {
            let needs = if i == 0 { "A device that shares space".to_string() } else { format!("{} days sharing space · {}% uptime", l.days, l.uptime_pct) };
            let mut gives = Vec::new();
            let prev = i.checked_sub(1).map(|j| &tb.levels[j]);
            if prev.is_none_or(|p| l.backup_devices > p.backup_devices) {
                gives.push(format!("{} backup devices", l.backup_devices));
            }
            if prev.is_some_and(|p| autobackup::keep_days(l.stars) > autobackup::keep_days(p.stars)) {
                gives.push(format!("deleted files kept {} days", autobackup::keep_days(l.stars)));
            }
            if prev.is_some_and(|p| l.ratio != p.ratio) {
                gives.push(format!("ratio {}", esc(&l.ratio)));
            }
            let gives = capital(&gives.join(", "));
            write!(
                ladder,
                r#"<div class="item"{cur}><span class="lvn">{}</span><div class="item-main"><div class="item-title">Level {} · {}</div><div class="item-sub">{needs}</div></div><div class="item-val item-sub">{gives}</div></div>"#,
                l.stars,
                l.stars,
                level_name(l.stars),
                cur = if l.stars == n { r#" aria-current="true""# } else { "" },
            )
            .unwrap();
        }
        ladder.push_str("</div>");
    }
    let (warn_d, strike_d, gap_d) = table.map_or((7, 30, 30), |tb| (tb.warning_days, tb.strike_days, tb.donating_gap_days));
    let lost = [
        ("Uptime falls below your level".to_string(), format!("Uptime is measured over the last 30 days, across all of the account's devices that share space. When it drops below what your level needs, the level badge and Home show a warning and you have {warn_d} days to bring it back up. If it is still low after {warn_d} days, the account drops to the highest level your uptime still meets. The level returns as soon as uptime is back above the line.")),
        ("A storage check fails".to_string(), format!("Devices that share space are checked regularly to prove they still hold the backup data they were given. If data is missing or damaged, the account gets a strike and drops one level straight away, with no warning. The level returns after {strike_d} days without another strike. A second strike within those {strike_d} days removes that device from sharing space.")),
        ("A strike at Level 1".to_string(), "At Level 1 there is no level to take, so new backups pause until the strike wears off. Restores and sharing carry on as normal.".to_string()),
        (format!("No device sharing space for {gap_d} days"), format!("If none of the account's devices share space for {gap_d} days in a row, the days sharing space start again from zero and the account climbs again from Level 1.")),
        ("What never costs a level".to_string(), "A computer that is switched off or a drive that is unplugged is not a failed check. If Sparepact finds lost data itself and reports it, that device gets no new data for a while instead of a strike.".to_string()),
    ];
    let mut lost_h = String::from(r#"<div class="card lost"><h2>How levels are lost</h2>"#);
    for (title, text) in lost {
        write!(lost_h, r#"<div class="item"><div class="item-main"><div class="item-title">{}</div><p class="lost-text">{}</p></div></div>"#, esc(&title), esc(&text)).unwrap();
    }
    lost_h.push_str("</div>");
    let h = format!(r#"{}<div class="grid2"><div class="col">{h}{ladder}</div><div class="col">{lost_h}</div></div>"#, head("Level", ""));
    page(&me, &state, "Level", "/stars", &h)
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
fn start_job(ctx: &Ctx, title: &str, restore: Option<RestoreJob>, fut: impl std::future::Future<Output = (bool, Vec<String>)> + Send + 'static) -> bool {
    {
        let mut job = ctx.job.lock().unwrap();
        if job.as_ref().is_some_and(|j| j.finished.is_none()) {
            return false;
        }
        *job = Some(Job { title: title.into(), started: now(), restore, ..Default::default() });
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
    if !start_backup_now(&ctx, state) {
        ctx.flash(&me, "A task is already running.".into());
    }
    see_other("/job")
}

/// Starts "Back up now" as the app's task; false while another one runs.
fn start_backup_now(ctx: &Ctx, state: State) -> bool {
    let folders = autobackup::active(&state.config.folders);
    let job = ctx.clone();
    start_job(ctx, "Back up now", None, async move {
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
    })
}

/// `GET /tray.json`, for the desktop app's tray (docs/research/tray-and-icon.md):
/// Home's verdict as one plain line, built from this device's own state and
/// the last check-in, never asking the coordinator (it's polled every few
/// seconds). `kind`: ok, live, bad or none; `pct` while a backup sends;
/// `backup_now`: whether the menu may offer it.
pub async fn tray(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    if !super::app_bearer_ok(&ctx, &headers) {
        return (StatusCode::FORBIDDEN, "").into_response();
    }
    let body = match load(&ctx) {
        None => serde_json::json!({ "kind": "none", "line": "Finish setting up Sparepact", "backup_now": false }),
        Some(state) => {
            let t = now();
            let cfg = &state.config;
            let backups = cfg.can_backup && cfg.left_at.is_none();
            let standing = ctx.standing.lock().unwrap().clone();
            let deleting = crate::standing::pending_deletion();
            let statuses = autobackup::Statuses::load(&state);
            let locs = cfg.can_donate.then(|| state.view_locations());
            let job = ctx.job.lock().unwrap().clone();
            let running = job.as_ref().filter(|j| j.finished.is_none());
            let live = autobackup::running().filter(|_| backups);
            let cases = if cfg.left_at.is_some() { Vec::new() } else { shortfall::Noted::load(&state.dir).shown() };
            let short = short_problems(&cases, &|_| String::new());
            let v = VerdictIn { state: &state, standing: standing.as_ref(), deleting: deleting.as_ref(), statuses: &statuses, locs: locs.as_ref(), short: &short, live: live.as_ref(), running, t };
            let bad = problems(&v);
            let (kind, headline, _) = verdict(&v, &bad);
            let pct = live.as_ref().and_then(|r| live_now(r).pct);
            let line = tray_line(kind, &headline, pct, cfg.folders.iter().filter_map(|f| v.folder(f).last_ok).max().filter(|_| backups && kind == "ok"), t);
            // As Home offers it, and not while something already runs.
            let offer = backups && !cfg.folders.is_empty() && !refused(standing.as_ref()) && running.is_none() && live.is_none();
            serde_json::json!({ "kind": kind, "line": line, "pct": pct, "backup_now": offer })
        }
    };
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body.to_string()).into_response()
}

/// The tray's one line: the headline, with the last backup's age when all
/// is backed up, or how far a running backup has got. Plain text (a menu
/// item), the no-break spaces kept.
fn tray_line(kind: &str, headline: &str, pct: Option<u64>, last_ok: Option<i64>, t: i64) -> String {
    match (kind, pct, last_ok) {
        ("live", Some(p), _) => format!("{headline} · {p}%"),
        ("ok", _, Some(l)) => format!("{headline} · {}", ago(t, l)),
        _ => headline.to_string(),
    }
}

/// `POST /tray/backup-now`: the tray menu's Back up now. 202 when it
/// started, 409 while another task runs, 409 when there's nothing to start.
pub async fn tray_backup_now(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    if !super::app_bearer_ok(&ctx, &headers) {
        return (StatusCode::FORBIDDEN, "").into_response();
    }
    let Some(state) = load(&ctx) else { return (StatusCode::CONFLICT, "not set up").into_response() };
    let cfg = &state.config;
    if !cfg.can_backup || cfg.left_at.is_some() || cfg.folders.is_empty() || refused(ctx.standing.lock().unwrap().as_ref()) {
        return (StatusCode::CONFLICT, "nothing to back up").into_response();
    }
    if start_backup_now(&ctx, state) { (StatusCode::ACCEPTED, "").into_response() } else { (StatusCode::CONFLICT, "a task is already running").into_response() }
}

pub async fn job(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let j = ctx.job.lock().unwrap().clone();
    if j.as_ref().is_some_and(|j| j.restore.is_some()) {
        return see_other("/restore/task");
    }
    let mut h = String::new();
    match j {
        None => {
            h.push_str(&head("Task", ""));
            h.push_str(&note("Nothing has run yet."));
        }
        Some(j) => {
            let asking = ctx.asking.lock().unwrap().as_ref().map(|a| conflicts_form(&me, a));
            let (kind, state) = match (&asking, j.finished, j.ok) {
                (Some(_), ..) => ("warn", "waiting for your choices"),
                (None, None, _) => ("ok", job_state(&j)),
                (None, Some(_), Some(true)) => ("ok", job_state(&j)),
                _ => ("bad", job_state(&j)),
            };
            h.push_str(&head(&j.title, ""));
            write!(h, r#"<p class="crumbs">{} <span class="muted">· started {}</span></p>"#, st_tag(kind, &capital(state)), ago(t, j.started)).unwrap();
            if let Some(form) = asking {
                // No refresh: it would lose the choices being made.
                write!(h, r#"<div class="card">{form}</div>"#).unwrap();
            } else if j.finished.is_none() {
                write!(h, r#"<p class="meta">Running for <span class="num">{}</span> s. This page refreshes itself.</p><meta http-equiv="refresh" content="3">"#, t - j.started).unwrap();
            }
            if !j.lines.is_empty() {
                h.push_str(r#"<div class="card"><ul class="plain lines">"#);
                for l in &j.lines {
                    let class = if l.contains("FAILED") || l.contains("failed") { "bad" } else { "" };
                    write!(h, r#"<li class="{class}">{}</li>"#, esc(&capital(l))).unwrap();
                }
                h.push_str("</ul></div>");
            }
        }
    }
    page(&me, &state, "Task", "", &h)
}

/// Conflicts shown one per row; the rest get one answer.
const CONFLICT_ROWS: usize = 200;

/// The restore's conflicts with a choice for each (restore-every-os.md,
/// decision 2), as rows of the backup's file against the other with a
/// segmented choice. "Keep both" is ticked: nothing is replaced unless chosen.
fn conflicts_form(me: &Me, a: &Asking) -> String {
    let side = |title: &str, size_b: u64, t: Option<i64>, other: Option<i64>| {
        let newer = if t.zip(other).is_some_and(|(t, o)| t > o) { r#" <span class="newer">newer</span>"# } else { "" };
        // Finer than `size`: two files being compared can be close.
        let changed = t.map_or("changed at an unknown time".into(), |t| format!("changed {}", local_when(t)));
        format!("<div><b>{}</b>{}, {changed}{newer}</div>", esc(title), esc(&sparepact_backup::ask::size(size_b)))
    };
    let mut h = format!(r#"<form method="post" action="/job/choose">{}<div class="card clashes">"#, csrf_input(me));
    for (i, c) in a.conflicts.iter().enumerate().take(CONFLICT_ROWS) {
        let radio = |v: &str, label: &str| {
            format!(r#"<label><input type="radio" name="k{i}" value="{v}"{}>{}</label>"#, if v == "b" { " checked" } else { "" }, esc(label))
        };
        let (title, this, other, choices) = if c.in_backup {
            let (p, o) = c.labels();
            let choices = [radio("b", "Keep both"), radio("t", &p), radio("o", &o)].concat();
            (format!("{} <span class=\"muted\">and {}: both in the backup, one name on this disk</span>", esc(&p), esc(&o)), side(&p, c.size, Some(c.modified), c.other_modified), side(&o, c.other_size, c.other_modified, Some(c.modified)), choices)
        } else {
            let choices = [radio("b", "Keep both"), radio("t", "The backup's"), radio("o", "The one there")].concat();
            (esc(&c.path), side("From the backup", c.size, Some(c.modified), c.other_modified), side("Already there", c.other_size, c.other_modified, Some(c.modified)), choices)
        };
        write!(
            h,
            r#"<div class="clash"><div class="item-title">{title}</div><div class="vs">{this}{other}</div><div class="seg" role="radiogroup" aria-label="Keep for {}">{choices}</div></div>"#,
            esc(&c.path)
        )
        .unwrap();
    }
    let n = a.conflicts.len();
    if n > CONFLICT_ROWS {
        write!(
            h,
            r#"<div class="clash"><label>The other {}: <select name="rest"><option value="b">keep both</option><option value="t">the backup's</option><option value="o">the ones there</option></select></label></div>"#,
            count((n - CONFLICT_ROWS) as u64)
        )
        .unwrap();
    }
    // The first button is the one Enter presses.
    h.push_str(r#"</div><div class="formacts"><button>Restore with these choices</button><button class="plain" name="cancel" value="1">Cancel the restore</button></div>"#);
    if a.conflicts.iter().filter(|c| !c.in_backup).count() > 1 {
        h.push_str(
            r#"<p class="hint" style="margin-top:var(--s4)">Or the same for every file already there:</p><div class="row"><button class="plain" name="all" value="b">Keep both for all</button><button class="plain" name="all" value="t">The backup's for all</button><button class="plain" name="all" value="o">The ones there for all</button></div>"#,
        );
    }
    h.push_str("</form>");
    h
}

/// Where a task's page is: a restore has its own.
fn task_page(ctx: &Ctx) -> &'static str {
    if ctx.job.lock().unwrap().as_ref().is_some_and(|j| j.restore.is_some()) { "/restore/task" } else { "/job" }
}

pub async fn job_choose(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<HashMap<String, String>>) -> Response {
    checked!(ctx, me, f.get("csrf").cloned().unwrap_or_default());
    let Some(a) = ctx.asking.lock().unwrap().take() else { return see_other(task_page(&ctx)) };
    if f.contains_key("cancel") {
        let _ = a.reply.send(None);
        return see_other(task_page(&ctx));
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
    see_other(task_page(&ctx))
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
    if !state.config.can_backup {
        let h = format!("{}{}", head("Folders", ""), note("This device only shares space; it doesn't back up its own folders."));
        return page(&me, &state, "Folders", "/folders", &h);
    }
    let t = now();
    let c = csrf_input(&me);
    let statuses = autobackup::Statuses::load(&state);
    let deleting = crate::trim::Record::of(&state, t).is_some_and(|r| r.is_running());
    let mut h = head("Folders", r##"<a class="button" href="#add">Add folder</a>"##);
    h.push_str(r#"<div class="grid2"><div class="col">"#);
    if state.config.folders.is_empty() {
        h.push_str(&note("No folders yet. Add one and its first backup starts right away."));
    } else {
        h.push_str(r#"<section class="sec"><h2>Backed up from this computer</h2><div class="group">"#);
        for f in &state.config.folders {
            let st = statuses.folders.get(&autobackup::folder_key(&f.path)).cloned().unwrap_or_default();
            let p = esc(&f.path.display().to_string());
            let mut sub = esc(&shown_path(&f.path));
            if st.last_ok.is_some() {
                write!(sub, " · {} · {}", files_text(st.files), size_text(st.bytes)).unwrap();
            }
            let mut error = String::new();
            let (tag, when) = if f.paused_by_rule.is_some() {
                let what = if deleting { "Its backup is being deleted because it no longer fits the space you share." } else { "Backup deleted because it no longer fit the space you share." };
                error = format!(
                    r#"<div class="item-sub">{what} Your files on this computer weren't touched.</div><form class="field" method="post" action="/folders/resume">{c}<input type="hidden" name="path" value="{p}"><button class="plain">Back up again</button></form>"#
                );
                (st_tag("warn", "Not backed up"), String::new())
            } else if let Some(e) = &st.last_error {
                error = format!(r#"<div class="item-sub">{}</div>"#, esc(&capital(e)));
                (st_tag("bad", "Couldn't back up"), st.last_try.map_or(String::new(), |l| ago(t, l)))
            } else if let Some(ok) = st.last_ok {
                (st_tag("ok", "Backed up"), ago(t, ok))
            } else {
                (st_tag("muted", "Not backed up yet"), st.next_run.map_or("soon".into(), |n| if n <= t { "starting now".into() } else { format!("in {}\u{a0}min", (n - t + 59) / 60) }))
            };
            let waiting = st.waiting.as_ref().map_or(String::new(), |w| format!(r#"<div class="item-sub">{}. Back up now sends them straight away.</div>"#, esc(&capital(&autobackup::waiting_line(w, t)))));
            let own = if f.skip.is_empty() { "nothing of your own".to_string() } else { f.skip.iter().map(|s| format!("<code>{}</code>", esc(s))).collect::<Vec<_>>().join(" ") };
            write!(
                h,
                r#"<div class="item folder-full"><div class="item-main"><div class="item-title">{name}</div><div class="item-sub">{sub}</div>{error}{waiting}
<details class="more"><summary>Skipping and settings</summary><div class="settings">
<p>Skipped: {own}</p>
<p class="item-sub">Built-in junk list ({onoff}): {builtin}</p>
<form class="field" method="post" action="/folders/skip">{c}<input type="hidden" name="path" value="{p}"><input type="text" name="pattern" placeholder="e.g. *.iso or Videos/Raw" required><button class="plain" name="op" value="add">Skip this</button><button class="plain" name="op" value="remove">Stop skipping</button></form>
<div class="field"><form method="post" action="/folders/skip">{c}<input type="hidden" name="path" value="{p}"><input type="hidden" name="pattern" value=""><button class="plain" name="op" value="{toggle}">{toggle_label}</button></form>
<form method="post" action="/folders/remove" data-confirm="Stop backing up this folder? Its older versions expire as usual; its latest backup stays restorable and keeps counting toward your allowance until you delete it on the Restore page.">{c}<input type="hidden" name="path" value="{p}"><button class="plain dng">Stop backing up</button></form></div>
</div></details></div><div class="item-val">{tag}<div class="item-sub">{when}</div></div></div>"#,
                name = esc(&folder_name(&f.path)),
                onoff = if f.builtin_skips { "on" } else { "off" },
                builtin = esc(&sparepact_backup::backup::BUILTIN_SKIPS.join(" ")),
                toggle = if f.builtin_skips { "builtin-off" } else { "builtin-on" },
                toggle_label = if f.builtin_skips { "Turn the built-in list off" } else { "Turn the built-in list on" },
            )
            .unwrap();
        }
        h.push_str("</div></section>");
    }
    let every = state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60;
    write!(
        h,
        r#"</div><div class="col"><section class="sec" id="add"><h2>Add a folder</h2><form class="card" method="post" action="/folders/add">{c}
<div class="field"><input class="wide" type="text" name="path" value="{pick}" placeholder="/home/you/Documents" aria-label="Folder" required><a href="/browse?then=/folders">Browse…</a></div>
<div class="field"><input class="wide" type="text" name="skip" placeholder="Skip patterns, comma-separated (optional)" aria-label="Skip patterns"></div>
<div class="field"><label><input type="checkbox" name="builtin" value="1" checked> Leave out junk (caches, temp files, build output)</label></div>
<div class="field"><button>Add folder</button></div></form></section>
<section class="sec"><h2>How often</h2><form class="card" method="post" action="/folders/every">{c}<div class="field"><label>Check every <input class="short" type="number" name="minutes" min="15" max="1440" value="{every}"> minutes</label><button class="plain">Save</button></div>
<p class="meta">Only changes are uploaded. Small changes (under 4 MB) wait up to 4 hours, so the network isn't filled with tiny uploads; Back up now sends them straight away. Checking more often than every 60 minutes sends them every time.</p></form></section></div></div>"#,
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
        Ok(p) => {
            crate::activity::note(&state.dir, crate::activity::FOLDER, &format!("Added the folder {}", folder_name(&p)));
            format!("Added {}. It's backed up within a minute, then on schedule.", esc(&p.display().to_string()))
        }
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
            "Stopped backing up {}. Its older versions expire as usual; its latest backup stays restorable and keeps counting toward your allowance until you delete it on the Restore page.",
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

/// The browse page's list of drives (Windows: above a drive's top, where
/// `Path::parent` ends).
const DRIVES: &str = "::drives";

/// Where "Up one level" goes from a folder whose parent is `parent`: there,
/// or from a drive's top on Windows to the list of drives (which has no
/// "up"); nowhere above `/`.
fn browse_up(parent: Option<&Path>, windows: bool) -> Option<String> {
    match parent {
        Some(p) => Some(p.display().to_string()),
        None if windows => Some(DRIVES.to_string()),
        None => None,
    }
}

/// The drives this PC has, as `C:\` and so on, for the drives list.
fn drive_roots(is_dir: impl Fn(&Path) -> bool) -> Vec<String> {
    (b'A'..=b'Z').map(|l| format!("{}:\\", l as char)).filter(|r| is_dir(Path::new(r))).collect()
}

/// Lists folders so one can be chosen (the browser can't tell a page the
/// paths its own file picker sees).
pub async fn browse(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<BrowseQuery>) -> Response {
    // The return address must be one of ours.
    let then = super::next_page(&q.then).to_string();
    let sep = if then.contains('?') { '&' } else { '?' };
    let folder_icon = super::svg(r#"<path d="M3 6.5h6l2 2h10V19H3z"/>"#);
    if q.path == DRIVES && cfg!(windows) {
        let mut h = head("Choose a drive", &link_button(&esc(&then), "Cancel"));
        h.push_str(r#"<p class="where">This PC</p><div class="group">"#);
        for r in drive_roots(Path::is_dir) {
            write!(h, r#"<a class="item pick" href="/browse?path={}&then={}">{folder_icon}<span>{}</span></a>"#, urlenc(&r), urlenc(&then), esc(&r)).unwrap();
        }
        h.push_str("</div>");
        return match load(&ctx) {
            Some(state) => page(&me, &state, "Choose a drive", "", &h),
            None => html(shell_bare("Choose a drive", &h)),
        };
    }
    let start = if q.path.is_empty() { dirs::home_dir().unwrap_or_else(|| PathBuf::from("/")) } else { PathBuf::from(&q.path) };
    let mut h = head(
        "Choose a folder",
        &format!(
            r#"<a class="button" href="{}{sep}pick={}">Choose this folder</a>{}"#,
            esc(&then),
            urlenc(&start.display().to_string()),
            link_button(&esc(&then), "Cancel")
        ),
    );
    write!(h, r#"<p class="where">{}</p><div class="group">"#, esc(&start.display().to_string())).unwrap();
    if let Some(up) = browse_up(start.parent(), cfg!(windows)) {
        let label = if up == DRIVES { "Other drives" } else { "Up one level" };
        write!(h, r#"<a class="item pick" href="/browse?path={}&then={}">{}<span>{label}</span></a>"#, urlenc(&up), urlenc(&then), super::svg(r#"<path d="M12 19V5m-6 6 6-6 6 6"/>"#)).unwrap();
    }
    match std::fs::read_dir(&start) {
        Ok(rd) => {
            let mut dirs: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.is_dir()).collect();
            dirs.sort();
            for d in dirs.iter().take(500) {
                let name = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                write!(h, r#"<a class="item pick" href="/browse?path={}&then={}">{folder_icon}<span>{}</span></a>"#, urlenc(&d.display().to_string()), urlenc(&then), esc(&name)).unwrap();
            }
        }
        Err(e) => write!(h, r#"<div class="item"><span class="warn">Can't open it: {}</span></div>"#, esc(&e.to_string())).unwrap(),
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

/// A backup as the restore pages list it: its snapshot ID and header.
type Backup = (String, SnapshotHeader);

/// Rows a folder listing shows; the filter narrows down the rest.
const ROWS_CAP: usize = 500;

const FOLDER: &str = r#"<path d="M3 6.5h6l2 2h10V19H3z"/>"#;
const FILE: &str = r#"<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>"#;
const UP: &str = r#"<path d="M12 19V5m-6 6 6-6 6 6"/>"#;

/// Backups left out of a listing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LeftOut {
    unreadable: usize,
    /// Their proof is wrong ([`sparepact_backup::NotGenuine`]).
    false_ones: usize,
}

impl LeftOut {
    fn add(&mut self, e: &anyhow::Error) {
        if e.is::<sparepact_backup::NotGenuine>() { self.false_ones += 1 } else { self.unreadable += 1 }
    }

    /// Cards saying what isn't listed (roadmap P16.5): a missing newest
    /// backup mustn't go unnoticed.
    fn cards(&self) -> String {
        let mut h = String::new();
        if self.unreadable > 0 {
            let title = if self.unreadable == 1 { "One backup can't be read right now".into() } else { format!("{} backups can't be read right now", self.unreadable) };
            h.push_str(&attention("warn", &title, "The computers that hold it may be off. It isn't in this list, so the newest backup shown may not be the newest you have.", ""));
        }
        if self.false_ones > 0 {
            let title = if self.false_ones == 1 { "One backup is not genuine".into() } else { format!("{} backups are not genuine", self.false_ones) };
            h.push_str(&attention("bad", &title, "None of your computers made it like this, so it isn't listed and can't be restored. Please tell us: this shouldn't happen.", ""));
        }
        h
    }
}

/// Every backup's header, and what was left out.
fn all_backups(repo: &sparepact_backup::Repo<crate::netstore::NetworkStore, crate::netstore::CoordIndex>, key: &sparepact_core::MasterKey) -> Result<(Vec<Backup>, LeftOut)> {
    let (mut out, mut left) = (Vec::new(), LeftOut::default());
    for r in repo.snapshots()? {
        match repo.load_header(key, &r) {
            Ok(hd) => out.push((r.id.clone(), hd)),
            Err(e) => left.add(&e),
        }
    }
    Ok((out, left))
}

/// Said before a backup without a proof is restored (roadmap P16.2).
const UNPROVEN: &str = "This backup was made by an older version of Sparepact, so we can't confirm that one of your computers made it. It is most likely fine. Check the files after restoring.";

/// The account's device names by ID, fetched at most every 10 minutes;
/// `None` when the coordinator can't be reached.
async fn device_names(ctx: &Ctx, state: &State) -> Option<HashMap<String, String>> {
    let t = now();
    if let Some((at, names)) = ctx.device_names.lock().unwrap().as_ref()
        && t - at < 600
    {
        return Some(names.clone());
    }
    let list = tokio::time::timeout(Duration::from_secs(3), coord_get::<DeviceList>(state, "/v0/devices")).await.ok()?.ok()?;
    let names: HashMap<_, _> = list.devices.into_iter().map(|d| (d.device_id, d.name)).collect();
    *ctx.device_names.lock().unwrap() = Some((t, names.clone()));
    Some(names)
}

/// The computer a backup came from, as the restore pages name it: its sort
/// rank (this one, the others, removed ones, unrecorded), name and a note.
/// Backups made before agents noted the device have none; a recovery
/// usually removes the devices that made the rest.
fn device_label(device: Option<&str>, this: &str, this_name: &str, names: Option<&HashMap<String, String>>) -> (u8, String, String) {
    let short = |id: &str| id.get(..8).unwrap_or(id).to_string();
    match device {
        Some(d) if d == this => (0, this_name.to_string(), "this computer".into()),
        Some(d) => match names.map(|n| n.get(d)) {
            Some(Some(name)) => (1, name.clone(), String::new()),
            Some(None) => (2, "A removed device".into(), format!("device {}, no longer on this account", short(d))),
            None => (2, format!("Device {}", short(d)), String::new()),
        },
        None => (3, "Earlier backups".into(), "made before Sparepact noted which computer made them".into()),
    }
}

/// One computer's backed-up folders, for the restore list.
struct DeviceGroup {
    name: String,
    sub: String,
    folders: Vec<FolderRow>,
}

/// A backed-up folder: the version that opens and how many there are.
struct FolderRow {
    id: String,
    hd: SnapshotHeader,
    versions: usize,
}

/// A folder's versions, newest first. Two computers backing up the same
/// path share one folder history, so the device is part of the match.
fn versions<'a>(list: &'a [Backup], source: &str, device: Option<&str>) -> Vec<&'a Backup> {
    let mut v: Vec<_> = list.iter().filter(|(_, h)| h.source == source && h.device.as_deref() == device).collect();
    v.sort_by_key(|b| std::cmp::Reverse(b.1.created));
    v
}

/// The backups grouped by computer, each folder once: it opens at its latest
/// finished version (the latest checkpoint when none has finished).
fn device_groups(list: &[Backup], this: &str, this_name: &str, names: Option<&HashMap<String, String>>) -> Vec<DeviceGroup> {
    let mut groups: Vec<(u8, Option<String>, DeviceGroup)> = Vec::new();
    for (_, hd) in list {
        let i = match groups.iter().position(|g| g.1 == hd.device) {
            Some(i) => i,
            None => {
                let (rank, name, sub) = device_label(hd.device.as_deref(), this, this_name, names);
                groups.push((rank, hd.device.clone(), DeviceGroup { name, sub, folders: Vec::new() }));
                groups.len() - 1
            }
        };
        let g = &mut groups[i].2;
        if g.folders.iter().any(|f| f.hd.source == hd.source) {
            continue;
        }
        let vs = versions(list, &hd.source, hd.device.as_deref());
        let open = vs.iter().find(|b| !b.1.partial).unwrap_or(&vs[0]);
        g.folders.push(FolderRow { id: open.0.clone(), hd: open.1.clone(), versions: vs.len() });
    }
    groups.sort_by(|a, b| (a.0, &a.2.name).cmp(&(b.0, &b.2.name)));
    groups
        .into_iter()
        .map(|(_, _, mut g)| {
            g.folders.sort_by(|a, b| source_name(&a.hd.source).to_lowercase().cmp(&source_name(&b.hd.source).to_lowercase()).then(a.hd.source.cmp(&b.hd.source)));
            g
        })
        .collect()
}

/// A backed-up folder's last name, whichever system's path it is.
fn source_name(source: &str) -> String {
    let s = source.strip_prefix(r"\\?\").unwrap_or(source);
    s.rsplit(['/', '\\']).find(|p| !p.is_empty()).unwrap_or(s).to_string()
}

/// An item's last name.
fn last_name(item: &str) -> &str {
    item.rsplit('/').next().unwrap_or(item)
}

/// What a folder listing shows: folders first, then files, those whose name
/// contains `filter` (any case), at most `cap`; and how many match.
fn listing<'a>(entries: &'a [Entry], filter: &str, cap: usize) -> (Vec<&'a Entry>, usize) {
    let f = filter.trim().to_lowercase();
    let mut m: Vec<&Entry> = entries.iter().filter(|e| f.is_empty() || e.name.to_lowercase().contains(&f)).collect();
    // Stable: the backup's own order within each.
    m.sort_by_key(|e| e.kind != Kind::Dir);
    let n = m.len();
    m.truncate(cap);
    (m, n)
}

/// Where an item lands: a restore keeps its path inside the backup.
fn landing(target: &Path, item: &str) -> PathBuf {
    item.split('/').filter(|p| !p.is_empty()).fold(target.to_path_buf(), |p, part| p.join(part))
}

/// "A new folder": under "Sparepact restores" in the home folder, named
/// after the backed-up folder and the backup's time, and numbered when that
/// one already has files (the same backup restored again), so nothing that
/// is there is touched.
fn new_folder(home: &Path, hd: &SnapshotHeader) -> PathBuf {
    let base: String = source_name(&hd.source).chars().map(|c| if r#"<>:"/\|?*"#.contains(c) || c.is_control() { '_' } else { c }).collect();
    let name = format!("{base} {}", local_stamp(hd.created));
    let dir = home.join("Sparepact restores");
    let taken = |p: &Path| p.is_file() || std::fs::read_dir(p).is_ok_and(|mut d| d.next().is_some());
    let mut p = dir.join(&name);
    let mut n = 2;
    while taken(&p) {
        p = dir.join(format!("{name} ({n})"));
        n += 1;
    }
    p
}

/// A backup's time for a folder name, in this computer's time zone (the
/// pages show local times): "2026-11-06 1642".
fn local_stamp(t: i64) -> String {
    use chrono::{Local, TimeZone};
    Local.timestamp_opt(t, 0).single().map_or_else(|| when(t).replace(':', ""), |d| d.format("%Y-%m-%d %H%M").to_string())
}

/// The Version menu's labels: local times as the pages write them, and in
/// full (date, time and seconds) where two would read the same, such as two
/// versions in one minute or two on one day of an earlier year.
fn version_labels(vs: &[&Backup]) -> Vec<String> {
    let short: Vec<String> = vs.iter().map(|b| local_when(b.1.created)).collect();
    vs.iter()
        .enumerate()
        .map(|(i, (_, h))| {
            let mut l = if short.iter().filter(|m| **m == short[i]).count() > 1 {
                use chrono::{Local, TimeZone};
                Local.timestamp_opt(h.created, 0).single().map_or_else(|| when(h.created), |d| d.format("%-d %b %Y, %H:%M:%S").to_string())
            } else {
                short[i].clone()
            };
            if i == 0 {
                l.push_str(" (latest)");
            }
            if h.partial {
                l.push_str(" · unfinished");
            }
            l
        })
        .collect()
}

/// "Back where it was": the backed-up folder itself, when it's on this
/// computer: a backup this device made (or one from before devices were
/// noted) whose folder is here. Another computer's folder of the same path
/// isn't where it was.
fn back_target(hd: &SnapshotHeader, this: &str) -> Option<PathBuf> {
    let src = PathBuf::from(&hd.source);
    (hd.device.as_deref().is_none_or(|d| d == this) && src.is_dir()).then_some(src)
}

/// What a restore takes.
enum Picked {
    All,
    Dir,
    File(u64),
    Link(String),
}

impl Picked {
    fn text(&self, hd: &SnapshotHeader) -> String {
        match self {
            Picked::All => format!("{} {}, {}", count(hd.files), if hd.files == 1 { "file" } else { "files" }, size_text(hd.bytes)),
            Picked::Dir => "A folder".into(),
            Picked::File(b) => format!("A file, {}", size_text(*b)),
            Picked::Link(t) => format!("A link to {t}"),
        }
    }

    /// Its size against the download cap: a folder's isn't stored.
    fn estimate(&self, hd: &SnapshotHeader) -> Option<u64> {
        match self {
            Picked::All => Some(hd.bytes),
            Picked::File(b) => Some(*b),
            _ => None,
        }
    }
}

/// A restore browse page's address.
fn browse_url(id: &str, path: &str, sel: Option<&str>, filter: &str, step: &str) -> String {
    let mut u = format!("/restore/{}?path={}", urlenc(id), urlenc(path));
    if let Some(s) = sel {
        write!(u, "&sel={}", urlenc(s)).unwrap();
    }
    if !filter.is_empty() {
        write!(u, "&q={}", urlenc(filter)).unwrap();
    }
    if !step.is_empty() {
        write!(u, "&step={step}").unwrap();
    }
    u
}

/// The download allowance, for the restore pages' panel.
fn downloads_card(me: &Me) -> String {
    match me.standing.as_ref().filter(|st| st.download_cap_bytes > 0) {
        Some(st) => format!(
            r#"<div class="card"><p class="meta">Downloads: <span class="num">{}</span> of <span class="num">{}</span> used in the last 30 days. Restores count toward it.</p></div>"#,
            size_like(st.downloaded_bytes, st.download_cap_bytes),
            size_like(st.download_cap_bytes, st.downloaded_bytes)
        ),
        None => String::new(),
    }
}

pub async fn restore_list(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let mut h = head("Restore", "");
    if !state.config.can_backup {
        h.push_str(&note("This device only shares space; it holds no key to restore with."));
        return page(&me, &state, "Restore", "/restore", &h);
    }
    let this = state.config.device_id.clone();
    let mut left = String::new();
    match with_repo(&ctx, &state, all_backups).await {
        Err(e) => left.push_str(&attention("warn", "Can't list backups right now", &esc(&capital(&crate::coord::plain(&e))), "")),
        Ok((list, out)) if list.is_empty() && out != LeftOut::default() => left.push_str(&out.cards()),
        Ok((list, _)) if list.is_empty() => left.push_str(&note("No backups yet. They show here after a folder's first backup.")),
        Ok((list, out)) => {
            left.push_str(&out.cards());
            let others = list.iter().any(|b| b.1.device.as_deref().is_some_and(|d| d != this));
            let names = if others { device_names(&ctx, &state).await } else { None };
            // Home's pointer when over the allowance: counted afresh here.
            if !others || names.is_some() {
                let devices: HashSet<String> = names.as_ref().map(|n| n.keys().cloned().collect()).unwrap_or_default();
                let n = autobackup::forgettable(&state, list.iter().map(|b| &b.1), &devices);
                if autobackup::load_forgettable(&state.dir) != Some(n) {
                    autobackup::save_forgettable(&state.dir, n);
                }
            }
            for g in device_groups(&list, &this, &state.config.name, names.as_ref()) {
                let sub = if g.sub.is_empty() { String::new() } else { format!(r#" <span class="muted" style="font-weight:400">· {}</span>"#, esc(&g.sub)) };
                write!(left, r#"<section class="sec"><h2>{}{sub}</h2><div class="group">"#, esc(&g.name)).unwrap();
                for f in &g.folders {
                    let versions = if f.versions > 1 { format!(" · {} versions", f.versions) } else { String::new() };
                    let partial = if f.hd.partial { r#" · <span class="warn">unfinished</span>"# } else { "" };
                    write!(
                        left,
                        r#"<a class="item" href="/restore/{}">{}<div class="item-main"><div class="item-title">{}</div><div class="item-sub">Latest backup {}{versions}{partial}</div><div class="item-sub path">{}</div></div><div class="item-val num">{}</div></a>"#,
                        urlenc(&f.id),
                        super::svg(FOLDER),
                        esc(&source_name(&f.hd.source)),
                        local_when(f.hd.created),
                        esc(&shown_path(Path::new(&f.hd.source))),
                        size_text(f.hd.bytes)
                    )
                    .unwrap();
                }
                left.push_str("</div></section>");
            }
        }
    }
    let panel = format!(
        r#"<div class="card"><p class="card-t">Nothing chosen yet</p><p class="meta">Pick a folder. You'll choose one file, one folder or everything in it, then where it goes.</p></div>{}"#,
        downloads_card(&me)
    );
    write!(h, r#"<div class="withpanel"><div>{left}</div><div class="panel">{panel}</div></div>"#).unwrap();
    page(&me, &state, "Restore", "/restore", &h)
}

/// A time as the app writes it, in this computer's time zone: "Today, 14:05",
/// "Yesterday, 22:40", "3 Nov, 14:05", "3 Nov 2025".
pub(crate) fn local_when(t: i64) -> String {
    use chrono::{Datelike, Local, TimeZone};
    let Some(d) = Local.timestamp_opt(t, 0).single() else { return when(t) };
    let today = Local::now().date_naive();
    match (today - d.date_naive()).num_days() {
        0 => d.format("Today, %H:%M").to_string(),
        1 => d.format("Yesterday, %H:%M").to_string(),
        _ if d.year() == today.year() => d.format("%-d %b, %H:%M").to_string(),
        _ => d.format("%-d %b %Y").to_string(),
    }
}

#[derive(Deserialize)]
pub struct BrowseSnap {
    #[serde(default)]
    path: String,
    /// The chosen item; absent: the folder being looked at, "" everything.
    sel: Option<String>,
    /// The filter.
    #[serde(default)]
    q: String,
    /// Another version from the Version menu.
    #[serde(default)]
    v: String,
    /// "dest": choosing where the item goes.
    #[serde(default)]
    step: String,
    /// A folder chosen with Browse… for "Somewhere else".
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

pub async fn restore_browse(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>, Query(q): Query<BrowseSnap>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    // The Version menu: the same place in another version.
    if !q.v.is_empty() && q.v != id {
        return see_other(&browse_url(&q.v, &q.path, None, "", ""));
    }
    let want = q.path.trim_matches('/').to_string();
    let (id2, want2) = (id.clone(), want.clone());
    let r = with_repo(&ctx, &state, move |repo, key| {
        let (list, _) = all_backups(repo, key)?;
        let hd = repo.load_header(key, &repo.find(&id2)?)?;
        let mut reader = TreeReader::new(repo.store(), key);
        // A folder this version doesn't have: its top instead.
        let (path, node) = match node_at(&mut reader, &hd, &want2) {
            Ok(n) => (want2, n),
            Err(_) if !want2.is_empty() => (String::new(), node_at(&mut reader, &hd, "")?),
            Err(e) => return Err(e),
        };
        Ok((list, hd, path, node))
    })
    .await;
    let (list, hd, path, node) = match r {
        Ok(x) => x,
        Err(e) => {
            let h = format!("{}{}", head("Restore", &link_button("/restore", "All backups")), attention("warn", "Can't open that backup", &esc(&capital(&crate::coord::plain(&e))), ""));
            return page(&me, &state, "Restore", "/restore", &h);
        }
    };
    let this = state.config.device_id.clone();
    let names = match hd.device.as_deref() {
        Some(d) if d != this => device_names(&ctx, &state).await,
        _ => None,
    };
    let (_, device, _) = device_label(hd.device.as_deref(), &this, &state.config.name, names.as_ref());
    let child = |name: &str| if path.is_empty() { name.to_string() } else { format!("{path}/{name}") };

    // What's chosen: the folder being looked at, unless a row was.
    let sel = q.sel.as_deref().map_or(path.as_str(), |s| s.trim_matches('/')).to_string();
    let (item, picked) = if sel.is_empty() {
        (String::new(), Picked::All)
    } else if sel == path {
        (sel, Picked::Dir)
    } else {
        match node.entries.iter().find(|e| child(&e.name) == sel) {
            Some(e) => {
                let p = match (e.kind, &e.link) {
                    (Kind::Dir, _) => Picked::Dir,
                    (Kind::File, Some(l)) => Picked::Link(l.target.clone()),
                    (Kind::File, None) => Picked::File(e.size),
                };
                (sel, p)
            }
            None if path.is_empty() => (String::new(), Picked::All),
            None => (path.clone(), Picked::Dir),
        }
    };
    let name = if item.is_empty() { "Everything in this backup".to_string() } else { last_name(&item).to_string() };
    let desc = format!("{}, from {}", picked.text(&hd), local_when(hd.created));

    let mut h = head("Restore", "");
    // Restore › the computer › the folder › its subfolders.
    let top = esc(&source_name(&hd.source));
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut crumbs = format!(r#"<a href="/restore">Restore</a> › {} › "#, esc(&device));
    if parts.is_empty() {
        write!(crumbs, "<b>{top}</b>").unwrap();
    } else {
        write!(crumbs, r#"<a href="{}">{top}</a>"#, esc(&browse_url(&id, "", None, "", ""))).unwrap();
    }
    for (i, p) in parts.iter().enumerate() {
        if i + 1 == parts.len() {
            write!(crumbs, " › <b>{}</b>", esc(p)).unwrap();
        } else {
            write!(crumbs, r#" › <a href="{}">{}</a>"#, esc(&browse_url(&id, &parts[..=i].join("/"), None, "", "")), esc(p)).unwrap();
        }
    }
    write!(h, r#"<p class="crumbs" title="{}">{crumbs}</p>"#, esc(&shown_path(Path::new(&hd.source)))).unwrap();

    // Left: the Version menu, the filter and the folder's rows.
    let mut left = String::new();
    if path != want {
        left.push_str(&note(&format!("This version has no folder {}, so it opens at the top.", esc(&want))));
    }
    let mut opts = String::new();
    let vs = versions(&list, &hd.source, hd.device.as_deref());
    for ((vid, _), label) in vs.iter().copied().zip(version_labels(&vs)) {
        write!(opts, r#"<option value="{}"{}>{}</option>"#, esc(vid), if *vid == id { " selected" } else { "" }, esc(&label)).unwrap();
    }
    write!(
        left,
        r#"<form class="toolbar" method="get" action="/restore/{}"><input type="hidden" name="path" value="{}"><label for="ver">Version</label><select id="ver" name="v" data-autosubmit>{opts}</select><input type="search" name="q" value="{}" placeholder="Filter this folder" aria-label="Filter this folder"><noscript><button class="plain">Show</button></noscript></form>"#,
        urlenc(&id),
        esc(&path),
        esc(&q.q)
    )
    .unwrap();
    let (shown, total) = listing(&node.entries, &q.q, ROWS_CAP);
    left.push_str(r#"<div class="group rows">"#);
    if !path.is_empty() {
        let up = path.rsplit_once('/').map_or(String::new(), |(a, _)| a.to_string());
        let up_name = if up.is_empty() { source_name(&hd.source) } else { last_name(&up).to_string() };
        write!(left, r#"<a class="item" href="{}">{}<span>Up to {}</span></a>"#, esc(&browse_url(&id, &up, None, "", "")), super::svg(UP), esc(&up_name)).unwrap();
    }
    for e in &shown {
        let c = child(&e.name);
        let current = if c == item { r#" aria-current="true""# } else { "" };
        let (icon, size, open) = match e.kind {
            Kind::Dir => (FOLDER, String::new(), format!(r#"<a class="open" href="{}">Open</a>"#, esc(&browse_url(&id, &c, None, "", "")))),
            Kind::File => (FILE, if e.link.is_some() { "link".into() } else { size_text(e.size) }, r#"<span class="open"></span>"#.to_string()),
        };
        write!(
            left,
            r#"<div class="item"><a class="pick" href="{}"{current}>{}<span class="item-title">{}</span></a><span class="item-size num">{size}</span>{open}</div>"#,
            esc(&browse_url(&id, &path, Some(&c), &q.q, "")),
            super::svg(icon),
            esc(&e.name)
        )
        .unwrap();
    }
    let filter = q.q.trim();
    if total == 0 {
        let text = if filter.is_empty() { "This folder is empty.".to_string() } else { format!("Nothing here matches “{}”.", esc(filter)) };
        write!(left, r#"<div class="capnote">{text}</div>"#).unwrap();
    } else if total > shown.len() {
        write!(
            left,
            r#"<div class="capnote">Showing the first {} of {}{}. Type in Filter to narrow it down, or restore the whole folder.</div>"#,
            count(shown.len() as u64),
            count(total as u64),
            if filter.is_empty() { "" } else { " that match" }
        )
        .unwrap();
    }
    left.push_str("</div>");

    // Right: what's chosen, then (step "dest") where it goes.
    let mut panel = String::new();
    if q.step == "dest" {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let here = browse_url(&id, &path, Some(&item), &q.q, "dest");
        let elsewhere = !q.pick.is_empty();
        let checked = |b: bool| if b { " checked" } else { "" };
        write!(
            panel,
            r#"<form class="card" method="post" action="/restore/{}">{}<input type="hidden" name="item" value="{}"><p class="card-t">Restore {}</p><p class="meta">{}</p><div class="dest">"#,
            urlenc(&id),
            csrf_input(&me),
            esc(&item),
            esc(&name),
            esc(&desc)
        )
        .unwrap();
        if hd.proof.is_none() {
            write!(panel, r#"<label class="meta"><input type="checkbox" name="unproven" value="1" required> {UNPROVEN}</label>"#).unwrap();
        }
        write!(
            panel,
            r#"<label><input type="radio" name="to" value="new"{}><div><b>A new folder</b><span class="path">{}</span><div class="item-sub">Nothing that's there now is touched.</div></div></label>"#,
            checked(!elsewhere),
            esc(&shown_path(&landing(&new_folder(&home, &hd), &item)))
        )
        .unwrap();
        if let Some(b) = back_target(&hd, &this) {
            write!(
                panel,
                r#"<label><input type="radio" name="to" value="back"><div><b>Back where it was</b><span class="path">{}</span><div class="item-sub">Files already there stay. Where a name clashes you choose; keeping both is the default.</div></div></label>"#,
                esc(&shown_path(&landing(&b, &item)))
            )
            .unwrap();
        }
        let inside = match item.rsplit_once('/') {
            Some(_) => format!(" It goes in as {}.", esc(&item)),
            None => String::new(),
        };
        write!(
            panel,
            r#"<label><input type="radio" name="to" value="else"{}><div><b>Somewhere else</b><input type="text" name="path" value="{}" placeholder="A folder" aria-label="Folder to restore into"><div class="item-sub"><a href="/browse?then={}">Browse…</a> Where a name clashes you choose.{inside}</div></div></label></div>"#,
            checked(elsewhere),
            esc(&q.pick),
            urlenc(&here)
        )
        .unwrap();
        if let Some(st) = me.standing.as_ref() {
            panel.push_str(&download_note(st, picked.estimate(&hd), now()));
        }
        write!(panel, r#"<div class="formacts"><button>Restore</button>{}</div></form>"#, link_button(&esc(&browse_url(&id, &path, Some(&item), &q.q, "")), "Cancel")).unwrap();
    } else {
        write!(
            panel,
            r#"<div class="card"><div class="card-label">Selected</div><p class="card-t">{}</p><p class="meta">{}</p><div class="formacts"><a class="button" href="{}">Restore…</a></div></div>"#,
            esc(&name),
            esc(&desc),
            esc(&browse_url(&id, &path, Some(&item), &q.q, "dest"))
        )
        .unwrap();
        if !item.is_empty() {
            write!(panel, r#"<div class="card"><p class="meta">Or <a href="{}">restore this whole backup</a> ({}).</p></div>"#, esc(&browse_url(&id, &path, Some(""), &q.q, "")), size_text(hd.bytes)).unwrap();
        }
        panel.push_str(&forget_card(&state, &id, &hd, vs.len(), names.as_ref()));
    }
    write!(h, r#"<div class="withpanel"><div>{left}</div><div class="panel">{panel}</div></div>{RESTORE_JS}"#).unwrap();
    page(&me, &state, "Restore", "/restore", &h)
}

/// The Version menu opens its choice; typing a folder for "Somewhere else"
/// chooses it.
const RESTORE_JS: &str = r#"<script>{
for(const s of document.querySelectorAll('select[data-autosubmit]'))s.addEventListener('change',()=>{const q=s.form.querySelector('input[type=search]');if(q)q.value='';s.form.submit()});
const p=document.querySelector('.dest input[name=path]'),r=document.querySelector('.dest input[value=else]');
if(p&&r){const on=()=>{r.checked=true};p.addEventListener('focus',on);p.addEventListener('input',on)}
}</script>"#;

/// The over-allowance cards' pointer (research/delete-folder-backups.md,
/// decision 4), when the last count found folders this device could delete.
fn forget_pointer(forgettable: Option<usize>) -> &'static str {
    if forgettable.unwrap_or(0) > 0 {
        r#" Backups of folders you no longer back up count too: <a href="/restore">delete them on the Restore page</a>."#
    } else {
        ""
    }
}

/// Whether this device may delete a folder's backups; `None` when it can't
/// tell (another device's folder and the account's devices unknown).
fn forget_check(state: &State, hd: &SnapshotHeader, names: Option<&HashMap<String, String>>) -> Option<Result<(), autobackup::CantForget>> {
    let devices: HashSet<String> = match hd.device.as_deref() {
        Some(d) if d != state.config.device_id => names?.keys().cloned().collect(),
        _ => HashSet::new(),
    };
    Some(autobackup::may_forget(state, &hd.source, hd.device.as_deref(), &devices))
}

/// The browse panel's last card (research/delete-folder-backups.md): the way
/// to delete a folder nothing backs up any more, or why not. Nothing for a
/// folder this computer backs up, the usual case.
fn forget_card(state: &State, id: &str, hd: &SnapshotHeader, versions: usize, names: Option<&HashMap<String, String>>) -> String {
    let n = if versions == 1 { "Its backup still counts".to_string() } else { format!("Its {versions} versions still count") };
    match forget_check(state, hd, names) {
        Some(Ok(())) => {
            let why = if hd.device.as_deref() == Some(state.config.device_id.as_str()) {
                "This computer no longer backs up this folder."
            } else {
                "The computer that made these backups has been removed."
            };
            format!(
                r#"<div class="card"><p class="meta">{why} {n} toward your allowance.</p><div class="formacts">{}</div></div>"#,
                link_button(&format!("/restore/{}/delete", urlenc(id)), "Delete these backups…")
            )
        }
        Some(Err(autobackup::CantForget::BackedUpHere)) | None => String::new(),
        Some(Err(why)) => {
            let name = hd.device.as_deref().and_then(|d| names.and_then(|m| m.get(d))).map(String::as_str);
            note(&esc(&capital(&format!("{}.", autobackup::cant_forget_text(&why, name)))))
        }
    }
}

/// The confirm page for deleting a folder's backups: what goes, from which
/// computer, made when (decision 3: one page, "Delete for good").
pub async fn restore_delete_page(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let id2 = id.clone();
    let r = with_repo(&ctx, &state, move |repo, key| {
        let (list, _) = all_backups(repo, key)?;
        let hd = repo.load_header(key, &repo.find(&id2)?)?;
        Ok((list, hd))
    })
    .await;
    let back = link_button(&esc(&browse_url(&id, "", None, "", "")), "Back");
    let (list, hd) = match r {
        Ok(x) => x,
        Err(e) => {
            let h = format!("{}{}", head("Delete backups", &link_button("/restore", "All backups")), attention("warn", "Can't open that backup", &esc(&capital(&crate::coord::plain(&e))), ""));
            return page(&me, &state, "Delete backups", "/restore", &h);
        }
    };
    let this = state.config.device_id.clone();
    let names = match hd.device.as_deref() {
        Some(d) if d != this => device_names(&ctx, &state).await,
        _ => None,
    };
    let mut h = head("Delete backups", "");
    let name = source_name(&hd.source);
    match forget_check(&state, &hd, names.as_ref()) {
        None => h.push_str(&attention("warn", "Can't check your devices right now", "Deleting needs the account's device list from the server. Try again in a minute.", &back)),
        Some(Err(why)) => {
            let who = hd.device.as_deref().and_then(|d| names.as_ref().and_then(|m| m.get(d))).map(String::as_str);
            h.push_str(&attention("warn", "These backups can't be deleted here", &esc(&capital(&format!("{}.", autobackup::cant_forget_text(&why, who)))), &back));
        }
        Some(Ok(())) => {
            let (_, device, _) = device_label(hd.device.as_deref(), &this, &state.config.name, names.as_ref());
            let vs = versions(&list, &hd.source, hd.device.as_deref());
            let (first, last) = (vs.last().map_or(hd.created, |b| b.1.created), vs.first().map_or(hd.created, |b| b.1.created));
            let what = if vs.len() == 1 { "the backup".to_string() } else { format!("all {} versions", vs.len()) };
            let made = if vs.len() == 1 {
                format!("It was made {}. After this it can't be restored, from any of your computers. Its space", local_when(first))
            } else {
                format!("They were made between {} and {}. After this they can't be restored, from any of your computers. Their space", local_when(first), local_when(last))
            };
            write!(
                h,
                r#"<form class="card" method="post" action="/restore/{}/delete">{}<p class="card-t">Delete {what} of {} from {}?</p><p class="meta">{made} is freed straight after; anything backed up in the last day is freed by the next day's cleanup.</p><p class="meta path">{}</p><div class="formacts"><button class="plain">Delete for good</button><a href="{}">Cancel</a></div></form>"#,
                urlenc(&id),
                csrf_input(&me),
                esc(&name),
                esc(&device),
                esc(&shown_path(Path::new(&hd.source))),
                esc(&browse_url(&id, "", None, "", ""))
            )
            .unwrap();
        }
    }
    page(&me, &state, "Delete backups", "/restore", &h)
}

/// Deletes the folder's backups as a task, then cleans up (decision 2).
pub async fn restore_delete(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let standing = me.standing.clone();
    let started = start_job(&ctx, "Delete a folder's backups", None, async move {
        match autobackup::forget_folder_now(&state, &id, standing.as_ref()).await {
            Ok(f) => {
                let p = &f.prune;
                let versions = if f.versions == 1 { "1 version".to_string() } else { format!("{} versions", f.versions) };
                let mut lines = vec![format!("Deleted {versions} of {} ({})", source_name(&f.source), shown_path(Path::new(&f.source)))];
                lines.push(format!("Cleanup: {} blocks freed", count(p.blocks_removed as u64)));
                if p.blocks_too_new > 0 {
                    lines.push(format!("{} blocks from the last day are freed by the next day's cleanup", count(p.blocks_too_new as u64)));
                }
                if let Err(e) = &f.repack {
                    lines.push(format!("Repack failed (nothing lost; it tries again tomorrow): {}", autobackup::plain(e)));
                }
                (true, lines)
            }
            Err(e) => (false, vec![format!("FAILED: {}", autobackup::plain(&e))]),
        }
    });
    if !started {
        ctx.flash(&me, "A task is already running.".into());
    }
    see_other("/job")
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
        Some(b) => format!("This restore is about {}; {} of downloads left in the last 30 days.", size_text(b), size_text(left)),
        None => format!("{} of downloads left in the last 30 days.", size_text(left)),
    };
    let short = estimate.is_some_and(|b| b > left);
    if let Some(w) = crate::standing::download_warning(st, t) {
        text = format!("{text} {}", capitalise(&w));
    } else if short {
        text.push_str(" That isn't enough for all of it: the restore stops when the cap is reached.");
    }
    let class = if short || left == 0 { "warn" } else { "" };
    format!(r#"<p class="meta {class}">{}</p>"#, esc(&text))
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
    /// "new", "back" or "else".
    #[serde(default)]
    to: String,
    /// The folder for "else".
    #[serde(default)]
    path: String,
    /// Restore it though it can't be confirmed ([`UNPROVEN`]).
    #[serde(default)]
    unproven: Option<String>,
}

pub async fn restore_start(AxState(ctx): AxState<Ctx>, me: Me, UrlPath(id): UrlPath<String>, Form(f): Form<RestoreForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let item = f.item.trim_matches('/').to_string();
    let typed = f.path.trim();
    // Back to the same choice with what was typed, after a refusal.
    let mut back = browse_url(&id, item.rsplit_once('/').map_or("", |(a, _)| a), Some(&item), "", "dest");
    if !typed.is_empty() {
        write!(back, "&pick={}", urlenc(typed)).unwrap();
    }
    let id2 = id.clone();
    let hd = match with_repo(&ctx, &state, move |repo, key| repo.load_header(key, &repo.find(&id2)?)).await {
        Ok(h) => h,
        Err(e) => {
            ctx.flash(&me, format!("Can't open that backup: {}", esc(&crate::coord::plain(&e))));
            return see_other(&back);
        }
    };
    if hd.proof.is_none() && f.unproven.is_none() {
        ctx.flash(&me, format!("{UNPROVEN} Tick the box to restore it."));
        return see_other(&back);
    }
    let target = match f.to.as_str() {
        "back" => match back_target(&hd, &state.config.device_id) {
            Some(t) => t,
            None => {
                ctx.flash(&me, "That folder isn't on this computer; choose another place.".into());
                return see_other(&back);
            }
        },
        "else" => {
            let p = PathBuf::from(typed);
            if !p.is_absolute() {
                ctx.flash(&me, "Give a full folder path to restore to, or choose one with Browse….".into());
                return see_other(&back);
            }
            p
        }
        _ => new_folder(&dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")), &hd),
    };
    let r = RestoreJob { id, item, target, source: hd.source, created: hd.created, unproven: hd.proof.is_none(), ..Default::default() };
    if !start_restore(&ctx, state, r) {
        ctx.flash(&me, "A task is already running; try again when it's done.".into());
        return see_other(&back);
    }
    see_other("/restore/task")
}

/// Changes the running restore's record, if it's still the task.
fn restore_record(ctx: &Ctx, f: impl FnOnce(&mut RestoreJob)) {
    if let Some(r) = ctx.job.lock().unwrap().as_mut().and_then(|j| j.restore.as_mut()) {
        f(r);
    }
}

/// Starts `r` as the task, unless one is running.
fn start_restore(ctx: &Ctx, state: State, r: RestoreJob) -> bool {
    let what = if r.item.is_empty() { source_name(&r.source) } else { last_name(&r.item).to_string() };
    let (id, item, dest, unproven) = (r.id.clone(), r.item.clone(), r.target.clone(), r.unproven);
    let (ctx2, what2) = (ctx.clone(), what.clone());
    start_job(ctx, &format!("Restore {what}"), Some(r), async move {
        let ctx3 = ctx2.clone();
        let rt = tokio::runtime::Handle::current();
        let coord = match Coordinator::for_state(&state) {
            Ok(c) => std::sync::Arc::new(c),
            Err(e) => return (false, vec![format!("FAILED: {e:#}")]),
        };
        let res = with_repo(&ctx2, &state, move |repo, key| {
            let waiting = ctx3.waiting.clone();
            repo.store().be_patient(move |w| waiting.store(w, std::sync::atomic::Ordering::Relaxed));
            let _live = RestoringGuard(ctx3.clone());
            let hd = repo.load_header(key, &repo.find(&id)?)?;
            // The one the user agreed to, not one listed in its place since.
            if hd.proof.is_none() && !unproven {
                bail!("this backup changed since you chose it: open it again");
            }
            let inc = (!item.is_empty()).then_some(item.as_str());
            // Kept until the restore ends, whatever is deleted meanwhile.
            let held = crate::pins::for_restore(&rt, coord, repo, key, &hd, inc);
            // Conflicts are found and answered before anything is written.
            let scan = held.explain(scan(repo, key, &hd, &dest, inc))?;
            let keep = match scan.conflicts.is_empty() {
                true => Vec::new(),
                false => match ask_on_page(&ctx3, &dest, &scan.conflicts) {
                    Ok(k) => k,
                    Err(why) => return Ok(Err(why)),
                },
            };
            let progress = std::sync::Arc::new(RestoreProgress { mark: Some(crate::limits::own_received), ..Default::default() });
            *ctx3.restoring.lock().unwrap() = Some(super::RestoreLive { progress: progress.clone(), received_at: crate::limits::own_received() });
            held.explain(restore_choosing_watched(repo, key, &hd, &dest, inc, &scan, &keep, Some(&progress))).map(|s| Ok((s, dest, repo.store().stats().speeds)))
        })
        .await;
        match res {
            Ok(Ok((s, dest, speeds))) => {
                restore_record(&ctx2, |r| (r.files, r.bytes, r.unchanged) = (s.files, s.bytes, s.unchanged));
                crate::activity::note(&state.dir, crate::activity::RESTORE, &format!("Restored {what2} ({} file{})", s.files, if s.files == 1 { "" } else { "s" }));
                let plural = |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
                let mut lines = vec![format!(
                    "restored {} ({}) and {} to {}",
                    plural(s.files, "file", "files"),
                    size(s.bytes),
                    plural(s.dirs, "folder", "folders"),
                    dest.display()
                )];
                lines.extend(speeds.summary().into_iter().map(|l| format!("speed: {l}")));
                lines.extend(s.lines());
                (s.failed.is_empty(), lines)
            }
            Ok(Err(why)) => {
                restore_record(&ctx2, |r| r.cancelled = true);
                (true, vec![why.to_string()])
            }
            Err(e) => {
                let cap = crate::netstore::over_cap(&e);
                restore_record(&ctx2, |r| r.over_cap = cap);
                (false, vec![format!("FAILED: {}", if cap { crate::coord::plain(&e) } else { format!("{e:#}") })])
            }
        }
    })
}

/// Clears the live restore numbers however the restore ends.
struct RestoringGuard(Ctx);

impl Drop for RestoringGuard {
    fn drop(&mut self) {
        *self.0.restoring.lock().unwrap() = None;
        self.0.waiting.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A running restore's numbers, for its task page and `/restore/live`.
/// The percentage counts bytes written into files against what the walk
/// planned, so it shows only once the walk is done (at once for restores
/// of up to ~65,000 files); under 100% until the restore ends. A data
/// block's files are written only once all of it is in (64 MiB), so within
/// a block the bytes downloaded since it started move it, never past what
/// the block will write: spares, browsing or a backup's downloads can only
/// make it wait at the block's end.
struct RestoreNow {
    pct: Option<u64>,
    files: u64,
    bytes: u64,
    planned_files: u64,
    planned_bytes: u64,
    checking: bool,
    checked: u64,
    received: u64,
}

fn restore_now(l: &super::RestoreLive) -> RestoreNow {
    let p = &l.progress;
    let block = p.block();
    let ((files, bytes), (planned_files, planned_bytes)) = (p.get(), p.planned());
    let received = crate::limits::own_received();
    let bytes = match block {
        Some((base, writes, mark)) => base + writes.min(bytes.saturating_sub(base).max(received.saturating_sub(mark))),
        None => bytes,
    };
    let pct = p.is_planned().then(|| match planned_bytes {
        0 => files.saturating_mul(100) / planned_files.max(1),
        b => bytes.saturating_mul(100) / b,
    });
    RestoreNow {
        pct: pct.map(|p| p.min(99)),
        files,
        bytes,
        planned_files,
        planned_bytes,
        checking: p.is_checking(),
        checked: p.checked.load(std::sync::atomic::Ordering::Relaxed),
        received: received.saturating_sub(l.received_at),
    }
}

impl RestoreNow {
    /// The big number and its label: "36%" over "1.2 GB of 3.4 GB".
    fn big(&self) -> (String, String) {
        match self.pct {
            Some(p) => (format!("{p}%"), format!("{} of {}", size_like(self.bytes, self.planned_bytes), size_like(self.planned_bytes, self.bytes))),
            None => (size_text(self.bytes), "restored so far".into()),
        }
    }

    /// The files and their label: "812" over "of 2,140 files", or how many
    /// have been read back while the restored files are checked.
    fn files(&self) -> (String, String) {
        let of = |what: &str| if self.pct.is_some() { format!("of {} {what}", count(self.planned_files)) } else { format!("{what} so far") };
        if self.checking { (count(self.checked), of("checked")) } else { (count(self.files), of(if self.planned_files == 1 { "file" } else { "files" })) }
    }

    fn note(&self) -> &'static str {
        if self.checking { "Checking the restored files against the backup." } else { "" }
    }
}

/// `b` as [`size_text`] writes it, but nothing in the unit of `like`:
/// "0 MB of 60 MB", not "0 GB of 60 MB".
fn size_like(b: u64, like: u64) -> String {
    match b {
        0 => format!("0\u{a0}{}", size_text(like).rsplit('\u{a0}').next().unwrap_or("GB")),
        _ => size_text(b),
    }
}

/// What the restore task is doing: "ready" (reading the backup, checking
/// the restore folder), "asking" (the clash choices), "restoring", or "done".
fn restore_phase(ctx: &Ctx) -> &'static str {
    let running = ctx.job.lock().unwrap().as_ref().is_some_and(|j| j.finished.is_none() && j.restore.is_some());
    if !running {
        "done"
    } else if ctx.asking.lock().unwrap().is_some() {
        "asking"
    } else if ctx.restoring.lock().unwrap().is_some() {
        "restoring"
    } else {
        "ready"
    }
}

/// The line under the running restore's numbers.
fn restore_note(ctx: &Ctx, n: Option<&RestoreNow>) -> &'static str {
    if ctx.waiting.load(std::sync::atomic::Ordering::Relaxed) {
        return "Waiting for a connection to the computers that hold this backup. The restore goes on by itself once they answer.";
    }
    n.map_or("Getting ready: reading the backup and checking the restore folder.", |n| n.note())
}

/// The running restore's live part of its card: getting ready, or the bar
/// and numbers (the one moving bar on the page).
fn restore_live_block(ctx: &Ctx) -> String {
    let phase = restore_phase(ctx);
    let Some(n) = ctx.restoring.lock().unwrap().as_ref().map(restore_now) else {
        return format!(r#"<div id="rlive" data-phase="{phase}" data-pct="0"><p class="meta" style="margin-top:var(--s4)" data-live="note">{}</p></div>"#, restore_note(ctx, None));
    };
    let ((big, big_label), (files, files_label)) = (n.big(), n.files());
    let bar = n.pct.map_or(String::new(), |p| format!(r#"<div class="bar live"><i data-live="bar" style="transform:scaleX({:.2})"></i></div>"#, p as f64 / 100.0));
    format!(
        r#"<div id="rlive" data-phase="{phase}" data-pct="{}">{bar}<div class="nums"><div><b class="num" data-live="big">{}</b><span data-live="biglabel">{}</span></div><div><b class="num" data-live="files">{}</b><span data-live="fileslabel">{}</span></div><div><b class="num" data-live="mbps">–</b><span>Mbps down</span></div></div><p class="meta" data-live="note">{}</p></div>"#,
        u8::from(n.pct.is_some()),
        esc(&big),
        esc(&big_label),
        esc(&files),
        esc(&files_label),
        restore_note(ctx, Some(&n))
    )
}

/// `GET /restore/live`: the running restore as JSON, for the script on its
/// task page. Reads only this process's memory.
pub async fn restore_live(AxState(ctx): AxState<Ctx>, _me: Me) -> Response {
    let phase = restore_phase(&ctx);
    let started = ctx.job.lock().unwrap().as_ref().map_or(0, |j| j.started);
    let mut body = serde_json::json!({ "phase": phase, "took": took(now() - started) });
    if phase == "ready" {
        body["note"] = restore_note(&ctx, None).into();
    }
    if let Some(n) = ctx.restoring.lock().unwrap().as_ref().map(restore_now) {
        let ((big, big_label), (files, files_label)) = (n.big(), n.files());
        body["pct"] = serde_json::json!(n.pct);
        body["big"] = big.into();
        body["biglabel"] = big_label.into();
        body["files"] = files.into();
        body["fileslabel"] = files_label.into();
        body["note"] = restore_note(&ctx, Some(&n)).into();
        body["received"] = n.received.into();
    }
    axum::response::IntoResponse::into_response(([(axum::http::header::CONTENT_TYPE, "application/json"), (axum::http::header::CACHE_CONTROL, "no-store")], body.to_string()))
}

/// Updates the running restore's card in place every 2 s while the tab is
/// visible; the download speed is worked out here over the last 30 s. The
/// page reloads when the task moves on (to the clash choices, to writing
/// files, to its end) or the percentage appears: never while choices are
/// shown, as that page has no script.
const RESTORE_LIVE_JS: &str = r#"<script>
(() => {
  const card = document.getElementById('rlive');
  if (!card) return;
  const q = k => document.querySelector('[data-live="' + k + '"]');
  const seen = [];
  let timer;
  const mbps = () => {
    if (seen.length < 2) return null;
    const [t0, b0] = seen[0], [t1, b1] = seen[seen.length - 1];
    if (t1 - t0 < 8000) return null;
    const v = (b1 - b0) * 8 / ((t1 - t0) / 1000) / 1e6;
    return v >= 10 ? Math.round(v) : v.toFixed(1);
  };
  async function tick() {
    if (!document.hidden) {
      try {
        const d = await (await fetch('/restore/live', { cache: 'no-store' })).json();
        if (d.phase !== card.dataset.phase || ((d.pct ?? null) !== null) !== (card.dataset.pct === '1')) { location.reload(); return; }
        q('took').textContent = d.took;
        if (d.phase === 'ready') q('note').textContent = d.note;
        if (d.phase === 'restoring') {
          for (const k of ['big', 'biglabel', 'files', 'fileslabel', 'note']) q(k).textContent = d[k];
          const bar = q('bar');
          if (bar && d.pct !== null) bar.style.transform = 'scaleX(' + d.pct / 100 + ')';
          const now = Date.now();
          seen.push([now, d.received]);
          while (seen.length > 1 && now - seen[0][0] > 30000) seen.shift();
          const v = mbps();
          if (v !== null) q('mbps').textContent = v;
        }
      } catch (e) {}
    }
    timer = setTimeout(tick, 2000);
  }
  timer = setTimeout(tick, 2000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { clearTimeout(timer); tick(); } });
})();
</script>"#;

/// "48 s", "3 min 12 s", "1 h 4 min".
fn took(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..60 => format!("{s}\u{a0}s"),
        60..3600 => format!("{}\u{a0}min {}\u{a0}s", s / 60, s % 60),
        _ => format!("{}\u{a0}h {}\u{a0}min", s / 3600, s % 3600 / 60),
    }
}

/// The restore task: its clash choices, then how it's going and how it ended.
pub async fn restore_task(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let t = now();
    let Some((j, r)) = ctx.job.lock().unwrap().clone().and_then(|j| j.restore.clone().map(|r| (j, r))) else { return see_other("/restore") };
    let what = if r.item.is_empty() { source_name(&r.source) } else { last_name(&r.item).to_string() };
    let shown_item = if r.item.is_empty() { source_name(&r.source) } else { format!("{}/{}", source_name(&r.source), r.item) };
    let from = format!("{shown_item} from {}", local_when(r.created));
    let lands = shown_path(&landing(&r.target, &r.item));
    // The folder it's in: a copy kept beside another file has a new name.
    let held = landing(&r.target, r.item.rsplit_once('/').map_or("", |(a, _)| a));
    let held = shown_path(if r.item.is_empty() { &r.target } else { &held });
    let mut h = String::new();

    let asking = ctx.asking.lock().unwrap().as_ref().map(|a| {
        let there = a.conflicts.iter().filter(|c| !c.in_backup).count();
        (a.conflicts.len(), there, a.conflicts.first().map(|c| c.both_name.clone()), shown_path(&a.dest), conflicts_form(&me, a))
    });
    if let Some((n, there, both, dest, form)) = asking {
        let title = match (n, there == n) {
            (1, true) => "1 file is already there".to_string(),
            (_, true) => format!("{} files are already there", count(n as u64)),
            (1, false) => "1 file needs a choice".to_string(),
            _ => format!("{} files need a choice", count(n as u64)),
        };
        let both = both.map_or(String::new(), |b| format!(" Keeping both saves the backup's copy under a new name, like “{}”.", esc(&b)));
        // No refresh: it would lose the choices being made.
        write!(
            h,
            r#"<div class="hero">{}<div><h1>{}</h1><p class="sub">In <span class="donepath">{}</span>. Nothing has been written yet; choose what to keep.{both}</p></div></div>"#,
            mark("warn"),
            esc(&title),
            esc(&dest)
        )
        .unwrap();
        let panel = format!(
            r#"<div class="card"><div class="card-label">Restoring</div><p class="card-t">{}</p><p class="meta">{}</p><p class="meta">To <span class="donepath">{}</span>. Files without a clash go in as they are.</p></div>"#,
            esc(&what),
            esc(&from),
            esc(&lands)
        );
        write!(h, r#"<div class="withpanel" style="margin-top:var(--s5)"><div>{form}</div><div class="panel">{panel}</div></div>"#).unwrap();
        return page(&me, &state, "Restore", "/restore", &h);
    }

    let again = format!(r#"<form method="post" action="/restore/task/again">{}<button>Try again</button></form>"#, csrf_input(&me));
    let retry = "Trying again restores what's missing; files already restored with the right content are left as they are.";
    let (kind, title, tag, note, act) = match (j.finished, j.ok) {
        (None, _) => (
            "down",
            format!("Restoring {what}"),
            st_tag("live", "Restoring"),
            format!(r#"Running for <span data-live="took">{}</span>. You can close this page; the restore carries on."#, took(t - j.started)),
            String::new(),
        ),
        _ if r.cancelled => (
            "none",
            "Restore cancelled".to_string(),
            st_tag("muted", "Cancelled"),
            "Cancelled at the choices, before anything was written: nothing was restored.".to_string(),
            link_button("/restore", "Back to Restore"),
        ),
        _ if r.over_cap => {
            let when_back = me.standing.as_ref().and_then(|st| crate::standing::download_warning(st, t)).map_or(String::new(), |w| format!(" {}.", capitalise(w.trim_end_matches('.'))));
            (
                "bad",
                "Restore stopped".to_string(),
                st_tag("warn", "Stopped at the download limit"),
                format!("Your downloads for the last 30 days reached the limit; what was restored before it stays.{} {retry}", esc(&when_back)),
                again.clone(),
            )
        }
        (Some(_), Some(true)) => ("ok", format!("Restored {what}"), st_tag("ok", "Done"), format!(r#"In <span class="donepath">{}</span>"#, esc(&held)), link_button("/restore", "Restore something else")),
        _ if r.files > 0 => ("bad", format!("Restored {what}, with problems"), st_tag("bad", "Finished with problems"), format!("Some files couldn't be restored or checked; they're listed below. {retry}"), again.clone()),
        _ => ("bad", "Restore couldn't finish".to_string(), st_tag("bad", "Failed"), retry.to_string(), again.clone()),
    };
    write!(h, r#"<div class="hero">{}<div><h1>{}</h1><p class="sub">{}</p></div></div>"#, mark(kind), esc(&title), esc(&from)).unwrap();
    // Running: the note says for how long.
    let started = if j.finished.is_some() { format!(r#"<span class="muted">started {}</span>"#, ago(t, j.started)) } else { String::new() };
    let mut card = format!(r#"<div class="card state-card"><div class="card-h"><p class="card-t">{tag}</p>{started}</div>"#);
    if j.finished.is_some() && r.files > 0 {
        let done = j.ok == Some(true);
        let took_num = match (done, j.finished) {
            (true, Some(f)) => format!(r#"<div><b class="num">{}</b><span>took</span></div>"#, took(f - j.started)),
            _ => String::new(),
        };
        // Files already there with the backup's content were left as they were.
        let written = r.files.saturating_sub(r.unchanged);
        let there = match r.unchanged {
            0 => String::new(),
            n => format!(r#"<div><b class="num">{}</b><span>already there</span></div>"#, count(n)),
        };
        write!(
            card,
            r#"<div class="nums"><div><b class="num">{}</b><span>{} {}</span></div>{there}<div><b class="num">{}</b><span>in place</span></div>{took_num}</div>"#,
            count(written),
            if written == 1 { "file" } else { "files" },
            if done { "restored" } else { "restored before it stopped" },
            size_text(r.bytes)
        )
        .unwrap();
    }
    if j.finished.is_none() {
        card.push_str(&restore_live_block(&ctx));
    }
    write!(card, r#"<p class="meta" style="margin-top:var(--s4)">{note}</p>"#).unwrap();
    if !act.is_empty() {
        write!(card, r#"<div class="acts">{act}</div>"#).unwrap();
    }
    if j.finished.is_some() && !j.lines.is_empty() {
        let open = if j.ok == Some(true) { "" } else { " open" };
        write!(card, r#"<details class="more"{open}><summary>Details</summary><ul class="plain lines">"#).unwrap();
        for l in &j.lines {
            let class = if l.contains("FAILED") || l.contains("failed") { "bad" } else { "" };
            write!(card, r#"<li class="{class}">{}</li>"#, esc(&capital(l))).unwrap();
        }
        card.push_str("</ul></details>");
    }
    card.push_str("</div>");
    if j.finished.is_none() {
        card.push_str(RESTORE_LIVE_JS);
    }
    let panel = format!(
        r#"<div class="card"><div class="card-label">What</div><p class="meta">{}</p><div class="card-label" style="margin-top:var(--s4)">Where</div><p class="meta donepath">{}</p></div>"#,
        esc(&from),
        esc(&lands)
    );
    write!(h, r#"<div class="withpanel" style="margin-top:var(--s5)"><div>{card}</div><div class="panel">{panel}</div></div>"#).unwrap();
    page(&me, &state, "Restore", "/restore", &h)
}

/// The same restore again, into the same folder.
pub async fn restore_again(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let last = ctx.job.lock().unwrap().as_ref().filter(|j| j.finished.is_some()).and_then(|j| j.restore.clone());
    let Some(r) = last else { return see_other("/restore/task") };
    let r = RestoreJob { id: r.id, item: r.item, target: r.target, source: r.source, created: r.created, unproven: r.unproven, ..Default::default() };
    if !start_restore(&ctx, state, r) {
        ctx.flash(&me, "A task is already running; try again when it's done.".into());
    }
    see_other("/restore/task")
}

// -------------------------------------------------------------- donating

pub async fn donating(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<PickQuery>) -> Response {
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    let mut h = head("Space you share", "");
    if !state.config.can_donate {
        h.push_str(&note("This device was set up to back up only; it doesn't share space."));
        return page(&me, &state, "Space you share", "/donating", &h);
    }
    let c = csrf_input(&me);
    let locs = state.view_locations();
    // The ring is the same as Home's Fair share: held for others of what is offered.
    write!(
        h,
        r#"<div class="grid2"><div class="col"><div class="card"><div class="fairc" style="margin:0">{}<div class="lines"><div class="big"><b>{}</b> offered</div><div><b>{}</b> held for others</div><div><b>{}</b> free</div></div></div><p class="meta">Other people's backup data is encrypted: nobody here can read it.</p></div>"#,
        ring(locs.used(), locs.offered()),
        size_text(locs.offered()),
        size_text(locs.used()),
        size_text(locs.free()),
    )
    .unwrap();
    h.push_str(r#"<section class="sec"><h2>Where</h2><div class="group">"#);
    for l in locs.locations() {
        let p = esc(&l.dir.display().to_string());
        let state_txt = if !l.online {
            let right = if l.other_drive {
                format!(
                    r#"<form method="post" action="/donating/location" data-confirm="{}" data-confirm-yes="This is the right drive" data-confirm-no="Go back">{c}<input type="hidden" name="op" value="accept"><input type="hidden" name="path" value="{p}"><button class="plain">This is the right drive</button></form>"#,
                    esc(donate::ACCEPT_WARNING)
                )
            } else {
                String::new()
            };
            format!(r#"{} {}{right}"#, st_tag("bad", "Offline"), esc(&capital(l.problem.as_deref().unwrap_or(""))))
        } else {
            match &l.reservation {
                Reservation::Held(r) => format!("{} <span class=\"muted\">· space set aside, {} free</span>", st_tag("ok", "In use"), size_text(*r)),
                Reservation::QuotaOnly(why) => format!("{} <span class=\"muted\">· quota only ({})</span>", st_tag("ok", "In use"), esc(why)),
            }
        };
        write!(
            h,
            r#"<div class="item"><div class="item-main"><div class="item-title">{p}</div><div class="item-sub">{state_txt}</div>
<details class="more"><summary>Change or remove</summary><div class="settings">
<form class="field" method="post" action="/donating/location">{c}<input type="hidden" name="op" value="set"><input type="hidden" name="path" value="{p}"><label>Share <input class="short" type="number" name="gb" step="any" min="0" value="{:.2}"> GB</label><button class="plain">Change</button></form>
<form class="field" method="post" action="/donating/location" data-confirm="Stop using this place? Its data moves to your other places first.">{c}<input type="hidden" name="op" value="remove"><input type="hidden" name="path" value="{p}"><button class="plain dng">Stop sharing here</button></form>
</div></details></div><div class="item-val num">{} <span class="muted">of {}</span></div></div>"#,
            gb(l.quota),
            size_like(l.used, l.quota),
            size_like(l.quota, l.used),
        )
        .unwrap();
    }
    h.push_str("</div></section>");
    let duty = state.config.repair_duty;
    let uptime = me.standing.as_ref().filter(|st| st.donating).map_or(String::new(), |st| {
        let v = if st.uptime_unknown { "not known yet".to_string() } else { format!(r#"<span class="num">{}%</span>"#, st.uptime_pct) };
        format!(r#"<div class="item"><div class="item-main"><div class="item-title">Uptime, 30 days</div><div class="item-sub">Across the account's devices that share space; it sets your <a href="/stars">level</a></div></div><div class="item-val">{v}</div></div>"#)
    });
    write!(
        h,
        r#"<section class="sec"><h2>Share space on another drive</h2><form class="card" method="post" action="/donating/location">{c}<input type="hidden" name="op" value="add">
<div class="field"><input class="wide" type="text" name="path" value="{}" placeholder="/mnt/bigdisk/sparepact" aria-label="Folder on the drive" required><a href="/browse?then=/donating">Browse…</a></div>
<div class="field"><label>Share <input class="short" type="number" name="gb" step="any" min="1" required> GB</label><button>Add</button></div>
<p class="meta">Changes pause this device's work for a moment while they're applied. Don't copy a shared drive to a new one: remove it here first, then add the new one.</p></form></section></div><div class="col"><section class="sec"><h2>Your standing</h2><div class="group">{uptime}
<div class="item"><div class="item-main"><div class="item-title">Repair duty</div><div class="item-sub">Help rebuild other people's backups when their owners are away. Uses some bandwidth; you never see their files.</div></div>
<div class="item-val"><form class="field" method="post" action="/donating/repair-duty">{c}{}<button class="plain" name="on" value="{}">{}</button></form></div></div></div></section></div></div>"#,
        esc(&q.pick),
        st_tag(if duty { "ok" } else { "muted" }, if duty { "On" } else { "Off" }),
        if duty { "0" } else { "1" },
        if duty { "Turn off" } else { "Turn on" },
    )
    .unwrap();
    page(&me, &state, "Space you share", "/donating", &h)
}

#[derive(Deserialize)]
pub struct LocationForm {
    csrf: String,
    op: String,
    path: String,
    #[serde(default)]
    gb: String,
    /// Asked already, and yes.
    #[serde(default)]
    sure: Option<String>,
}

pub async fn donating_location(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<LocationForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let path = PathBuf::from(f.path.trim());
    let size: f64 = f.gb.trim().parse().unwrap_or(0.0);
    let change = match f.op.as_str() {
        "add" => LocationChange::Add { path, gb: size },
        "set" => LocationChange::Set { path, gb: size },
        "remove" => LocationChange::Remove { path },
        "accept" => LocationChange::Accept { path },
        _ => return see_other("/donating"),
    };
    if f.sure.is_none()
        && let Some(state) = load(&ctx)
        && let Some((set, lost)) = donate::shares_less(&state, &change)
    {
        let p = ask_preview(&state, &state.config.device_id, Some(set), lost).await;
        let again = [("op", f.op.as_str()), ("path", f.path.as_str()), ("gb", f.gb.as_str())];
        if let Some(ask) = sure_page(&me, &state, &p, "/donating/location", &again, "/donating") {
            return ask;
        }
    }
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
                bail!("this device doesn't share space");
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
    let mut h = head("Speed", "");
    h.push_str(r#"<div class="grid2"><div class="col">"#);
    // A cap set by Sparepact (account-control-p2b.md): it lowers the limits below.
    if let Some(line) = crate::controls::cap_line(&crate::controls::Controls::load(&state.dir), now()) {
        h.push_str(&attention("warn", &esc(&line), "Your own limits below still apply when they are lower. Restores you start run at full speed.", ""));
    }
    let now_card = format!(
        r#"<div class="card"><p class="card-t">Now: {}</p><p class="meta">{}</p></div>"#,
        esc(&capital(&limits::describe_now(l, donating))),
        if state.config.can_backup {
            "One upload and one download limit for all of Sparepact's traffic on this computer: your backups, sharing and repair. Restores you start always run at full speed."
        } else {
            "One upload and one download limit for all of Sparepact's traffic on this computer: sharing and repair."
        }
    );
    write!(
        h,
        r#"<section class="sec"><h2>Normal limits</h2><form class="card" method="post" action="/speed/normal">{c}
<div class="field"><label>Upload <input class="short" type="text" inputmode="decimal" name="up" value="{}" placeholder="unlimited"> Mbps</label>
<label>Download <input class="short" type="text" inputmode="decimal" name="down" value="{}" placeholder="unlimited"> Mbps</label><button>Save</button></div>
<p class="meta">Blank means unlimited. They apply whenever no time rule does.</p></form></section>"#,
        esc(&mbps_value(l.normal.up_kbps)),
        esc(&mbps_value(l.normal.down_kbps))
    )
    .unwrap();
    h.push_str(r#"<section class="sec"><h2>Time rules</h2>"#);
    if l.rules.is_empty() {
        h.push_str(&note("No time rules: the normal limits apply all the time."));
    } else {
        h.push_str(r#"<div class="group">"#);
        for (i, r) in l.rules.iter().enumerate() {
            let when = format!("{} {:02}:{:02}–{:02}:{:02}", r.days.label(), r.from / 60, r.from % 60, r.to / 60, r.to % 60);
            write!(
                h,
                r#"<div class="item"><div class="item-main"><div class="item-title">{}</div><div class="item-sub">{}</div></div><div class="item-val"><form method="post" action="/speed/rule/remove">{c}<input type="hidden" name="n" value="{n}"><button class="plain dng">Remove</button></form></div></div>"#,
                esc(&capital(&when)),
                esc(&capital(&limits::rate_text(r.rate))),
                n = i + 1
            )
            .unwrap();
        }
        h.push_str(r#"</div><p class="meta">The first rule that matches wins.</p>"#);
    }
    if l.rules.len() < limits::MAX_RULES {
        let days: String = Days::ALL.iter().map(|d| format!(r#"<option value="{}">{}</option>"#, d.key(), capital(d.label()))).collect();
        write!(
            h,
            r#"<form class="card" method="post" action="/speed/rule/add">{c}<p class="card-t">Add a rule</p>
<div class="field"><label>On <select name="days">{days}</select></label><label>from <input type="time" name="from" value="07:00" required></label><label>to <input type="time" name="to" value="18:00" required></label></div>
<div class="field"><label>Upload <input class="short" type="text" inputmode="decimal" name="up" placeholder="unlimited"> Mbps</label>
<label>Download <input class="short" type="text" inputmode="decimal" name="down" placeholder="unlimited"> Mbps</label><button>Add rule</button></div>
<p class="meta">A rule that ends before it starts runs overnight (22:00 to 06:00).</p></form>"#
        )
        .unwrap();
    }
    h.push_str("</section>");
    h.push_str(r#"</div><div class="col">"#);
    h.push_str(&now_card);
    if donating {
        let measured = coord_get::<DeviceList>(&state, "/v0/devices")
            .await
            .ok()
            .and_then(|l| l.devices.into_iter().find(|d| d.device_id == state.config.device_id))
            .and_then(|d| d.serve_kbps);
        write!(
            h,
            r#"<section class="sec"><h2>Serving others</h2><div class="group"><div class="item"><div class="item-main"><div class="item-title">How fast other people get data from this computer</div><div class="item-sub">{}</div></div><div class="item-val">{}</div></div></div>
<p class="meta">Limits slow down other people's restores and backups that need this computer, so they can't go below 1 Mbps, or 2 Mbps while it shares space{}. Serving speed affects which devices get new data, not your level.</p></section>"#,
            if measured.is_some() { "Measured by their devices over the last 30 days" } else { "Measured once other people's devices have fetched data from it" },
            measured.map_or("not measured yet".to_string(), |k| format!(r#"<span class="num">{}</span>"#, esc(&limits::mbps(Some(k))))),
            if state.config.can_backup { "; other people's transfers go first and your backups use the rest" } else { "" }
        )
        .unwrap();
    }
    h.push_str("</div></div>");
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
    let c = csrf_input(&me);
    if let Some(at) = state.config.left_at {
        // Removed from the account: the coordinator no longer answers this device.
        let h = format!(
            "{}{}",
            head("Devices", ""),
            note(&match crate::removal::load(&state.dir) {
                Some(_) => removal_text(&state.dir).1,
                None => format!("This device left the network on {} UTC. You can turn Sparepact off or uninstall it. Its data was moved to other devices first.", when(at)),
            })
        );
        return page(&me, &state, "Devices", "/devices", &h);
    }
    let mut h = head("Devices", &format!(r#"<form method="post" action="/devices/link-code">{c}<button>Add a device</button></form>"#));
    h.push_str(r#"<div class="grid2"><div class="col">"#);
    let mut devices_list: Option<DeviceList> = None;
    match coord_get::<DeviceList>(&state, "/v0/devices").await {
        Ok(list) => {
            h.push_str(r#"<section class="sec"><h2>On this account</h2><div class="group">"#);
            for d in &list.devices {
                let does = match (d.can_backup, d.can_donate) {
                    (true, true) => "backs up and shares space",
                    (true, false) => "backs up",
                    _ => "shares space",
                };
                let platform = match d.platform.as_str() {
                    "linux" => "Linux",
                    "macos" => "macOS",
                    "windows" => "Windows",
                    other => other,
                };
                let mut sub = vec![esc(platform)];
                sub.extend(d.client_version.as_deref().map(|v| format!("v{}", esc(v))));
                sub.push(does.into());
                if d.can_donate {
                    sub.push(format!(r#"uptime <span class="num">{}%</span>"#, d.uptime_pct));
                    sub.push(format!("serving {}", esc(&serving(d))));
                }
                let seen = match d.last_seen {
                    Some(s) if t - s < 600 => st_tag("ok", "Online"),
                    Some(s) => st_tag("muted", &format!("Seen {}", ago(t, s))),
                    None => st_tag("muted", "Never seen"),
                };
                let (name_note, remove) = if d.device_id == this {
                    (r#" <span class="muted">· this one</span>"#.to_string(), String::new())
                } else {
                    (
                        String::new(),
                        format!(
                            r#"<form method="post" action="/devices/remove" data-confirm="Remove {n}? A device that backs up is removed after 24 hours; your other devices can cancel that.">{c}<input type="hidden" name="id" value="{}"><button class="plain dng">Remove</button></form>"#,
                            esc(&d.device_id),
                            n = esc(&d.name)
                        ),
                    )
                };
                write!(
                    h,
                    r#"<div class="item"><div class="item-main"><div class="item-title">{}{name_note}</div><div class="item-sub">{}</div></div><div class="item-val stackv">{seen}{remove}</div></div>"#,
                    esc(&d.name),
                    sub.join(" · ")
                )
                .unwrap();
            }
            h.push_str("</div></section>");
            devices_list = Some(list);
        }
        Err(e) => h.push_str(&attention("warn", "Can't list this account's devices right now", &esc(&capital(&crate::coord::plain(&e))), "")),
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
    let auto = state.config.updates == crate::update::Mode::Auto;
    let version: String = crate::update::describe(&state.dir, &state.config.updates, &state.config.coordinator, t)
        .iter()
        .map(|l| match l.strip_prefix("! ") {
            Some(w) => format!(r#"<div class="item-sub warn">{}</div>"#, esc(&capital(w))),
            None => format!(r#"<div class="item-sub">{}</div>"#, esc(&capital(l))),
        })
        .collect();
    write!(
        h,
        r#"<section class="sec"><h2>Account</h2><div class="group">
<div class="item"><div class="item-main"><div class="item-title">Recovery kit</div><div class="item-sub">One line of text that gets you back into your account, and decrypts your backups, if every device is lost. Keep it in a password manager or on paper.</div></div>
<div class="item-val"><form method="post" action="/kit" data-confirm="{kit_confirm}">{c}<button class="plain">{kit_button}</button></form></div></div>
<div class="item"><div class="item-main item-title">Account</div><div class="item-val num muted">{acct}</div></div>
</div></section>
<section class="sec"><h2>This device</h2><div class="group">
<div class="item"><div class="item-main"><div class="item-title">Updates</div>{version}</div>
<div class="item-val"><form method="post" action="/updates">{c}<button class="plain" name="auto" value="{}">{}</button></form></div></div>
<div class="item"><div class="item-main"><div class="item-title">Log</div><div class="item-sub">What Sparepact on this device has been doing, for when something looks wrong</div></div><div class="item-val">{log}</div></div>
</div></section>"#,
        if auto { "0" } else { "1" },
        if auto { "Just tell me instead" } else { "Install them automatically" },
        acct = esc(state.config.account_id.get(..8).unwrap_or(&state.config.account_id)),
        log = link_button("/log", "Show the log"),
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
    h.push_str(r#"</div><div class="col">"#);
    h.push_str(&account_section(&me, &state, devices_list.as_ref(), &pending, leaving.as_ref()));
    h.push_str("</div></div>");
    page(&me, &state, "Devices", "/devices", &h)
}

/// "Leave properly" and "Delete the account" (docs/research/app-leave-delete.md).
/// `leaving` is set while this device is moving its pieces away.
fn account_section(me: &Me, state: &State, list: Option<&DeviceList>, pending: &[PendingChange], leaving: Option<&LeaveStatus>) -> String {
    let c = csrf_input(me);
    let this = &state.config.device_id;
    let mut h = String::from(r#"<section class="sec"><h2>Leave or delete</h2>"#);
    // Leave properly.
    let deletion = pending.iter().find(|p| p.kind == sparepact_protocol::change::DELETE_ACCOUNT);
    if let Some(d) = deletion.filter(|_| leaving.is_some_and(|s| s.pieces_left == 0)) {
        // Emptied by the account's deletion: it waits for the deletion to
        // reach it (account-control-p3.md, the gap fix), not for pieces.
        write!(
            h,
            r#"<div class="card attn"><p class="card-t">{warn}Waiting for the account's deletion</p><p class="meta">This device holds nothing for others any more. The account is deleted on {} UTC; Sparepact then removes this device's keys and settings. Cancelling the deletion keeps it sharing space.</p></div>"#,
            when(d.effective_at),
            warn = mark("warn")
        )
        .unwrap();
    } else if let Some(s) = leaving {
        write!(
            h,
            r#"<div class="card attn"><p class="card-t">{warn}This device is leaving</p><p class="meta"><span class="num">{}</span> still to move. Keep this computer on and Sparepact running while its data moves to other devices. This page refreshes itself.</p><meta http-equiv="refresh" content="30"><div class="card-act"><form method="post" action="/leave/cancel">{c}<button class="plain">Stay on and share space</button></form></div></div>"#,
            size_text(s.bytes_left),
            warn = mark("warn")
        )
        .unwrap();
    } else if list.is_some_and(|l| l.devices.iter().any(|d| d.device_id == *this && d.leaving_since.is_some())) {
        // Leaving, but the progress call failed this time.
        write!(
            h,
            r#"<div class="card attn"><p class="card-t">{warn}This device is leaving</p><p class="meta">Keep it on and Sparepact running while its data moves to other devices.</p><div class="card-act"><form method="post" action="/leave/cancel">{c}<button class="plain">Stay on and share space</button></form></div></div>"#,
            warn = mark("warn")
        )
        .unwrap();
    } else {
        // Only said when the device list is known: "your only device" must not be a guess.
        let note = list
            .and_then(|l| {
                let others = l.devices.iter().filter(|d| d.can_backup && d.device_id != *this).count();
                account_actions::leave_note(state.config.can_backup, others)
            })
            .map_or(String::new(), |n| format!(r#"<p class="meta">{}</p>"#, esc(n)));
        write!(
            h,
            r#"<div class="card"><p class="card-t">Leave properly</p><p class="meta">Take this device off the network. Its data is copied to other devices first, so nobody loses anything and your credit is kept. This can take a long time (about 9 days per TB over a 10 Mbit/s line). Keep this computer on and Sparepact running until it's done.</p>{note}<div class="acts"><form method="post" action="/leave" data-confirm="Take this device off the network? Its data is moved first, which can take days.">{c}<button class="plain dng">Leave properly</button></form></div></div>"#
        )
        .unwrap();
    }
    // Delete the account.
    let deleting = pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT);
    if let Some(p) = deleting {
        write!(
            h,
            r#"<div class="card attn"><p class="card-t">{bad}Your account will be deleted on {}</p><p class="meta">Everything backed up goes with it. Until then everything works as normal.</p><div class="card-act"><form method="post" action="/delete-account/cancel">{c}<button>Cancel the deletion</button></form></div></div>"#,
            local_when(p.effective_at),
            bad = mark("bad")
        )
        .unwrap();
    } else if state.config.can_backup {
        write!(
            h,
            r#"<div class="card"><p class="card-t">Delete your account</p><p class="meta">Deletes your account and everything you have backed up, for good, after 7 days. Until then everything works as normal and any of your devices can cancel. Your devices that share space start moving other people's data away now. When the account is deleted, every one of its devices deletes the account's keys and any data it still holds for others (never your own files). <a href="/restore">Restore what you want to keep first</a>.</p>
<form method="post" action="/delete-account">{c}<div class="field"><label>Type <b>{w}</b> to confirm <input class="short" name="word" pattern="{w}" required autocomplete="off"></label></div><div class="field"><label><input type="checkbox" name="understood" value="1" required> I understand my backups are deleted for good</label></div><div class="field"><button class="plain dng">Delete my account</button></div></form></div>"#,
            w = account_actions::DELETE_WORD
        )
        .unwrap();
    } else {
        h.push_str(&note("To delete your account, use a device that backs up."));
    }
    h.push_str("</section>");
    h
}

fn coord_timeout<T>(r: Result<Result<T>, tokio::time::error::Elapsed>) -> Result<T> {
    r.map_err(|_| anyhow::anyhow!("the coordinator didn't answer in time"))?
}

#[derive(Deserialize)]
pub struct LeaveForm {
    csrf: String,
    #[serde(default)]
    sure: Option<String>,
}

pub async fn leave_start(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<LeaveForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    if f.sure.is_none() && state.config.can_donate {
        let p = ask_preview(&state, &state.config.device_id, None, 0).await;
        if let Some(ask) = sure_page(&me, &state, &p, "/leave", &[], "/devices") {
            return ask;
        }
    }
    let r: Result<LeaveStatus> = async {
        let c = coordinator(&state)?;
        coord_timeout(tokio::time::timeout(COORD_TIMEOUT, account_actions::leave_start(&c, &state.config.device_id)).await)
    }
    .await;
    ctx.flash(&me, match r {
        Ok(s) => format!(
            "Leaving has started: {:.2} GB to move. Keep this computer on and Sparepact running until it's done.",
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
        Ok(_) => "This device stays on and shares space.".into(),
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
    let t = now();
    let path = ctx.dir.join("agent.log");
    let mut h = head("Log", "");
    // What Sparepact did, newest first; the raw file is one level down.
    let statuses = autobackup::Statuses::load(&state);
    let seed = || -> Vec<(i64, String)> {
        let st = |f: &autobackup::FolderConfig| statuses.folders.get(&autobackup::folder_key(&f.path)).cloned().unwrap_or_default();
        state.config.folders.iter().filter_map(|f| st(f).last_ok.map(|ok| (ok, format!("Backed up {}", folder_name(&f.path))))).collect()
    };
    let events = crate::activity::recent(&state.dir, 100, seed);
    write!(h, r#"<div class="col" style="max-width:860px"><section class="sec"><h2>Activity</h2>{}</section>"#, activity_rows(&events, t)).unwrap();
    let raw = match log_tail(&path, LOG_LINES) {
        Ok(lines) => {
            // A log nothing writes to any more (the service logs elsewhere now)
            // shouldn't pass for a current one.
            let written = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or("at an unknown time".to_string(), |d| ago(now(), d.as_secs() as i64));
            format!(
                r#"<p class="meta">The last {} lines of <code>{}</code> (last written {}), newest at the bottom. Reload for newer ones.</p><pre class="log">{}</pre>"#,
                lines.len(),
                esc(&path.display().to_string()),
                esc(&written),
                esc(&lines.join("\n"))
            )
        }
        Err(_) => format!(
            r#"<p class="meta">This device keeps no <code>{}</code>: its service sends the log somewhere else (<code>docker logs</code> for Docker, <code>journalctl</code> for a systemd service).</p>"#,
            esc(&path.display().to_string())
        ),
    };
    write!(h, r#"<div class="card"><details class="more"><summary>Technical log</summary>{raw}</details></div></div>"#).unwrap();
    page(&me, &state, "Log", "/log", &h)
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

#[derive(Deserialize)]
pub struct RemoveForm {
    csrf: String,
    id: String,
    #[serde(default)]
    sure: Option<String>,
}

pub async fn device_remove(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<RemoveForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    if f.id == state.config.device_id {
        ctx.flash(&me, r#"To take this device off the network, use "Leave properly" at the bottom of this page: its data moves first."#.into());
        return see_other("/devices");
    }
    if f.sure.is_none() {
        // A device that shares nothing takes no space with it.
        let shares = coord_get::<DeviceList>(&state, "/v0/devices").await.map_or(true, |l| l.devices.iter().any(|d| d.device_id == f.id && d.can_donate));
        if shares {
            let p = ask_preview(&state, &f.id, None, 0).await;
            if let Some(ask) = sure_page(&me, &state, &p, "/devices/remove", &[("id", &f.id)], "/devices") {
                return ask;
            }
        }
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

/// The recovery kit with Copy, Download and Print (`KIT_JS`).
fn kit_box(code: &str, backs_up: bool) -> String {
    let what = if backs_up { "your account and your files" } else { "your account" };
    let file = format!(
        "Sparepact recovery kit\r\n\r\n{code}\r\n\r\nIf every computer on the account is lost, this is the only way back to {what}. Sparepact can't reset it or send it to you. Keep it private: anyone who has it can {}.\r\n",
        if backs_up { "open your backups" } else { "get into your account" }
    );
    format!(
        r#"<div class="kitbox"><div class="code" id="kit">{}</div></div>
<div class="row noprint"><button type="button" class="plain" data-kit="copy" aria-live="polite">Copy</button><button type="button" class="plain" data-kit="download" data-text="{}">Download as a file</button><button type="button" class="plain" data-kit="print">Print</button></div>
<p class="hint noprint" id="kitsaved" role="status" hidden></p>
<p class="hint">Keep it in a password manager, or on paper somewhere safe. Anyone who has it can {}.</p>"#,
        // Lines break only between the groups (after a dash; a dash before
        // a digit isn't a break by itself), never inside one: a code copied
        // from paper or a narrow screen keeps its groups whole. `<wbr>`
        // adds nothing to textContent, which Copy reads.
        esc(code).replace('-', "-<wbr>"),
        esc(&file),
        if backs_up { "open your backups" } else { "get into your account" }
    )
}

/// The kit's buttons, and setup's ticks that a Continue waits for
/// (`data-gate`: the button's id; without JavaScript the tick is `required`).
/// `sparepactSaved(path, error)` is called by the desktop app once it has
/// saved a download, to say where (docs/research/desktop-app.md); a browser
/// never calls it and shows its own downloads.
const KIT_JS: &str = r#"<script>
window.sparepactSaved = (path, error) => {
  const s = document.getElementById('kitsaved');
  if (!s) return;
  s.textContent = error ? "Couldn't save the file: " + error : 'Saved to ' + path;
  s.hidden = false;
};
document.addEventListener('click', e => {
  const b = e.target.closest('[data-kit]');
  if (!b) return;
  const code = document.getElementById('kit').textContent;
  if (b.dataset.kit === 'copy') {
    if (navigator.clipboard) navigator.clipboard.writeText(code).then(() => { b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy' }, 2000) });
  } else if (b.dataset.kit === 'download') {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([b.dataset.text], { type: 'text/plain' }));
    a.download = 'sparepact-recovery-kit.txt';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  } else if (b.dataset.kit === 'print') window.print();
});
document.querySelectorAll('[data-gate]').forEach(c => {
  const go = document.getElementById(c.dataset.gate);
  const set = () => { go.disabled = !c.checked };
  set(); c.addEventListener('change', set);
});
</script>"#;

fn kit_lead(backs_up: bool) -> &'static str {
    if backs_up {
        "If every computer on this account is lost, this line is the only way back to your account and your files. Sparepact can't reset it or send it to you."
    } else {
        "If every computer on this account is lost, this line is the only way back into your account. Sparepact can't reset it or send it to you."
    }
}

/// `GET /kit`: a new kit is shown only in answer to its button and isn't
/// kept, so an address left on it (the desktop app logging in again after a
/// restart goes back to the page it was on) goes to Devices, where the button is.
pub async fn kit_page(_me: Me) -> Response {
    see_other("/devices")
}

pub async fn new_kit(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let Some(state) = load(&ctx) else { return see_other("/setup") };
    match make_kit(&state).await {
        Ok((kit, set)) => {
            crate::activity::note(&state.dir, crate::activity::KIT, "Made a new recovery kit");
            let intro = if set.pending.is_some() {
                "It replaces your old kit in 24 hours (your other devices can cancel that). Until then the old one still works, so keep both."
            } else {
                "It's in effect now."
            };
            let h = format!(
                r#"<div class="pagehead"><h1>Your new recovery kit</h1><p class="meta">{intro}</p></div><p class="lead">{}</p><div class="formcard">{}<div class="formacts noprint"><a class="button" href="/devices">I've saved it</a></div></div>{KIT_JS}"#,
                kit_lead(kit.master.is_some()),
                kit_box(&kit.encode(), kit.master.is_some())
            );
            page(&me, &state, "Recovery kit", "/devices", &h)
        }
        Err(e) => {
            if let Some((why, kit)) = unsure_kit(&e) {
                let h = format!(
                    r#"<div class="pagehead"><h1>Your new recovery kit, maybe</h1></div><p class="lead">{why}. Save this kit and keep your old one too: one of them works. Then make another one when Sparepact's server answers again.</p><div class="formcard">{}<div class="formacts noprint"><a class="button" href="/devices">I've saved it</a></div></div>{KIT_JS}"#,
                    kit_box(&kit.encode(), kit.master.is_some())
                );
                return page(&me, &state, "Recovery kit", "/devices", &h);
            }
            ctx.flash(&me, format!("No new kit: {}", esc(&crate::coord::plain(&e))));
            see_other("/devices")
        }
    }
}

/// The kit of a request that may have worked, and what happened.
fn unsure_kit(e: &anyhow::Error) -> Option<(String, &Kit)> {
    let u = setup::unsure(e)?;
    let mut why = esc(&u.to_string());
    if let Some(c) = why.get(..1).map(str::to_uppercase) {
        why.replace_range(..1, &c);
    }
    Some((why, u.kit.as_ref()?))
}

/// A new kit for this account, sent to the coordinator. The first kit
/// takes effect at once; a replacement waits 24 hours (`set.pending`).
async fn make_kit(state: &State) -> Result<(Kit, RecoveryCodeSet)> {
    // Not cut short here: the kit would be lost with it. The client has its
    // own limits.
    setup::new_kit(state).await
}

// ----------------------------------------------------------------- setup
//
// Choose, then one form; the device exists once the form is sent. After
// it, the remembered steps (setup::Step): the kit, the folders, the space
// to donate. The service's work starts with the device, so the later steps
// change it like the other pages do (design/DESIGN.md, round 3).

fn step_label(flow: Flow, s: Step) -> &'static str {
    match (flow, s) {
        (Flow::Recover, Step::Kit) => "New recovery kit",
        (_, Step::Kit) => "Recovery kit",
        (_, Step::Folders) => "Folders",
        (_, Step::Donate) => "Share space",
    }
}

/// The numbered steps beside setup: the form, then the flow's steps; `at`
/// counts from the form (0).
fn rail(flow: Flow, backs_up: bool, at: usize) -> String {
    let first = match flow {
        Flow::Join => "This computer",
        _ => "Account",
    };
    let labels: Vec<&str> = std::iter::once(first).chain(flow.steps(backs_up).into_iter().map(|s| step_label(flow, s))).collect();
    let mut r = String::from(r#"<ol class="rail" aria-label="Setup steps">"#);
    for (i, l) in labels.iter().enumerate() {
        let (class, cur, mark) = match i.cmp(&at) {
            std::cmp::Ordering::Less => (r#" class="done""#, "", "\u{2713}".to_string()),
            std::cmp::Ordering::Equal => ("", r#" aria-current="step""#, (i + 1).to_string()),
            std::cmp::Ordering::Greater => ("", "", (i + 1).to_string()),
        };
        write!(r, r#"<li{class}{cur}><i>{mark}</i><span>{l}</span></li>"#).unwrap();
    }
    r.push_str("</ol>");
    r
}

fn setup_page(title: &str, rail: &str, inner: &str) -> Response {
    html(super::shell_bare_as("bare two", title, &format!(r#"<div class="railwrap">{rail}<div>{inner}</div></div>"#)))
}

#[derive(Deserialize, Default)]
pub struct SetupQuery {
    #[serde(default)]
    flow: String,
}

pub async fn setup(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<SetupQuery>) -> Response {
    if setup::is_set_up(&ctx.dir) {
        return match setup::pending_step(&ctx.dir) {
            Some((_, s)) => see_other(&format!("/setup/{}", s.name())),
            None => see_other("/"),
        };
    }
    if let Some(flow) = Flow::parse(&q.flow) {
        return setup_form(&me, flow, None, me.flash.as_deref());
    }
    let choice = |flow: &str, icon: &str, title: &str, sub: &str| {
        format!(r#"<a class="choice" href="/setup?flow={flow}">{}<div><b>{title}</b><span>{sub}</span></div></a>"#, super::svg(icon))
    };
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    let inner = format!(
        r#"{flash}<h1>Set up Sparepact</h1>
<p class="lead">Sparepact keeps copies of your folders, encrypted, on other people's spare disk space, in return for some of yours. Nobody else can read your files.</p>
<div class="choices">{}{}{}</div>"#,
        choice("create", r#"<path d="M12 5v14M5 12h14"/>"#, "New to Sparepact", "Create an account. During the alpha you need an invite code."),
        choice(
            "join",
            r#"<path d="M9 15 15 9"/><path d="M10 6.5 12 4.6a4 4 0 0 1 5.7 5.7L15.8 12"/><path d="M14 17.5 12 19.4a4 4 0 0 1-5.7-5.7L8.2 12"/>"#,
            "Add this computer to my account",
            "Use the code from Devices on one of your other computers."
        ),
        choice("recover", r#"<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3"/>"#, "I lost every device", "Get back in with your recovery kit, then restore your files."),
    );
    html(super::shell_bare_as("bare one", "Set up Sparepact", &inner))
}

/// One of the three forms, with what was typed and why it failed after a
/// refusal.
fn setup_form(me: &Me, flow: Flow, f: Option<&SetupForm>, error: Option<&str>) -> Response {
    let v = |pick: fn(&SetupForm) -> &str| f.map_or(String::new(), |f| esc(pick(f)));
    let c = csrf_input(me);
    let name = f.map_or_else(|| esc(&setup::default_name()), |f| esc(&f.name));
    let backup_on = f.is_none_or(|f| f.backup.is_some());
    let coord = f.map_or_else(|| setup::DEFAULT_COORDINATOR.to_string(), |f| esc(f.coordinator()));
    let error = error.map_or(String::new(), |e| format!(r#"<div class="flash">{e}</div>"#));
    let name_field = format!(
        r#"<div class="field"><label class="stack">This computer's name <input class="wide" type="text" name="name" value="{name}" required maxlength="100"></label><p class="hint">Shown on Devices, so you can tell your computers apart.</p></div>"#
    );
    let backup_field = format!(
        r#"<div class="field"><label class="check"><input type="checkbox" name="backup" value="1"{}> <span>Back up folders on this computer<br><span class="hint">Untick for a computer that only shares space, like a home server.</span></span></label></div>"#,
        if backup_on { " checked" } else { "" }
    );
    // Another coordinator (a test or self-hosted one): like `init --coordinator`.
    let advanced = format!(
        r#"<details class="more"><summary>Advanced</summary><div class="field"><label class="stack">Coordinator <input class="wide" type="text" name="coordinator" value="{coord}" required></label></div></details>"#
    );
    let back = r#"<a class="button plain" href="/setup">Back</a>"#;
    let (title, body) = match flow {
        Flow::Create => (
            "Create your account",
            format!(
                r#"<h1>Create your account</h1><form class="formcard" method="post" action="/setup/create">{c}
<div class="field"><label class="stack">Email <input class="wide" type="email" name="email" value="{}" required autocomplete="email"></label></div>
<div class="field"><label class="stack">Invite code <input class="wide" type="text" name="invite" value="{}" placeholder="SPKT-…"></label></div>
{name_field}{backup_field}{advanced}<div class="formacts"><button>Create account</button>{back}</div></form>"#,
                v(|f| &f.email),
                v(|f| &f.invite)
            ),
        ),
        Flow::Join => (
            "Add this computer",
            format!(
                r#"<h1>Add this computer</h1><p class="lead">On a computer that's already set up, open Devices and choose "Show a code". The code works for a few minutes.</p><form class="formcard" method="post" action="/setup/join">{c}
<div class="field"><label class="stack">Code <input class="short" type="text" name="code" value="{}" inputmode="numeric" autocomplete="off" required></label></div>
<div class="field"><label class="stack">Recovery kit <input class="wide" type="text" name="kit" value="{}" placeholder="SPR1-…" autocomplete="off"></label><p class="hint">Needed to back up from this computer: it carries the key your backups are encrypted with. Not needed for a computer that only shares space. Lost it? Make a new one on your other computer: Devices, Recovery kit.</p></div>
{name_field}{backup_field}{advanced}<div class="formacts"><button>Add this computer</button>{back}</div></form>"#,
                v(|f| &f.code),
                v(|f| &f.kit)
            ),
        ),
        Flow::Recover => (
            "Get back in",
            format!(
                r#"<h1>Get back in</h1><p class="lead">Your recovery kit is the line of text you saved when the account was made. With it you get your account and your backups back.</p><form class="formcard" method="post" action="/setup/recover">{c}
<div class="field"><label class="stack">Recovery kit <input class="wide" type="text" name="kit" value="{}" placeholder="SPR1-…" autocomplete="off" required></label></div>
<div class="field"><label class="check"><input type="checkbox" name="keep_devices" value="1"{}> <span>Keep my other devices<br><span class="hint">Only if none of them was lost or stolen. Otherwise they're removed from the account.</span></span></label></div>
{name_field}{backup_field}{advanced}<div class="formacts"><button>Recover</button>{back}</div></form>"#,
                v(|f| &f.kit),
                if f.is_some_and(|f| f.keep_devices.is_some()) { " checked" } else { "" }
            ),
        ),
    };
    setup_page(title, &rail(flow, backup_on, 0), &format!("{error}{body}"))
}

#[derive(Deserialize)]
pub struct SetupForm {
    csrf: String,
    coordinator: String,
    name: String,
    backup: Option<String>,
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
    /// Every device the app sets up is a donor; the donate step says how much.
    fn device(&self) -> NewDevice {
        NewDevice { name: self.name.clone(), can_backup: self.backup.is_some(), donates: true, donate_bytes: 0 }
    }

    fn coordinator(&self) -> &str {
        let c = self.coordinator.trim();
        if c.is_empty() { setup::DEFAULT_COORDINATOR } else { c }
    }
}

/// The form sent: remember the first step before the device exists (so it
/// never shows up without one), start the work, and go there.
async fn setup_sent(ctx: &Ctx, me: &Me, flow: Flow, f: &SetupForm, r: impl std::future::Future<Output = Result<setup::SetupResult>>) -> Response {
    let backs_up = f.backup.is_some();
    let first = flow.steps(backs_up)[0];
    if let Err(e) = setup::set_step(&ctx.dir, Some((flow, first))) {
        return setup_form(me, flow, Some(f), Some(&format!("Not set up: {}", esc(&format!("{e:#}")))));
    }
    match r.await {
        Ok(r) => {
            if let Some(kit) = r.kit {
                *ctx.kit.lock().unwrap() = Some((kit.encode(), kit.master.is_some()));
            }
            ctx.ctl.setup_done().await;
            see_other(&format!("/setup/{}", first.name()))
        }
        Err(e) => {
            if !setup::is_set_up(&ctx.dir) {
                let _ = setup::set_step(&ctx.dir, None);
            }
            if let Some((why, kit)) = unsure_kit(&e) {
                let msg = format!(
                    r#"{why}. Save this recovery kit now: it may already be the only way into your account. Then send this form again as it is; if it had worked, setup carries on.</div>{}{KIT_JS}<div hidden>"#,
                    kit_box(&kit.encode(), kit.master.is_some())
                );
                return setup_form(me, flow, Some(f), Some(&msg));
            }
            setup_form(me, flow, Some(f), Some(&format!("Not set up: {}", esc(&crate::coord::plain(&e)))))
        }
    }
}

pub async fn setup_create(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/setup");
    }
    let invite = Some(f.invite.trim().to_string()).filter(|s| !s.is_empty());
    let dev = f.device();
    let r = setup::create(&ctx.dir, f.coordinator(), &f.email, invite, &dev);
    setup_sent(&ctx, &me, Flow::Create, &f, r).await
}

pub async fn setup_join(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/setup");
    }
    let master = if f.kit.trim().is_empty() {
        None
    } else {
        match Kit::decode(&f.kit) {
            Ok(k) => k.master,
            Err(e) => return setup_form(&me, Flow::Join, Some(&f), Some(&format!("Not set up: {}", esc(&crate::coord::plain(&e))))),
        }
    };
    let dev = f.device();
    let r = setup::join(&ctx.dir, f.coordinator(), &f.code, master, &dev);
    setup_sent(&ctx, &me, Flow::Join, &f, r).await
}

pub async fn setup_recover(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SetupForm>) -> Response {
    checked!(ctx, me, f.csrf);
    if setup::is_set_up(&ctx.dir) {
        return see_other("/setup");
    }
    let dev = f.device();
    let r = setup::recover(&ctx.dir, f.coordinator(), &f.kit, f.keep_devices.is_some(), &dev);
    let removed = async {
        let r = r.await?;
        if r.removed > 0 {
            ctx.flash(&me, format!("You're back in; {} lost device(s) removed.", r.removed));
        }
        Ok(r)
    };
    setup_sent(&ctx, &me, Flow::Recover, &f, removed).await
}

/// The device as setup left it, if setup is at `want`; otherwise the page
/// to go to.
fn at_step(ctx: &Ctx, want: Step) -> Result<(Flow, State), String> {
    let Some((flow, step)) = setup::pending_step(&ctx.dir).filter(|_| setup::is_set_up(&ctx.dir)) else { return Err("/setup".into()) };
    if step != want {
        return Err(format!("/setup/{}", step.name()));
    }
    let state = State::load(&ctx.dir).map_err(|_| "/setup".to_string())?;
    Ok((flow, state))
}

fn rail_at(flow: Flow, state: &State, s: Step) -> String {
    let steps = flow.steps(state.config.can_backup);
    rail(flow, state.config.can_backup, 1 + steps.iter().position(|x| *x == s).unwrap_or(0))
}

/// On to the next step, or out of setup after the last one: Home, or
/// Restore after a recovery.
fn next_step(ctx: &Ctx, me: &Me, flow: Flow, state: &State, from: Step) -> Response {
    let steps = flow.steps(state.config.can_backup);
    let next = steps.iter().position(|s| *s == from).and_then(|i| steps.get(i + 1)).copied();
    if let Err(e) = setup::set_step(&ctx.dir, next.map(|s| (flow, s))) {
        ctx.flash(me, format!("Couldn't save the step: {}", esc(&format!("{e:#}"))));
    }
    match next {
        Some(s) => see_other(&format!("/setup/{}", s.name())),
        None if flow == Flow::Recover && state.config.can_backup => {
            ctx.flash(me, "You're set up. Pick a folder to restore; its latest backup opens.".into());
            see_other("/restore")
        }
        None => see_other("/"),
    }
}

pub async fn setup_kit(AxState(ctx): AxState<Ctx>, me: Me) -> Response {
    let (flow, state) = match at_step(&ctx, Step::Kit) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    let c = csrf_input(&me);
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    let kit = ctx.kit.lock().unwrap().clone();
    let inner = match kit {
        Some((code, backs_up)) => format!(
            r#"{flash}<h1>Save your recovery kit</h1><p class="lead">{}</p><div class="formcard">{}
<form method="post" action="/setup/kit">{c}<div class="field" style="margin-top:var(--s4)"><label class="check"><input type="checkbox" name="saved" value="1" required data-gate="kitnext"> <span>I've saved my recovery kit</span></label></div>
<div class="formacts noprint"><button id="kitnext">Continue</button></div></form></div>{KIT_JS}"#,
            kit_lead(backs_up),
            kit_box(&code, backs_up)
        ),
        // Sparepact restarted since the kit was shown: it isn't kept anywhere.
        None => format!(
            r#"{flash}<h1>Save your recovery kit</h1><p class="lead">The kit shown before isn't kept anywhere, and Sparepact has restarted since. If you saved it, carry on; if not, make a new one now.</p>
<form class="formcard" method="post" action="/setup/kit/new">{c}<p class="meta">A new kit replaces the first one after 24 hours; until then both work.</p><div class="formacts"><button>Make a new kit</button></div></form>
<form class="formcard" method="post" action="/setup/kit" style="margin-top:var(--s3)">{c}<div class="field"><label class="check"><input type="checkbox" name="saved" value="1" required data-gate="kitnext"> <span>I saved the kit shown before</span></label></div><div class="formacts"><button id="kitnext" class="plain">Continue</button></div></form>{KIT_JS}"#
        ),
    };
    setup_page("Your recovery kit", &rail_at(flow, &state, Step::Kit), &inner)
}

pub async fn setup_kit_new(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<CsrfOnly>) -> Response {
    checked!(ctx, me, f.csrf);
    let (_, state) = match at_step(&ctx, Step::Kit) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    match make_kit(&state).await {
        Ok((kit, set)) => {
            *ctx.kit.lock().unwrap() = Some((kit.encode(), kit.master.is_some()));
            if set.pending.is_some() {
                ctx.flash(&me, "This kit replaces the first one in 24 hours; until then the first one still works.".into());
            }
        }
        Err(e) => match unsure_kit(&e) {
            Some((why, kit)) => {
                *ctx.kit.lock().unwrap() = Some((kit.encode(), kit.master.is_some()));
                ctx.flash(&me, format!("{why}. Save this kit, and keep any earlier one too: one of them works."));
            }
            None => ctx.flash(&me, format!("No new kit: {}", esc(&crate::coord::plain(&e)))),
        },
    }
    see_other("/setup/kit")
}

#[derive(Deserialize)]
pub struct SavedForm {
    csrf: String,
    saved: Option<String>,
}

pub async fn setup_kit_saved(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<SavedForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let (flow, state) = match at_step(&ctx, Step::Kit) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    if f.saved.is_none() {
        ctx.flash(&me, "Save your recovery kit first, then tick the box.".into());
        return see_other("/setup/kit");
    }
    *ctx.kit.lock().unwrap() = None;
    next_step(&ctx, &me, flow, &state, Step::Kit)
}

/// How long one folder is counted before setup settles for "more than".
const COUNT_LIMIT: Duration = Duration::from_secs(30);

/// Counts `path`'s files and bytes in the background (once), into
/// `ctx.sizes`. Links aren't followed.
fn count_folder(ctx: &Ctx, path: &Path) {
    let sizes = ctx.sizes.clone();
    {
        // Counted or counting already: keep that.
        let mut m = sizes.lock().unwrap();
        if m.contains_key(path) {
            return;
        }
        m.insert(path.to_path_buf(), super::FolderCount::default());
    }
    let root = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let start = std::time::Instant::now();
        let mut n = super::FolderCount::default();
        let mut stack = vec![root.clone()];
        let mut seen = 0u32;
        while let Some(dir) = stack.pop() {
            if start.elapsed() > COUNT_LIMIT {
                n.cut = true;
                break;
            }
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if dir == root => {
                    n.error = Some(e.to_string());
                    break;
                }
                Err(_) => continue,
            };
            for e in rd.flatten() {
                let Ok(md) = e.path().symlink_metadata() else { continue };
                if md.is_dir() {
                    stack.push(e.path());
                } else if md.is_file() {
                    n.files += 1;
                    n.bytes += md.len();
                }
                seen += 1;
                if seen % 2000 == 0 {
                    sizes.lock().unwrap().insert(root.clone(), n.clone());
                }
            }
        }
        n.done = true;
        sizes.lock().unwrap().insert(root, n);
    });
}

/// "3.9 GB · 2,140 files", or "more than …" when the count was cut short.
fn count_text(c: &super::FolderCount) -> String {
    if let Some(e) = &c.error {
        return format!("can't read it: {e}");
    }
    if c.files == 0 && c.done && !c.cut {
        return "empty".into();
    }
    let files = if c.files == 1 { "1 file".to_string() } else { format!("{} files", count(c.files)) };
    if c.cut { format!("more than {} · {files}", size_text(c.bytes)) } else { format!("{} · {files}", size_text(c.bytes)) }
}

/// Folders setup suggests: the usual ones that exist, ticked, and
/// Downloads unticked; plus any picked with Browse. Never the home folder
/// itself (some systems name it as Downloads or Desktop), and never one
/// that overlaps an earlier one (a folder is backed up once).
/// A row of the folder step: the folder (canonical), ticked unless told
/// otherwise, whether it's one of the usual folders, and the row it sits
/// inside (its nearest listed ancestor).
struct PickRow {
    path: PathBuf,
    on: bool,
    usual: bool,
    parent: Option<usize>,
    depth: usize,
}

/// The usual folders, then the ones picked with Browse, in tree order: a
/// folder inside another listed one comes right after it, one level in, so
/// nothing picked ever disappears (Desktop/Projects sits under
/// Desktop; picking a parent of a listed folder takes it in).
fn folder_rows(extra: &[PathBuf]) -> Vec<PickRow> {
    let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
    let mut flat: Vec<(PathBuf, bool, bool)> = Vec::new();
    let usual = [(dirs::document_dir(), true), (dirs::picture_dir(), true), (dirs::desktop_dir(), true), (dirs::download_dir(), false)];
    for (p, on, is_usual) in usual.into_iter().map(|(p, on)| (p, on, true)).chain(extra.iter().map(|p| (Some(p.clone()), true, false))) {
        if let Some(p) = p.filter(|p| p.is_dir()).and_then(|p| p.canonicalize().ok())
            && home.as_ref() != Some(&p)
            && !flat.iter().any(|(q, _, _)| *q == p)
        {
            flat.push((p, on, is_usual));
        }
    }
    // Each folder's nearest listed ancestor.
    let up: Vec<Option<usize>> = flat
        .iter()
        .map(|(p, _, _)| flat.iter().enumerate().filter(|(_, (q, _, _))| q != p && p.starts_with(q)).max_by_key(|(_, (q, _, _))| q.components().count()).map(|(j, _)| j))
        .collect();
    let mut out = Vec::new();
    fn walk(i: usize, depth: usize, parent: Option<usize>, flat: &[(PathBuf, bool, bool)], up: &[Option<usize>], out: &mut Vec<PickRow>) {
        let me = out.len();
        let (path, on, usual) = flat[i].clone();
        out.push(PickRow { path, on, usual, parent, depth });
        for j in (0..flat.len()).filter(|&j| up[j] == Some(i)) {
            walk(j, depth + 1, Some(me), flat, up, out);
        }
    }
    for i in (0..flat.len()).filter(|&i| up[i].is_none()) {
        walk(i, 0, None, &flat, &up, &mut out);
    }
    out
}

#[derive(Deserialize, Default)]
pub struct FoldersQuery {
    /// Folders picked with Browse so far, one per line.
    #[serde(default)]
    extra: String,
    #[serde(default)]
    pick: String,
    /// The folders ticked when Browse was opened, one per line: present
    /// (even empty) means these replace the usual ticks, so going to Browse
    /// and back keeps what was unticked (or ticked) by hand.
    on: Option<String>,
}

pub async fn setup_folders(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<FoldersQuery>) -> Response {
    let (flow, state) = match at_step(&ctx, Step::Folders) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    let mut extra: Vec<PathBuf> = q.extra.lines().chain(std::iter::once(q.pick.as_str())).map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).collect();
    extra.dedup();
    let ticked: Option<Vec<PathBuf>> = q.on.as_ref().map(|on| on.lines().map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).collect());
    let list = folder_rows(&extra);
    let c = csrf_input(&me);
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    let pick = Some(q.pick.trim()).filter(|s| !s.is_empty()).map(|k| PathBuf::from(k).canonicalize().unwrap_or_else(|_| PathBuf::from(k)));
    let mut rows = String::new();
    let mut on_now: Vec<String> = Vec::new();
    // Ticked, or included because a row it sits in is: by row, in order.
    let mut shown_on: Vec<bool> = Vec::new();
    for (i, r) in list.iter().enumerate() {
        let p = &r.path;
        // The folder just picked is ticked; the rest as they were left.
        let on = match &ticked {
            Some(t) => t.contains(p) || pick.as_ref() == Some(p),
            None => r.on,
        };
        count_folder(&ctx, p);
        let now = ctx.sizes.lock().unwrap().get(p).cloned().unwrap_or_default();
        let val = match (now.done, &now.error) {
            (true, Some(_)) => format!(r#"<span class="item-sub warn">{}</span>"#, esc(&count_text(&now))),
            (true, None) => format!(r#"<span class="item-sub">{}</span>"#, esc(&count_text(&now))),
            (false, _) => r#"<span class="counting">counting</span>"#.to_string(),
        };
        // A folder this computer won't let Sparepact read isn't ticked.
        let on = on && now.error.is_none();
        // Inside a ticked row: ticked with it, greyed (a disabled box isn't sent).
        let covered = r.parent.is_some_and(|j| shown_on[j]);
        shown_on.push(on || covered);
        if on && !covered {
            on_now.push(p.display().to_string());
        }
        let inside = r.parent.map_or(String::new(), |j| esc(&folder_name(&list[j].path)));
        write!(
            rows,
            r#"<label class="pickrow"{parent}{indent}><input type="checkbox" name="f{i}" value="{}"{}><div class="item-main"><span class="item-title">{}</span><span class="item-sub">{}</span>{note}</div><div class="item-val" data-size="{}" data-bytes="{}" data-done="{}">{val}</div></label>"#,
            esc(&p.display().to_string()),
            if covered { " checked disabled" } else if on { " checked" } else { "" },
            esc(&folder_name(p)),
            esc(&shown_path(p)),
            esc(&p.display().to_string()),
            now.bytes,
            now.done,
            parent = r.parent.map_or(String::new(), |j| format!(r#" data-parent="{j}""#)),
            indent = if r.depth > 0 { format!(r#" style="padding-left:calc(var(--row-x) + {}px)""#, 28 * r.depth.min(4)) } else { String::new() },
            note = if r.parent.is_some() { format!(r#"<span class="item-sub" data-inside{}>Included in {inside}</span>"#, if covered { "" } else { " hidden" }) } else { String::new() },
        )
        .unwrap();
    }
    let extra_now: Vec<String> = list.iter().filter(|r| !r.usual).map(|r| r.path.display().to_string()).collect();
    let then = format!("/setup/folders?extra={}&on={}", urlenc(&extra_now.join("\n")), urlenc(&on_now.join("\n")));
    // Two or more rows inside one folder that isn't listed (x1 and files in
    // sp-lab, or x1 and files/Trip): offer that folder, the deepest one that
    // holds them (picking it puts them under it, included). Not the home
    // folder (the usual ones all sit there), nor a drive or anything above home.
    let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
    let top: Vec<&PickRow> = list.iter().filter(|r| r.parent.is_none()).collect();
    let mut parents: Vec<(PathBuf, Vec<String>)> = Vec::new();
    for r in &top {
        for up in r.path.ancestors().skip(1) {
            if up.parent().is_none() || home.as_ref().is_some_and(|h| h.starts_with(up)) {
                break;
            }
            let inside: Vec<String> = top.iter().filter(|t| t.path.starts_with(up)).map(|t| folder_name(&t.path)).collect();
            if inside.len() > 1 {
                if !parents.iter().any(|(q, _)| q == up) {
                    parents.push((up.to_path_buf(), inside));
                }
                break;
            }
        }
    }
    // Only the deepest: a folder offered inside another offer's folder wins.
    let deepest: Vec<(PathBuf, Vec<String>)> = parents.iter().filter(|(p, _)| !parents.iter().any(|(q, _)| q != p && q.starts_with(p))).cloned().collect();
    let parents = deepest;
    let mut offers = String::new();
    for (up, names) in parents.iter().filter(|(_, n)| n.len() > 1) {
        let (last, rest) = names.split_last().unwrap();
        let list_text = format!("{} and {}", rest.iter().map(|n| esc(n)).collect::<Vec<_>>().join(", "), esc(last));
        write!(
            offers,
            r#"<p class="hint" style="padding:var(--s2) var(--row-x) 0;margin:0">{list_text} are {} in {name}. <a href="{}" data-offer>Back up all of {name} instead</a></p>"#,
            if names.len() == 2 { "both" } else { "all" },
            esc(&format!("/setup/folders?extra={}&on={}&pick={}", urlenc(&extra_now.join("\n")), urlenc(&on_now.join("\n")), urlenc(&up.display().to_string()))),
            name = esc(&folder_name(up)),
        )
        .unwrap();
    }
    let inner = format!(
        r#"{flash}<h1>What should this computer back up?</h1>
<p class="lead">Ticked folders are backed up now, then checked for changes every hour. You can change this any time on Folders.</p>
<form method="post" action="/setup/folders">{c}<div class="formcard list" data-folders>{rows}{offers}
<a class="item" href="/browse?then={}" data-more style="color:var(--text)">{}<span>Another folder…</span></a>
<div class="total"><span data-n></span><span class="num" data-total></span></div>
<div style="padding:0 var(--row-x) var(--s3)"><label class="check"><input type="checkbox" name="junk" value="1" checked> <span class="hint">Leave out junk: caches, temp files, build output</span></label></div></div>
<div class="formacts"><button>Next</button><button class="plain" name="skip" value="1" formnovalidate>Skip for now</button></div></form>{FOLDERS_JS}"#,
        urlenc(&then),
        super::svg(r#"<path d="M12 5v14M5 12h14"/>"#),
    );
    setup_page("Folders to back up", &rail_at(flow, &state, Step::Folders), &inner)
}

/// Fills in the folder sizes as they're counted, and the ticked total.
const FOLDERS_JS: &str = r#"<script>
(() => {
  const box = document.querySelector('[data-folders]');
  const fmt = b => {
    const g = b / 1e9;
    if (b < 1e9) return Math.max(1, Math.round(b / 1e6)) + ' MB';
    if (g < 100) return g.toFixed(1) + ' GB';
    if (g < 1000) return Math.round(g) + ' GB';
    return (g / 1000).toFixed(1) + ' TB';
  };
  // A row inside a ticked one is ticked with it and greyed; untick that one
  // and it's ticked on its own. Rows come in tree order, parents first.
  const cover = () => {
    for (const r of box.querySelectorAll('.pickrow[data-parent]')) {
      const i = r.querySelector('input');
      const covered = box.querySelector(`.pickrow input[name="f${r.dataset.parent}"]`).checked;
      if (covered !== i.disabled) { i.disabled = covered; i.checked = true; }
      r.querySelector('[data-inside]').hidden = !covered;
    }
  };
  // Only the rows that are sent count (not the ones a ticked row includes).
  const total = () => {
    const on = [...box.querySelectorAll('.pickrow')].filter(r => { const i = r.querySelector('input'); return i.checked && !i.disabled; });
    box.querySelector('[data-n]').textContent = on.length === 1 ? '1 folder' : on.length + ' folders';
    const t = box.querySelector('[data-total]');
    if (on.some(r => r.querySelector('[data-size]').dataset.done !== 'true')) t.innerHTML = '<span class="counting">counting</span>';
    else t.textContent = on.length ? fmt(on.reduce((s, r) => s + +r.querySelector('[data-size]').dataset.bytes, 0)) : '';
  };
  // Browse and back keeps the ticks as they are now (the page sends them along).
  const more = box.querySelector('[data-more]');
  const keep = () => {
    const on = [...box.querySelectorAll('.pickrow input:checked:not(:disabled)')].map(i => i.value).join('\n');
    const u = new URL(more.getAttribute('href'), location.origin);
    const t = new URL(u.searchParams.get('then'), location.origin);
    t.searchParams.set('on', on);
    u.searchParams.set('then', t.pathname + t.search);
    more.setAttribute('href', u.pathname + u.search);
    // "Back up all of … instead" keeps the ticks too.
    for (const a of box.querySelectorAll('[data-offer]')) {
      const o = new URL(a.getAttribute('href'), location.origin);
      o.searchParams.set('on', on);
      a.setAttribute('href', o.pathname + o.search);
    }
  };
  box.addEventListener('change', () => { cover(); total(); keep(); });
  cover();
  total();
  const poll = async () => {
    const left = [...box.querySelectorAll('[data-size][data-done="false"]')];
    if (!left.length) return;
    try {
      const d = await (await fetch('/setup/sizes', { cache: 'no-store' })).json();
      for (const v of left) {
        const c = d[v.dataset.size];
        if (c && c.done) {
          v.dataset.done = 'true'; v.dataset.bytes = c.bytes; v.innerHTML = '';
          const s = document.createElement('span'); s.className = c.error ? 'item-sub warn' : 'item-sub'; s.textContent = c.text; v.appendChild(s);
          const i = v.closest('.pickrow').querySelector('input');
          if (c.error && !i.disabled) i.checked = false;
        }
      }
      cover();
      total();
      keep();
    } catch (e) {}
    setTimeout(poll, 1000);
  };
  setTimeout(poll, 1000);
})();
</script>"#;

pub async fn setup_sizes(AxState(ctx): AxState<Ctx>, _me: Me) -> Response {
    let m = ctx.sizes.lock().unwrap().clone();
    let body: serde_json::Map<String, serde_json::Value> = m
        .iter()
        .map(|(p, c)| (p.display().to_string(), serde_json::json!({ "bytes": c.bytes, "done": c.done, "error": c.error.is_some(), "text": count_text(c) })))
        .collect();
    axum::response::IntoResponse::into_response((
        [(axum::http::header::CONTENT_TYPE, "application/json"), (axum::http::header::CACHE_CONTROL, "no-store")],
        serde_json::Value::Object(body).to_string(),
    ))
}

pub async fn setup_folders_save(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<HashMap<String, String>>) -> Response {
    checked!(ctx, me, f.get("csrf").cloned().unwrap_or_default());
    let (flow, mut state) = match at_step(&ctx, Step::Folders) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    if !f.contains_key("skip") {
        let junk = f.contains_key("junk");
        let mut picked: Vec<(&String, &String)> = f.iter().filter(|(k, _)| k.starts_with('f') && k[1..].parse::<u32>().is_ok()).collect();
        picked.sort_by_key(|(k, _)| k[1..].parse::<u32>().unwrap_or(0));
        // One inside another sent folder is in it already (no script to grey it).
        let all: Vec<&Path> = picked.iter().map(|(_, p)| Path::new(p.as_str())).collect();
        picked.retain(|(_, p)| !all.iter().any(|q| *q != Path::new(p.as_str()) && Path::new(p.as_str()).starts_with(q)));
        let mut failed = Vec::new();
        for (_, p) in picked {
            if let Err(e) = autobackup::add_folder(&mut state, Path::new(p), Vec::new(), junk) {
                failed.push(format!("{}: {}", esc(p), esc(&crate::coord::plain(&e))));
            }
        }
        if !failed.is_empty() {
            ctx.flash(&me, format!("Not added: {}", failed.join("; ")));
        }
    }
    next_step(&ctx, &me, flow, &state, Step::Folders)
}

/// GB to donate for every GB backed up, from a ratio like "2:1".
fn give_per_gb(ratio: &str) -> f64 {
    let (a, b) = ratio.split_once(':').unwrap_or((ratio, "1"));
    match (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
        (Ok(a), Ok(b)) if a > 0.0 && b > 0.0 => a / b,
        _ => 2.0,
    }
}

/// What the donate step offers, in whole GB: the most it allows (keeping a
/// tenth of the free space, at least 10 GB, for the user), what covers
/// `cover` bytes of backups, and the starting value. With nothing to cover
/// it starts at 0, since donated space is set aside on the disk; a
/// donate-only device starts at half of what it allows (at most 500 GB).
#[derive(Debug, PartialEq)]
struct DonatePlan {
    max: u64,
    need: u64,
    start: u64,
}

fn donate_plan(free: u64, cover: u64, give: f64, donate_only: bool) -> DonatePlan {
    let keep = (free / 10).max(10_000_000_000);
    let max = free.saturating_sub(keep) / 1_000_000_000;
    let need = (cover as f64 / 1e9 * give).ceil() as u64;
    let start = match (cover, donate_only) {
        (0, true) => (max / 2).min(500),
        _ => need.min(max),
    };
    DonatePlan { max, need, start }
}

pub async fn setup_donate(AxState(ctx): AxState<Ctx>, me: Me, Query(q): Query<PickQuery>) -> Response {
    let (flow, state) = match at_step(&ctx, Step::Donate) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    // The folders' size, counted in the folders step (or now, briefly).
    let paths: Vec<PathBuf> = state.config.folders.iter().map(|f| f.path.clone()).collect();
    for p in &paths {
        count_folder(&ctx, p);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let counts = loop {
        let m = ctx.sizes.lock().unwrap().clone();
        let c: Vec<super::FolderCount> = paths.iter().map(|p| m.get(p).cloned().unwrap_or_default()).collect();
        if c.iter().all(|c| c.done) || tokio::time::Instant::now() >= deadline {
            break c;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let folders: u64 = counts.iter().map(|c| c.bytes).sum();
    let (ratio, stored) = match coord_get::<AccountStatus>(&state, "/v0/account").await {
        Ok(AccountStatus { standing: Some(st), .. }) => (st.ratio, st.used_bytes),
        _ => ("2:1".to_string(), 0),
    };
    // A recovery covers the account's backups (to restore them, and back up
    // again); otherwise this computer's folders.
    let (cover, what, at_least) = match flow {
        Flow::Recover => (stored, "your backups", false),
        _ => (folders, "your folders", counts.iter().any(|c| c.cut || !c.done)),
    };
    let give = give_per_gb(&ratio);
    // Where: a folder picked with Browse (or typed), else the place set
    // (the default folder in the state folder). The numbers are that drive's.
    let place = if q.pick.trim().is_empty() {
        state.donation_locations().first().map_or_else(|| state.pieces_dir(), |c| c.path.clone())
    } else {
        donate::place_dir(Path::new(q.pick.trim()))
    };
    // SPAREPACT_LAB_FREE_GB: previews the step as if the disk had that much free.
    let free = std::env::var("SPAREPACT_LAB_FREE_GB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or_else(|| free_space_at(&place), |g| g * 1_000_000_000);
    let plan = donate_plan(free, cover, give, !state.config.can_backup);
    let keep_gb = (free / 1_000_000_000).saturating_sub(plan.max);
    let c = csrf_input(&me);
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    let gbt = |g: u64| size_text(g * 1_000_000_000);
    let per = if give.fract() == 0.0 { format!("{give:.0}") } else { format!("{give:.1}") };
    let numbers = if cover > 0 {
        format!(
            r#"<div class="split2"><div class="nums" style="margin:0"><div><b class="num">{}{}</b><span>{what}</span></div></div><div class="nums" style="margin:0"><div><b class="num">{}</b><span>shared space that covers them</span></div></div></div>"#,
            if at_least { "over " } else { "" },
            size_text(cover),
            gbt(plan.need)
        )
    } else {
        String::new()
    };
    let short = if cover > 0 && plan.need > plan.max {
        format!(
            r#"<p class="meta warn" style="margin-top:var(--s4)">This disk has {} free, less than {}.</p><p class="meta">Sharing {} here (keeping {} free for you) covers {} of backups. Back up fewer folders for now, or add space on another drive or another computer.</p>"#,
            size_text(free),
            gbt(plan.need),
            gbt(plan.max),
            gbt(keep_gb),
            size_text((plan.max as f64 * 1e9 / give) as u64)
        )
    } else {
        String::new()
    };
    let last = if folders > 0 { "Start backing up" } else { "Finish" };
    let inner = format!(
        r#"{flash}<h1>Share space in return</h1>
<p class="lead">At your level you back up 1&nbsp;GB for every {per}&nbsp;GB you share. Shared space holds other people's encrypted backup data; nobody here can read it.</p>
<form class="formcard" method="post" action="/setup/donate">{c}{numbers}{short}
<div class="field" style="margin-top:var(--s4)"><label for="where">Where</label><input class="wide" id="where" type="text" name="path" value="{place_txt}" aria-label="Folder for the shared space" data-where><a href="/browse?then=%2Fsetup%2Fdonate&amp;path={browse_at}">Browse…</a></div>
<p class="hint">Pick a drive with room to spare. A whole drive gets a Sparepact folder on it.</p>
<div data-donate data-max="{max}" data-free="{free_gb}" data-folders="{cover}" data-what="{what}" data-give="{give}">
<div class="field" style="margin-top:var(--s4)"><label>Share <input class="short" type="number" name="gb" min="0" max="{max}" step="1" value="{start}" data-gb> GB</label> <span class="hint">on that drive, {free_txt} free</span></div>
<input class="range" type="range" min="0" max="{max}" step="1" value="{start}" aria-label="Share, in GB" data-gb>
<div class="ends"><span>0&nbsp;GB</span><span>{max_txt}, keeping {keep_txt} free for you</span></div>
<p class="covers" data-covers></p></div>
<p class="hint" style="margin-top:var(--s4)">Sharing sets the space aside on the drive. You can change it, or add another drive, on Space you share.</p>
<div class="formacts"><button>{last}</button></div></form>{DONATE_JS}"#,
        place_txt = esc(&place.display().to_string()),
        browse_at = urlenc(&place.ancestors().find(|a| a.is_dir()).unwrap_or(&place).display().to_string()),
        max = plan.max,
        start = plan.start,
        free_gb = free / 1_000_000_000,
        free_txt = size_text(free),
        max_txt = gbt(plan.max),
        keep_txt = gbt(keep_gb),
    );
    setup_page("Share space", &rail_at(flow, &state, Step::Donate), &inner)
}

/// Free space on the drive that holds `path` (or would: the nearest folder
/// above it that exists).
fn free_space_at(path: &Path) -> u64 {
    path.ancestors().find(|a| a.is_dir()).and_then(|a| fs4::available_space(a).ok()).unwrap_or(0)
}

/// Keeps the slider and the number together, and says what the amount
/// covers.
const DONATE_JS: &str = r#"<script>
(() => {
  const box = document.querySelector('[data-donate]');
  const max = +box.dataset.max, free = +box.dataset.free, folders = +box.dataset.folders / 1e9, give = +box.dataset.give;
  const fmt = n => n < 1 ? Math.max(n > 0 ? 1 : 0, Math.round(n * 1000)) + ' MB' : (n < 100 ? n.toFixed(1).replace(/\.0$/, '') : Math.round(n)) + ' GB';
  const update = v => {
    const gb = Math.max(0, Math.min(max, Math.round(+v || 0)));
    box.querySelectorAll('[data-gb]').forEach(i => { if (i !== document.activeElement || i.type === 'range') if (+i.value !== gb) i.value = gb; });
    box.querySelector('.range').style.setProperty('--p', (max ? gb / max * 100 : 0) + '%');
    const covers = gb / give;
    let line = `Covers <b>${fmt(covers)}</b> of backups · <b>${fmt(Math.max(0, free - gb))}</b> stays free for you`;
    if (folders > 0) line += covers >= folders ? `<br><span class="ok">Enough for ${box.dataset.what} (${fmt(folders)})</span>` : `<br><span class="warn">${box.dataset.what[0].toUpperCase() + box.dataset.what.slice(1)} come to ${fmt(folders)}: ${fmt(folders - covers)} more than this covers</span>`;
    box.querySelector('[data-covers]').innerHTML = line;
  };
  box.addEventListener('input', e => { if (e.target.matches('[data-gb]')) update(e.target.value); });
  box.addEventListener('change', e => { if (e.target.type === 'number') { update(e.target.value); e.target.value = Math.max(0, Math.min(max, Math.round(+e.target.value || 0))); } });
  update(box.querySelector('.range').value);
  // A folder typed in: the step again with that drive's numbers.
  const where = document.querySelector('[data-where]');
  if (where) where.addEventListener('change', () => { location.href = '/setup/donate?pick=' + encodeURIComponent(where.value.trim()); });
})();
</script>"#;

#[derive(Deserialize)]
pub struct DonateForm {
    csrf: String,
    #[serde(default)]
    gb: String,
    /// The folder for the space (older pages send none: the default).
    #[serde(default)]
    path: String,
}

pub async fn setup_donate_save(AxState(ctx): AxState<Ctx>, me: Me, Form(f): Form<DonateForm>) -> Response {
    checked!(ctx, me, f.csrf);
    let (flow, state) = match at_step(&ctx, Step::Donate) {
        Ok(x) => x,
        Err(to) => return see_other(&to),
    };
    let gb: f64 = f.gb.trim().parse().unwrap_or(0.0);
    if !gb.is_finite() || gb < 0.0 {
        ctx.flash(&me, "Give the space to share in GB (0 for none for now).".into());
        return see_other("/setup/donate");
    }
    let path = if f.path.trim().is_empty() { state.pieces_dir() } else { donate::place_dir(Path::new(f.path.trim())) };
    if let Err(e) = ctx.ctl.apply(Box::new(move |st| donate::place(st, path, gb))).await {
        ctx.flash(&me, format!("Not saved: {}", esc(&crate::coord::plain(&e))));
        return see_other("/setup/donate");
    }
    next_step(&ctx, &me, flow, &state, Step::Donate)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_email_card_says_why_and_escapes_the_address() {
        let me = super::Me { token: String::new(), window: false, csrf: "c1".into(), flash: None, standing: None };
        let e = sparepact_protocol::EmailStatus { hint: "m...@<b>x".into(), confirmed: false, required: true };
        let h = super::email_card(&me, &e, true);
        assert!(h.contains("m...@&lt;b&gt;x") && h.contains("New backups wait until"), "{h}");
        assert_eq!(h.matches(r#"name="csrf" value="c1""#).count(), 3, "every form carries the token");
        assert!(!super::email_card(&me, &e, false).contains("New backups wait"), "a donate-only device has none");
    }

    /// Text from the coordinator is shown, never run; IDs of any length and
    /// alphabet are cut without a panic.
    #[test]
    fn pending_changes_escape_what_the_coordinator_sends() {
        let p = |kind: &str| PendingChange {
            id: "1".into(),
            kind: kind.into(),
            device_id: Some("<img src".into()),
            requested_by: "<b>\u{e9}\u{e9}\u{e9}".into(),
            requested_at: 0,
            effective_at: 3600,
        };
        for kind in [change::REMOVE_DEVICE, "<script>"] {
            let h = super::pending_text(&p(kind), "me", 0);
            assert!(!h.contains("<img") && !h.contains("<b>\u{e9}") && !h.contains("<script>"), "{h}");
        }
        assert_eq!(crate::short("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"), "\u{e9}\u{e9}\u{e9}\u{e9}");
        assert_eq!(crate::short("aa\u{20ac}\u{20ac}\u{20ac}"), "aa\u{20ac}\u{20ac}");
        assert_eq!(crate::short("a\u{20ac}\u{20ac}\u{20ac}"), "a\u{20ac}\u{20ac}\u{20ac}", "a cut inside a character");
        assert_eq!(crate::short("ab"), "ab");
    }

    #[test]
    fn left_out_backups_are_said() {
        assert_eq!(super::LeftOut::default().cards(), "");
        let h = super::LeftOut { unreadable: 2, false_ones: 1 }.cards();
        assert!(h.contains("2 backups can&#39;t be read right now") && h.contains("One backup is not genuine"), "{h}");
    }

    /// Choosing what to keep: largest first, what is chosen already ticked,
    /// and a choice this computer can't name isn't lost by saving.
    #[test]
    fn the_keep_form_carries_the_whole_choice() {
        let me = super::Me { token: String::new(), window: false, csrf: "c1".into(), flash: None, standing: None };
        let (bb, ff) = ("bb".to_string(), "ff".to_string());
        let row = |tag: &str, source: &str, bytes, from: Vec<Option<String>>| super::KeepRow { tag: tag.into(), source: source.into(), bytes, from };
        let names: HashMap<String, String> = [("me".to_string(), "Desk".to_string())].into();
        let from = |d: &Option<String>| device_label(d.as_deref(), "me", "Desk", Some(&names));
        let rows = vec![row("aa", "/home/a", 5, vec![Some("me".into()), Some("old-laptop".into())]), row("bb", "/home/<b>", 9, vec![Some("me".into())])];
        let h = super::keep_form(&me, &[&bb, &ff].into(), rows, &from);
        let gone = device_label(Some("old-laptop"), "me", "Desk", Some(&names));
        assert!(!gone.2.is_empty() && h.contains(&format!("Desk (this computer), {} ({})", gone.1, gone.2)) && gone.2.contains("no longer on this account"), "which computers, and that one is gone: {h}");
        assert!(h.contains(r#"value="bb" checked"#) && h.contains(r#"value="aa"> /home/a"#), "{h}");
        assert!(h.contains(r#"<input type="hidden" name="tag" value="ff">"#), "{h}");
        assert!(h.contains("/home/&lt;b&gt;") && !h.contains("<b>"), "{h}");
        assert!(h.find(r#"value="bb""#) < h.find(r#"value="aa""#));
    }

    #[test]
    fn the_ring_fills_by_share_and_never_past_whole() {
        let r = |used, of| super::ring(used, of);
        assert!(r(38, 100).contains(r#"stroke-dashoffset="164""#) && r(38, 100).contains("38%"));
        assert!(r(0, 0).contains(r#"stroke-dashoffset="264""#) && r(0, 0).contains("0%"), "nothing offered is empty, not a divide by zero");
        assert!(r(500, 100).contains(r#"stroke-dashoffset="0""#) && r(500, 100).contains("100%"), "over is capped at the whole ring");
        // Negative control: the share is real, so a different share draws a different ring.
        assert_ne!(r(38, 100), r(39, 100));
        assert!(r(u64::MAX, u64::MAX).contains("100%"), "no overflow on huge numbers");
    }

    #[test]
    fn durations_ahead_read_as_minutes_then_hours() {
        assert_eq!(super::in_time(48 * 60), "in 48\u{a0}min");
        assert_eq!(super::in_time(108 * 60), "in 1 h 48 min");
        assert_eq!(super::in_time(-5), "in 0\u{a0}min");
    }

    #[test]
    fn activity_rows_escape_text_and_say_when_empty() {
        let e = crate::activity::Event { at: 1_000, kind: "warn".into(), text: "<b>x</b> & y".into() };
        let h = super::activity_rows(&[e], 1_060);
        assert!(h.contains("&lt;b&gt;x&lt;/b&gt; &amp; y") && !h.contains("<b>x</b>"), "{h}");
        assert!(super::activity_rows(&[], 0).contains("Nothing yet"));
    }

    use super::*;

    /// Browse goes up to the folder above, from a Windows drive's top to the
    /// list of drives, and no higher; the list has the drives that exist.
    #[test]
    fn browse_goes_up_to_the_drives() {
        assert_eq!(browse_up(Some(Path::new("/home")), false).as_deref(), Some("/home"));
        assert_eq!(browse_up(Some(Path::new("/home")), true).as_deref(), Some("/home"));
        assert_eq!(browse_up(None, false), None);
        assert_eq!(browse_up(None, true).as_deref(), Some(DRIVES));
        let have = ["C:\\", "D:\\", "Z:\\"];
        assert_eq!(drive_roots(|p| have.contains(&p.to_str().unwrap())), have);
        // A whole drive gets a Sparepact folder; a folder is used as it is.
        assert_eq!(donate::place_dir(Path::new("/")), Path::new("/Sparepact"));
        assert_eq!(donate::place_dir(Path::new("/mnt/big")), Path::new("/mnt/big"));
    }

    /// The donate step's numbers: a tenth of the free space (at least
    /// 10 GB) stays free; the start covers the folders when it fits.
    #[test]
    fn donate_step_numbers() {
        assert_eq!(give_per_gb("2:1"), 2.0);
        assert_eq!(give_per_gb("3:2"), 1.5);
        assert_eq!(give_per_gb("nonsense"), 2.0);
        // 412 GB free, 29.7 GB of folders at 2:1: keep 41, start at 60.
        assert_eq!(donate_plan(412_000_000_000, 29_700_000_000, 2.0, false), DonatePlan { max: 370, need: 60, start: 60 });
        // Too little space: start at the most it allows.
        assert_eq!(donate_plan(240_000_000_000, 310_000_000_000, 2.0, false), DonatePlan { max: 216, need: 620, start: 216 });
        // Nothing to cover: nothing set aside, except on a donate-only
        // device (half of what it allows, at most 500 GB).
        assert_eq!(donate_plan(412_000_000_000, 0, 2.0, false).start, 0);
        assert_eq!(donate_plan(412_000_000_000, 0, 2.0, true).start, 185);
        assert_eq!(donate_plan(9_000_000_000_000, 0, 2.0, true).start, 500);
        // A nearly full disk offers nothing.
        assert_eq!(donate_plan(8_000_000_000, 1, 2.0, false), DonatePlan { max: 0, need: 1, start: 0 });
    }

    #[test]
    fn setup_steps_per_flow() {
        assert_eq!(Flow::Create.steps(true), [Step::Kit, Step::Folders, Step::Donate]);
        assert_eq!(Flow::Create.steps(false), [Step::Kit, Step::Donate]);
        assert_eq!(Flow::Join.steps(true), [Step::Folders, Step::Donate]);
        assert_eq!(Flow::Recover.steps(true), [Step::Kit, Step::Donate]);
        let r = rail(Flow::Join, true, 2);
        assert!(r.contains("<li class=\"done\"><i>\u{2713}</i><span>This computer") && r.contains(r#"aria-current="step"><i>3</i><span>Share space"#), "{r}");
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(setup::pending_step(tmp.path()), None);
        setup::set_step(tmp.path(), Some((Flow::Recover, Step::Donate))).unwrap();
        assert_eq!(setup::pending_step(tmp.path()), Some((Flow::Recover, Step::Donate)));
        setup::set_step(tmp.path(), None).unwrap();
        setup::set_step(tmp.path(), None).unwrap();
        assert_eq!(setup::pending_step(tmp.path()), None);
    }

    fn header(source: &str, device: Option<&str>, created: i64, partial: bool) -> SnapshotHeader {
        let mut h: SnapshotHeader = serde_json::from_value(serde_json::json!({
            "format": 1, "id": "x", "created": created, "source": source, "parent": null,
            "root": {"block": "b", "offset": 0, "len": 0, "hash": "h"},
            "files": 3, "dirs": 1, "bytes": 3_000_000, "skipped": []
        }))
        .unwrap();
        (h.device, h.partial) = (device.map(str::to_string), partial);
        h
    }

    /// The browse panel's delete card: offered for this computer's removed
    /// folder and a removed device's, the reason for another current
    /// computer's and for unmarked backups, nothing for a folder backed up
    /// here or when the devices can't be listed.
    #[test]
    fn the_delete_card_shows_only_where_deleting_is_safe() {
        let t = tempfile::tempdir().unwrap();
        let kept = t.path().join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        let mut state = State::create(&t.path().join("state"), crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        state.config.folders = vec![autobackup::FolderConfig::new(kept.clone())];
        let me = state.config.device_id.clone();
        let names: HashMap<String, String> = [(me.clone(), "This one".to_string()), ("lap".to_string(), "Old laptop".to_string())].into();
        let card = |src: &str, dev: Option<&str>, names: Option<&HashMap<String, String>>| forget_card(&state, "s1", &header(src, dev, 1, false), 3, names);

        let own = card("/home/me/Gone", Some(&me), None);
        assert!(own.contains("This computer no longer backs up this folder. Its 3 versions still count") && own.contains(r#"href="/restore/s1/delete""#), "{own}");
        let removed = card("/home/me/Gone", Some("gone-device"), Some(&names));
        assert!(removed.contains("has been removed") && removed.contains("Delete these backups…"), "{removed}");
        let other = card("/home/me/Gone", Some("lap"), Some(&names));
        assert!(other.contains("Old laptop backs this folder up; delete it from Old laptop") && !other.contains("/delete"), "{other}");
        assert!(card("/home/me/Old", None, Some(&names)).contains("can&#39;t be deleted yet"));
        assert_eq!(card(&kept.canonicalize().unwrap().to_string_lossy(), Some(&me), None), "");
        assert_eq!(card("/home/me/Gone", Some("lap"), None), "", "devices unknown: nothing offered");
        // Home's over-allowance pointer follows the last count.
        assert!(forget_pointer(Some(2)).contains(r#"<a href="/restore">delete them on the Restore page</a>"#));
        assert_eq!(forget_pointer(Some(0)), "");
        assert_eq!(forget_pointer(None), "");
    }

    /// The restore list: by computer (this one, the others, removed ones,
    /// then backups from before devices were noted), each folder once,
    /// opening at its latest finished version; versions per device.
    #[test]
    fn restore_list_groups_by_computer() {
        let b = |id: &str, src: &str, dev: Option<&str>, t: i64, partial: bool| (id.to_string(), header(src, dev, t, partial));
        let list = vec![
            b("old", "/home/me/Docs", None, 10, false),
            b("d1", "/home/me/Docs", Some("me"), 100, false),
            b("d2", "/home/me/Docs", Some("me"), 200, false),
            b("d3", "/home/me/Docs", Some("me"), 300, true),
            b("p1", "/home/me/Photos", Some("me"), 150, false),
            b("l1", r"C:\Users\mia\Documents", Some("lap"), 120, false),
            b("g1", "/srv/data", Some("gone"), 50, false),
            b("x1", "/home/me/Docs", Some("lap"), 400, false),
        ];
        let names: HashMap<String, String> = [("me".into(), "Studio PC".into()), ("lap".into(), "Mia's laptop".into())].into();
        let g = device_groups(&list, "me", "Studio PC", Some(&names));
        let heads: Vec<_> = g.iter().map(|g| (g.name.as_str(), g.sub.as_str())).collect();
        assert_eq!(
            heads,
            [
                ("Studio PC", "this computer"),
                ("Mia's laptop", ""),
                ("A removed device", "device gone, no longer on this account"),
                ("Earlier backups", "made before Sparepact noted which computer made them")
            ]
        );
        let rows: Vec<_> = g[0].folders.iter().map(|f| (source_name(&f.hd.source), f.id.as_str(), f.versions)).collect();
        assert_eq!(rows, [("Docs".to_string(), "d2", 3), ("Photos".to_string(), "p1", 1)], "the unfinished d3 doesn't open");
        let lap: Vec<_> = g[1].folders.iter().map(|f| source_name(&f.hd.source)).collect();
        assert_eq!(lap, ["Docs", "Documents"]);
        assert_eq!(versions(&list, "/home/me/Docs", Some("lap")).len(), 1, "another computer's history of the same path is its own");
        assert_eq!(versions(&list, "/home/me/Docs", Some("me")).iter().map(|b| b.0.as_str()).collect::<Vec<_>>(), ["d3", "d2", "d1"]);
        // The coordinator can't be reached: other devices by their ID.
        let g = device_groups(&list, "me", "Studio PC", None);
        assert_eq!(g[1].name, "Device gone");
        // Two versions in one minute get their seconds. In this year, whichever
        // it is: an earlier one shows no times.
        use chrono::{Datelike, Local, TimeZone};
        let year = Local::now().year();
        let june = |d, h, m, s| Local.with_ymd_and_hms(year, 6, d, h, m, s).unwrap().timestamp();
        let two = [b("a", "/x", None, june(15, 13, 11, 19), false), b("b", "/x", None, june(15, 13, 11, 1), true), b("c", "/x", None, june(14, 21, 6, 40), false)];
        let l = version_labels(&versions(&two, "/x", None));
        assert!(l[0].ends_with(":19 (latest)") && l[1].ends_with(":01 · unfinished") && l[0].contains(&format!("{year}, ")) && !l[2].contains("(latest)") && l[2].matches(':').count() == 1, "{l:?}");
        // An earlier year shows dates only: two on one day get their times.
        let old = [b("a", "/y", None, 1_734_700_000, false), b("b", "/y", None, 1_734_703_600, false)];
        let l = version_labels(&versions(&old, "/y", None));
        assert!(l[0] != l[1].replace(" (latest)", "") && l.iter().all(|x| x.contains("2024, ") && x.matches(':').count() == 2), "{l:?}");
        assert_eq!([source_name(r"\\?\C:\Users\mia\"), source_name("/"), source_name("/a/b")], ["mia", "/", "b"]);
    }

    /// A folder listing: folders first, the filter in any case, the cap and
    /// how many there were.
    #[test]
    fn restore_listing_filter_and_cap() {
        let e = |name: &str, kind: Kind| -> Entry {
            let mut e: Entry = serde_json::from_value(serde_json::json!({"name": name, "kind": "file", "mtime_secs": 0, "mtime_nanos": 0})).unwrap();
            e.kind = kind;
            e
        };
        let entries = vec![e("b.txt", Kind::File), e("Zed", Kind::Dir), e("a.TXT", Kind::File), e("Alpha", Kind::Dir)];
        let names = |v: &[&Entry]| v.iter().map(|e| e.name.clone()).collect::<Vec<_>>();
        let (v, n) = listing(&entries, "", 500);
        assert_eq!((names(&v), n), (vec!["Zed".to_string(), "Alpha".into(), "b.txt".into(), "a.TXT".into()], 4));
        let (v, n) = listing(&entries, " txt ", 500);
        assert_eq!((names(&v), n), (vec!["b.txt".to_string(), "a.TXT".into()], 2));
        let (v, n) = listing(&entries, "", 3);
        assert_eq!((v.len(), n), (3, 4));
    }

    /// Where a restore goes: the item keeps its path inside the backup; a
    /// new folder is never one with files in it; "back where it was" only
    /// for this computer's folder that is here.
    #[test]
    fn restore_destinations() {
        assert_eq!(landing(Path::new("/r"), "2025/Cape Point"), Path::new("/r/2025/Cape Point"));
        assert_eq!(landing(Path::new("/r"), ""), Path::new("/r"));
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let hd = header("/home/me/Pho:tos", Some("me"), 1_791_457_879, false);
        let first = new_folder(home, &hd);
        let stamp = local_stamp(1_791_457_879);
        assert_eq!(first, home.join("Sparepact restores").join(format!("Pho_tos {stamp}")));
        std::fs::create_dir_all(&first).unwrap();
        assert_eq!(new_folder(home, &hd), first, "an empty one is still new");
        std::fs::write(first.join("f"), b"x").unwrap();
        assert_eq!(new_folder(home, &hd), home.join("Sparepact restores").join(format!("Pho_tos {stamp} (2)")));
        let src = home.join("Photos");
        std::fs::create_dir(&src).unwrap();
        let mine = header(&src.display().to_string(), Some("me"), 0, false);
        assert_eq!(back_target(&mine, "me"), Some(src.clone()));
        assert_eq!(back_target(&header(&src.display().to_string(), None, 0, false), "me"), Some(src.clone()), "from before devices were noted");
        assert_eq!(back_target(&mine, "other"), None, "another computer's folder");
        assert_eq!(back_target(&header("/no/such/folder", Some("me"), 0, false), "me"), None);
        assert_eq!(took(48), "48\u{a0}s");
        assert_eq!(took(192), "3\u{a0}min 12\u{a0}s");
        assert_eq!(took(3840), "1\u{a0}h 4\u{a0}min");
    }

    #[test]
    fn restore_cost_against_the_download_cap() {
        let mut st = sparepact_protocol::Standing { downloaded_bytes: 2_000_000_000, download_cap_bytes: 10_000_000_000, ..Default::default() };
        let n = download_note(&st, Some(3_000_000_000), 0);
        assert!(n.contains("This restore is about 3.0\u{a0}GB; 8.0\u{a0}GB of downloads left") && !n.contains("warn"), "{n}");
        let n = download_note(&st, Some(9_000_000_000), 0);
        assert!(n.contains("isn&#39;t enough") && n.contains(r#"class="meta warn""#), "{n}");
        assert!(download_note(&st, None, 0).contains("8.0\u{a0}GB of downloads left"));
        st.downloaded_bytes = 10_000_000_000;
        assert!(download_note(&st, None, 0).contains("Download cap reached"));
        assert_eq!(download_note(&sparepact_protocol::Standing::default(), Some(1), 0), "");
    }

    /// About how far a run is: against the folder's last total, never 100%
    /// before it ends; a first backup shows what it has checked, no bar.
    #[test]
    fn live_progress_numbers() {
        // Checking: against the last total.
        let r = autobackup::Running::test("/home/me/Photos", 2, 3, Some(10_000_000_000), 1_203, 3_100_000_000, 1_200_000_000, 1_300_000_000);
        let n = live_now(&r);
        assert_eq!((n.pct, checked_text(&n)), (Some(31), "about, 3.1\u{a0}GB of 10.0\u{a0}GB checked".to_string()));
        assert_eq!(sent_label(&n), "sent of 1.3\u{a0}GB so far");
        let card = live_card(&r);
        assert!(card.contains(r#"data-live="bar""#) && card.contains(">31%<") && card.contains("2 of 3") && card.contains(">Photos<"), "{card}");
        // Grown past last time's total: still "about 99%" until it ends.
        let r = autobackup::Running::test("/home/me/Photos", 1, 1, Some(10_000_000_000), 1, 12_000_000_000, 0, 0);
        assert_eq!(live_now(&r).pct, Some(99));
        // Checking done, uploads left: sent of queued (12 of 32 MB), exact.
        let r = autobackup::Running::test("/home/me/Photos", 1, 1, Some(60_000_000), 30, 60_000_000, 12_000_000, 32_000_000);
        r.progress.checked.store(true, std::sync::atomic::Ordering::Relaxed);
        let n = live_now(&r);
        assert_eq!((n.pct, checked_text(&n)), (Some(37), "checked; sending the last 20\u{a0}MB".to_string()));
        // A first backup gets a percentage once it is only sending.
        let r = autobackup::Running::test("/home/me/Photos", 1, 1, None, 30, 60_000_000, 48_000_000, 96_000_000);
        r.progress.checked.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(live_now(&r).pct, Some(50));
        // A first backup: nothing to compare with.
        let r = autobackup::Running::test("/home/me/Photos", 1, 1, None, 18_311, 2_300_000_000, 0, 0);
        let card = live_card(&r);
        assert!(live_now(&r).pct.is_none() && !card.contains(r#"data-live="bar""#) && card.contains("checked, 18,311 files"), "{card}");
    }

    #[test]
    fn attention_titles_stay_uncoloured() {
        // design/DESIGN.md 2026-11-08: the icon carries warn or bad, the
        // title keeps the text colour; `attn` moves the button on phones.
        let c = attention("warn", "Over <limit>", "Why", &link_button("/donating", "Share more space"));
        assert!(c.starts_with(r#"<div class="card attn"><p class="card-t"><svg class="mark mark-warn warn""#), "{c}");
        assert!(c.contains("</svg>Over &lt;limit&gt;</p>") && c.ends_with(r#"<p class="meta">Why</p><div class="card-act"><a class="button plain" href="/donating">Share more space</a></div></div>"#), "{c}");
        assert!(!attention("warn", "T", "Why", "").contains("card-act"));
        assert!(attention("", "News", "", "").contains(r#"<p class="card-t">News</p>"#));
        assert!(attention("bad", "Gone", "", "").contains("mark-bad bad"));
    }

    #[test]
    fn dates_and_names() {
        assert_eq!(when(0), "1970-01-01 00:00");
        assert_eq!([size(0), size(5), size(4_800_000), size(2_345_000_000)], ["0 GB", "under 1 MB", "5 MB", "2.35 GB"]);
        assert_eq!(when(1_791_457_879), "2026-10-08 11:11");
        // The app's own style (design/content.md): one decimal under 100 GB, none above.
        let nb = |t: &str| t.replace(' ', "\u{a0}");
        assert_eq!([size_text(0), size_text(4_800_000), size_text(41_230_000_000), size_text(120_400_000_000)], [nb("0 GB"), nb("5 MB"), nb("41.2 GB"), nb("120 GB")]);
        assert_eq!([size_text(999_400_000_000), size_text(1_000_000_000_000), size_text(98_700_000_000_000), size_text(123_400_000_000_000)], [nb("999 GB"), nb("1.0 TB"), nb("98.7 TB"), nb("123 TB")]);
        // A pair never mixes units over a zero: "0 MB held of 100 MB offered".
        assert_eq!([size_like(0, 100_000_000), size_like(100_000_000, 0), size_like(0, 0), size_like(0, 5)], [nb("0 MB"), nb("100 MB"), nb("0 GB"), nb("0 MB")]);
        assert_eq!([size_like(0, 2_000_000_000_000), size_like(350_000_000, 2_000_000_000)], [nb("0 TB"), nb("350 MB")]);
        assert!(files_text(1).ends_with("</span> file") && files_text(12_345).contains(">12,345</span> files"));
        assert_eq!([count(7), count(2_140), count(18_311_042)], ["7", "2,140", "18,311,042"]);
        assert_eq!(urlenc("a b/ç"), "a%20b%2F%C3%A7");
        assert_eq!(shown_path(Path::new(r"\\?\C:\Users\me")), r"C:\Users\me");
        assert_eq!(shown_path(Path::new(r"\\?\UNC\nas\share")), r"\\nas\share");
        assert_eq!(shown_path(Path::new("/home/me")), "/home/me");
    }
}

//! Sharing less space than the backup needs, on the member's side
//! (docs/research/storage-rules.md, roadmap P15.6): what the coordinator
//! says about it, since when this device knows, the question before the user
//! shares less, and the words the app and the commands use.
//!
//! Planning and deleting are in [`trim`](crate::trim). What is shown here
//! comes from the last check-in, kept in `shortfalls.json`: only the service
//! writes it. A case the coordinator is only trying out (`practice`) is
//! planned and reported, but the user is told nothing.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::Mutex,
};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_protocol::{
    CheckinResponse, KeepLast, SharePreview, SharePreviewRequest, Shortfall, Standing, TrimOrder, shortfall, shortfall_mode,
    trim_slack, trim_why,
};

use crate::{
    coord::Coordinator,
    state::State,
    state_file::{self, Content},
};

const FILE: &str = "shortfalls.json";
/// How long this device must have known about a case, by its own clock,
/// before it deletes anything for it: whatever the coordinator says.
const NOTICE_CHOICE_SECS: i64 = 3 * 86_400;
const NOTICE_FAULT_SECS: i64 = 30 * 86_400;
/// Shortens both, for a lab.
pub const NOTICE_ENV: &str = "SPAREPACT_LAB_NOTICE_SECS";
/// Cases not heard of for this long are forgotten.
const FORGET_SECS: i64 = 90 * 86_400;

static LOCK: Mutex<()> = Mutex::new(());

/// When this device first heard of a case, for one cause: a choice that
/// turns out to be a theft starts the longer notice again.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Seen {
    /// By this device's clock, and by the coordinator's. Both must agree
    /// that the time has passed: a device whose clock starts in 1970 and
    /// then jumps hasn't known for 50 years.
    here: i64,
    there: i64,
    last: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Noted {
    /// The open cases as of the last check-in.
    #[serde(default)]
    pub cases: Vec<Shortfall>,
    /// The order this device was given and hasn't finished.
    #[serde(default)]
    pub order: Option<TrimOrder>,
    /// The coordinator's clock at the last check-in. Not carried on with
    /// this device's clock: that one may jump.
    #[serde(default)]
    server: i64,
    /// Case -> cause -> since when.
    #[serde(default)]
    seen: BTreeMap<String, BTreeMap<String, Seen>>,
}

fn notice_secs(cause: &str) -> i64 {
    if let Some(s) = std::env::var(NOTICE_ENV).ok().and_then(|v| v.parse().ok()) {
        return s;
    }
    // A cause this version doesn't know gets the longer one.
    if cause == shortfall::CHOICE { NOTICE_CHOICE_SECS } else { NOTICE_FAULT_SECS }
}

impl Noted {
    /// Damaged counts as empty: every notice starts again then.
    pub fn load(dir: &Path) -> Self {
        Self::read(dir).ok().flatten().unwrap_or_default()
    }

    /// `None`: there is a file, but it is damaged. An error: it can't be read
    /// now, so it mustn't be written either.
    pub fn read(dir: &Path) -> std::io::Result<Option<Self>> {
        Ok(match state_file::read(&dir.join(FILE))? {
            Content::None => Some(Self::default()),
            Content::Good(n) => Some(n),
            Content::Damaged => None,
        })
    }

    fn save(&self, dir: &Path) -> Result<()> {
        Ok(state_file::replace(&dir.join(FILE), &serde_json::to_vec_pretty(self)?)?)
    }

    fn heard(&mut self, cases: &[Shortfall], order: Option<&TrimOrder>, server: i64, t: i64) {
        for c in cases {
            let s = self.seen.entry(c.id.clone()).or_default().entry(c.cause.clone()).or_insert(Seen { here: t, there: server, last: t });
            s.last = t;
        }
        self.seen.retain(|_, by| {
            by.retain(|_, s| t - s.last < FORGET_SECS);
            !by.is_empty()
        });
        self.cases = cases.to_vec();
        self.order = order.cloned();
        self.server = server;
    }

    /// When this device will have known about the case for long enough;
    /// `None`: it has. A case or cause it never heard of starts now.
    pub fn notice_ends(&self, id: &str, cause: &str, t: i64) -> Option<i64> {
        let need = notice_secs(cause);
        let Some(s) = self.seen.get(id).and_then(|m| m.get(cause)) else { return Some(t + need) };
        let here = s.here + need;
        // As of the last check-in: until the next one nobody but this
        // device's own clock says that more time has passed.
        let there = need - (self.server - s.there);
        (t < here || there > 0).then(|| here.max(s.last + there).max(t + 1))
    }

    /// What the user is told about: not the cases that are only tried out.
    pub fn shown(&self) -> Vec<Shortfall> {
        shown(&self.cases)
    }
}

/// A case is open, or may be: then nothing is deleted but what a person
/// approved, as the user was told. Old versions aren't trimmed for being over
/// the allowance meanwhile (design correction 9.18).
pub fn may_be_open(dir: &Path) -> bool {
    Noted::read(dir).ok().flatten().is_none_or(|n| !n.shown().is_empty())
}

/// Nothing is deleted before this, for any of these cases.
pub fn earliest(cases: &[Shortfall]) -> Option<i64> {
    cases.iter().filter(|c| c.state != shortfall::SETTLING).map(|c| c.not_before).min()
}

pub fn shown(cases: &[Shortfall]) -> Vec<Shortfall> {
    cases.iter().filter(|c| !c.practice).cloned().collect()
}

fn update(dir: &Path, f: impl FnOnce(&mut Noted)) {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let before = match Noted::read(dir) {
        Ok(b) => b,
        Err(e) => {
            // The next check-in says it all again.
            tracing::warn!("not noting what doesn't fit: {e}");
            return;
        }
    };
    let mut n = before.clone().unwrap_or_default();
    f(&mut n);
    if before.as_ref() != Some(&n)
        && let Err(e) = n.save(dir)
    {
        tracing::warn!("saving what doesn't fit: {e:#}");
    }
}

/// Keeps what a check-in said. A notice that can't be saved starts later:
/// nothing is deleted sooner for it.
pub fn after_checkin(dir: &Path, r: &CheckinResponse, t: i64) {
    update(dir, |n| n.heard(&r.shortfalls, r.trim.as_ref(), r.server_time, t));
}

/// What stops this device from planning or deleting for a case, that it can
/// tell without asking anyone (section 4 of the design: checks 3, 8, 9, 10
/// and 12). `None`: nothing.
pub fn waits(state: &State, n: &Noted, c: &Shortfall, st: Option<&Standing>, t: i64) -> Option<(&'static str, Option<i64>)> {
    if let Some(until) = n.notice_ends(&c.id, &c.cause, t) {
        return Some((trim_why::NOTICE, Some(until)));
    }
    let Some(done) = crate::trim::Record::of(state, t) else { return Some((trim_why::BUSY, None)) };
    if let Some(until) = done.recovery_until(t) {
        return Some((trim_why::RECOVERY, Some(until)));
    }
    // Tried out, nothing is deleted: what would happen can be planned
    // before enforcement is switched on.
    if !c.practice && st.and_then(|s| s.credit_enforced) != Some(true) {
        return Some((trim_why::NOT_ENFORCED, None));
    }
    if !lowered_here(state, c) {
        return Some((trim_why::NOT_LOWERED, None));
    }
    done.recent_until(t).map(|until| (trim_why::RECENT_ORDER, Some(until)))
}

/// A choice this device is said to have made, it must know of.
fn lowered_here(state: &State, c: &Shortfall) -> bool {
    c.cause != shortfall::CHOICE
        || c.caused_by.as_deref() != Some(state.config.device_id.as_str())
        // A device that was off for a while reports its change late.
        || state.config.share_lowered_at.is_some_and(|l| l >= c.since - 30 * 86_400)
}

// ------------------------------------------------- before sharing less

/// What the coordinator says about a change, before the user makes it.
#[derive(Debug, PartialEq, Eq)]
pub enum Preview {
    /// The backup still fits, or fits no worse than before.
    Fits,
    Not(SharePreview),
    /// An older coordinator, or no answer.
    Unknown,
}

/// Asks what a change means. `set_bytes`: the space on all of the device's
/// drives after it (`None`: the device goes); `lost_bytes`: how much of what
/// is given up is on drives that are away.
pub async fn preview(c: &Coordinator, device_id: &str, set_bytes: Option<u64>, lost_bytes: u64) -> Preview {
    let req = SharePreviewRequest { device_id: device_id.to_string(), set_bytes, lost_bytes };
    match c.send::<_, SharePreview>("POST", "/v0/share-preview", Some(&req)).await {
        Ok(p) if p.keep_after_bytes >= p.keep_now_bytes || p.used_bytes <= p.keep_after_bytes + trim_slack(p.keep_after_bytes) => {
            Preview::Fits
        }
        Ok(p) => Preview::Not(p),
        Err(_) => Preview::Unknown,
    }
}

impl Preview {
    /// The question's title and text; `None`: nothing to ask. `st`: the
    /// account's standing, for whether new backups really pause.
    pub fn question(&self, st: Option<&Standing>) -> Option<(&'static str, String)> {
        const TITLE: &str = "Your backup won't fit any more";
        match self {
            Preview::Fits => None,
            Preview::Not(p) if p.mode == shortfall_mode::ON => {
                let after = if p.keep_after_bytes == 0 {
                    "After that, your whole backup is deleted for good."
                } else {
                    "After that, what doesn't fit is deleted for good: older versions first, then the largest folders."
                };
                Some((TITLE, format!("You'd share less than your backup needs. You'll have {} days to share more again. {after}", p.days)))
            }
            Preview::Not(_) if st.and_then(|s| s.credit_enforced) == Some(false) => {
                Some((TITLE, "You'd share less than your backup needs. Nothing is deleted, and backups carry on for now.".into()))
            }
            Preview::Not(_) => Some((TITLE, "You'd share less than your backup needs. New backups will pause until you share enough again.".into())),
            Preview::Unknown => Some((
                "Share less space?",
                "If you share less than your backup needs, new backups pause and part of your backup may be deleted after warnings.".into(),
            )),
        }
    }

    /// How many bytes no longer fit, when that means deleting.
    fn over(&self) -> u64 {
        match self {
            Preview::Not(p) if p.mode == shortfall_mode::ON => p.used_bytes.saturating_sub(p.keep_after_bytes),
            _ => 0,
        }
    }

    /// What to say under [`Self::folders`] when some are marked.
    pub const OTHERS_TOO: &str = "Folders can share stored data, so others may have to go too.";

    /// This device's folders, largest first, with their size and whether
    /// they are likely to go. Likely, no more: what really goes is worked
    /// out later, from every computer's folders.
    pub fn folders(&self, state: &State) -> Vec<(String, u64, bool)> {
        let statuses = crate::autobackup::Statuses::load(state);
        let mut v: Vec<(String, u64)> = state
            .config
            .folders
            .iter()
            .filter_map(|f| {
                let st = statuses.folders.get(&crate::autobackup::folder_key(&f.path))?;
                st.last_ok.map(|_| (crate::autobackup::shown_path(&f.path), st.bytes))
            })
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut over = self.over();
        v.into_iter()
            .map(|(name, bytes)| {
                let may = over > 0;
                over = over.saturating_sub(bytes.max(1));
                (name, bytes, may)
            })
            .collect()
    }
}

// -------------------------------------------------------- open cases

/// The open cases in words: for each a title, and what happens when. Several
/// can be open at once, so each names the earliest date of all. `date` writes
/// a time as the app or the command shows it.
pub fn describe_all(cases: &[Shortfall], t: i64, date: &dyn Fn(i64) -> String) -> Vec<(String, String)> {
    let first = earliest(cases);
    cases.iter().map(|c| describe(&Shortfall { not_before: first.unwrap_or(c.not_before), ..c.clone() }, t, date)).collect()
}

fn describe(c: &Shortfall, t: i64, date: &dyn Fn(i64) -> String) -> (String, String) {
    let whole = c.keep_bytes == 0;
    let what = if whole { "Your whole backup" } else { "What doesn't fit" };
    let order = if whole { "" } else { " Older versions go first, then the largest folders." };
    let why = match c.cause.as_str() {
        shortfall::CHOICE => "You share less space than your backup needs.",
        // Unplugged, broken, removed, or an older app that shares less.
        shortfall::FAULT => "Some of the space you shared isn't there any more, so you share less than your backup needs. If a computer or drive is off, unplugged or broken, connect it or share the same space somewhere else.",
        _ => "You share less space than your backup needs.",
    };
    // Long past: a person looks at it first, whenever that is.
    let not_before = if c.not_before > t { format!("but not before {}", date(c.not_before)) } else { "once we have checked it".to_string() };
    let text = match c.state.as_str() {
        shortfall::SETTLING => {
            let what = if whole { "Your backup was deleted" } else { "What no longer fit is being deleted" };
            return (what.into(), "It no longer fit the space you share. The space comes back over the next few days.".into());
        }
        shortfall::NO_KEY => format!(
            "{why} None of your computers that back up is connected. If none of them connects, your whole backup is deleted, {not_before}."
        ),
        shortfall::HOLD => {
            let wait = match c.waiting_for.as_deref() {
                Some(trim_why::EMAIL) => " Confirm your email address, so we can warn you.",
                Some(trim_why::NOT_READY) => " Update Sparepact on your computers that back up.",
                Some(trim_why::DEVICE_AWAY) => " One of your computers that back up is away.",
                _ => "",
            };
            format!("{why} Nothing is deleted for now.{wait} Share more space to keep it all.")
        }
        _ if c.kept_at.is_some() && c.waiting_for.as_deref() == Some(trim_why::PLAN) => format!(
            "{why} Your choice of what to keep is saved, and a new plan is being made. {what} is deleted for good, {not_before}."
        ),
        _ => format!("{why} {what} is deleted for good, {not_before}.{order} To keep it all, share more space."),
    };
    ("Your backup no longer fits".into(), text)
}

/// The answer to "It wasn't me": when the first thing can be deleted, unless
/// that is over already (a fault that is due).
pub fn not_before(first: i64, t: i64, date: &dyn Fn(i64) -> String) -> String {
    if first > t { format!("Nothing is deleted before {}.", date(first)) } else { "What doesn't fit is deleted only once we have checked it.".into() }
}

fn path(c: &Shortfall, call: &str) -> Result<String> {
    // It goes into a path: only as the coordinator makes them.
    if !sparepact_protocol::is_hex_id(&c.id, 8) {
        bail!("this case can't be changed from here");
    }
    Ok(format!("/v0/shortfalls/{}/{call}", c.id))
}

/// "It wasn't me": gives the account longer, once. Returns when the first
/// thing can be deleted now: it counts for every open choice (design
/// correction 9.17), but a fault may be due sooner.
pub async fn not_me(coord: &Coordinator, dir: &Path, c: &Shortfall) -> Result<i64> {
    let now: Shortfall = coord.send::<(), _>("POST", &path(c, "dispute")?, None).await?;
    let all = match coord.get::<sparepact_protocol::AccountStatus>("/v0/account").await {
        Ok(a) => a.shortfalls,
        Err(_) => return Ok(now.not_before),
    };
    // The next check-in says the same; until then the pages use this.
    update(dir, |n| n.cases = all.clone());
    Ok(earliest(&shown(&all)).unwrap_or(now.not_before))
}

/// Sends which folders to keep longest to every open case: each is planned
/// with its own choice, and one that didn't get it would delete what the user
/// chose to keep. The error says what to tell the user.
pub async fn keep_everywhere(coord: &Coordinator, dir: &Path, cases: &[Shortfall], tags: &[String]) -> std::result::Result<(), String> {
    let mut failed = Vec::new();
    for c in cases {
        if let Err(e) = keep(coord, dir, c, tags.to_vec()).await {
            failed.push(e);
        }
    }
    let Some(e) = failed.last() else { return Ok(()) };
    let why = crate::coord::plain(e);
    let some = failed.len() < cases.len();
    Err(match (some, failed.iter().all(crate::coord::said_no)) {
        // Refused, for example because it was chosen often enough: trying
        // again doesn't help.
        (false, true) => format!("Not saved: {why}"),
        (true, true) => format!("Saved for a part only, so what you chose may still be deleted: {why}"),
        (false, false) => format!("Not saved, please try again: {why}"),
        (true, false) => format!("Saved for a part only, please save it again: {why}"),
    })
}

/// Which folders (by tag) to keep longest; replaces the earlier choice.
async fn keep(coord: &Coordinator, dir: &Path, c: &Shortfall, tags: Vec<String>) -> Result<()> {
    let k = KeepLast { tags };
    k.check()?;
    coord.send_empty("POST", &path(c, "keep")?, Some(&k)).await?;
    update(dir, |n| n.cases.iter_mut().filter(|x| x.id == c.id).for_each(|x| x.keep_last = k.tags.clone()));
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sparepact_protocol::auth::DeviceKey;

    const DAY: i64 = 86_400;

    pub(crate) fn case(cause: &str) -> Shortfall {
        Shortfall {
            id: "5a".repeat(8),
            cause: cause.into(),
            state: shortfall::OPEN.into(),
            since: 1_000_000,
            not_before: 1_000_000 + 3 * DAY,
            used_bytes: 500,
            keep_bytes: 300,
            ..Default::default()
        }
    }

    pub(crate) fn enforced() -> Standing {
        Standing { credit_enforced: Some(true), ..Default::default() }
    }

    /// Three days for a choice, thirty for a fault, both by this device's
    /// clock and the coordinator's.
    #[test]
    fn the_notice_is_this_devices_own() {
        let (choice, fault) = (case(shortfall::CHOICE), case(shortfall::FAULT));
        let mut n = Noted::default();
        let t = 2_000_000;
        assert!(n.notice_ends(&choice.id, shortfall::CHOICE, t).is_some(), "never heard of it");
        n.heard(std::slice::from_ref(&choice), None, t + 5, t);
        // Heard again: the first time counts.
        n.heard(std::slice::from_ref(&choice), None, t + DAY + 5, t + DAY);
        assert_eq!(n.notice_ends(&choice.id, shortfall::CHOICE, t + 3 * DAY - 1), Some(t + 3 * DAY));
        n.heard(std::slice::from_ref(&choice), None, t + 3 * DAY + 5, t + 3 * DAY);
        assert_eq!(n.notice_ends(&choice.id, shortfall::CHOICE, t + 3 * DAY), None);
        // It becomes a fault: thirty days from when that was heard.
        n.heard(std::slice::from_ref(&fault), None, t + 3 * DAY + 5, t + 3 * DAY);
        assert_eq!(n.notice_ends(&fault.id, shortfall::FAULT, t + 4 * DAY), Some(t + 33 * DAY));
        n.heard(std::slice::from_ref(&fault), None, t + 33 * DAY + 5, t + 33 * DAY);
        assert_eq!(n.notice_ends(&fault.id, shortfall::FAULT, t + 33 * DAY), None);
        assert!(n.notice_ends("other", shortfall::CHOICE, t + 99 * DAY).is_some());

        // A clock that starts in 1970 and then jumps.
        let mut n = Noted::default();
        n.heard(std::slice::from_ref(&choice), None, t, 60);
        n.heard(std::slice::from_ref(&choice), None, t + 60, t + 60);
        assert!(n.notice_ends(&choice.id, shortfall::CHOICE, t + 120).is_some());
        // The clock jumps with no check-in since: nobody else says it's later.
        let mut n = Noted::default();
        n.heard(std::slice::from_ref(&choice), None, t, t);
        assert!(n.notice_ends(&choice.id, shortfall::CHOICE, t + 100 * DAY).is_some());
        // A coordinator that claims a later time.
        let mut n = Noted::default();
        n.heard(std::slice::from_ref(&choice), None, t, t);
        n.heard(std::slice::from_ref(&choice), None, t + 100 * DAY, t + 60);
        assert!(n.notice_ends(&choice.id, shortfall::CHOICE, t + 120).is_some());
    }

    #[test]
    fn a_device_says_what_it_waits_for() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = State::create(tmp.path(), crate::state::tests::cfg(), &DeviceKey::generate(), None).unwrap();
        let c = case(shortfall::CHOICE);
        let t = c.since;
        let mut n = Noted::default();
        n.heard(std::slice::from_ref(&c), None, t, t);
        let st = enforced();
        let later = t + 5 * DAY;
        assert_eq!(waits(&state, &n, &c, Some(&st), t + 60), Some((trim_why::NOTICE, Some(t + 3 * DAY))));
        n.heard(std::slice::from_ref(&c), None, later, later);
        assert_eq!(waits(&state, &n, &c, Some(&st), later), None);
        // Credit not enforced, or not known to be.
        let off = Standing { credit_enforced: Some(false), ..Default::default() };
        for s in [None, Some(&off), Some(&Standing::default())] {
            assert_eq!(waits(&state, &n, &c, s, later), Some((trim_why::NOT_ENFORCED, None)));
        }
        let practice = Shortfall { practice: true, ..c.clone() };
        assert_eq!(waits(&state, &n, &practice, Some(&off), later), None, "nothing is deleted: it can be planned");
        // Said to be this device's choice.
        let mine = Shortfall { caused_by: Some(state.config.device_id.clone()), ..c.clone() };
        assert_eq!(waits(&state, &n, &mine, Some(&st), later), Some((trim_why::NOT_LOWERED, None)));
        state.config.share_lowered_at = Some(t - 60);
        assert_eq!(waits(&state, &n, &mine, Some(&st), later), None);
        state.config.share_lowered_at = Some(t - 40 * DAY);
        assert!(waits(&state, &n, &mine, Some(&st), later).is_some(), "an old change isn't this one");
    }

    #[test]
    fn check_ins_are_kept_and_practice_is_not_shown() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r: CheckinResponse =
            serde_json::from_str(r#"{"server_time":50,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#).unwrap();
        r.shortfalls = vec![case(shortfall::FAULT), Shortfall { id: "66".repeat(8), practice: true, ..case(shortfall::CHOICE) }];
        after_checkin(tmp.path(), &r, 40);
        let n = Noted::load(tmp.path());
        assert_eq!((n.cases.len(), n.shown().len(), n.server), (2, 1, 50));
        assert!(may_be_open(tmp.path()));
        assert_eq!(n.shown()[0].cause, shortfall::FAULT);
        // Closed: not shown, but since when it was known is kept.
        r.shortfalls.clear();
        after_checkin(tmp.path(), &r, 50);
        let n = Noted::load(tmp.path());
        assert!(n.cases.is_empty() && n.seen.len() == 2);
        assert!(!may_be_open(tmp.path()));
        std::fs::write(tmp.path().join(FILE), "{").unwrap();
        assert!(may_be_open(tmp.path()), "damaged: it can't be ruled out");
    }

    fn not(mode: &str, keep: u64, cause: &str, days: u32) -> Preview {
        Preview::Not(SharePreview { used_bytes: 500, keep_now_bytes: 500, keep_after_bytes: keep, mode: mode.into(), cause: cause.into(), days })
    }

    #[test]
    fn the_question_says_what_really_happens() {
        let (on, off) = (enforced(), Standing { credit_enforced: Some(false), ..Default::default() });
        let q = |p: &Preview, st| p.question(st).unwrap().1;
        assert!(Preview::Fits.question(Some(&on)).is_none());
        let part = q(&not(shortfall_mode::ON, 300, shortfall::CHOICE, 3), Some(&on));
        assert!(part.contains("have 3 days") && part.contains("older versions first, then the largest folders"), "{part}");
        assert!(q(&not(shortfall_mode::ON, 0, shortfall::FAULT, 45), Some(&on)).contains("45 days to share more again. After that, your whole backup"));
        for mode in [shortfall_mode::OFF, shortfall_mode::PRACTICE] {
            let t = q(&not(mode, 0, shortfall::CHOICE, 3), Some(&on));
            assert!(t.contains("New backups will pause") && !t.contains("deleted for good"), "{t}");
            assert!(q(&not(mode, 0, shortfall::CHOICE, 3), Some(&off)).contains("backups carry on"), "they don't pause without enforcement");
        }
        assert!(q(&Preview::Unknown, None).contains("may be deleted after warnings"));
    }

    /// The question before sharing less, as different coordinators answer.
    #[tokio::test]
    async fn the_preview_asks_only_when_the_backup_stops_fitting() {
        use axum::http::{HeaderMap, StatusCode};
        use sparepact_protocol::auth::{HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE};
        let ask = |status: u16, reply: serde_json::Value| async move {
            let key = std::sync::Arc::new(DeviceKey::generate());
            let k = key.clone();
            let app = axum::Router::new().fallback(move |h: HeaderMap| {
                let (k, reply) = (k.clone(), reply.to_string());
                async move {
                    let get = |n: &str| h.get(n).unwrap().to_str().unwrap().to_string();
                    let sig = k.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), "POST", "/v0/share-preview", status, reply.as_bytes());
                    (StatusCode::from_u16(status).unwrap(), [(HDR_RESPONSE_SIGNATURE, sig)], reply)
                }
            });
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            let c = Coordinator::new(&base, DeviceKey::generate()).with_pinned(Some(key.device_id()));
            preview(&c, "d", Some(1), 0).await
        };
        let reply = |used: u64, now: u64, after: u64| {
            serde_json::json!({"used_bytes": used, "keep_now_bytes": now, "keep_after_bytes": after, "mode": "on", "cause": "choice", "days": 3})
        };
        let gb = 1_000_000_000;
        assert!(matches!(ask(200, reply(5 * gb, 6 * gb, 4 * gb)).await, Preview::Not(_)));
        assert_eq!(ask(200, reply(5 * gb, 6 * gb, 5 * gb)).await, Preview::Fits);
        assert_eq!(ask(200, reply(5 * gb, 6 * gb, 5 * gb - 1000)).await, Preview::Fits, "within the slack");
        assert_eq!(ask(200, reply(5 * gb, 3 * gb, 3 * gb)).await, Preview::Fits, "too much already, but not because of this");
        assert_eq!(ask(404, serde_json::json!({"error": "no such call"})).await, Preview::Unknown);
    }

    /// Marked as likely to go: the largest folders, until enough is covered.
    #[test]
    fn the_preview_marks_the_largest_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = State::create(tmp.path(), crate::state::tests::cfg(), &DeviceKey::generate(), None).unwrap();
        let mut st = crate::autobackup::Statuses::default();
        for (p, bytes) in [("/a", 100), ("/b", 300), ("/c", 50)] {
            state.config.folders.push(crate::autobackup::FolderConfig::new(p.into()));
            st.folders.insert(p.into(), crate::autobackup::FolderStatus { last_ok: Some(1), bytes, ..Default::default() });
        }
        st.save(&state).unwrap();
        let of = |p: Preview| p.folders(&state).into_iter().map(|(n, _, may)| (n, may)).collect::<Vec<_>>();
        let f = |a, b, c| vec![("/b".to_string(), a), ("/a".to_string(), b), ("/c".to_string(), c)];
        assert_eq!(of(not(shortfall_mode::ON, 300, shortfall::CHOICE, 3)), f(true, false, false));
        assert_eq!(of(not(shortfall_mode::ON, 150, shortfall::CHOICE, 3)), f(true, true, false));
        assert_eq!(of(not(shortfall_mode::PRACTICE, 0, shortfall::CHOICE, 3)), f(false, false, false), "nothing is deleted");
    }

    #[test]
    fn a_case_in_words() {
        let date = |t: i64| format!("day {}", t / DAY);
        let d = |c: &Shortfall| describe(c, 5 * DAY, &date).1;
        let c = Shortfall { not_before: 9 * DAY, ..case(shortfall::CHOICE) };
        assert!(d(&c).contains("but not before day 9. Older versions go first"), "{}", d(&c));
        assert!(describe(&c, 10 * DAY, &date).1.contains("once we have checked it"), "no date that is long past");
        let fault = Shortfall { not_before: 7 * DAY, cause: shortfall::FAULT.into(), ..c.clone() };
        let all = describe_all(&[c.clone(), fault], 5 * DAY, &date);
        assert!(all.iter().all(|(_, t)| t.contains("not before day 7") && !t.contains("day 9")), "{all:?}");
        let settling = Shortfall { state: shortfall::SETTLING.into(), not_before: 2 * DAY, ..c.clone() };
        assert_eq!(earliest(&[settling.clone(), c.clone()]), Some(9 * DAY), "that one is done with its date");
        assert!(describe(&settling, 5 * DAY, &date).0.contains("What no longer fit"));
        assert_eq!(describe(&Shortfall { keep_bytes: 0, ..settling }, 5 * DAY, &date).0, "Your backup was deleted");
        assert!(d(&Shortfall { cause: shortfall::FAULT.into(), ..c.clone() }).starts_with("Some of the space you shared isn't there"));
        let whole = d(&Shortfall { keep_bytes: 0, ..c.clone() });
        assert!(whole.contains("Your whole backup is deleted") && !whole.contains("Older versions"), "{whole}");
        let hold = d(&Shortfall { state: shortfall::HOLD.into(), waiting_for: Some("new_code".into()), ..c.clone() });
        assert!(hold.contains("Nothing is deleted for now"), "a code from later gets the general text: {hold}");
        let kept = d(&Shortfall { state: shortfall::DUE.into(), kept_at: Some(1), waiting_for: Some(trim_why::PLAN.into()), ..c.clone() });
        assert!(kept.contains("Your choice of what to keep is saved"), "{kept}");
    }

    #[test]
    fn a_forged_case_id_never_reaches_a_path() {
        let c = Shortfall { id: "../account".into(), ..case(shortfall::CHOICE) };
        assert!(path(&c, "keep").is_err());
        assert_eq!(path(&case(shortfall::CHOICE), "keep").unwrap(), format!("/v0/shortfalls/{}/keep", "5a".repeat(8)));
    }
}

//! Bandwidth limits with a schedule (docs/research/bandwidth-limits.md).
//!
//! One upload and one download limit for all of Sparepact's traffic on the
//! device, plus up to four time rules. Inside a limit, other people's
//! transfers (serving pieces to their restores, receiving their backups' pieces)
//! go first. This device's own background work (backups, repair, moves) gets
//! what's left, but never less than a small share, so its half-uploaded
//! blocks don't outlive the coordinator's 1-hour window. Restores the user
//! starts aren't limited. While donating, a limit can't go below 2 Mbps
//! (1 Mbps otherwise).
//!
//! Each process has one limiter (the service, or a one-off command such as
//! `backup`), so a command run by hand while the service runs can add to the
//! service's traffic.

use std::{
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, bail};
use chrono::{Datelike, Local, NaiveDateTime, Timelike, Weekday};
use serde::{Deserialize, Serialize};
// Tokio's clock, so tests can run the limiter on paused time.
use tokio::time::Instant;

use crate::state::State;

pub const MAX_RULES: usize = 4;
/// The lowest limit while donating: below it, every restore and backup that
/// needs this device's pieces crawls.
pub const FLOOR_DONATING_KBPS: u32 = 2_000;
/// The lowest limit otherwise: a 64 MB block's pieces must reach their
/// donors within the coordinator's 1-hour window.
pub const FLOOR_KBPS: u32 = 1_000;
const MAX_KBPS: u32 = 10_000_000;
/// This device's own work keeps at least this share while others are served.
const OWN_SHARE: f64 = 0.15;

/// Kilobits per second (1 Mbps = 1000); none: unlimited.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_kbps: Option<u32>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Days {
    Everyday,
    Weekdays,
    Weekends,
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Days {
    pub const ALL: [Days; 10] = [
        Days::Everyday,
        Days::Weekdays,
        Days::Weekends,
        Days::Mon,
        Days::Tue,
        Days::Wed,
        Days::Thu,
        Days::Fri,
        Days::Sat,
        Days::Sun,
    ];

    /// The name used in forms and on the command line.
    pub fn key(self) -> &'static str {
        match self {
            Days::Everyday => "everyday",
            Days::Weekdays => "weekdays",
            Days::Weekends => "weekends",
            Days::Mon => "mon",
            Days::Tue => "tue",
            Days::Wed => "wed",
            Days::Thu => "thu",
            Days::Fri => "fri",
            Days::Sat => "sat",
            Days::Sun => "sun",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Days::Everyday => "every day",
            Days::Weekdays => "weekdays",
            Days::Weekends => "weekends",
            Days::Mon => "Mondays",
            Days::Tue => "Tuesdays",
            Days::Wed => "Wednesdays",
            Days::Thu => "Thursdays",
            Days::Fri => "Fridays",
            Days::Sat => "Saturdays",
            Days::Sun => "Sundays",
        }
    }

    pub fn parse(s: &str) -> Result<Days> {
        let s = s.trim().to_lowercase().replace([' ', '-'], "");
        let s = s.strip_suffix('s').filter(|t| t.len() >= 6).unwrap_or(&s); // "mondays"
        Ok(match s {
            "everyday" | "daily" => Days::Everyday,
            "weekdays" | "weekday" => Days::Weekdays,
            "weekends" | "weekend" => Days::Weekends,
            "mon" | "monday" => Days::Mon,
            "tue" | "tuesday" => Days::Tue,
            "wed" | "wednesday" => Days::Wed,
            "thu" | "thursday" => Days::Thu,
            "fri" | "friday" => Days::Fri,
            "sat" | "saturday" => Days::Sat,
            "sun" | "sunday" => Days::Sun,
            _ => bail!("days must be everyday, weekdays, weekends or a day (mon … sun), not {s:?}"),
        })
    }

    fn includes(self, d: Weekday) -> bool {
        match self {
            Days::Everyday => true,
            Days::Weekdays => !matches!(d, Weekday::Sat | Weekday::Sun),
            Days::Weekends => matches!(d, Weekday::Sat | Weekday::Sun),
            Days::Mon => d == Weekday::Mon,
            Days::Tue => d == Weekday::Tue,
            Days::Wed => d == Weekday::Wed,
            Days::Thu => d == Weekday::Thu,
            Days::Fri => d == Weekday::Fri,
            Days::Sat => d == Weekday::Sat,
            Days::Sun => d == Weekday::Sun,
        }
    }
}

/// A time rule. Times are minutes after midnight, local time ("HH:MM" in
/// config.json). A rule whose `to` is earlier than its `from` runs overnight
/// and belongs to the day it starts on: "weekdays 22:00–06:00" covers Friday
/// night into Saturday morning.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    pub days: Days,
    #[serde(with = "hhmm")]
    pub from: u16,
    #[serde(with = "hhmm")]
    pub to: u16,
    #[serde(flatten)]
    pub rate: Rate,
}

impl Rule {
    fn covers(&self, today: Weekday, m: u16) -> bool {
        if self.from < self.to {
            self.days.includes(today) && self.from <= m && m < self.to
        } else {
            (self.days.includes(today) && m >= self.from) || (self.days.includes(today.pred()) && m < self.to)
        }
    }

    pub fn describe(&self) -> String {
        format!("{} {}–{}: {}", self.days.label(), clock(self.from), clock(self.to), rate_text(self.rate))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    #[serde(default)]
    pub normal: Rate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

impl Limits {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The limits set for local time `t`: the first rule that covers it, else
    /// the normal limits.
    pub fn at(&self, t: NaiveDateTime) -> Rate {
        let m = (t.hour() * 60 + t.minute()) as u16;
        self.rules.iter().find(|r| r.covers(t.weekday(), m)).map_or(self.normal, |r| r.rate)
    }

    /// When the limits next change (within a week), and to what.
    pub fn next_change(&self, t: NaiveDateTime) -> Option<(NaiveDateTime, Rate)> {
        let now = self.at(t);
        let start = t.with_second(0)?.with_nanosecond(0)?;
        (1..=7 * 1440)
            .map(|i| start + chrono::Duration::minutes(i))
            .find_map(|u| Some(self.at(u)).filter(|r| *r != now).map(|r| (u, r)))
    }
}

fn clock(m: u16) -> String {
    format!("{:02}:{:02}", m / 60, m % 60)
}

fn parse_clock(s: &str) -> Result<u16> {
    let (h, m) = s.trim().split_once(':').unwrap_or((s.trim(), "0"));
    match (h.parse::<u16>(), m.parse::<u16>()) {
        (Ok(h), Ok(m)) if h < 24 && m < 60 => Ok(h * 60 + m),
        (Ok(24), Ok(0)) => Ok(0), // "to 24:00": midnight
        _ => bail!("a time is HH:MM (00:00 to 23:59), not {s:?}"),
    }
}

mod hhmm {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(m: &u16, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::clock(*m))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
        super::parse_clock(&String::deserialize(d)?).map_err(D::Error::custom)
    }
}

/// "5 Mbps", "2.5 Mbps" or "unlimited".
pub fn mbps(k: Option<u32>) -> String {
    match k {
        None => "unlimited".into(),
        Some(k) if k % 1000 == 0 => format!("{} Mbps", k / 1000),
        Some(k) => format!("{} Mbps", (k as f64 / 1000.0 * 10.0).round() / 10.0),
    }
}

/// A limit as typed: blank, "unlimited" or "none" is no limit; else Mbps.
pub fn parse_mbps(s: &str) -> Result<Option<u32>> {
    let s = s.trim().trim_end_matches("Mbps").trim_end_matches("mbps").trim();
    if s.is_empty() || s.eq_ignore_ascii_case("unlimited") || s.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let v: f64 = s.parse().map_err(|_| anyhow::anyhow!("a limit is a number of Mbps, or blank for unlimited"))?;
    if !v.is_finite() || v <= 0.0 {
        bail!("a limit must be above 0 (leave it blank for unlimited)");
    }
    Ok(Some((v * 1000.0).round().min(MAX_KBPS as f64) as u32))
}

pub fn rate_text(r: Rate) -> String {
    match (r.up_kbps, r.down_kbps) {
        (None, None) => "unlimited".into(),
        (Some(u), None) => format!("{} up", mbps(Some(u))),
        (None, Some(d)) => format!("{} down", mbps(Some(d))),
        (Some(u), Some(d)) => format!("{} up, {} down", mbps(Some(u)), mbps(Some(d))),
    }
}

pub fn floor_kbps(donating: bool) -> u32 {
    if donating { FLOOR_DONATING_KBPS } else { FLOOR_KBPS }
}

/// The floor also applies at run time: a device can start donating after
/// its limits were saved.
pub fn with_floor(r: Rate, donating: bool) -> Rate {
    let f = floor_kbps(donating);
    Rate { up_kbps: r.up_kbps.map(|k| k.max(f)), down_kbps: r.down_kbps.map(|k| k.max(f)) }
}

/// "Limited to 5 Mbps up until 18:00, then unlimited."
pub fn describe(limits: &Limits, donating: bool, t: NaiveDateTime) -> String {
    let now = with_floor(limits.at(t), donating);
    let head = if now == Rate::default() { "Unlimited".to_string() } else { format!("Limited to {}", rate_text(now)) };
    match limits.next_change(t) {
        Some((u, r)) => {
            let when = if u.date() == t.date() { u.format("%H:%M").to_string() } else { u.format("%a %H:%M").to_string() };
            format!("{head} until {when}, then {}", rate_text(with_floor(r, donating)))
        }
        None => head,
    }
}

pub fn describe_now(limits: &Limits, donating: bool) -> String {
    describe(limits, donating, Local::now().naive_local())
}

fn check_rate(r: Rate, donating: bool) -> Result<()> {
    let f = floor_kbps(donating);
    if r.up_kbps.into_iter().chain(r.down_kbps).any(|k| k < f) {
        if donating {
            bail!(
                "while this device shares space, a limit can't be below {} (it would slow down every restore and backup that needs its data)",
                mbps(Some(f))
            );
        }
        bail!("a limit can't be below {} (a backup's pieces must reach their donors within an hour)", mbps(Some(f)));
    }
    Ok(())
}

fn save(state: &State) -> Result<()> {
    state.save_config()?;
    apply(&state.config.limits, state.config.can_donate);
    Ok(())
}

pub fn set_normal(state: &mut State, rate: Rate) -> Result<String> {
    check_rate(rate, state.config.can_donate)?;
    state.config.limits.normal = rate;
    save(state)?;
    Ok(format!("Normal limits: {}.", rate_text(rate)))
}

pub fn add_rule(state: &mut State, days: Days, from: &str, to: &str, rate: Rate) -> Result<String> {
    let (from, to) = (parse_clock(from)?, parse_clock(to)?);
    if from == to {
        bail!("a rule needs different start and end times (for all day, set the normal limits)");
    }
    if rate == Rate::default() && state.config.limits.normal == Rate::default() {
        bail!("give the rule an upload or download limit (outside the rules there's no limit already)");
    }
    check_rate(rate, state.config.can_donate)?;
    if state.config.limits.rules.len() >= MAX_RULES {
        bail!("there can be at most {MAX_RULES} time rules; remove one first");
    }
    let rule = Rule { days, from, to, rate };
    let text = rule.describe();
    state.config.limits.rules.push(rule);
    save(state)?;
    Ok(format!("Added: {text}."))
}

/// `n` counts from 1, as shown.
pub fn remove_rule(state: &mut State, n: usize) -> Result<String> {
    if n == 0 || n > state.config.limits.rules.len() {
        bail!("there's no rule {n}");
    }
    let r = state.config.limits.rules.remove(n - 1);
    save(state)?;
    Ok(format!("Removed: {}.", r.describe()))
}

// ------------------------------------------------------------ the limiter

/// Whose transfer this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// Other people's: serving pieces, receiving them. Go first.
    Others,
    /// This device's background work: backups, repair, moves.
    Own,
    /// Restores the user started: not limited.
    Free,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
}

/// A rate limiter that hands out time slots: each chunk reserves the time
/// the link needs for it at the current rate, and waits for its slot.
pub struct Bucket {
    /// Bytes per second; 0: unlimited. Read on every chunk, so a change
    /// applies mid-transfer.
    bps: AtomicU64,
    s: Mutex<Slots>,
}

struct Slots {
    /// When the link is next free.
    next_free: Option<Instant>,
    /// Bytes this device's own work may still send while others are busy.
    own_credit: f64,
}

/// How far behind "now" the link may be counted free: a short burst after
/// a quiet moment.
const BURST: Duration = Duration::from_millis(200);
const OWN_CREDIT_MAX: f64 = 512.0 * 1024.0;

impl Bucket {
    pub const fn new() -> Self {
        Self { bps: AtomicU64::new(0), s: Mutex::new(Slots { next_free: None, own_credit: 0.0 }) }
    }

    pub fn set_kbps(&self, k: Option<u32>) {
        self.bps.store(k.map_or(0, |k| u64::from(k) * 1000 / 8), Ordering::Relaxed);
    }

    pub fn limited(&self) -> bool {
        self.bps.load(Ordering::Relaxed) != 0
    }

    /// Waits until `n` bytes may pass. Others always get the next slot;
    /// this device's own work takes one only when the link is idle, or from
    /// the share it earns while others are busy.
    pub async fn take(&self, lane: Lane, n: usize) {
        if lane == Lane::Free {
            return;
        }
        loop {
            let bps = self.bps.load(Ordering::Relaxed);
            if bps == 0 {
                return;
            }
            let wait = {
                let mut s = self.s.lock().unwrap();
                let now = Instant::now();
                let earliest = now.checked_sub(BURST).unwrap_or(now);
                let start = s.next_free.map_or(earliest, |t| t.max(earliest));
                let cost = Duration::from_secs_f64(n as f64 / bps as f64);
                let idle = start <= now;
                match lane {
                    Lane::Others => {
                        s.own_credit = (s.own_credit + n as f64 * OWN_SHARE / (1.0 - OWN_SHARE)).min(OWN_CREDIT_MAX);
                        s.next_free = Some(start + cost);
                        Ok(start.saturating_duration_since(now))
                    }
                    _ if idle || s.own_credit >= n as f64 => {
                        if !idle {
                            s.own_credit -= n as f64;
                        }
                        s.next_free = Some(start + cost);
                        Ok(start.saturating_duration_since(now))
                    }
                    _ => Err(start.saturating_duration_since(now)),
                }
            };
            match wait {
                Ok(d) => {
                    if !d.is_zero() {
                        tokio::time::sleep(d).await;
                    }
                    return;
                }
                // Own work: wait for the backlog to clear (or a share), then try again.
                Err(d) => tokio::time::sleep(d.clamp(Duration::from_millis(5), Duration::from_millis(50))).await,
            }
        }
    }
}

impl Default for Bucket {
    fn default() -> Self {
        Self::new()
    }
}

static UP: Bucket = Bucket::new();
static DOWN: Bucket = Bucket::new();
static CURRENT: Mutex<Option<(Limits, bool)>> = Mutex::new(None);
/// A cap an admin set on this device (crate::controls), while it lasts.
static CAP: Mutex<Option<Rate>> = Mutex::new(None);

/// Sparepact's cap from now on (`None`: no cap).
pub fn set_cap(cap: Option<Rate>) {
    *CAP.lock().unwrap() = cap;
    refresh();
}

/// Sparepact's cap in force in this process.
pub fn cap() -> Option<Rate> {
    *CAP.lock().unwrap()
}

/// The lower of two limits in each direction (`None`: unlimited).
pub fn lower(a: Rate, b: Rate) -> Rate {
    let low = |x: Option<u32>, y: Option<u32>| match (x, y) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    };
    Rate { up_kbps: low(a.up_kbps, b.up_kbps), down_kbps: low(a.down_kbps, b.down_kbps) }
}

/// The rate in force: the user's limits, lowered by Sparepact's cap, never
/// below the floor (a capped donor still serves restores).
pub fn effective(own: Rate, cap: Option<Rate>, donating: bool) -> Rate {
    with_floor(cap.map_or(own, |c| lower(own, c)), donating)
}

fn bucket(dir: Dir) -> &'static Bucket {
    match dir {
        Dir::Up => &UP,
        Dir::Down => &DOWN,
    }
}

/// Bytes this device has sent of its own pieces (backups), ever: a run's
/// share is the difference from its start (the app's live progress).
static OWN_SENT: AtomicU64 = AtomicU64::new(0);

pub fn own_sent() -> u64 {
    OWN_SENT.load(Ordering::Relaxed)
}

pub fn count_own_sent(n: usize) {
    OWN_SENT.fetch_add(n as u64, Ordering::Relaxed);
}

/// Bytes of this device's own pieces handed over for upload, ever: with
/// [`own_sent`], how much of what a run has queued is still to go.
static OWN_QUEUED: AtomicU64 = AtomicU64::new(0);

pub fn own_queued() -> u64 {
    OWN_QUEUED.load(Ordering::Relaxed)
}

pub fn count_own_queued(n: u64) {
    OWN_QUEUED.fetch_add(n, Ordering::Relaxed);
}

/// Bytes of this device's own pieces received (restores and browsing, at
/// full speed or not), ever: a restore's download speed, as the app shows
/// it, comes from the difference over time.
static OWN_RECEIVED: AtomicU64 = AtomicU64::new(0);

pub fn own_received() -> u64 {
    OWN_RECEIVED.load(Ordering::Relaxed)
}

pub fn count_own_received(n: usize) {
    OWN_RECEIVED.fetch_add(n as u64, Ordering::Relaxed);
}

/// Waits until `n` bytes may pass in direction `dir`.
pub async fn take(dir: Dir, lane: Lane, n: usize) {
    bucket(dir).take(lane, n).await
}

/// Whether this process limits `dir` right now.
pub fn limited(dir: Dir) -> bool {
    bucket(dir).limited()
}

/// Uses these limits from now on (and re-applies them as the clock moves).
pub fn apply(limits: &Limits, donating: bool) {
    *CURRENT.lock().unwrap() = Some((limits.clone(), donating));
    refresh();
}

fn refresh() {
    let r = now_rate();
    UP.set_kbps(r.up_kbps);
    DOWN.set_kbps(r.down_kbps);
}

/// The limits that apply in this process now (the floor included).
pub fn now_rate() -> Rate {
    let current = CURRENT.lock().unwrap().clone();
    let cap = cap();
    current.map_or_else(|| effective(Rate::default(), cap, false), |(l, d)| effective(l.at(Local::now().naive_local()), cap, d))
}

/// Keeps this process's limiter on the device's limits: re-reads them from
/// `config.json` (another process may change them) and follows the clock.
pub fn start(dir: PathBuf) {
    tokio::spawn(async move {
        loop {
            if let Ok(s) = State::load(&dir) {
                // Not readable now: the cap stays as it was.
                if let Ok(c) = crate::controls::Controls::read(&dir) {
                    *CAP.lock().unwrap() = c.cap_rate(chrono::Utc::now().timestamp());
                }
                apply(&s.config.limits, s.config.can_donate);
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use chrono::NaiveDate;

    use super::*;

    fn at(d: u32, hm: &str) -> NaiveDateTime {
        // 2026-10-05 is a Monday.
        NaiveDate::from_ymd_opt(2026, 10, d).unwrap().and_hms_opt(0, 0, 0).unwrap()
            + chrono::Duration::minutes(i64::from(parse_clock(hm).unwrap()))
    }

    fn rule(days: Days, from: &str, to: &str, up: u32) -> Rule {
        Rule {
            days,
            from: parse_clock(from).unwrap(),
            to: parse_clock(to).unwrap(),
            rate: Rate { up_kbps: Some(up), down_kbps: None },
        }
    }

    #[test]
    fn schedule_rules_overnight_and_order() {
        let l = Limits {
            normal: Rate::default(),
            rules: vec![rule(Days::Weekdays, "07:00", "18:00", 5_000), rule(Days::Weekdays, "22:00", "06:00", 3_000), rule(Days::Everyday, "06:30", "23:00", 9_000)],
        };
        let up = |d, hm| l.at(at(d, hm)).up_kbps;
        assert_eq!(up(5, "06:59"), Some(9_000), "Monday morning: the every-day rule");
        assert_eq!(up(5, "07:00"), Some(5_000), "the first rule that covers it wins");
        assert_eq!(up(5, "18:00"), Some(9_000));
        assert_eq!(up(5, "06:15"), None, "Monday early: Sunday night isn't a weekday night");
        assert_eq!(up(5, "22:30"), Some(3_000));
        assert_eq!(up(10, "05:00"), Some(3_000), "Friday night runs into Saturday morning");
        assert_eq!(up(10, "22:30"), Some(9_000), "Saturday night: no weekday rule");
        assert_eq!(up(11, "05:00"), None, "Sunday early");
    }

    #[test]
    fn describing_and_the_next_change() {
        let l = Limits { normal: Rate::default(), rules: vec![rule(Days::Weekdays, "07:00", "18:00", 5_000)] };
        assert_eq!(describe(&l, false, at(5, "09:00")), "Limited to 5 Mbps up until 18:00, then unlimited");
        assert_eq!(describe(&l, false, at(9, "19:00")), "Unlimited until Mon 07:00, then 5 Mbps up");
        assert_eq!(describe(&Limits::default(), true, at(5, "09:00")), "Unlimited");
        // The floor while donating, applied at run time too.
        let low = Limits { normal: Rate { up_kbps: Some(1_000), down_kbps: Some(500) }, rules: vec![] };
        assert_eq!(describe(&low, true, at(5, "09:00")), "Limited to 2 Mbps up, 2 Mbps down");
        assert_eq!(describe(&low, false, at(5, "09:00")), "Limited to 1 Mbps up, 1 Mbps down");
    }

    #[test]
    fn parsing_and_config_format() {
        assert_eq!(parse_mbps("").unwrap(), None);
        assert_eq!(parse_mbps("unlimited").unwrap(), None);
        assert_eq!(parse_mbps("2.5").unwrap(), Some(2_500));
        assert_eq!(parse_mbps("10 Mbps").unwrap(), Some(10_000));
        assert!(parse_mbps("0").is_err() && parse_mbps("-3").is_err() && parse_mbps("fast").is_err());
        assert_eq!(mbps(Some(2_500)), "2.5 Mbps");
        assert_eq!(Days::parse("Weekdays").unwrap(), Days::Weekdays);
        assert_eq!(Days::parse("mondays").unwrap(), Days::Mon);
        assert!(parse_clock("24:30").is_err() && parse_clock("7:65").is_err());
        assert_eq!(parse_clock("7").unwrap(), 420);
        let l = Limits { normal: Rate { up_kbps: Some(5_000), down_kbps: None }, rules: vec![rule(Days::Weekends, "22:00", "06:00", 2_000)] };
        let json = serde_json::to_string(&l).unwrap();
        assert_eq!(json, r#"{"normal":{"up_kbps":5000},"rules":[{"days":"weekends","from":"22:00","to":"06:00","up_kbps":2000}]}"#);
        assert_eq!(serde_json::from_str::<Limits>(&json).unwrap(), l);
    }

    #[tokio::test(start_paused = true)]
    async fn the_bucket_keeps_the_rate_and_serves_others_first() {
        // 8 Mbps = 1 MB/s; 64 KB chunks.
        let b = std::sync::Arc::new(Bucket::new());
        b.set_kbps(Some(8_000));
        let t0 = tokio::time::Instant::now();
        for _ in 0..32 {
            b.take(Lane::Own, 64 * 1024).await;
        }
        let secs = t0.elapsed().as_secs_f64();
        assert!((1.8..2.4).contains(&secs), "2 MiB at 1 MB/s took {secs:.2} s");
        // Others and own both busy: own gets about its share, not half.
        let (others, own) = (std::sync::Arc::new(AtomicU64::new(0)), std::sync::Arc::new(AtomicU64::new(0)));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut tasks = Vec::new();
        for (lane, count) in [(Lane::Others, others.clone()), (Lane::Others, others.clone()), (Lane::Own, own.clone()), (Lane::Own, own.clone())] {
            let b = b.clone();
            tasks.push(tokio::spawn(async move {
                while tokio::time::Instant::now() < deadline {
                    b.take(lane, 64 * 1024).await;
                    count.fetch_add(64 * 1024, Ordering::Relaxed);
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let (o, w) = (others.load(Ordering::Relaxed) as f64, own.load(Ordering::Relaxed) as f64);
        let share = w / (o + w);
        assert!((0.10..0.22).contains(&share), "own share {share:.2}");
        assert!(((o + w) / 10.0 / 1e6 - 1.0).abs() < 0.1, "total {:.2} MB/s", (o + w) / 10.0 / 1e6);
        // Unlimited and Free don't wait.
        b.set_kbps(None);
        let t1 = tokio::time::Instant::now();
        b.take(Lane::Own, 1 << 30).await;
        assert!(t1.elapsed() < Duration::from_millis(1));
    }

    #[test]
    fn sparepacts_cap_lowers_the_users_limit_but_never_below_the_floor() {
        let r = |u: Option<u32>, d: Option<u32>| Rate { up_kbps: u, down_kbps: d };
        // No cap: the user's limits.
        assert_eq!(effective(r(Some(8_000), None), None, true), r(Some(8_000), None));
        // The lower of the two, each way; unlimited loses to a cap.
        assert_eq!(effective(r(Some(8_000), None), Some(r(Some(5_000), Some(20_000))), true), r(Some(5_000), Some(20_000)));
        assert_eq!(effective(r(Some(3_000), None), Some(r(Some(5_000), None)), true), r(Some(3_000), None));
        // A cap below the floor is raised to it: 2 Mbps donating, 1 otherwise.
        assert_eq!(effective(r(None, None), Some(r(Some(500), Some(500))), true), r(Some(FLOOR_DONATING_KBPS), Some(FLOOR_DONATING_KBPS)));
        assert_eq!(effective(r(None, None), Some(r(Some(500), None)), false), r(Some(FLOOR_KBPS), None));
    }
}

//! Deleting backups that no longer fit the space the account shares
//! (docs/research/storage-rules.md, roadmap P15.6): this device works out a
//! plan, a person at Sparepact approves it, and the coordinator sends the
//! part that is this device's as a signed order.
//!
//! **What the checks are for.** The coordinator signs every reply already,
//! so an order's signature proves nothing against a hacked one, which could
//! destroy backups without this. The checks below guard against mistakes,
//! stale plans and restored databases, and make sure an order is never a
//! quick way to delete. When in doubt nothing is deleted: a problem that
//! passes is waited out and reported ([`trim_why`]), anything else is
//! refused. Only snapshots in the repository are deleted, never local files.
//!
//! All of it runs in the backup loop, under the backup lock. `trim.json` is
//! written only here.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sparepact_backup::{
    BlockStore, Repo, SnapshotIndex,
    trim::{Folder, Plan, Refusal, Survey},
};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    DeviceList, PlannedFolder, SHORTFALL_FROM, Shortfall, Standing, TrimDone, TrimError, TrimOrder, TrimPlan, TrimStart,
    TrimWait, auth::verify_trim, shortfall, trim_slack, trim_why,
};
use tracing::{info, warn};

use crate::{
    activity,
    autobackup::{self, FolderConfig, FolderStatus, NetRepo, SharedStanding, Statuses, now},
    coord::{Coordinator, refused, said_no},
    journal::Journal,
    limits::Lane,
    shortfall::{Noted, waits},
    state::{Lock, State},
    state_file::{self, Content},
};

const FILE: &str = "trim.json";
/// Why a plan doesn't come, besides [`trim_why`]: only leftovers are over,
/// which the daily cleanup takes once they are a day old.
pub const CLEANING: &str = "cleaning";
/// Finished orders remembered.
const KEEP_FINISHED: usize = 20;
/// After recovery mode the coordinator may still lack backups.
const AFTER_RECOVERY_SECS: i64 = 7 * 86_400;
/// At most one order a day.
const BETWEEN_ORDERS_SECS: i64 = 86_400;
/// Planning reads every backup's folder list: not at every look.
const PLAN_AGAIN_SECS: i64 = 3600;
const ORDER_AGAIN_SECS: i64 = 300;
/// The daily cleanup runs for this long after an order, though no folder may
/// be left to back up: blocks go only once they are a day old.
const CLEANUP_SECS: i64 = 3 * 86_400;

/// An order that was carried out or refused.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Finished {
    shortfall_id: String,
    at: i64,
    done: TrimDone,
    /// The coordinator has been told.
    #[serde(default)]
    reported: bool,
}

/// A folder an order stopped the backups of, before it deleted anything.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Paused {
    /// As its backups name it.
    source: String,
    /// Its newest snapshot, the last one to go: while it exists the folder
    /// still has its backup.
    newest: String,
    /// This computer made it. Another one's (removed) can have the same path
    /// as a folder that is backed up here.
    #[serde(default)]
    mine: bool,
    /// Its last run, which goes from `backups.json` with the pause: put back
    /// when the order ends early. Without it this device wouldn't know its
    /// newest backup of the folder, and make no plan until the next run
    /// succeeds, which it can't while the account is over its allowance.
    #[serde(default)]
    status: Option<FolderStatus>,
}

/// What goes entirely by a plan: folder tag and the computer that made it.
type Going = Vec<(String, Option<String>)>;

/// A plan this device sent.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Sent {
    case: String,
    plan: TrimPlan,
    /// Folders of other computers that go entirely.
    theirs: Going,
}

/// The last attempt at a plan or an order for one case.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Tried {
    at: i64,
    /// [`Shortfall::kept_at`] then.
    kept_at: Option<i64>,
    /// [`Shortfall::keep_bytes`] then: when it changes a plan can be wanted
    /// again, and soon.
    #[serde(default)]
    keep_bytes: u64,
    /// `why` is empty when nothing is in the way.
    wait: TrimWait,
}

/// `trim.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    /// Started: after a crash it goes on with this one.
    #[serde(default)]
    running: Option<TrimOrder>,
    /// The folders it takes entirely, noted before they are paused.
    #[serde(default)]
    paused: Option<Vec<Paused>>,
    /// The activity list says what is deleted.
    #[serde(default)]
    told: bool,
    #[serde(default)]
    finished: Vec<Finished>,
    #[serde(default)]
    plan: Option<Sent>,
    /// Recovery mode was on then, as far as this device saw.
    #[serde(default)]
    recovery_seen: Option<i64>,
    #[serde(default)]
    tried: Vec<Tried>,
    #[serde(default)]
    cleanup_until: Option<i64>,
}

impl Record {
    #[cfg(test)]
    fn load(dir: &Path) -> Self {
        serde_json::from_slice(&std::fs::read(dir.join(FILE)).unwrap_or(b"{}".to_vec())).unwrap()
    }

    /// The record, and whether it had to be started again because it is
    /// damaged, or gone though there was one. An error: it can't be read now,
    /// so nothing is done or written until it can. What it held isn't known then:
    /// orders already carried out, recovery mode, a cleanup that is due. So
    /// this device behaves as if recovery mode ended just now, and deletes
    /// nothing for a week.
    fn open(state: &State, t: i64) -> std::io::Result<(Self, bool)> {
        Ok(match state_file::read(&state.dir.join(FILE))? {
            Content::Good(r) => (r, false),
            Content::None if !state.config.trim_used => (Self::default(), false),
            _ => (Self { recovery_seen: Some(t), cleanup_until: Some(t + CLEANUP_SECS), ..Self::default() }, true),
        })
    }

    /// `None`: it can't be read now.
    pub fn of(state: &State, t: i64) -> Option<Self> {
        Self::open(state, t).ok().map(|(r, _)| r)
    }

    /// An order was started and hasn't finished.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    fn save(&self, dir: &Path) -> Result<()> {
        // First, so a file that disappears later is noticed.
        let state = State::load(dir)?;
        if !state.config.trim_used {
            state.update_saved_config(|c| c.trim_used = true)?;
        }
        state_file::replace(&dir.join(FILE), &serde_json::to_vec(self)?).context("saving trim.json")
    }

    /// Recovery mode is on, or ended too recently.
    pub fn recovery_until(&self, t: i64) -> Option<i64> {
        self.recovery_seen.map(|s| s + AFTER_RECOVERY_SECS).filter(|&u| u > t)
    }

    /// Another order was carried out less than a day ago.
    pub fn recent_until(&self, t: i64) -> Option<i64> {
        let last = self.finished.iter().filter(|f| f.done.deleted > 0).map(|f| f.at).max()?;
        Some(last + BETWEEN_ORDERS_SECS).filter(|&u| u > t)
    }

    /// The daily cleanup must run, whatever was backed up.
    pub fn cleanup_due(&self, t: i64) -> bool {
        self.cleanup_until.is_some_and(|u| t < u)
    }

    /// Tried for this case and choice of folders less than `secs` ago.
    fn tried_lately(&self, case: &str, kept_at: Option<i64>, secs: i64, t: i64) -> bool {
        self.tried_for(case).is_some_and(|x| x.kept_at == kept_at && (0..secs).contains(&(t - x.at)))
    }

    /// Not worth another plan yet. The target rises a little all the time, so
    /// a new one doesn't mean planning at every look either.
    fn planned_lately(&self, c: &Shortfall, t: i64) -> bool {
        let same = self.tried_for(&c.id).is_some_and(|x| x.keep_bytes == c.keep_bytes);
        self.tried_lately(&c.id, c.kept_at, if same { PLAN_AGAIN_SECS } else { ORDER_AGAIN_SECS }, t)
    }

    fn tried_for(&self, case: &str) -> Option<&Tried> {
        self.tried.iter().find(|x| x.wait.shortfall_id == case)
    }

    fn finish(&mut self, o: &TrimOrder, at: i64, deleted: usize, refused: Option<&str>) {
        self.finished.retain(|f| f.done.order_id != o.id);
        self.finished.push(Finished {
            shortfall_id: o.shortfall_id.clone(),
            at,
            done: TrimDone { order_id: o.id.clone(), deleted: deleted as u32, refused: refused.map(str::to_string) },
            reported: false,
        });
        let over = self.finished.len().saturating_sub(KEEP_FINISHED);
        self.finished.drain(..over);
        self.running = None;
        (self.paused, self.told) = (None, false);
        self.tried.retain(|x| x.wait.shortfall_id != o.shortfall_id);
        if deleted > 0 {
            self.plan = None;
            self.cleanup_until = Some(at + CLEANUP_SECS);
        }
    }
}

/// Notes that the coordinator is in recovery mode now.
pub fn recovery_seen(dir: &Path) {
    let Ok(state) = State::load(dir) else { return };
    let noted = Record::open(&state, now()).map_err(anyhow::Error::from).and_then(|(mut r, _)| {
        r.recovery_seen = Some(now());
        r.save(dir)
    });
    if let Err(e) = noted {
        warn!("noting recovery mode: {e:#}");
    }
}

/// Whether this device can plan and carry out orders.
pub fn ready(state: &State, backups_run: bool) -> bool {
    backups_run && state.config.can_backup && state.config.left_at.is_none() && state.master_key().is_ok()
}

/// Why this device can't delete anything yet, for each open case: part of
/// every check-in.
pub fn waiting(state: &State, st: Option<&Standing>) -> Vec<TrimWait> {
    let t = now();
    let (n, r) = (Noted::load(&state.dir), Record::of(state, t));
    let open = n.cases.iter().filter(|c| c.state != shortfall::SETTLING);
    open.filter_map(|c| {
        if let Some((why, until)) = waits(state, &n, c, st, t) {
            return Some(TrimWait { shortfall_id: c.id.clone(), why: why.into(), until });
        }
        // Not read just now: `waits` says so next time.
        let r = r.as_ref()?;
        let w = r.tried_for(&c.id).filter(|_| r.tried_lately(&c.id, c.kept_at, 86_400, t)).map(|x| x.wait.clone())?;
        (!w.why.is_empty()).then_some(w)
    })
    .take(sparepact_protocol::MAX_TRIM_WAITS)
    .collect()
}

/// One look, every minute from the backup loop: tells the coordinator about
/// a finished order, goes on with an interrupted one, carries out a new one,
/// or sends a plan that is asked for.
pub async fn work(dir: &Path, standing: &SharedStanding) -> Result<()> {
    let state = State::load(dir).context("reading this device's state")?;
    if !ready(&state, true) {
        return Ok(());
    }
    // One of them in use by another program: again at the next look.
    let read = Noted::read(dir).and_then(|n| Ok((n, Record::open(&state, now())?)));
    let (n, (mut r, again)) = match read {
        Ok((n, r)) => (n.unwrap_or_default(), r),
        Err(e) => {
            warn!("waiting with orders and plans: {e}");
            return Ok(());
        }
    };
    if again {
        warn!("trim.json is damaged or gone: nothing is deleted for a week");
        r.save(dir)?;
    }
    let coord = Coordinator::for_state(&state)?;
    report(&coord, &mut r, dir).await?;
    let st = standing.lock().unwrap().clone();
    let job = Job { state: &state, coord: &coord, st: st.as_ref(), n: &n };
    if let Some(o) = r.running.clone() {
        return job.go_on(&mut r, &o).await;
    }
    if let Some(o) = &n.order {
        return job.order(&mut r, o).await;
    }
    // The first one that can be planned: another may still be waiting.
    let t = now();
    let can = |c: &&Shortfall| c.plan_wanted && waits(&state, &n, c, st.as_ref(), t).is_none() && !r.planned_lately(c, t);
    match n.cases.iter().find(can) {
        // No standing: no check-in yet since the start.
        Some(c) if st.is_some() => job.plan(&mut r, c).await,
        _ => Ok(()),
    }
}

/// Tells the coordinator about finished orders until it has heard.
async fn report(coord: &Coordinator, r: &mut Record, dir: &Path) -> Result<()> {
    for i in 0..r.finished.len() {
        let f = &r.finished[i];
        // An ID goes into a path: only as the coordinator makes them.
        if f.reported || !sparepact_protocol::is_hex_id(&f.shortfall_id, 8) {
            continue;
        }
        match coord.send_empty("POST", &format!("/v0/shortfalls/{}/done", f.shortfall_id), Some(&f.done)).await {
            Err(e) if !said_no(&e) || refused(&e, 429).is_some() => return Err(e.context("reporting an order")),
            // Heard, or refused for good: it has moved on.
            _ => r.finished[i].reported = true,
        }
        r.save(dir)?;
    }
    Ok(())
}

/// Why an order isn't carried out now.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// It passes: try again, and say why until then (empty: nothing to say).
    Wait(&'static str, Option<i64>),
    /// It won't: the order is refused.
    Refuse(&'static str),
}

struct Job<'a> {
    state: &'a State,
    coord: &'a Coordinator,
    st: Option<&'a Standing>,
    n: &'a Noted,
}

impl Job<'_> {
    fn dir(&self) -> &Path {
        &self.state.dir
    }

    /// Notes an attempt, and what the case waits for.
    fn tried(&self, r: &mut Record, case: &str, kept_at: Option<i64>, why: &str, until: Option<i64>) -> Result<()> {
        let wait = TrimWait { shortfall_id: case.to_string(), why: why.to_string(), until };
        if !why.is_empty() && r.tried_for(case).is_none_or(|x| x.wait != wait) {
            info!(why, "backups that don't fit: waiting");
        }
        r.tried.retain(|x| x.wait.shortfall_id != case && self.n.cases.iter().any(|c| c.id == x.wait.shortfall_id));
        let keep_bytes = self.n.cases.iter().find(|c| c.id == case).map_or(0, |c| c.keep_bytes);
        r.tried.push(Tried { at: now(), kept_at, keep_bytes, wait });
        r.save(self.dir())
    }

    /// Recovery mode, asked now and noted.
    async fn recovering(&self, r: &mut Record) -> Result<bool> {
        let on = self.coord.health().await?.recovery_until.is_some_and(|u| u > now());
        if on {
            r.recovery_seen = Some(now());
            r.save(self.dir())?;
        }
        Ok(on)
    }

    // ------------------------------------------------------------ planning

    async fn plan(&self, r: &mut Record, c: &Shortfall) -> Result<()> {
        let t = now();
        if self.recovering(r).await? {
            return Ok(());
        }
        let devices = autobackup::device_list(self.state).await?;
        // A backup is running: again in a minute.
        let Ok(lock) = self.state.lock("prune") else { return Ok(()) };
        let (repo, ep) = autobackup::open_repo(self.state, Lane::Own).await?;
        let (key, state, case) = (self.state.master_key()?, State::load(self.dir())?, c.clone());
        let made = tokio::task::spawn_blocking(move || {
            let _lock = lock;
            make_plan(&repo, &key, &state, &case, &devices)
        })
        .await?;
        ep.close().await;
        match made {
            Err(why) => self.tried(r, &c.id, c.kept_at, why, None),
            Ok(None) => {
                info!("what doesn't fit is only left over: cleaning up instead of planning");
                r.cleanup_until = Some(t + 86_400);
                self.tried(r, &c.id, c.kept_at, CLEANING, None)
            }
            Ok(Some((p, theirs))) => {
                match self.coord.send_empty("POST", &format!("/v0/shortfalls/{}/plan", c.id), Some(&p)).await {
                    Ok(()) => {
                        info!(versions = p.versions.len(), folders = p.folders.len(), after = p.after_bytes, "sent the plan for what doesn't fit");
                        r.plan = Some(Sent { case: c.id.clone(), plan: p, theirs });
                    }
                    // Or made before the last choice of what to keep.
                    Err(e) if refused(&e, 409).is_some() => info!("the plan isn't wanted any more"),
                    Err(e) => return Err(e.context("sending the plan")),
                }
                self.tried(r, &c.id, c.kept_at, "", None)
            }
        }
    }

    // ----------------------------------------------------------- an order

    async fn order(&self, r: &mut Record, o: &TrimOrder) -> Result<()> {
        let t = now();
        if let Some(f) = r.finished.iter_mut().find(|f| f.done.order_id == o.id) {
            // Listed though it was finished: the answer got lost, or an old
            // database came back. Said again now and then, never done again.
            if t - f.at >= PLAN_AGAIN_SECS && f.reported {
                f.reported = false;
                return report(self.coord, r, self.dir()).await;
            }
            return Ok(());
        }
        let kept_at = self.n.cases.iter().find(|c| c.id == o.shortfall_id).and_then(|c| c.kept_at);
        if self.st.is_none() || r.tried_lately(&o.shortfall_id, kept_at, ORDER_AGAIN_SECS, t) {
            return Ok(());
        }
        match self.try_order(r, o).await? {
            Ok(()) => Ok(()),
            Err(Stop::Wait(why, until)) => self.tried(r, &o.shortfall_id, kept_at, why, until),
            Err(Stop::Refuse(why)) => {
                warn!(why, "refused an order to delete backups: nothing was deleted");
                r.finish(o, t, 0, Some(why));
                r.save(self.dir())?;
                report(self.coord, r, self.dir()).await
            }
        }
    }

    async fn try_order(&self, r: &mut Record, o: &TrimOrder) -> Result<Result<(), Stop>> {
        if let Err(s) = self.before(o, now()) {
            return Ok(Err(s));
        }
        if self.recovering(r).await? {
            return Ok(Err(Stop::Wait(trim_why::RECOVERY, None)));
        }
        let devices = autobackup::device_list(self.state).await?;
        // No backup, cleanup, restore or app task running, and none starts.
        let Some(lock) = crate::update::idle_lock(self.dir()) else { return Ok(Err(Stop::Wait(trim_why::BUSY, None))) };
        let (repo, ep) = autobackup::open_repo(self.state, Lane::Own).await?;
        let (key, state) = (self.state.master_key()?, State::load(self.dir())?);
        let (order, sent) = (o.clone(), r.plan.clone());
        let (repo, checked) = tokio::task::spawn_blocking(move || {
            let c = check_order(&repo, &key, &state, &order, sent.as_ref(), &devices);
            (repo, c)
        })
        .await?;
        let done = match checked {
            Err(s) => Ok(Err(s)),
            // The coordinator checks everything again, under the account's
            // lock.
            Ok(survey) => match self.start(o).await {
                Ok(true) => {
                    r.running = Some(o.clone());
                    match r.save(self.dir()) {
                        Ok(()) => self.delete(r, o, survey, repo, lock).await.map(Ok),
                        Err(e) => Err(e),
                    }
                }
                Ok(false) => {
                    info!("the order to delete backups is void: nothing was deleted");
                    Ok(Err(Stop::Wait("", None)))
                }
                Err(e) if e.is::<Different>() => Ok(Err(Stop::Refuse(trim_why::BAD_ORDER))),
                Err(e) => Err(e),
            },
        };
        ep.close().await;
        done
    }

    /// The checks that need nothing but this device.
    fn before(&self, o: &TrimOrder, t: i64) -> Result<(), Stop> {
        if !self.genuine(o) {
            return Err(Stop::Refuse(trim_why::BAD_ORDER));
        }
        if t > o.expires_at {
            return Err(Stop::Refuse(trim_why::EXPIRED));
        }
        // Nothing is ever deleted for a case that is only tried out.
        let Some(c) = self.n.cases.iter().find(|c| c.id == o.shortfall_id && !c.practice) else {
            return Err(Stop::Refuse(trim_why::NOT_PLANNED));
        };
        // The order's cause and the case's, should they differ: both notices.
        if let Some(until) = self.n.notice_ends(&o.shortfall_id, &o.cause, t) {
            return Err(Stop::Wait(trim_why::NOTICE, Some(until)));
        }
        match waits(self.state, self.n, c, self.st, t) {
            None => Ok(()),
            Some((why @ (trim_why::NOT_ENFORCED | trim_why::NOT_LOWERED), _)) => Err(Stop::Refuse(why)),
            Some((why, until)) => Err(Stop::Wait(why, until)),
        }
    }

    /// Signed with the pinned key, for this account and device, and well
    /// formed.
    fn genuine(&self, o: &TrimOrder) -> bool {
        let cfg = &self.state.config;
        self.coord.pinned().is_some_and(|k| verify_trim(&k, &cfg.account_id, &cfg.device_id, o).is_ok())
    }

    /// Asks whether the order may be carried out now; `false`: it is void.
    /// The answer must be this same order.
    async fn start(&self, o: &TrimOrder) -> Result<bool> {
        let path = format!("/v0/shortfalls/{}/start", o.shortfall_id);
        let again: TrimOrder = match self.coord.send("POST", &path, Some(&TrimStart { order_id: o.id.clone() })).await {
            Ok(a) => a,
            Err(e) if refused(&e, 409).is_some() || refused(&e, 404).is_some() => return Ok(false),
            Err(e) => return Err(e.context("asking to start an order")),
        };
        // It may be signed again, with new times.
        let again_as_sent = TrimOrder {
            issued_at: o.issued_at,
            expires_at: o.expires_at,
            signature: o.signature.clone(),
            ..again.clone()
        };
        if !self.genuine(&again) || again_as_sent != *o { Err(Different.into()) } else { Ok(true) }
    }

    /// An order that was interrupted: the same list, once the coordinator
    /// says it still stands. Snapshots that are gone already are done.
    async fn go_on(&self, r: &mut Record, o: &TrimOrder) -> Result<()> {
        let Some(lock) = crate::update::idle_lock(self.dir()) else { return Ok(()) };
        let stands = match self.start(o).await {
            Err(e) if e.is::<Different>() => false,
            s => s?,
        };
        let (repo, ep) = autobackup::open_repo(self.state, Lane::Own).await?;
        let done = self.finish_or_go_on(r, o, stands, repo, lock).await;
        ep.close().await;
        done
    }

    async fn finish_or_go_on(&self, r: &mut Record, o: &TrimOrder, stands: bool, repo: NetRepo, lock: Lock) -> Result<()> {
        let key = self.state.master_key()?;
        // The list of snapshots is enough to stop: a backup that can't be
        // read mustn't leave the folders paused. Only deleting needs it all.
        let (repo, listed, survey) = tokio::task::spawn_blocking(move || -> Result<_> {
            let listed: HashSet<String> = repo.snapshots()?.into_iter().map(|s| s.id).collect();
            let survey = stands.then(|| Survey::read(&repo, &key));
            Ok((repo, listed, survey))
        })
        .await??;
        let gone = o.snapshots.iter().filter(|s| !listed.contains(*s)).count();
        if gone == o.snapshots.len() {
            // Stopped after the last deletion: only the note is missing. The
            // next cleanup frees the space.
            r.finish(o, now(), gone, None);
            r.save(self.dir())?;
            drop(lock);
            return report(self.coord, r, self.dir()).await;
        }
        let why = match survey {
            None => trim_why::EXPIRED,
            Some(survey) => {
                let survey = survey?;
                let list = o.snapshots.iter().cloned().collect();
                let also = r.plan.iter().filter(|s| s.case == o.shortfall_id).flat_map(|s| s.theirs.clone()).collect();
                match survey.check(&list, &o.whole_folders, &also) {
                    Ok(()) => return self.delete(r, o, survey, repo, lock).await,
                    Err(e) => code(e),
                }
            }
        };
        warn!(why, gone, of = o.snapshots.len(), "stopped an interrupted order");
        stopped(self.state, r.paused.as_deref().unwrap_or_default(), &listed)?;
        r.finish(o, now(), gone, Some(why));
        r.save(self.dir())?;
        report(self.coord, r, self.dir()).await
    }

    /// Deletes exactly what the order lists. The folders that go entirely
    /// stop being backed up first, or the next run would put them back.
    async fn delete(&self, r: &mut Record, o: &TrimOrder, survey: Survey, repo: NetRepo, lock: Lock) -> Result<()> {
        let (dir, t) = (self.dir(), now());
        if r.paused.is_none() {
            // Noted before it is done, so that it can be undone.
            r.paused = Some(whole(self.state, o, &survey)?);
            r.save(dir)?;
        }
        // At every attempt: the one before may have stopped right here.
        // Nothing is deleted before the pause and the lines are written.
        let mine = r.paused.iter().flatten().filter(|p| p.mine).map(|p| p.source.as_str());
        let ready = pause(self.state, mine, t).and_then(|()| if r.told { Ok(()) } else { announce(self.state, o, &survey) });
        if let Err(e) = ready {
            // The coordinator hears that it waits, or nobody would know.
            let kept_at = self.n.cases.iter().find(|c| c.id == o.shortfall_id).and_then(|c| c.kept_at);
            self.tried(r, &o.shortfall_id, kept_at, trim_why::BUSY, None)?;
            return Err(e);
        }
        if !r.told {
            r.told = true;
            r.save(dir)?;
        }
        info!(order = %o.id, snapshots = o.snapshots.len(), folders = o.whole_folders.len(), "deleting backups that no longer fit");
        let (key, state) = (self.state.master_key()?, State::load(dir)?);
        let waits = autobackup::repack_waits_for(&state).await;
        let mut opts = autobackup::repack_options(&state, &key);
        opts.headroom = self.st.map(autobackup::repack_headroom);
        let keep_days = autobackup::prune_days(dir, self.st);
        let (order, mut rec) = (o.clone(), r.clone());
        let (rec, cleaned) = tokio::task::spawn_blocking(move || -> Result<_> {
            let _lock = lock;
            delete_listed(&repo, &survey, &order)?;
            rec.finish(&order, t, order.snapshots.len(), None);
            rec.save(&state.dir)?;
            Ok((rec, autobackup::prune_and_repack(&repo, &key, keep_days, &opts, waits, &state.dir)))
        })
        .await??;
        *r = rec;
        match cleaned {
            Ok((p, _)) => info!(blocks_removed = p.blocks_removed, too_new = p.blocks_too_new, "deleted what didn't fit; cleanup done"),
            Err(e) => warn!("deleted what didn't fit; the cleanup failed and runs again tomorrow: {e:#}"),
        }
        report(self.coord, r, dir).await
    }
}

/// The coordinator's answer to `start` wasn't the order it sent.
#[derive(Debug)]
struct Different;

impl std::fmt::Display for Different {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the coordinator confirmed another order than it sent")
    }
}

impl std::error::Error for Different {}

fn code(r: Refusal) -> &'static str {
    match r {
        Refusal::NotPlanned => trim_why::NOT_PLANNED,
        Refusal::NewerBackup => trim_why::NEWER_BACKUP,
    }
}

/// Before the first deletion: says in the activity list what is about to be
/// deleted.
fn announce(state: &State, o: &TrimOrder, survey: &Survey) -> Result<()> {
    let say = |text: String| activity::must_note(&state.dir, activity::WARN, &text).context("noting what is deleted in the activity list");
    let whole: Vec<&Folder> = o.whole_folders.iter().filter_map(|id| survey.folder(id)).collect();
    let me = Some(state.config.device_id.as_str());
    for f in &whole {
        // Whole folders are this computer's, or one's that was removed.
        let from = if f.device.as_deref() == me { "" } else { " from a computer that is no longer on your account" };
        say(format!("Deleting the backup of {}{from}: it no longer fits the space you share", last_part(&f.source)))?;
    }
    let in_whole = |f: &Folder| whole.iter().any(|w| std::ptr::eq(*w, f));
    let versions = o.snapshots.iter().filter(|id| survey.folder(id).is_some_and(|f| !in_whole(f))).count();
    if versions > 0 {
        let s = if versions == 1 { "" } else { "s" };
        say(format!("Deleting {versions} old version{s} that no longer fit the space you share"))?;
    }
    Ok(())
}

fn last_part(source: &str) -> &str {
    source.rsplit(['/', '\\']).find(|p| !p.is_empty()).unwrap_or(source)
}

/// The folders an order takes entirely, as they are before it.
fn whole(state: &State, o: &TrimOrder, survey: &Survey) -> Result<Vec<Paused>> {
    let statuses = Statuses::read(state)?;
    let status = |source: &str| {
        let f = state.config.folders.iter().find(|f| autobackup::is_source(&f.path, source))?;
        statuses.folders.get(&autobackup::folder_key(&f.path)).cloned()
    };
    let paused = |id: &String| {
        let f = survey.folder(id)?;
        let mine = f.device.as_deref() == Some(state.config.device_id.as_str());
        Some(Paused { source: f.source.clone(), newest: id.clone(), mine, status: status(&f.source).filter(|_| mine) })
    };
    Ok(o.whole_folders.iter().filter_map(paused).collect())
}

/// An order that ended early: what still has its newest backup is backed up
/// again, with the status it had, and the user is told that it was kept.
/// `listed`: the snapshots there are.
fn stopped(state: &State, paused: &[Paused], listed: &HashSet<String>) -> Result<()> {
    let kept: Vec<&Paused> = paused.iter().filter(|p| listed.contains(&p.newest)).collect();
    let mine = |f: &FolderConfig| kept.iter().find(|p| p.mine && autobackup::is_source(&f.path, &p.source));
    if state.config.folders.iter().any(|f| mine(f).is_some()) {
        let mut statuses = Statuses::read(state)?;
        for (f, p) in state.config.folders.iter().filter_map(|f| Some((f, mine(f)?))) {
            let s = statuses.folders.entry(autobackup::folder_key(&f.path)).or_insert_with(|| p.status.clone().unwrap_or_default());
            // The one it names may be gone already: the newest is there.
            if !s.last_snapshot.as_ref().is_some_and(|id| listed.contains(id)) {
                s.last_snapshot = Some(p.newest.clone());
            }
        }
        statuses.save(state)?;
        state.update_saved_config(|c| c.folders.iter_mut().filter(|f| mine(f).is_some()).for_each(|f| f.paused_by_rule = None))?;
    }
    for p in kept {
        activity::note(&state.dir, activity::WARN, &format!("Stopped: the backup of {} was kept. Old versions that were deleted already stay deleted", last_part(&p.source)));
    }
    Ok(())
}

/// The listed snapshots, each folder's newest last: until the end it shows
/// which folder the rest belong to.
fn delete_listed<S: BlockStore, I: SnapshotIndex>(repo: &Repo<S, I>, survey: &Survey, o: &TrimOrder) -> Result<()> {
    let refs: HashMap<&str, _> = survey.snapshots.iter().map(|(r, _)| (r.id.as_str(), r)).collect();
    let (last, first): (Vec<_>, Vec<_>) = o.snapshots.iter().partition(|id| o.whole_folders.contains(id));
    for id in first.into_iter().chain(last) {
        let Some(r) = refs.get(id.as_str()) else { continue };
        match repo.delete_snapshot(r) {
            // Another device's cleanup was first.
            Err(e) if refused(&e, 404).is_some() => {}
            d => d.with_context(|| format!("deleting snapshot {id}"))?,
        }
    }
    Ok(())
}

/// Stops backing up these folders (as their backups name them) until the
/// user says otherwise; their last run is forgotten with their backups.
fn pause<'a>(state: &State, sources: impl Iterator<Item = &'a str>, t: i64) -> Result<()> {
    let sources: Vec<&str> = sources.collect();
    let mut keys = Vec::new();
    if !sources.is_empty() {
        state.update_saved_config(|c| {
            for f in c.folders.iter_mut().filter(|f| sources.iter().any(|s| autobackup::is_source(&f.path, s))) {
                f.paused_by_rule.get_or_insert(t);
                keys.push(autobackup::folder_key(&f.path));
            }
        })?;
    }
    if keys.is_empty() {
        return Ok(());
    }
    let mut statuses = Statuses::read(state)?;
    statuses.folders.retain(|k, _| !keys.contains(k));
    statuses.save(state)
}

/// Whether the coordinator still has this device's own newest backup of each
/// folder it backs up. If not, its database looks restored from an old copy.
/// Not known (`backups.json` is damaged, and no run succeeded since, which
/// none can while the account is over its allowance): the journal of what this
/// device committed says it too. If that doesn't help either, it means
/// waiting: the folder's next run settles it.
fn newest_there(state: &State, survey: &Survey) -> Result<(), Stop> {
    let statuses = Statuses::read(state).map_err(|e| {
        warn!("{e:#}");
        Stop::Wait(trim_why::BUSY, None)
    })?;
    let me = Some(state.config.device_id.as_str());
    let mut journal = None;
    let mut journaled = |tag: &str| {
        let live = journal.get_or_insert_with(|| Journal::new(&state.dir).live());
        live.snapshots.values().filter(|s| s.source_tag == tag).max_by_key(|s| s.created).is_some_and(|s| survey.contains(&s.id))
    };
    for f in state.config.folders.iter().filter(|f| f.paused_by_rule.is_none()) {
        match statuses.folders.get(&autobackup::folder_key(&f.path)).and_then(|s| s.last_snapshot.as_deref()) {
            Some(id) if !survey.contains(id) => return Err(Stop::Refuse(trim_why::RESTORED)),
            Some(_) => {}
            None if survey.folders.iter().any(|x| x.device.as_deref() == me && autobackup::is_source(&f.path, &x.source) && !journaled(&x.tag)) => {
                warn!("this device doesn't know its newest backup of a folder: waiting for its next run");
                return Err(Stop::Wait(trim_why::UNREADABLE, None));
            }
            None => {}
        }
    }
    Ok(())
}

/// The account's other current devices, and whether each can carry out an
/// order.
fn others(devices: &DeviceList, me: &str) -> HashMap<String, bool> {
    let needed = crate::update::parse_version(SHORTFALL_FROM);
    let can = |v: Option<&str>| v.and_then(crate::update::parse_version).is_some_and(|v| Some(v) >= needed);
    devices
        .devices
        .iter()
        .filter(|d| d.device_id != me)
        .map(|d| (d.device_id.clone(), d.can_backup && can(d.client_version.as_deref())))
        .collect()
}

/// A plan, with what goes entirely of other computers; `Ok(None)`: what is
/// needed fits; or why there is none.
type Planned = Result<Option<(TrimPlan, Going)>, &'static str>;

fn unreadable(e: anyhow::Error) -> &'static str {
    warn!("can't work out what fits: {e:#}");
    trim_why::UNREADABLE
}

fn make_plan<S: BlockStore, I: SnapshotIndex>(repo: &Repo<S, I>, key: &MasterKey, state: &State, c: &Shortfall, devices: &DeviceList) -> Planned {
    let survey = Survey::read(repo, key).map_err(unreadable)?;
    newest_there(state, &survey).map_err(|s| match s {
        Stop::Wait(why, _) | Stop::Refuse(why) => why,
    })?;
    plan_of(repo, key, &survey, c, state, devices)
}

fn plan_of<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    survey: &Survey,
    c: &Shortfall,
    state: &State,
    devices: &DeviceList,
) -> Planned {
    let others = others(devices, &state.config.device_id);
    let cant = |f: &Folder| f.device.as_ref().and_then(|d| others.get(d)) == Some(&false);
    let keep_last = c.keep_last.iter().cloned().collect();
    let limit = c.keep_bytes.saturating_add(trim_slack(c.keep_bytes));
    let cut = match survey.plan(repo, key, limit, c.keep_bytes == 0, &keep_last, &cant).map_err(unreadable)? {
        Plan::Fits => return Ok(None),
        Plan::Stuck(_) => return Err(trim_why::NOT_READY),
        Plan::Cut(c) => c,
    };
    // A removed computer's folder is this one's to delete.
    let maker = |f: usize| survey.folders[f].device.clone().filter(|d| others.contains_key(d));
    let theirs = cut.folders.iter().filter_map(|&(f, _)| maker(f).map(|d| (survey.folders[f].tag.clone(), Some(d)))).collect();
    let p = TrimPlan {
        used_bytes: survey.used(),
        after_bytes: cut.after,
        versions: cut.versions,
        folders: cut.folders.into_iter().map(|(f, snapshots)| PlannedFolder { device_id: maker(f), snapshots }).collect(),
        folders_total: survey.folders.len() as u32,
        kept_at: c.kept_at,
    };
    match p.check() {
        Ok(()) => Ok(Some((p, theirs))),
        Err(TrimError::TooMany(..)) => Err(trim_why::TOO_LONG),
        Err(e) => Err(unreadable(e.into())),
    }
}

/// Every check of an order against the backups as they are now.
fn check_order<S: BlockStore, I: SnapshotIndex>(
    repo: &Repo<S, I>,
    key: &MasterKey,
    state: &State,
    o: &TrimOrder,
    sent: Option<&Sent>,
    devices: &DeviceList,
) -> Result<Survey, Stop> {
    let later = |e| Stop::Wait(unreadable(e), None);
    let survey = Survey::read(repo, key).map_err(later)?;
    newest_there(state, &survey)?;
    // Whole folders are this device's own, or a removed one's.
    let others = others(devices, &state.config.device_id);
    let theirs = |f: &Folder| f.unsure || f.device.as_ref().is_some_and(|d| others.contains_key(d));
    if o.whole_folders.iter().any(|id| survey.folder(id).is_some_and(theirs)) {
        return Err(Stop::Refuse(trim_why::NOT_PLANNED));
    }
    // It is what this device planned, or, for its part of another device's
    // plan, what it would plan now.
    let mine = |p: &TrimPlan| {
        let folders: Vec<&PlannedFolder> = p.folders.iter().filter(|f| f.device_id.is_none()).collect();
        let own: HashSet<&String> = p.versions.iter().chain(folders.iter().flat_map(|f| &f.snapshots)).collect();
        o.snapshots.iter().all(|s| own.contains(s)) && o.whole_folders.iter().all(|w| folders.iter().any(|f| f.snapshots.last() == Some(w)))
    };
    let (plan, theirs) = match sent {
        Some(s) if s.case == o.shortfall_id && mine(&s.plan) => (s.plan.clone(), s.theirs.clone()),
        _ => {
            let noted = Noted::read(&state.dir).map_err(|_| Stop::Wait(trim_why::BUSY, None))?.unwrap_or_default();
            let keep_last = noted.cases.into_iter().find(|c| c.id == o.shortfall_id).map(|c| c.keep_last);
            let c = Shortfall { keep_bytes: o.keep_bytes, keep_last: keep_last.unwrap_or_default(), ..Default::default() };
            match plan_of(repo, key, &survey, &c, state, devices) {
                Ok(Some((p, theirs))) if mine(&p) => (p, theirs),
                Err(trim_why::UNREADABLE) => return Err(Stop::Wait(trim_why::UNREADABLE, None)),
                _ => return Err(Stop::Refuse(trim_why::NOT_PLANNED)),
            }
        }
    };
    let list = o.snapshots.iter().cloned().collect();
    survey.check(&list, &o.whole_folders, &theirs.into_iter().collect()).map_err(|r| Stop::Refuse(code(r)))?;
    // It fits even with the last thing on the list left in place: more than
    // is needed would go. The last thing that is still there: another
    // computer may have done its part already.
    if o.keep_bytes > 0 {
        let mut steps: Vec<Vec<&String>> = plan.versions.iter().map(|v| vec![v]).collect();
        steps.extend(plan.folders.iter().map(|f| f.snapshots.iter().collect()));
        while steps.last().is_some_and(|s| !s.iter().any(|id| survey.contains(id))) {
            steps.pop();
        }
        let any = steps.pop().is_some();
        let gone: HashSet<String> = steps.into_iter().flatten().cloned().collect();
        if any && survey.without(repo, key, &gone).map_err(later)? <= o.keep_bytes {
            return Err(Stop::Refuse(trim_why::TOO_MUCH));
        }
    }
    Ok(survey)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    use axum::{
        body::Bytes,
        http::{HeaderMap, Method, StatusCode, Uri},
        response::IntoResponse,
    };
    use sparepact_backup::{BackupOptions, SnapshotRef, backup, store::parse_block_id};
    use sparepact_core::EncodeOptions;
    use sparepact_protocol::{
        BlockKind, BlockList, BlockSummary, CheckinResponse, DeviceSummary, HeaderPointer, Health, SnapshotList, SnapshotRecord,
        auth::{DeviceKey, HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE},
    };

    use super::*;

    const DAY: i64 = 86_400;
    const MB: u64 = 1_000_000;
    /// The coordinator says every block is this much bigger than it is, so
    /// small test files are worth more than the slack.
    const SCALE: u64 = 1000;

    /// A coordinator for one account, over a local repository.
    struct Fake {
        key: DeviceKey,
        repo: PathBuf,
        devices: Vec<DeviceSummary>,
        recovery_until: Option<i64>,
        /// The answer to `start`: an order, or a status.
        start: Result<TrimOrder, u16>,
        plan_status: u16,
        plans: Vec<TrimPlan>,
        done: Vec<TrimDone>,
        calls: Vec<String>,
        /// Check-ins as they came, and what they are answered with.
        checkins: Vec<serde_json::Value>,
        reply: Option<CheckinResponse>,
        /// The cases `GET /v0/account` lists, and the choices it was sent.
        cases: Vec<Shortfall>,
        kept: Vec<(String, Vec<String>)>,
        /// Cases whose choice can't be changed any more (409).
        chosen_enough: Vec<String>,
        /// Deletes answered with an error after this many.
        breaks_after: Option<usize>,
        pinned: HashSet<String>,
    }

    impl Fake {
        fn answer(&mut self, m: &Method, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
            fn json<T: Serialize>(v: &T) -> (u16, Vec<u8>) {
                (200, serde_json::to_vec(v).unwrap())
            }
            let repo = Repo::open(&self.repo).unwrap();
            let seg: Vec<&str> = path.trim_start_matches("/v0/").split('/').collect();
            if *m != Method::GET {
                self.calls.push(format!("{m} {path}"));
            }
            match (m.as_str(), seg.as_slice()) {
                ("GET", ["health"]) => {
                    json(&Health { status: "ok".into(), coordinator_key: Some(self.key.device_id()), recovery_until: self.recovery_until })
                }
                ("GET", ["devices"]) => json(&DeviceList { devices: self.devices.clone() }),
                ("GET", ["snapshots"]) => {
                    let snapshots = repo.snapshots().unwrap().into_iter().map(|r| SnapshotRecord {
                        id: r.id,
                        created: r.created,
                        source_tag: r.source_tag,
                        header: HeaderPointer { block: r.header.block, offset: r.header.offset, len: r.header.len, hash: r.header.hash },
                    });
                    json(&SnapshotList { snapshots: snapshots.collect() })
                }
                ("GET", ["blocks"]) => json(&BlockList {
                    blocks: repo.store().list_blocks().unwrap().into_iter().map(|b| BlockSummary {
                        block_id: hex::encode(b.id),
                        kind: BlockKind::Data,
                        created_at: now() - 2 * DAY,
                        piece_len: b.piece_len.map(|n| n * SCALE),
                    }).collect(),
                }),
                ("DELETE", ["snapshots", _]) if self.breaks_after.is_some_and(|n| {
                    self.breaks_after = Some(n.saturating_sub(1));
                    n == 0
                }) =>
                {
                    (500, b"{\"error\":\"broken\"}".to_vec())
                }
                ("GET", ["account"]) => json(&sparepact_protocol::AccountStatus {
                    account_id: "ac".repeat(16),
                    has_recovery_code: true,
                    pending: vec![],
                    standing: None,
                    email: None,
                    shortfalls: self.cases.clone(),
                }),
                ("POST", ["shortfalls", id, "keep"]) if self.chosen_enough.iter().any(|c| c == id) => {
                    (409, b"{\"error\":\"already chosen 3 times; share more space\"}".to_vec())
                }
                ("POST", ["shortfalls", id, "keep"]) => {
                    let k: sparepact_protocol::KeepLast = serde_json::from_slice(body).unwrap();
                    self.kept.push((id.to_string(), k.tags));
                    (204, vec![])
                }
                ("POST", ["shortfalls", id, "dispute"]) => {
                    self.cases.iter_mut().filter(|c| c.cause == shortfall::CHOICE).for_each(|c| {
                        (c.can_dispute, c.not_before) = (false, c.not_before + 4 * DAY);
                    });
                    json(self.cases.iter().find(|c| c.id == *id).unwrap())
                }
                ("DELETE", ["snapshots", id]) => match repo.find(id) {
                    Ok(r) => (repo.delete_snapshot(&r).map(|()| 204).unwrap(), vec![]),
                    Err(_) => (404, b"{\"error\":\"no such snapshot\"}".to_vec()),
                },
                ("POST", ["pins"]) => {
                    let r: sparepact_protocol::PinRequest = serde_json::from_slice(body).unwrap();
                    self.pinned.extend(r.block_ids.iter().cloned());
                    json(&sparepact_protocol::PinResponse { pinned: r.block_ids, missing: vec![] })
                }
                ("DELETE", ["blocks", id]) if self.pinned.contains(*id) => json(&sparepact_protocol::DeleteKept { kept: "in use".into() }),
                ("DELETE", ["blocks", id]) => {
                    repo.store().delete_block(&parse_block_id(id).unwrap()).unwrap();
                    (204, vec![])
                }
                ("POST", ["checkin"]) => {
                    self.checkins.push(serde_json::from_slice(body).unwrap());
                    json(self.reply.as_ref().unwrap())
                }
                ("POST", ["reconcile"]) => json(&sparepact_protocol::ReconcileResponse::default()),
                ("POST", ["shortfalls", _, "plan"]) => {
                    self.plans.push(serde_json::from_slice(body).unwrap());
                    (self.plan_status, if self.plan_status == 204 { vec![] } else { b"{\"error\":\"not wanted\"}".to_vec() })
                }
                ("POST", ["shortfalls", _, "start"]) => match &self.start {
                    Ok(o) => json(o),
                    Err(s) => (*s, b"{\"error\":\"void\"}".to_vec()),
                },
                ("POST", ["shortfalls", _, "done"]) => {
                    self.done.push(serde_json::from_slice(body).unwrap());
                    (204, vec![])
                }
                _ => (404, b"{\"error\":\"no such call\"}".to_vec()),
            }
        }
    }

    struct Env {
        tmp: tempfile::TempDir,
        fake: Arc<Mutex<Fake>>,
        dir: PathBuf,
        me: String,
        key: MasterKey,
        case: Shortfall,
        standing: SharedStanding,
        t0: i64,
    }

    fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..n)
            .map(|_| {
                s ^= s << 7;
                s ^= s >> 9;
                (s >> 24) as u8
            })
            .collect()
    }

    /// Three folders on this computer (300, 200 and 100 MB as counted), the
    /// largest with an old version, and a case that leaves room for 350 MB:
    /// the old version and the largest folder have to go.
    async fn env() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let (coord, dk, key) = (DeviceKey::generate(), DeviceKey::generate(), MasterKey::generate());
        let me = dk.device_id();
        let fake = Arc::new(Mutex::new(Fake {
            repo: tmp.path().join("repo"),
            devices: vec![device(&me, "0.2.51")],
            recovery_until: None,
            start: Err(409),
            plan_status: 204,
            plans: vec![],
            done: vec![],
            calls: vec![],
            checkins: vec![],
            reply: None,
            cases: vec![],
            kept: vec![],
            chosen_enough: vec![],
            breaks_after: None,
            pinned: HashSet::new(),
            key: coord,
        }));
        let f = fake.clone();
        let app = axum::Router::new().fallback(move |m: Method, u: Uri, h: HeaderMap, body: Bytes| {
            let f = f.clone();
            async move {
                let mut f = f.lock().unwrap();
                let (status, reply) = f.answer(&m, u.path(), &body);
                let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                let path = u.path_and_query().unwrap().as_str();
                let sig = f.key.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), m.as_str(), path, status, &reply);
                let mut r = (StatusCode::from_u16(status).unwrap(), reply).into_response();
                r.headers_mut().insert(HDR_RESPONSE_SIGNATURE, sig.parse().unwrap());
                r
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = crate::state::Config {
            coordinator: format!("http://{}", l.local_addr().unwrap()),
            coordinator_key: Some(fake.lock().unwrap().key.device_id()),
            account_id: "ac".repeat(16),
            device_id: me.clone(),
            ..crate::state::tests::cfg()
        };
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = tmp.path().join("state");
        State::create(&dir, config, &dk, Some(&key)).unwrap();
        let case = Shortfall {
            id: "5a".repeat(8),
            cause: shortfall::CHOICE.into(),
            state: shortfall::DUE.into(),
            since: now() - 5 * DAY,
            keep_bytes: 350 * MB,
            plan_wanted: true,
            ..Default::default()
        };
        let standing = Arc::new(Mutex::new(Some(crate::shortfall::tests::enforced())));
        let e = Env { fake, dir, me, key, case, standing, t0: now() - 5 * DAY, tmp };
        for (name, n, seed) in [("big", 90_000, 1), ("middle", 200_000, 2), ("small", 100_000, 3), ("big", 300_000, 4)] {
            e.back_up(name, &e.me, n, seed, seed as i64);
        }
        for name in ["big", "middle", "small"] {
            e.configure(name);
        }
        e.check_in(None, e.t0);
        e.check_in(None, now());
        e
    }

    fn device(id: &str, version: &str) -> DeviceSummary {
        serde_json::from_value(serde_json::json!({
            "device_id": id, "name": "pc", "platform": "linux", "can_backup": true, "can_donate": true,
            "created_at": 1, "last_seen": 1, "uptime_pct": 99, "client_version": version
        }))
        .unwrap()
    }

    impl Env {
        fn src(&self, name: &str) -> PathBuf {
            self.tmp.path().join("home").join(name)
        }

        fn repo(&self) -> Repo {
            Repo::open(self.tmp.path().join("repo")).unwrap()
        }

        /// Backs a folder up straight into the account's repository, and
        /// into this device's cache, so no donor is needed to read it.
        fn back_up(&self, name: &str, device: &str, size: usize, seed: u64, at: i64) -> SnapshotRef {
            let src = self.src(name);
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("file.bin"), random(size, seed)).unwrap();
            let o = BackupOptions {
                block_len: 64 * 1024,
                tree_block_len: 1,
                dedup_min_size: 0,
                encode: EncodeOptions { stripe_len: 1024, ..Default::default() },
                device: Some(device.into()),
                ..Default::default()
            };
            let r = backup(&self.repo(), &self.key, &src, &o, self.t0 + at).unwrap().0;
            for b in fs::read_dir(self.tmp.path().join("repo/blocks")).unwrap().flatten() {
                let to = self.dir.join("cache").join(b.file_name());
                if to.exists() || !b.path().is_dir() {
                    continue;
                }
                fs::create_dir_all(&to).unwrap();
                for p in fs::read_dir(b.path()).unwrap().flatten() {
                    fs::copy(p.path(), to.join(p.file_name())).unwrap();
                }
            }
            r
        }

        /// This device backs the folder up, and knows its newest backup.
        fn configure(&self, name: &str) {
            let mut st = State::load(&self.dir).unwrap();
            let path = self.src(name).canonicalize().unwrap();
            st.config.folders.push(FolderConfig::new(path.clone()));
            st.save_config().unwrap();
            let mut s = Statuses::load(&st);
            let last = self.of(name).pop();
            s.folders.insert(autobackup::folder_key(&path), autobackup::FolderStatus { last_ok: Some(1), last_snapshot: last, ..Default::default() });
            s.save(&st).unwrap();
        }

        /// The IDs of a folder's snapshots, oldest first.
        fn of(&self, name: &str) -> Vec<String> {
            let tag = sparepact_backup::repo::source_tag(&self.key, &self.src(name).canonicalize().unwrap().to_string_lossy());
            self.repo().snapshots().unwrap().into_iter().filter(|r| r.source_tag == tag).map(|r| r.id).collect()
        }

        fn ids(&self) -> Vec<String> {
            self.repo().snapshots().unwrap().into_iter().map(|r| r.id).collect()
        }

        fn check_in(&self, order: Option<TrimOrder>, t: i64) {
            let mut r: CheckinResponse =
                serde_json::from_str(r#"{"server_time":0,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#).unwrap();
            (r.server_time, r.shortfalls, r.trim) = (t, vec![self.case.clone()], order);
            crate::shortfall::after_checkin(&self.dir, &r, t);
        }

        /// One look. A process that another test starts holds this one's lock
        /// files for a moment (until its `exec`), so a look that found the
        /// lock taken is made again.
        async fn work(&self) {
            for _ in 0..20 {
                work(&self.dir, &self.standing).await.unwrap();
                let mut r = Record::load(&self.dir);
                let busy = r.tried.iter().any(|t| t.wait.why == trim_why::BUSY);
                if !busy && !r.is_running() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                if busy {
                    r.tried.retain(|t| t.wait.why != trim_why::BUSY);
                    r.save(&self.dir).unwrap();
                    work(&self.dir, &self.standing).await.unwrap();
                }
            }
        }

        /// As if the last attempt was a while ago.
        fn later(&self) {
            let mut r = Record::load(&self.dir);
            r.tried.iter_mut().for_each(|t| t.at -= DAY);
            r.save(&self.dir).unwrap();
        }

        fn state(&self) -> State {
            State::load(&self.dir).unwrap()
        }

        /// The order for these snapshots, signed, and `start` answering it.
        fn order(&self, snapshots: Vec<String>, whole: Vec<String>, change: impl Fn(&mut TrimOrder)) -> TrimOrder {
            let mut o = TrimOrder {
                id: "0d".repeat(16),
                shortfall_id: self.case.id.clone(),
                account_id: "ac".repeat(16),
                device_id: self.me.clone(),
                cause: self.case.cause.clone(),
                keep_bytes: self.case.keep_bytes,
                snapshots,
                whole_folders: whole,
                issued_at: now(),
                expires_at: now() + 5 * DAY,
                signature: String::new(),
            };
            change(&mut o);
            let mut f = self.fake.lock().unwrap();
            let o = f.key.sign_trim(o);
            f.start = Ok(o.clone());
            o
        }

        /// Plans, and turns the plan into this device's order.
        async fn planned(&self) -> TrimOrder {
            self.work().await;
            let p = self.fake.lock().unwrap().plans.last().cloned().expect("a plan");
            let own: Vec<_> = p.folders.iter().filter(|f| f.device_id.is_none()).collect();
            let list = p.versions.iter().chain(own.iter().flat_map(|f| &f.snapshots)).cloned().collect();
            self.later();
            self.order(list, own.iter().map(|f| f.snapshots.last().unwrap().clone()).collect(), |_| {})
        }

        /// The order the coordinator has, as its next check-in lists it.
        fn order_again(&self) -> Option<TrimOrder> {
            self.fake.lock().unwrap().start.clone().ok()
        }

        fn done(&self) -> Vec<TrimDone> {
            self.fake.lock().unwrap().done.clone()
        }

        fn deletes(&self) -> usize {
            self.fake.lock().unwrap().calls.iter().filter(|c| c.starts_with("DELETE")).count()
        }
    }

    /// From the case to the deletion: only the old version and the largest
    /// folder go. The other folders, and every local file, stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_approved_plan_deletes_exactly_what_it_lists() {
        let e = env().await;
        let (big, middle, small) = (e.of("big"), e.of("middle"), e.of("small"));
        // The journal could bring deleted backups back after a restore of
        // the coordinator's database.
        let journal = Journal::new(&e.dir);
        for r in e.repo().snapshots().unwrap() {
            let header = HeaderPointer { block: r.header.block, offset: 0, len: 0, hash: r.header.hash };
            journal.record(&crate::journal::Entry::Snapshot { record: SnapshotRecord { id: r.id, created: r.created, source_tag: r.source_tag, header } });
        }
        let o = e.planned().await;
        let p = e.fake.lock().unwrap().plans[0].clone();
        assert_eq!((&p.versions, p.folders.len(), p.folders_total), (&vec![big[0].clone()], 1, 3));
        assert!(p.after_bytes < 400 * MB && p.used_bytes > 600 * MB, "{p:?}");
        assert_eq!(e.deletes(), 0, "a plan deletes nothing");

        e.check_in(Some(o.clone()), now());
        e.work().await;
        assert_eq!(e.ids(), [middle, small].concat());
        assert_eq!(e.done(), vec![TrimDone { order_id: o.id.clone(), deleted: 2, refused: None }]);
        for name in ["big", "middle", "small"] {
            assert!(e.src(name).join("file.bin").exists(), "local files are never touched");
        }
        let folders = e.state().config.folders;
        let paused: Vec<_> = folders.iter().filter(|f| f.paused_by_rule.is_some()).map(|f| f.path.clone()).collect();
        assert_eq!(paused, vec![e.src("big").canonicalize().unwrap()]);
        let live = journal.live();
        assert!(!live.snapshots.contains_key(&big[0]) && !live.snapshots.contains_key(&big[1]) && live.snapshots.len() == 2);
        let said: Vec<_> = activity::recent(&e.dir, 10, Vec::new).into_iter().map(|e| e.text).collect();
        assert_eq!(said, vec!["Deleting the backup of big: it no longer fits the space you share"], "its old version goes with it");
        let r = Record::load(&e.dir);
        assert!(r.cleanup_due(now() + 2 * DAY) && !r.cleanup_due(now() + 4 * DAY), "blocks go once they are a day old");
        assert!(r.recent_until(now()).is_some());

        // An old database lists the order again, and the folder is back in
        // it: never carried out twice.
        let again = e.back_up("big", &e.me, 300_000, 4, 100);
        e.check_in(Some(o), now());
        e.later();
        e.work().await;
        assert!(e.ids().contains(&again.id) && e.done().len() == 1);
        // Days later, when nothing else would stop it: only the answer is
        // given once more, the same as before.
        let mut r = Record::load(&e.dir);
        r.finished[0].at -= 3 * DAY;
        r.save(&e.dir).unwrap();
        e.later();
        let before = (e.ids(), e.deletes());
        e.work().await;
        assert_eq!((e.ids(), e.deletes()), before);
        assert_eq!((e.done().len(), &e.done()[1]), (2, &e.done()[0]));
    }

    /// Not before this device has known for three days, and with what the
    /// member wants to keep last.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_plan_waits_for_the_notice_and_keeps_what_was_chosen() {
        let mut e = env().await;
        e.case.id = "66".repeat(8); // first heard of now
        e.check_in(None, now());
        e.work().await;
        assert!(e.fake.lock().unwrap().plans.is_empty());
        let w = waiting(&e.state(), e.standing.lock().unwrap().as_ref());
        assert_eq!((w.len(), w[0].why.as_str()), (1, trim_why::NOTICE));
        assert!((w[0].until.unwrap() - now() - 3 * DAY).abs() < 10);

        e.case.id = "5a".repeat(8);
        let tag = e.repo().find(e.of("big").last().unwrap()).unwrap().source_tag;
        (e.case.keep_last, e.case.kept_at) = (vec![tag], Some(77));
        e.check_in(None, now());
        e.work().await;
        let p = e.fake.lock().unwrap().plans[0].clone();
        let gone: Vec<_> = p.folders.iter().flat_map(|f| f.snapshots.clone()).collect();
        assert_eq!(p.kept_at, Some(77), "names the choice it was made after");
        assert_eq!(gone, e.of("middle"), "the largest is kept: the next one goes, and that is enough");
        // Asked again at once: not planned again for an hour.
        e.work().await;
        assert_eq!(e.fake.lock().unwrap().plans.len(), 1);
    }

    /// Two computers: the plan covers both, each gets its own part, and the
    /// one that didn't make the plan works it out again.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_computers_folder_is_its_own_to_delete() {
        let e = env().await;
        let laptop = "1a".repeat(32);
        let theirs = e.back_up("laptop", &laptop, 400_000, 9, 50);
        e.fake.lock().unwrap().devices.push(device(&laptop, "0.2.51"));
        let o = e.planned().await;
        let p = e.fake.lock().unwrap().plans[0].clone();
        assert_eq!(p.folders[0], PlannedFolder { device_id: Some(laptop.clone()), snapshots: vec![theirs.id.clone()] });
        assert!(!o.snapshots.contains(&theirs.id));
        // Without the plan (another device made it): worked out again.
        let mut r = Record::load(&e.dir);
        r.plan = None;
        r.save(&e.dir).unwrap();
        let part = e.order(vec![e.of("big")[1].clone()], vec![e.of("big")[1].clone()], |_| {});
        e.check_in(Some(part), now());
        e.work().await;
        assert_eq!(e.done()[0].refused, None);
        assert!(e.of("big").len() == 1 && e.ids().contains(&theirs.id), "only its own part");
        // An older agent there can't carry out its part: no plan at all.
        let e = env().await;
        e.back_up("laptop", &laptop, 400_000, 9, 50);
        e.fake.lock().unwrap().devices.push(device(&laptop, "0.2.50"));
        e.work().await;
        assert!(e.fake.lock().unwrap().plans.is_empty());
        assert_eq!(waiting(&e.state(), e.standing.lock().unwrap().as_ref())[0].why, trim_why::NOT_READY);
    }

    /// What to change after the order was made, and the order it becomes.
    type Change = fn(&mut Env, TrimOrder) -> TrimOrder;

    /// Every reason to refuse an order: it says which, and deletes nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_order_that_fails_a_check_deletes_nothing() {
        fn resigned(e: &Env, o: &TrimOrder, change: impl Fn(&mut TrimOrder)) -> TrimOrder {
            e.order(o.snapshots.clone(), o.whole_folders.clone(), change)
        }
        let cases: Vec<(&str, &str, Change)> = vec![
            ("another key", trim_why::BAD_ORDER, |_, o| DeviceKey::generate().sign_trim(o)),
            ("no pinned key", trim_why::BAD_ORDER, |e, o| {
                e.state().update_saved_config(|c| c.coordinator_key = None).unwrap();
                o
            }),
            ("another account", trim_why::BAD_ORDER, |e, o| resigned(e, &o, |o| o.account_id = "bb".repeat(16))),
            ("another device", trim_why::BAD_ORDER, |e, o| resigned(e, &o, |o| o.device_id = "bb".repeat(32))),
            ("expired", trim_why::EXPIRED, |e, o| resigned(e, &o, |o| o.expires_at = now() - 1)),
            ("start names another list", trim_why::BAD_ORDER, |e, o| {
                let mut f = e.fake.lock().unwrap();
                let mut more = o.clone();
                more.snapshots.push("0123456789abcdef".into());
                f.start = Ok(f.key.sign_trim(more));
                drop(f);
                o
            }),
            ("only tried out", trim_why::NOT_PLANNED, |e, o| {
                e.case.practice = true;
                o
            }),
            ("a folder that wasn't planned", trim_why::NOT_PLANNED, |e, _| e.order(e.of("small"), e.of("small"), |_| {})),
            ("a newest backup without its folder", trim_why::NOT_PLANNED, |e, o| resigned(e, &o, |o| o.whole_folders.clear())),
            ("another computer's folder", trim_why::NOT_PLANNED, |e, _| {
                let laptop = "1a".repeat(32);
                let r = e.back_up("laptop", &laptop, 400_000, 9, 50);
                e.fake.lock().unwrap().devices.push(device(&laptop, "0.2.51"));
                e.order(vec![r.id.clone()], vec![r.id], |_| {})
            }),
            ("backed up since the plan", trim_why::NEWER_BACKUP, |e, o| {
                e.back_up("big", &e.me.clone(), 310_000, 8, 60);
                o
            }),
            ("more than is needed", trim_why::TOO_MUCH, |e, o| resigned(e, &o, |o| o.keep_bytes = 900 * MB)),
            ("the coordinator lost a backup", trim_why::RESTORED, |e, o| {
                let r = e.repo().find(&e.of("small")[0]).unwrap();
                e.repo().delete_snapshot(&r).unwrap();
                o
            }),
            ("credit isn't enforced", trim_why::NOT_ENFORCED, |e, o| {
                *e.standing.lock().unwrap() = Some(Standing { credit_enforced: Some(false), ..Default::default() });
                o
            }),
            ("a choice this device never made", trim_why::NOT_LOWERED, |e, o| {
                e.case.caused_by = Some(e.me.clone());
                o
            }),
        ];
        for (what, why, change) in cases {
            let mut e = env().await;
            let o = e.planned().await;
            let o = change(&mut e, o);
            let before = e.ids();
            e.check_in(Some(o.clone()), now());
            e.later();
            e.work().await;
            assert_eq!((e.ids(), e.deletes()), (before, 0), "{what}");
            let refused = TrimDone { order_id: o.id, deleted: 0, refused: Some(why.into()) };
            assert_eq!(e.done(), vec![refused], "{what}");
            assert!(e.state().config.folders.iter().all(|f| f.paused_by_rule.is_none()), "{what}");
        }
    }

    /// Reasons that pass: the order waits, isn't refused, and is carried out
    /// once the reason is gone.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_order_waits_for_what_passes() {
        type Undo = fn(&Env);
        let cases: Vec<(&str, &str, Change, Undo)> = vec![
            (
                "this device hasn't known long enough",
                trim_why::NOTICE,
                |e, o| {
                    fs::remove_file(e.dir.join("shortfalls.json")).unwrap();
                    o
                },
                |e| {
                    fs::remove_file(e.dir.join("shortfalls.json")).unwrap();
                    e.check_in(None, now() - 4 * DAY);
                },
            ),
            (
                "recovery mode is on",
                trim_why::RECOVERY,
                |e, o| {
                    e.fake.lock().unwrap().recovery_until = Some(now() + 60);
                    o
                },
                |e| {
                    e.fake.lock().unwrap().recovery_until = None;
                    // It ended, but not a week ago.
                    assert!(Record::load(&e.dir).recovery_until(now() + 6 * DAY).is_some());
                    let mut r = Record::load(&e.dir);
                    r.recovery_seen = Some(now() - 8 * DAY);
                    r.save(&e.dir).unwrap();
                },
            ),
            (
                "another order in the last day",
                trim_why::RECENT_ORDER,
                |e, o| {
                    let mut r = Record::load(&e.dir);
                    let plan = r.plan.clone();
                    r.finish(&TrimOrder { id: "ee".repeat(16), ..o.clone() }, now() - 3600, 1, None);
                    r.plan = plan;
                    r.save(&e.dir).unwrap();
                    o
                },
                |e| {
                    let mut r = Record::load(&e.dir);
                    r.finished[0].at -= DAY;
                    r.save(&e.dir).unwrap();
                },
            ),
        ];
        for (what, why, change, undo) in cases {
            let mut e = env().await;
            let o = e.planned().await;
            let o = change(&mut e, o);
            let before = e.ids();
            e.check_in(Some(o.clone()), now());
            e.work().await;
            assert_eq!((e.ids(), e.deletes()), (before.clone(), 0), "{what}");
            assert!(e.done().iter().all(|d| d.order_id != o.id), "{what}: not refused");
            let w = waiting(&e.state(), e.standing.lock().unwrap().as_ref());
            assert_eq!(w[0].why, why, "{what}");
            undo(&e);
            e.check_in(Some(o.clone()), now());
            e.later();
            e.work().await;
            assert_eq!(e.done().last().unwrap(), &TrimDone { order_id: o.id, deleted: 2, refused: None }, "{what}");
            assert_eq!(e.ids().len(), before.len() - 2);
        }

        // Another backup or cleanup holds the lock.
        let e = env().await;
        let o = e.planned().await;
        let (before, held) = (e.ids(), e.state().lock("backup").unwrap());
        e.check_in(Some(o), now());
        e.work().await;
        assert_eq!((e.ids(), e.done().len()), (before.clone(), 0));
        assert_eq!(waiting(&e.state(), e.standing.lock().unwrap().as_ref())[0].why, trim_why::BUSY);
        drop(held);
        // Void by now (the member shares enough again): nothing happens.
        e.fake.lock().unwrap().start = Err(409);
        e.later();
        e.work().await;
        assert_eq!((e.ids(), e.done().len()), (before, 0));
    }

    /// Stopped after the first deletion: it goes on with the same list, but
    /// only if the coordinator says the order still stands.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_interrupted_order_goes_on_only_while_it_stands() {
        for stands in [true, false] {
            let e = env().await;
            let o = e.planned().await;
            let big = e.of("big");
            e.repo().delete_snapshot(&e.repo().find(&big[0]).unwrap()).unwrap();
            let mut r = Record::load(&e.dir);
            r.running = Some(o.clone());
            r.save(&e.dir).unwrap();
            if !stands {
                e.fake.lock().unwrap().start = Err(409);
            }
            // The order isn't listed any more, and its last day has passed.
            e.check_in(None, now());
            e.work().await;
            assert_eq!(e.of("big").is_empty(), stands);
            assert_eq!((e.of("middle").len(), e.of("small").len()), (1, 1));
            let d = &e.done()[0];
            assert_eq!((d.deleted, d.refused.is_some()), (if stands { 2 } else { 1 }, !stands));
            assert!(Record::load(&e.dir).running.is_none());
        }
        // Stopped after the last deletion: done, though the order has since
        // run out.
        let e = env().await;
        let o = e.planned().await;
        for id in &o.snapshots {
            e.repo().delete_snapshot(&e.repo().find(id).unwrap()).unwrap();
        }
        let mut r = Record::load(&e.dir);
        r.running = Some(o.clone());
        r.save(&e.dir).unwrap();
        e.fake.lock().unwrap().start = Err(409);
        e.work().await;
        assert_eq!(e.done(), vec![TrimDone { order_id: o.id, deleted: 2, refused: None }]);
        // The user backed the folder up again in between: that is kept.
        let e = env().await;
        let o = e.planned().await;
        let mut r = Record::load(&e.dir);
        r.running = Some(o);
        r.save(&e.dir).unwrap();
        let new = e.back_up("big", &e.me, 310_000, 8, 60);
        e.work().await;
        assert!(e.ids().contains(&new.id) && e.deletes() == 0);
        assert_eq!(e.done()[0].refused.as_deref(), Some(trim_why::NEWER_BACKUP));
    }

    /// A plan over two computers, carried out in either order: each computer
    /// does its part, whoever is first.
    #[tokio::test(flavor = "multi_thread")]
    async fn either_computer_may_go_first() {
        for (theirs_first, old_versions) in [(true, true), (true, false), (false, true), (false, false)] {
            let e = env().await;
            let laptop = "1a".repeat(32);
            e.fake.lock().unwrap().devices.push(device(&laptop, "0.2.51"));
            if old_versions {
                e.back_up("laptop", &laptop, 60_000, 21, 40);
                e.back_up("laptop", &laptop, 70_000, 22, 41);
            }
            let newest = e.back_up("laptop", &laptop, 250_000, 23, 42);
            let mine = e.planned().await;
            let p = e.fake.lock().unwrap().plans[0].clone();
            let order: Vec<_> = p.folders.iter().map(|f| f.device_id.clone()).collect();
            assert_eq!(order, [None, Some(laptop.clone())], "the other computer's folder goes last");
            let their_part = || e.repo().delete_snapshot(&newest).unwrap();
            if theirs_first {
                their_part();
            }
            e.check_in(Some(mine.clone()), now());
            e.work().await;
            let what = format!("theirs first {theirs_first}, old versions {old_versions}");
            assert_eq!(e.done().last().unwrap().refused, None, "{what}");
            assert!(e.of("big").is_empty() && e.of("middle").len() == 1 && e.of("small").len() == 1, "{what}");
            assert_eq!(e.of("laptop").len(), usize::from(!theirs_first), "{what}: only its newest is left to it");
        }
    }

    /// Stopped by a lost connection, through the real path: the folder was
    /// paused and announced. Then the order no longer stands. What still has
    /// its backup is backed up again, and nothing says it was deleted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_that_kept_its_backup_is_backed_up_again() {
        for deleted in [0, 1] {
            let e = env().await;
            let o = e.planned().await;
            e.fake.lock().unwrap().breaks_after = Some(deleted);
            e.check_in(Some(o), now());
            assert!(work(&e.dir, &e.standing).await.is_err());
            assert_eq!(e.of("big").len(), 2 - deleted, "stopped after {deleted}");
            assert_eq!(autobackup::active(&e.state().config.folders).len(), 2, "paused before the first deletion");
            // The member shares enough again.
            {
                let mut f = e.fake.lock().unwrap();
                (f.breaks_after, f.start) = (None, Err(409));
            }
            e.check_in(None, now());
            e.work().await;
            assert_eq!(e.of("big").len(), 2 - deleted);
            assert_eq!(autobackup::active(&e.state().config.folders).len(), 3, "after {deleted}: backed up again");
            let said: Vec<_> = activity::recent(&e.dir, 10, Vec::new).into_iter().map(|e| e.text).collect();
            assert!(said.iter().any(|t| t.contains("backup of big was kept")), "{said:?}");
        }
    }

    /// An order stops halfway and then no longer stands, while the account is
    /// still over: the folder has changed, so its next run has to upload and
    /// is refused. The next plan must come all the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_next_plan_comes_after_an_interrupted_order() {
        for (gone, status) in [(0, 409), (1, 409), (1, 404)] {
            let e = env().await;
            let path = e.src("big").canonicalize().unwrap();
            let entry = |e: &Env| Statuses::load(&e.state()).folders.get(&autobackup::folder_key(&path)).cloned();
            let before = entry(&e).unwrap();
            let o = e.planned().await;
            e.fake.lock().unwrap().breaks_after = Some(gone);
            e.check_in(Some(o), now());
            assert!(work(&e.dir, &e.standing).await.is_err());
            assert!(entry(&e).is_none(), "paused");
            {
                let mut f = e.fake.lock().unwrap();
                (f.breaks_after, f.start) = (None, Err(status));
            }
            e.check_in(None, now());
            e.work().await;
            let after = entry(&e).expect("its status is back");
            assert_eq!(format!("{after:?}"), format!("{before:?}"));
            // The next run fails: over the allowance.
            fs::write(e.src("big").join("more.bin"), random(50_000, 77)).unwrap();
            let mut s = Statuses::load(&e.state());
            let st = s.folders.get_mut(&autobackup::folder_key(&path)).unwrap();
            autobackup::record(st, &Err(anyhow::anyhow!("over the backup allowance")), now(), now(), 3600);
            s.save(&e.state()).unwrap();
            // At most one deletion a day.
            let mut r = Record::load(&e.dir);
            r.finished.iter_mut().for_each(|f| f.at -= 2 * DAY);
            r.save(&e.dir).unwrap();
            e.later();
            let plans = e.fake.lock().unwrap().plans.len();
            e.work().await;
            assert_eq!(e.fake.lock().unwrap().plans.len(), plans + 1, "{gone} gone, {status}: {:?}", waiting(&e.state(), e.standing.lock().unwrap().as_ref()));
        }
    }

    /// The last run's snapshot isn't the newest of the folder, and went
    /// before the order stopped: the status names the one that is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_status_that_is_put_back_names_a_backup_that_is_there() {
        let e = env().await;
        let path = e.src("big").canonicalize().unwrap();
        let mut s = Statuses::load(&e.state());
        s.folders.get_mut(&autobackup::folder_key(&path)).unwrap().last_snapshot = Some(e.of("big")[0].clone());
        s.save(&e.state()).unwrap();
        let o = e.planned().await;
        e.fake.lock().unwrap().breaks_after = Some(1);
        e.check_in(Some(o), now());
        assert!(work(&e.dir, &e.standing).await.is_err());
        {
            let mut f = e.fake.lock().unwrap();
            (f.breaks_after, f.start) = (None, Err(409));
        }
        e.check_in(None, now());
        e.work().await;
        let s = Statuses::load(&e.state());
        assert_eq!(s.folders[&autobackup::folder_key(&path)].last_snapshot, e.of("big").pop());
    }

    /// An order that no longer stands ends even while a backup can't be read:
    /// the folder isn't left paused, "being deleted".
    #[tokio::test(flavor = "multi_thread")]
    async fn a_void_order_ends_though_a_backup_cant_be_read() {
        for stands in [false, true] {
            let e = env().await;
            let o = e.planned().await;
            e.fake.lock().unwrap().breaks_after = Some(1);
            e.check_in(Some(o), now());
            assert!(work(&e.dir, &e.standing).await.is_err());
            // The small folder's header: neither here nor with a donor.
            let bad = e.repo().find(&e.of("small")[0]).unwrap().header.block;
            fs::remove_dir_all(e.dir.join("cache").join(&bad)).unwrap();
            {
                let mut f = e.fake.lock().unwrap();
                f.breaks_after = None;
                if !stands {
                    f.start = Err(409);
                }
            }
            let (before, deletes) = (e.ids(), e.deletes());
            e.check_in(None, now());
            let r = work(&e.dir, &e.standing).await;
            assert_eq!((e.ids(), e.deletes()), (before, deletes), "nothing more goes");
            assert_eq!(r.is_ok(), !stands, "{r:?}");
            assert_eq!(autobackup::active(&e.state().config.folders).len(), if stands { 2 } else { 3 });
            assert_eq!((Record::load(&e.dir).is_running(), e.done().len()), (stands, usize::from(!stands)));
        }
    }

    /// An order for a removed computer's folder stops early. This computer
    /// has a folder of the same path that an earlier order took: it stays
    /// paused, and doesn't get the other one's backup as its own.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_order_for_another_computers_folder_resumes_nothing_here() {
        let e = env().await;
        for id in e.of("big") {
            e.repo().delete_snapshot(&e.repo().find(&id).unwrap()).unwrap();
        }
        let path = e.src("big").canonicalize().unwrap();
        pause(&e.state(), [path.to_string_lossy().as_ref()].into_iter(), 5).unwrap();
        e.back_up("big", &"1a".repeat(32), 300_000, 9, 50);
        let o = e.planned().await;
        assert_eq!(o.whole_folders, e.of("big"));
        e.fake.lock().unwrap().breaks_after = Some(0);
        e.check_in(Some(o), now());
        assert!(work(&e.dir, &e.standing).await.is_err());
        {
            let mut f = e.fake.lock().unwrap();
            (f.breaks_after, f.start) = (None, Err(409));
        }
        e.work().await;
        assert_eq!(e.done().len(), 1);
        assert_eq!(autobackup::active(&e.state().config.folders).len(), 2);
        assert!(!Statuses::load(&e.state()).folders.contains_key(&autobackup::folder_key(&path)));
    }

    /// The pause or the line in the activity list can't be written: nothing
    /// is deleted, also not at the next look, until it can.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_deleted_until_the_pause_and_the_line_are_written() {
        for file in ["backups.json.tmp", "activity.jsonl"] {
            let e = env().await;
            let o = e.planned().await;
            let blocked = e.dir.join(file);
            let _ = fs::remove_file(&blocked);
            fs::create_dir(&blocked).unwrap();
            let before = e.ids();
            e.check_in(Some(o), now());
            for look in 0..3 {
                assert!(work(&e.dir, &e.standing).await.is_err(), "{file}, look {look}");
                assert_eq!((e.ids(), e.deletes()), (before.clone(), 0), "{file}, look {look}");
                let w = waiting(&e.state(), e.standing.lock().unwrap().as_ref());
                assert_eq!(w.first().map(|w| w.why.as_str()), Some(trim_why::BUSY), "{file}: the coordinator hears why");
            }
            fs::remove_dir(&blocked).unwrap();
            e.work().await;
            assert!(e.of("big").is_empty() && e.done()[0].refused.is_none());
            assert_eq!(autobackup::active(&e.state().config.folders).len(), 2);
            assert!(!Statuses::load(&e.state()).folders.contains_key(&autobackup::folder_key(&e.src("big").canonicalize().unwrap())));
            let said: Vec<_> = activity::recent(&e.dir, 10, Vec::new).into_iter().map(|e| e.text).collect();
            assert_eq!(said, ["Deleting the backup of big: it no longer fits the space you share"], "{file}");
        }
    }

    /// `backups.json` is damaged and every run is refused for the allowance:
    /// this device's own journal says which backup is its newest. One that
    /// the coordinator doesn't have, or no journal: it waits.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_journal_knows_the_newest_backup_too() {
        for (journaled, plan) in [(true, true), (false, false)] {
            let e = env().await;
            let journal = Journal::new(&e.dir);
            for r in e.repo().snapshots().unwrap() {
                let header = HeaderPointer { block: r.header.block, offset: 0, len: 0, hash: r.header.hash };
                journal.record(&crate::journal::Entry::Snapshot { record: SnapshotRecord { id: r.id, created: r.created, source_tag: r.source_tag, header } });
            }
            if !journaled {
                let mut r = e.repo().find(&e.of("small")[0]).unwrap();
                (r.id, r.created) = ("77".repeat(8), r.created + 60);
                let header = HeaderPointer { block: r.header.block, offset: 0, len: 0, hash: r.header.hash };
                journal.record(&crate::journal::Entry::Snapshot { record: SnapshotRecord { id: r.id, created: r.created, source_tag: r.source_tag, header } });
            }
            fs::write(e.dir.join("backups.json"), "{").unwrap();
            e.work().await;
            assert_eq!(e.fake.lock().unwrap().plans.len(), usize::from(plan), "newest known to the coordinator: {journaled}");
        }
    }

    /// The same case is due again with a lower target after its first order
    /// (the member shared less once more): a second plan and order, with an ID
    /// of its own, are carried out too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_case_can_have_a_second_order() {
        let mut e = env().await;
        let first = e.planned().await;
        e.check_in(Some(first.clone()), now());
        e.work().await;
        assert_eq!(e.ids().len(), 2);
        let mut r = Record::load(&e.dir);
        r.finished[0].at -= 2 * DAY;
        r.save(&e.dir).unwrap();
        e.case.keep_bytes = 100 * MB;
        e.check_in(None, now());
        let mut o = e.planned().await;
        assert_eq!(o.whole_folders, e.of("middle"));
        // Its number is the plan's; the case's has risen a little since.
        o = e.order(o.snapshots, o.whole_folders, |o| o.id = "0e".repeat(16));
        e.case.keep_bytes += 60 * MB;
        e.check_in(Some(o.clone()), now());
        e.work().await;
        let ids: Vec<_> = e.done().into_iter().map(|d| (d.order_id, d.refused)).collect();
        assert_eq!(ids, [(first.id, None), (o.id, None)]);
        assert_eq!(e.ids(), e.of("small"));
    }

    /// A plan is wanted again because the target rose: made again after a few
    /// minutes. Wanted again though nothing changed: after an hour.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_target_is_planned_again_soon() {
        let mut e = env().await;
        let plans = |e: &Env| e.fake.lock().unwrap().plans.len();
        let ago = |e: &Env, secs: i64| {
            let mut r = Record::load(&e.dir);
            r.tried.iter_mut().for_each(|t| t.at -= secs);
            r.save(&e.dir).unwrap();
        };
        e.work().await;
        ago(&e, 600);
        e.work().await;
        assert_eq!(plans(&e), 1, "nothing changed");
        e.case.keep_bytes += MB;
        e.check_in(None, now());
        e.work().await;
        assert_eq!(plans(&e), 2);
        e.case.keep_bytes += MB;
        e.check_in(None, now());
        e.work().await;
        assert_eq!(plans(&e), 2, "not at every look");
        ago(&e, 600);
        e.work().await;
        assert_eq!(plans(&e), 3);
        ago(&e, 3700);
        e.work().await;
        assert_eq!(plans(&e), 4);
    }

    /// What the backups need fits already: no plan, but the coordinator hears
    /// why none comes, and the cleanup that frees the rest is due.
    #[tokio::test(flavor = "multi_thread")]
    async fn leftovers_need_no_plan() {
        let mut e = env().await;
        e.case.keep_bytes = 10_000 * MB;
        e.check_in(None, now());
        let before = e.ids();
        e.work().await;
        assert!(e.fake.lock().unwrap().plans.is_empty() && e.ids() == before);
        assert_eq!(waiting(&e.state(), e.standing.lock().unwrap().as_ref())[0].why, CLEANING);
        assert!(sparepact_protocol::is_trim_code(CLEANING) && Record::load(&e.dir).cleanup_due(now()));
    }

    /// The case that is ready is planned, though another one still waits.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_waiting_case_doesnt_hold_up_another() {
        let e = env().await;
        let mut r: CheckinResponse =
            serde_json::from_str(r#"{"server_time":0,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#).unwrap();
        let new = Shortfall { id: "66".repeat(8), ..e.case.clone() };
        (r.server_time, r.shortfalls) = (now(), vec![new, e.case.clone()]);
        crate::shortfall::after_checkin(&e.dir, &r, now());
        e.work().await;
        let calls = e.fake.lock().unwrap().calls.clone();
        assert_eq!(calls, [format!("POST /v0/shortfalls/{}/plan", e.case.id)]);
    }

    /// Over the allowance past the grace, but a case is open: the user was
    /// told nothing is deleted before its date, so the cleanup keeps old
    /// versions as usual, also right after an order.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_trimming_while_a_case_is_open() {
        let mut e = env().await;
        let old = e.of("small")[0].clone();
        e.back_up("small", &e.me, 101_000, 31, 50);
        e.configure("small");
        e.case.keep_bytes = 680 * MB;
        e.check_in(None, now());
        *e.standing.lock().unwrap() =
            Some(Standing { grace_ends: Some(now() - DAY), used_bytes: 900, allowance_bytes: 1, ..crate::shortfall::tests::enforced() });
        let o = e.planned().await;
        assert_eq!(o.snapshots.len(), 1, "one old version is enough: {o:?}");
        e.check_in(Some(o), now());
        e.work().await;
        assert_eq!(e.done()[0].refused, None);
        assert!(e.ids().contains(&old), "an old version that wasn't on the list");
    }

    /// `trim.json` or `backups.json` damaged or gone: what they held (orders
    /// already carried out, recovery mode, the newest backups) isn't known,
    /// so nothing is deleted, and the coordinator is told that it waits.
    #[tokio::test(flavor = "multi_thread")]
    async fn damaged_state_files_mean_waiting() {
        for (file, damage) in [("trim.json", Some("{")), ("trim.json", None), ("backups.json", Some("")), ("backups.json", None)] {
            let e = env().await;
            let o = e.planned().await;
            match damage {
                Some(text) => fs::write(e.dir.join(file), text).unwrap(),
                None => fs::remove_file(e.dir.join(file)).unwrap(),
            }
            let before = e.ids();
            e.check_in(Some(o), now());
            e.work().await;
            assert_eq!((e.ids(), e.deletes(), e.done().len()), (before, 0, 0), "{file} {damage:?}");
            assert!(!waiting(&e.state(), e.standing.lock().unwrap().as_ref()).is_empty(), "{file} {damage:?}");
        }
    }

    /// Another program has a state file for itself (on Windows it can't be
    /// opened then): it isn't taken for damaged or empty and written over.
    /// Nothing goes on until it can be read, and then all of it does.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_state_file_in_use_is_not_written_over() {
        use crate::state_file::tests::lock;
        for file in ["trim.json", "backups.json", "shortfalls.json"] {
            for interrupted in [true, false] {
                let e = env().await;
                let o = e.planned().await;
                e.check_in(Some(o), now());
                if interrupted {
                    e.fake.lock().unwrap().breaks_after = Some(1);
                    assert!(work(&e.dir, &e.standing).await.is_err());
                    e.fake.lock().unwrap().breaks_after = None;
                }
                let path = e.dir.join(file);
                let (was, ids, deletes) = (fs::read(&path).unwrap(), e.ids(), e.deletes());
                lock(&path, true);
                let _ = work(&e.dir, &e.standing).await;
                recovery_seen(&e.dir);
                e.check_in(None, now());
                let w = waiting(&e.state(), e.standing.lock().unwrap().as_ref());
                lock(&path, false);
                let what = format!("{file}, interrupted {interrupted}");
                assert_eq!((e.ids(), e.deletes()), (ids, deletes), "{what}: nothing goes");
                assert!(fs::read(&path).unwrap() == was, "{what}: written over");
                match file {
                    "trim.json" => assert_eq!(w[0].why, trim_why::BUSY),
                    // Recovery mode was noted there: only for this test.
                    _ => {
                        let mut r = Record::load(&e.dir);
                        r.recovery_seen = None;
                        r.save(&e.dir).unwrap();
                    }
                }
                e.later();
                e.check_in(e.order_again(), now());
                e.work().await;
                assert!(e.of("big").is_empty() && e.done().last().unwrap().refused.is_none(), "{what}: {:?}", e.done());
            }
        }
    }

    /// `backups.json` can't be read for good: after an hour it is moved aside
    /// and backups go on. The folder an order paused stays paused, and the
    /// order still knows it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn backups_go_on_though_their_status_cant_be_read() {
        use crate::state_file::tests::lock;
        let e = env().await;
        let o = e.planned().await;
        e.fake.lock().unwrap().breaks_after = Some(1);
        e.check_in(Some(o), now());
        assert!(work(&e.dir, &e.standing).await.is_err());
        let (file, trim) = (e.dir.join("backups.json"), fs::read(e.dir.join("trim.json")).unwrap());
        let was = fs::read(&file).unwrap();
        lock(&file, true);
        assert!(autobackup::tick(&e.dir, &e.standing).await.is_err(), "for a moment: it waits");
        assert!(autobackup::trouble(&e.state()).unwrap().contains("backups.json"));
        let (app, cookie) = log_in(&e).await;
        assert!(page(&app, &cookie, "GET", "/", "").await.contains("read its own file backups.json"), "said on Home");
        autobackup::unreadable_since(&e.dir, now() - 3700);
        autobackup::tick(&e.dir, &e.standing).await.unwrap();
        assert_eq!(autobackup::trouble(&e.state()), None);
        let tried: Vec<String> = Statuses::read(&e.state()).unwrap().folders.into_iter().filter(|(_, s)| s.last_try.is_some()).map(|(k, _)| k).collect();
        let want: Vec<String> = ["middle", "small"].map(|n| autobackup::folder_key(&e.src(n).canonicalize().unwrap())).to_vec();
        assert_eq!(tried, want, "both were run; the paused one wasn't");
        let aside = fs::read_dir(&e.dir).unwrap().flatten().find(|f| f.file_name().to_string_lossy().starts_with("backups.json.unreadable")).unwrap().path();
        lock(&aside, false);
        assert!(fs::read(aside).unwrap() == was && fs::read(e.dir.join("trim.json")).unwrap() == trim);
        // The order ends: the folder is resumed, with the status it had.
        {
            let mut f = e.fake.lock().unwrap();
            (f.breaks_after, f.start) = (None, Err(409));
        }
        e.check_in(None, now());
        e.work().await;
        assert_eq!(autobackup::active(&e.state().config.folders).len(), 3);
        let big = autobackup::folder_key(&e.src("big").canonicalize().unwrap());
        assert_eq!(Statuses::load(&e.state()).folders[&big].last_snapshot, e.of("big").pop());
        assert!(activity::recent(&e.dir, 20, Vec::new).iter().any(|l| l.text.contains("backups.json")));
    }

    /// The same for what earlier cleanups read: the cleanup goes on without
    /// it, and leaves it alone.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn what_is_known_of_the_backups_is_not_written_over() {
        use crate::state_file::tests::lock;
        let e = env().await;
        let path = e.dir.join("known-backups.json");
        fs::write(&path, r#"{"snapshots":{},"stuck_since":5}"#).unwrap();
        let o = e.planned().await;
        lock(&path, true);
        e.check_in(Some(o), now());
        e.work().await;
        lock(&path, false);
        assert_eq!(e.done()[0].refused, None);
        assert_eq!(fs::read_to_string(&path).unwrap(), r#"{"snapshots":{},"stuck_since":5}"#);
    }

    async fn page(app: &axum::Router, cookie: &str, method: &str, path: &str, form: &str) -> String {
        use tower::ServiceExt;
        let r = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1:7999")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookie)
            .body(axum::body::Body::from(form.to_string()))
            .unwrap();
        let r = app.clone().oneshot(r).await.unwrap();
        String::from_utf8(axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap()
    }

    async fn log_in(e: &Env) -> (axum::Router, String) {
        use tower::ServiceExt;
        let (ctl, _rx) = crate::service::ServiceCtl::channel();
        let (app, secret) = crate::app::test_router(e.dir.clone(), ctl, 7999).unwrap();
        let ask = axum::http::Request::post("/login-token?for=window").header("host", "127.0.0.1:7999").header("authorization", format!("Bearer {secret}"));
        let token = app.clone().oneshot(ask.body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let token = String::from_utf8(axum::body::to_bytes(token.into_body(), 1 << 10).await.unwrap().to_vec()).unwrap();
        let login = axum::http::Request::get(format!("/login?t={token}")).header("host", "127.0.0.1:7999").body(axum::body::Body::empty()).unwrap();
        let login = app.clone().oneshot(login).await.unwrap();
        let cookie = login.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
        (app, cookie)
    }

    /// A restore started in the app (here, or on another computer of the
    /// account) keeps its blocks: the order for the same folder is carried
    /// out, its cleanup too, and the restore can still finish.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_running_restore_keeps_its_blocks() {
        let e = env().await;
        let big = e.repo().find(e.of("big").last().unwrap()).unwrap();
        let header = e.repo().load_header(&e.key, &big).unwrap();
        let (app, cookie) = log_in(&e).await;
        let form = page(&app, &cookie, "GET", "/folders", "").await;
        let csrf = form.split(r#"name="csrf" value=""#).nth(1).unwrap()[..32].to_string();
        let to = e.tmp.path().join("copy").display().to_string();
        page(&app, &cookie, "POST", &format!("/restore/{}", big.id), &format!("csrf={csrf}&item=&to=else&path={to}")).await;
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while e.fake.lock().unwrap().pinned.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the app's restore pins its blocks");
        let needs = sparepact_backup::blocks_to_restore(&e.repo(), &e.key, &header, None).unwrap();
        assert_eq!(e.fake.lock().unwrap().pinned, needs);
        // Only one file of it: what leads there, and its own.
        let one = sparepact_backup::blocks_to_restore(&e.repo(), &e.key, &header, Some("file.bin")).unwrap();
        assert!(!one.is_empty() && one.is_subset(&needs));

        let o = e.planned().await;
        e.check_in(Some(o), now());
        // The app's task has to end first on this computer (check 11).
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            while e.done().is_empty() {
                e.later();
                e.work().await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("carried out");
        assert!(e.of("big").is_empty() && e.done()[0].refused.is_none());
        let have: HashSet<String> = e.repo().store().list_blocks().unwrap().into_iter().map(|b| hex::encode(b.id)).collect();
        assert!(needs.is_subset(&have), "the pinned blocks are still there");
        let out = e.tmp.path().join("out");
        let s = sparepact_backup::restore(&e.repo(), &e.key, &header, &out, None).unwrap();
        assert!(s.failed.is_empty() && fs::read(out.join("file.bin")).unwrap() == random(300_000, 4));
    }

    /// Two open cases (a drive died, then the member shared less). The
    /// choice of what to keep goes to both, or the other one would delete
    /// it; and "nothing is deleted before" is true for both.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_apps_answers_count_for_every_open_case() {
        let e = env().await;
        let tag = |name: &str| e.repo().find(e.of(name).last().unwrap()).unwrap().source_tag;
        let day = 1_900_000_000 - 1_900_000_000 % DAY + DAY / 2;
        let fault = Shortfall {
            id: "66".repeat(8),
            cause: shortfall::FAULT.into(),
            not_before: day + DAY,
            keep_last: vec![tag("small")],
            ..e.case.clone()
        };
        let choice = Shortfall { can_dispute: true, not_before: day, keep_last: vec![], ..e.case.clone() };
        e.fake.lock().unwrap().cases = vec![fault.clone(), choice.clone()];
        let (app, cookie) = log_in(&e).await;

        let form = page(&app, &cookie, "GET", "/keep", "").await;
        assert!(form.contains(&format!(r#"value="{}" checked"#, tag("small"))), "what either case keeps is ticked: {form}");
        let csrf = form.split(r#"name="csrf" value=""#).nth(1).unwrap()[..32].to_string();
        let id = form.split(r#"name="id" value=""#).nth(1).map_or(String::new(), |s| s[..16].to_string());
        page(&app, &cookie, "POST", "/keep", &format!("csrf={csrf}&id={id}&tag={}", tag("big"))).await;
        let mut kept = e.fake.lock().unwrap().kept.clone();
        kept.sort();
        assert_eq!(kept, [(choice.id.clone(), vec![tag("big")]), (fault.id.clone(), vec![tag("big")])]);

        // Refused for one case, or for both: the server's reason, never a
        // plain "Saved".
        for (enough, says) in [(vec![choice.id.clone()], "Saved for a part only"), (vec![choice.id.clone(), fault.id.clone()], "Not saved: already")] {
            e.fake.lock().unwrap().chosen_enough = enough;
            page(&app, &cookie, "POST", "/keep", &format!("csrf={csrf}&tag={}", tag("big"))).await;
            let said = page(&app, &cookie, "GET", "/folders", "").await;
            assert!(said.contains(says) && said.contains("already chosen 3 times; share more space"), "{said}");
            assert!(!said.contains("What you chose goes last"), "{said}");
        }

        // The choice moves to day + 4; the fault is still due at day + 1.
        page(&app, &cookie, "POST", "/not-me", &format!("csrf={csrf}&id={}", choice.id)).await;
        let said = page(&app, &cookie, "GET", "/folders", "").await;
        let date = |t: i64| crate::app::pages_when(t);
        assert!(said.contains(&date(day + DAY)) && !said.contains(&date(day + 4 * DAY)), "{said}");
        assert_eq!(Noted::load(&e.dir).cases, e.fake.lock().unwrap().cases, "all cases are read again");
    }

    /// "It wasn't me" while a fault's date has passed: no promise of a date
    /// that is over.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_date_that_has_passed_is_not_promised() {
        let e = env().await;
        let fault = Shortfall { id: "66".repeat(8), cause: shortfall::FAULT.into(), not_before: now() - 9 * DAY, ..e.case.clone() };
        let choice = Shortfall { can_dispute: true, not_before: now() - DAY, ..e.case.clone() };
        e.fake.lock().unwrap().cases = vec![fault, choice.clone()];
        let (app, cookie) = log_in(&e).await;
        let form = page(&app, &cookie, "GET", "/keep", "").await;
        let csrf = form.split(r#"name="csrf" value=""#).nth(1).unwrap()[..32].to_string();
        page(&app, &cookie, "POST", "/not-me", &format!("csrf={csrf}&id={}", choice.id)).await;
        let said = page(&app, &cookie, "GET", "/folders", "").await;
        assert!(said.contains("Thanks") && said.contains("once we have checked it"), "{said}");
        assert!(!said.contains("Nothing is deleted before"), "{said}");
    }

    /// The answer didn't arrive: said again until it does, nothing deleted
    /// again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_report_is_sent_again() {
        let e = env().await;
        let mut r = Record::load(&e.dir);
        let o = e.order(vec!["01".into()], vec![], |_| {});
        r.finish(&o, now() - 60, 1, None);
        r.save(&e.dir).unwrap();
        let before = e.ids();
        e.work().await;
        assert_eq!(e.done(), vec![TrimDone { order_id: o.id, deleted: 1, refused: None }]);
        e.work().await;
        assert_eq!((e.done().len(), e.ids()), (1, before));
    }

    /// What the service really sends at a check-in, and what it keeps of the
    /// answer: the report of the drives, whether it can carry out an order,
    /// and from the second one on what it waits for.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_service_reports_and_keeps_what_the_check_in_carries() {
        let _relays = crate::relays::tests::GLOBALS.lock().await;
        let e = env().await;
        fs::remove_file(e.dir.join("shortfalls.json")).unwrap();
        let order = e.order(vec!["01".into()], vec![], |_| {});
        let (here, away) = (e.tmp.path().join("here"), e.tmp.path().join("away"));
        fs::create_dir_all(here.join(".tmp")).unwrap();
        let mut st = e.state();
        st.config.can_donate = true;
        st.config.share_lost_bytes = 7_000_000;
        st.config.locations = [(&here, 3_000_000, None), (&away, 5_000_000, Some("ab".repeat(16)))]
            .map(|(p, n, marker)| crate::locations::LocationConfig { marker, ..crate::locations::LocationConfig::new(p.clone(), n) })
            .to_vec();
        st.save_config().unwrap();
        let mut reply: CheckinResponse =
            serde_json::from_str(r#"{"server_time":0,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#).unwrap();
        reply.server_time = now();
        reply.standing = Some(crate::shortfall::tests::enforced());
        (reply.shortfalls, reply.trim) = (vec![e.case.clone()], Some(order.clone()));
        e.fake.lock().unwrap().reply = Some(reply);

        let run = |backups: bool, want: usize| {
            let (dir, fake) = (e.dir.clone(), e.fake.clone());
            async move {
                fake.lock().unwrap().checkins.clear();
                let stop = Arc::new(tokio::sync::Notify::new());
                let opts = crate::daemon::RunOptions { checkin_secs: Some(1), backups, stop: Some(stop.clone()), standing: None };
                let state = State::load(&dir).unwrap();
                let service = tokio::spawn(async move { crate::daemon::run(&state, opts).await });
                let seen = || fake.lock().unwrap().checkins.len();
                tokio::time::timeout(std::time::Duration::from_secs(60), async {
                    while seen() < want {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                })
                .await
                .expect("checked in");
                // The answer is worked through before the service looks at
                // `stop`.
                stop.notify_one();
                service.await.unwrap().unwrap();
                fake.lock().unwrap().checkins.clone()
            }
        };
        let sent = run(true, 2).await;
        let share = |v: &serde_json::Value| serde_json::from_value::<sparepact_protocol::ShareReport>(v["share"].clone()).unwrap();
        let s = share(&sent[0]);
        assert_eq!((s.set_bytes, s.away_bytes, s.lost_bytes), (8_000_000, 5_000_000, 7_000_000));
        assert_eq!(s.listed().unwrap().iter().map(|d| (d.set_bytes, d.away)).collect::<Vec<_>>(), [(3_000_000, false), (5_000_000, true)]);
        assert_eq!(share(&sent[1]), s, "the same IDs at every check-in");
        assert_eq!((&sent[0]["offered_bytes"], &sent[0]["trim_ready"]), (&3_000_000.into(), &true.into()));
        assert!(sent[0].get("trim_waits").is_none(), "nothing known yet: {}", sent[0]);
        let w = &sent[1]["trim_waits"][0];
        assert_eq!((w["shortfall_id"].as_str(), w["why"].as_str()), (Some(e.case.id.as_str()), Some(trim_why::NOTICE)));
        assert!((w["until"].as_i64().unwrap() - now() - 3 * DAY).abs() < 60, "{w}");
        assert!(!away.exists(), "the folder of the missing drive isn't made");

        let n = Noted::load(&e.dir);
        assert_eq!((&n.cases, &n.order), (&vec![e.case.clone()], &Some(order)));
        assert!((n.notice_ends(&e.case.id, &e.case.cause, now()).unwrap() - now() - 3 * DAY).abs() < 60, "heard of from now on");

        // Closed: forgotten at the next check-in. And a service that makes no
        // backups can't carry out an order.
        {
            let mut f = e.fake.lock().unwrap();
            let r = f.reply.as_mut().unwrap();
            (r.shortfalls, r.trim) = (vec![], None);
        }
        let sent = run(false, 1).await;
        assert_eq!((&sent[0]["trim_ready"], sent[0].get("trim_waits")), (&false.into(), None));
        let n = Noted::load(&e.dir);
        assert!(n.cases.is_empty() && n.order.is_none());
        // Two of its drives swapped places (drive letters after a restart):
        // both count, and the settings follow.
        let (d1, d2, tmp) = (e.tmp.path().join("d1"), e.tmp.path().join("d2"), e.tmp.path().join("d3"));
        let mut st = e.state();
        st.config.locations = [&d1, &d2]
            .map(|p| {
                fs::create_dir(p).unwrap();
                let marker = Some(crate::locations::write_marker(p).unwrap());
                crate::locations::LocationConfig { marker, ..crate::locations::LocationConfig::new(p.clone(), 2_000_000) }
            })
            .to_vec();
        st.save_config().unwrap();
        for (a, b) in [(&d1, &tmp), (&d2, &d1), (&tmp, &d2)] {
            fs::rename(a, b).unwrap();
        }
        let sent = run(false, 1).await;
        let s = share(&sent[0]);
        assert_eq!((s.set_bytes, s.away_bytes, s.listed().unwrap().len()), (4_000_000, 0, 2));
        for l in e.state().config.locations {
            assert_eq!(crate::locations::read_marker(&l.path), l.marker, "saved where it is now");
        }
        fs::remove_file(e.dir.join("master.key")).unwrap();
        assert_eq!(run(true, 1).await[0]["trim_ready"], false, "nor can one without the key");
    }

    /// A paused folder isn't backed up, by the schedule or by hand, until
    /// the user says so.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paused_folder_stays_paused_until_the_user_resumes_it() {
        let e = env().await;
        let path = e.src("big").canonicalize().unwrap();
        pause(&e.state(), [path.to_string_lossy().as_ref()].into_iter(), 5).unwrap();
        let mut state = e.state();
        assert_eq!(autobackup::active(&state.config.folders).len(), 2);
        // Even with the settings from before the pause.
        let r = autobackup::run_now(&state, &[FolderConfig::new(path.clone())], &|_| {}).await;
        assert_eq!(r[0].1.as_ref().err().unwrap().to_string(), autobackup::PAUSED);
        assert!(!Statuses::load(&state).folders.contains_key(&autobackup::folder_key(&path)), "not counted as a failure");
        let devices = [e.me.clone()].into();
        let source = path.to_string_lossy();
        assert!(autobackup::may_forget(&state, &source, Some(&e.me), &devices).is_ok());
        autobackup::resume_folder(&mut state, &path).unwrap();
        assert_eq!(autobackup::active(&e.state().config.folders).len(), 3);
        assert!(autobackup::resume_folder(&mut state, &path).is_err(), "not paused");
    }
}

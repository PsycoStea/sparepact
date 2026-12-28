//! `sparepact-agent run`: the always-on part. Holds pieces for others
//! (donors), checks in with the coordinator every few minutes, and deletes
//! pieces whose owners deleted them.
//!
//! Donors also **reconcile** (PROTOCOL.md "Reconcile"): at startup, when a
//! storage location goes offline or comes back, and whenever the coordinator
//! asks, they report what they really hold. Backup devices **repair** their
//! own blocks when the coordinator hands them a job (PROTOCOL.md "Repair").

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use sparepact_protocol::{
    ChallengeAnswer, ChallengeResult, CheckinRequest, CheckinResponse, LimitsNow, PieceAddr, ReconcileResponse, RepairJob,
    reconcile_pages,
};
use tokio::runtime::Handle;
use tracing::{debug, info, warn};

use crate::{
    coord::{Coordinator, GaveBack},
    device_endpoint, dial_info,
    netstore::NetworkStore,
    pieces::{PIECE_ALPN, PieceStore},
    state::State,
};

/// Pieces per reconcile page (the coordinator's body limit is 1 MiB).
const RECONCILE_PAGE: usize = 5000;

pub struct RunOptions {
    /// Check in this often instead of what the coordinator asks (testing).
    pub checkin_secs: Option<u64>,
    /// Run the configured folders' automatic backups (backup devices).
    pub backups: bool,
    /// Stops the service's work when notified (the app pauses it to change
    /// settings; `service.rs`).
    pub stop: Option<Arc<tokio::sync::Notify>>,
    /// Where the latest standing goes, shared with the app's page.
    pub standing: Option<crate::autobackup::SharedStanding>,
}

/// Waits for `stop`, or forever without one.
async fn stopped(stop: &Option<Arc<tokio::sync::Notify>>) {
    match stop {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

/// Rejected check-ins in a row, as an unknown or removed device, before this
/// device concludes it has left: a single glitch must not stop a donor.
const REMOVED_AFTER: u32 = 3;

pub async fn run(state: &State, opts: RunOptions) -> Result<()> {
    let cfg = &state.config;
    if let Some(at) = cfg.left_at {
        // Removed and cleaned up: hand over to the uninstall helper if one
        // supervises this agent (exits on Windows and Linux; again at every
        // start, so a helper that failed is woken again).
        crate::removal::hand_to_helper(&state.dir);
        // Idle rather than exit, so a service manager doesn't restart it in a loop.
        info!(left_at = at, "this device has left the network; nothing to do (the service can be disabled)");
        tokio::select! {
            _ = crate::shutdown_signal() => {}
            _ = stopped(&opts.stop) => {}
        }
        return Ok(());
    }
    let key = state.device_key()?;
    let alpns = if cfg.can_donate { vec![PIECE_ALPN.to_vec()] } else { vec![] };
    let ep = device_endpoint(&key, alpns).await?;
    let coord_key =
        crate::pinned_coordinator_key(state, &crate::coord::Coordinator::for_state(state)?)
            .await;
    if coord_key.is_none() && cfg.can_donate {
        warn!("the coordinator's key isn't known yet: pieces are refused until it is (retried at every check-in)");
    }
    // Before the drives are opened: each is reported under an ID that is
    // saved by now, or none is.
    let named = state.name_drives().and_then(|()| State::load(&state.dir));
    if let Err(e) = &named {
        warn!("giving the shared drives their IDs: {e:#}");
    }
    let store = Arc::new(
        PieceStore::open(named.as_ref().unwrap_or(state).donation_locations(), state.device_key()?)?
            .with_coordinator_key(coord_key)
            .requiring_tickets(),
    );
    let coord = Arc::new(Coordinator::for_state(state)?);
    // Backup devices repair their own blocks, donors on repair duty other
    // people's (no key is needed either way); the daemon's endpoint dials out.
    let duty = cfg.can_donate && cfg.repair_duty;
    let repairer = if cfg.can_backup || duty {
        Some(Arc::new(
            NetworkStore::new(Handle::current(), coord.clone(), ep.clone(), state.tmp_dir().join("repair"), None)?
                .with_local(cfg.device_id.clone(), store.clone()),
        ))
    } else {
        None
    };
    let repairing: Arc<Mutex<HashSet<String>>> = Arc::default();
    let moving: Arc<Mutex<HashSet<String>>> = Arc::default();
    let batch_done = Arc::new(tokio::sync::Notify::new());
    let mut rejected = 0u32;
    let mut last_standing: Option<String> = None;
    // Automatic backups (backup devices): stars set how long old versions
    // are kept, so the check-in loop shares them.
    let shared_standing: crate::autobackup::SharedStanding = opts.standing.clone().unwrap_or_default();
    let scheduler = (cfg.can_backup && opts.backups)
        .then(|| tokio::spawn(crate::autobackup::scheduler(state.dir.clone(), shared_standing.clone())));
    if scheduler.is_some() {
        info!(folders = cfg.folders.len(), "automatic backups on");
    }
    let ready = crate::trim::ready(state, opts.backups);
    let mut reconcile_due = cfg.can_donate;
    info!(device = crate::short(&cfg.device_id), name = %cfg.name, offered = store.offered(), used = store.used(), "agent running");
    for l in store.locations() {
        info!(location = %l.dir.display(), quota = l.quota, used = l.used, online = l.online, reservation = ?l.reservation, problem = l.problem.as_deref().unwrap_or(""), "storage location");
    }

    let accept_ep = ep.clone();
    let accept_store = store.clone();
    let accept = tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let s = accept_store.clone();
            tokio::spawn(async move {
                match incoming.accept() {
                    Ok(accepting) => match accepting.await {
                        Ok(conn) => s.serve(conn).await,
                        Err(e) => debug!("incoming connection failed: {e:#}"),
                    },
                    Err(e) => debug!("incoming connection refused: {e:#}"),
                }
            });
        }
    });

    let mut acks: Vec<PieceAddr> = Vec::new();
    // Instant push (docs/research/instant-push.md): one held wait at a time,
    // ended with this function however it returns.
    let push = crate::push::Push::start(coord.clone());
    loop {
        for event in store.refresh() {
            warn!("storage location: {event}");
            reconcile_due = cfg.can_donate;
        }
        if cfg.can_donate
            && let Err(e) = state.save_moved_locations()
        {
            warn!("noting which drives changed places: {e:#}");
        }
        let marked = store.mark(&state.pieces_dir());
        if !marked.is_empty()
            && let Err(e) = state.update_saved_config(|c| {
                for (path, id) in &marked {
                    c.locations.iter_mut().filter(|l| l.path == *path).for_each(|l| l.marker = Some(id.clone()));
                }
            })
        {
            warn!("noting which drives are marked: {e:#}");
        }
        // Reconcile before checking in when this device knows its holdings
        // changed (startup, a drive gone or back): the coordinator then knows
        // which pieces are gone before it picks storage checks, so it never
        // challenges one this device is about to report (lab tests 4 and 5).
        if reconcile_due {
            match reconcile(&store, &coord).await {
                Ok(()) => reconcile_due = false,
                Err(e) => warn!("reconcile failed: {e:#}"),
            }
        }
        if cfg.can_donate
            && !store.knows_coordinator_key()
            && let Some(k) = crate::pinned_coordinator_key(state, &coord).await
        {
            info!("the coordinator's key is known now: pieces with tickets are accepted");
            store.set_coordinator_key(k);
        }
        let rate = crate::limits::now_rate();
        let transfers = crate::transfers::take(&state.dir);
        let req = CheckinRequest {
            offered_bytes: store.offered(),
            free_bytes: store.free(),
            dial: dial_info(&ep),
            deleted: acks.clone(),
            client_version: crate::update::VERSION.to_string(),
            peer_repair: duty,
            limits: Some(LimitsNow { up_kbps: rate.up_kbps, down_kbps: rate.down_kbps }),
            transfers,
            net: crate::net_info(&ep),
            share: Some(store.share(cfg.share_lost_bytes)),
            trim_ready: ready,
            trim_waits: if ready { crate::trim::waiting(state, shared_standing.lock().unwrap().as_ref()) } else { Vec::new() },
        };
        let sent = if crate::update::lab_break("checkin") || crate::update::lab_break("offline") {
            Err(anyhow::anyhow!("lab: this version doesn't check in on purpose"))
        } else {
            coord.send::<_, CheckinResponse>("POST", "/v0/checkin", Some(&req)).await
        };
        let last_checkin = Instant::now();
        push.checked_in();
        let wait = match sent {
            Ok(r) => {
                rejected = 0;
                acks.clear();
                // What doesn't fit the space shared: kept for the app, the
                // backup loop (plans and orders) and this device's notice.
                crate::shortfall::after_checkin(&state.dir, &r, now_secs());
                for p in r.delete_pieces {
                    match store.delete(&p.block_id, p.index) {
                        Ok(()) => acks.push(p),
                        Err(e) => warn!("deleting piece {}/{}: {e:#}", crate::short(&p.block_id), p.index),
                    }
                }
                info!(used = store.used(), free = store.free(), deleted = acks.len(), ip = %r.observed_ip, "checked in");
                crate::relays::apply(&ep, &state.dir, &r.relays, r.relay_token.as_deref()).await;
                // A speed cap or a move to another account, set by an admin
                // (account-control-p2b.md). A move restarts the service on the
                // new config, but not in the middle of a backup or restore:
                // the account still differs at the next check-in.
                crate::controls::after_checkin(&state.dir, r.speed_cap.as_ref(), r.device.as_ref(), r.server_time);
                // Started on another account than the one saved now: moved.
                if crate::state::State::load(&state.dir).is_ok_and(|s| s.config.account_id != cfg.account_id) {
                    match crate::update::idle_lock(&state.dir) {
                        Some(lock) => {
                            drop(lock);
                            info!("restarting on the new account's settings");
                            if let Err(e) = crate::update::restart() {
                                warn!("{e:#}");
                            }
                        }
                        None => info!("a backup or restore is running: restarting on the new account's settings afterwards"),
                    }
                }
                // Confirms a just-installed version; below the network's
                // minimum, checks for an update.
                crate::update::after_checkin(&state.dir, r.min_agent_version.as_deref(), r.server_time);
                // Stars and penalties: logged when they change.
                if let Some(st) = &r.standing {
                    *shared_standing.lock().unwrap() = Some(st.clone());
                    let lines = crate::standing::describe(st, &coord.device_id(), r.server_time);
                    // Compare without the countdowns, which change every time.
                    let key = format!("{}|{}|{}|{:?}|{}|{}", st.stars, st.earned, st.strikes.len(), st.warning.as_ref().map(|w| w.drops_to), st.frozen, st.paused.len());
                    if last_standing.as_deref() != Some(key.as_str()) {
                        for l in &lines {
                            if l.starts_with('!') { warn!("standing: {l}") } else { info!("standing: {l}") }
                        }
                        last_standing = Some(key);
                    }
                }
                // Every check-in, so a change this user didn't make (a stolen
                // device) is hard to miss.
                for p in &r.pending {
                    warn!("pending account change: {}", crate::recovery::describe(p, &coord.device_id(), r.server_time));
                }
                crate::standing::remember_pending(&r.pending);
                for c in r.challenges {
                    let s = store.clone();
                    let (b, i, o, l) = (c.block_id.clone(), c.index, c.offset, c.len);
                    let answer = match tokio::task::spawn_blocking(move || s.prove(&b, i, o, l)).await {
                        Ok(Ok(proof)) => ChallengeAnswer { proof: Some(hex::encode(proof)), ..Default::default() },
                        Ok(Err(e)) => ChallengeAnswer {
                            proof: None,
                            unavailable: e.downcast_ref::<crate::locations::LocationOffline>().is_some(),
                            error: Some(crate::locations::said_outside(&e)),
                        },
                        Err(e) => {
                            warn!("answering a storage check: {e}");
                            ChallengeAnswer { proof: None, error: Some("the check stopped unexpectedly".into()), unavailable: false }
                        },
                    };
                    match coord
                        .send::<_, ChallengeResult>("POST", &format!("/v0/challenges/{}", c.id), Some(&answer))
                        .await
                    {
                        Ok(res) => info!(
                            piece = format!("{}/{}", crate::short(&c.block_id), c.index),
                            result = %res.result,
                            reason = res.reason.as_deref().unwrap_or(""),
                            "storage check"
                        ),
                        Err(e) => warn!("answering storage check: {e:#}"),
                    }
                }
                if let Some(net) = &repairer {
                    for job in r.repairs {
                        start_repair(net.clone(), coord.clone(), repairing.clone(), job);
                    }
                }
                if !r.moves.is_empty() {
                    info!(pieces = r.moves.len(), "moving pieces to their new holders");
                    crate::moves::start(
                        ep.clone(),
                        coord.clone(),
                        store.clone(),
                        moving.clone(),
                        r.moves,
                        batch_done.clone(),
                    );
                }
                // Asked for by the coordinator (its interval, or this device
                // just came back), or still due after a failed attempt.
                if cfg.can_donate && (reconcile_due || r.reconcile) {
                    match reconcile(&store, &coord).await {
                        Ok(()) => reconcile_due = false,
                        Err(e) => warn!("reconcile failed: {e:#}"),
                    }
                }
                opts.checkin_secs.unwrap_or(u64::from(r.next_checkin_secs))
            }
            // Removed, with the coordinator's signed instruction to clean up
            // (account-control.md P2a). The reply itself verified, so it is
            // also good contact: a version just installed is confirmed
            // rather than undone.
            Err(e) if crate::coord::refused(&e, 410).is_some() => {
                crate::update::after_checkin(&state.dir, None, now_secs());
                let body = &crate::coord::refused(&e, 410).unwrap().body;
                match crate::removal::check(body, coord.pinned().as_deref(), &cfg.device_id) {
                    Ok(r) => match crate::removal::obey(state, &store, &coord, &r).await {
                        Ok(()) => {
                            state.mark_left(now_secs())?;
                            info!(kind = %r.kind, "this device was removed by Sparepact and has cleaned up");
                            crate::removal::hand_to_helper(&state.dir);
                            break;
                        }
                        Err(e) => warn!("removal not finished, tried again at the next check-in: {e:#}"),
                    },
                    Err(e) => warn!("{e:#}"),
                }
                opts.checkin_secs.unwrap_or(60).min(60)
            }
            // Only a verified refusal counts: an unsigned or forged one is an
            // `Unverified` error and falls through to "check-in failed".
            Err(e) if crate::coord::refused(&e, 401).is_some_and(|r| r.msg.contains("unknown or removed device")) => {
                rejected += 1;
                warn!(rejected, "check-in refused: this device is unknown to the coordinator or was removed");
                if rejected >= REMOVED_AFTER {
                    let freed = store.release_reservations();
                    state.mark_left(now_secs())?;
                    info!(
                        released = ?freed,
                        "this device has left the network: donated space given back. Pieces it may still hold \
                         (only after a removal, not a proper leave) are no longer needed and can be deleted"
                    );
                    break;
                }
                opts.checkin_secs.unwrap_or(60).min(60)
            }
            Err(e) => {
                warn!("check-in failed: {e:#}");
                crate::update::checkin_failed(&state.dir, &e);
                crate::transfers::put_back(&state.dir, req.transfers);
                opts.checkin_secs.unwrap_or(60).min(60)
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            // Leaving: a move batch finished, so check in for the next one now.
            _ = batch_done.notified() => {}
            // The coordinator has news for this device: check in now, but
            // never sooner than MIN_EARLY_GAP after the last check-in.
            _ = push.wake.notified() => {
                let hold = crate::push::hold_early(last_checkin.elapsed());
                if !hold.is_zero() {
                    tokio::time::sleep(hold).await;
                }
            }
            _ = crate::shutdown_signal() => {
                info!("shutting down");
                break;
            }
            _ = stopped(&opts.stop) => {
                info!("pausing the service's work");
                break;
            }
        }
    }
    if let Some(s) = scheduler {
        s.abort();
    }
    accept.abort();
    ep.close().await;
    Ok(())
}

/// Reports what this donor really holds, page by page, and deletes what the
/// coordinator says it no longer needs. Logs how long it took, for choosing
/// the reconcile interval (docs/research/repair.md decision 5).
async fn reconcile(store: &Arc<PieceStore>, coord: &Coordinator) -> Result<()> {
    let started = Instant::now();
    let s = store.clone();
    let (held, forgotten, offline_since) = tokio::task::spawn_blocking(move || s.reconcile_inventory()).await?;
    let scan_ms = started.elapsed().as_millis() as u64;
    let pieces = held.len();
    let pages = reconcile_pages(held, RECONCILE_PAGE, offline_since);
    let (n_pages, mut bytes, mut missing, mut kept, mut deleted) = (pages.len(), 0usize, 0u32, 0u32, 0usize);
    for page in &pages {
        bytes += serde_json::to_vec(page).map_or(0, |b| b.len());
        let r: ReconcileResponse = coord.send("POST", "/v0/reconcile", Some(page)).await?;
        missing += r.missing;
        kept += r.kept;
        let listed: std::collections::HashMap<(&str, u8), i64> =
            page.held.iter().map(|h| ((h.block_id.as_str(), h.index), h.stored_at)).collect();
        for p in r.delete {
            let stored_at = listed.get(&(p.block_id.as_str(), p.index)).copied().unwrap_or(i64::MAX);
            match store.delete_listed(&p.block_id, p.index, stored_at) {
                Ok(true) => deleted += 1,
                Ok(false) => info!("piece {}/{} was stored again since it was listed: kept", crate::short(&p.block_id), p.index),
                Err(e) => warn!("deleting piece {}/{}: {e:#}", crate::short(&p.block_id), p.index),
            }
        }
    }
    info!(
        pieces,
        pages = n_pages,
        bytes,
        scan_ms,
        total_ms = started.elapsed().as_millis() as u64,
        forgotten,
        missing,
        deleted,
        kept,
        offline = offline_since.is_some(),
        "reconciled"
    );
    Ok(())
}

/// Repair jobs running at once. The coordinator hands out two at a time:
/// more is a mistake or an attempt to fill the disk. Left alone, their leases
/// run out.
const MAX_REPAIRS: usize = 4;

/// Whether this job may start: not running already, and not one too many.
fn take_repair(running: &mut HashSet<String>, id: &str) -> bool {
    running.len() < MAX_REPAIRS && running.insert(id.to_string())
}

/// Runs a repair job in the background, once at a time per job. A job that
/// fails goes back to the coordinator at once, with why ([`give_back`]).
fn start_repair(net: Arc<NetworkStore>, coord: Arc<Coordinator>, repairing: Arc<Mutex<HashSet<String>>>, job: RepairJob) {
    if !take_repair(&mut repairing.lock().unwrap(), &job.id) {
        return;
    }
    tokio::spawn(async move {
        let started = Instant::now();
        info!(block = %crate::short(&job.block_id), missing = job.missing.len(), "repair started");
        match net.repair(&job).await {
            Ok(n) => info!(block = %crate::short(&job.block_id), pieces = n, secs = started.elapsed().as_secs(), "repair done"),
            Err(e) => {
                warn!("{e:#}");
                give_back(&coord, &job, &e).await;
            }
        }
        repairing.lock().unwrap().remove(&job.id);
    });
}

/// Gives a failed repair job back (security audit run 5, R5-F4, and run 2,
/// R2-F1; decision D18): the block's own pieces, its holders, or this
/// device, so another device can take it now and an honest peer isn't
/// counted as failing for a block it couldn't rebuild. Once, never retried:
/// if the coordinator doesn't take it (a deploy-7 coordinator answers 404),
/// or refused a step itself, the lease runs out as before.
async fn give_back(coord: &Coordinator, job: &RepairJob, e: &anyhow::Error) {
    let block = crate::short(&job.block_id);
    let Some(req) = crate::netstore::repair_failure(e, &coord.device_id()) else {
        return;
    };
    match coord.give_back_repair(&job.id, &req).await {
        GaveBack::Taken => info!(block, cause = ?req.cause, holders = req.devices.len(), "repair job given back"),
        GaveBack::NotHere => info!(block, "repair job not given back (the coordinator doesn't take it): its lease runs out"),
        GaveBack::Failed(err) => warn!(block, "repair job not given back ({err:#}): its lease runs out"),
    }
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repairs_at_once_are_limited() {
        let mut running = HashSet::new();
        assert!(take_repair(&mut running, "a") && !take_repair(&mut running, "a"));
        for id in ["b", "c", "d"] {
            assert!(take_repair(&mut running, id));
        }
        assert!(!take_repair(&mut running, "e") && running.len() == MAX_REPAIRS);
        running.remove("a");
        assert!(take_repair(&mut running, "e"));
    }
}

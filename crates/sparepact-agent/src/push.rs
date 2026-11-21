//! Instant push (docs/research/instant-push.md): one held, signed
//! `POST /v0/wait` at a time. The coordinator answers it as soon as an admin
//! changed something for this device (200, "check in now") or after its hold
//! time (204). The answer carries no instruction: it only wakes the daemon's
//! check-in, and the change itself comes in that signed check-in reply. So a
//! forged or replayed wake-up can at worst cause one extra check-in, and the
//! daemon caps those (`MIN_EARLY_GAP`).
//!
//! Failures never matter much: check-ins keep their own schedule, so a wait
//! that fails only means a change arrives at the next normal check-in, as it
//! did before. They are logged at debug level and backed off quietly.
use std::{sync::Arc, time::Duration};

use sparepact_protocol::{WAIT_PATH, WaitReply};
use tokio::sync::{Notify, watch};
use tracing::debug;

use crate::coord::{Coordinator, refused};

/// Longer than the coordinator's hold (50 s) and shorter than the edge's
/// read timeouts would make sense to wait for: a connection that died
/// silently is given up after this.
const WAIT_TIMEOUT: Duration = Duration::from_secs(75);
/// The fewest seconds between a check-in and an early one a wake-up asks for.
pub const MIN_EARLY_GAP: Duration = Duration::from_secs(10);
/// A coordinator without `/v0/wait` (404): look again this much later.
const OLD_COORDINATOR: Duration = Duration::from_secs(3600);
/// Another wait for this device replaced ours (409), or the device was
/// refused (401/410, which the check-in handles): back off this long.
const STEP_ASIDE: Duration = Duration::from_secs(60);

/// What the daemon shares with the wait task.
pub struct Push {
    /// Notified when the coordinator says "check in now".
    pub wake: Arc<Notify>,
    /// The daemon bumps this after every check-in attempt.
    pub checkins: watch::Sender<u64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Push {
    /// Every way out of the daemon (shutdown, pause, leaving, an error) ends
    /// the wait task with it, so a stopped or removed device stops waiting.
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Push {
    pub fn start(coord: Arc<Coordinator>) -> Self {
        let wake = Arc::new(Notify::new());
        let (checkins, seen) = watch::channel(0u64);
        let task = tokio::spawn(run(coord, wake.clone(), seen));
        Push { wake, checkins, task }
    }

    /// A check-in attempt finished (whatever its outcome).
    pub fn checked_in(&self) {
        self.checkins.send_modify(|n| *n += 1);
    }
}

/// How long to sit out after a failed wait, by kind of failure.
#[derive(Debug, PartialEq, Eq)]
enum After {
    /// Woken: wake the check-in, then reopen once it has happened.
    CheckIn,
    /// Timed out with nothing new: reopen at once.
    Again,
    /// Wake the check-in (it handles a refusal properly), then sit out.
    CheckInThenPause(Duration),
    Pause(Duration),
}

fn after(reply: &anyhow::Result<Option<WaitReply>>, fails: u32) -> After {
    match reply {
        Ok(Some(r)) if r.checkin => After::CheckIn,
        Ok(_) => After::Again,
        Err(e) if refused(e, 404).is_some() => After::Pause(OLD_COORDINATOR),
        Err(e) if refused(e, 409).is_some() => After::Pause(STEP_ASIDE),
        Err(e) if refused(e, 401).is_some() || refused(e, 410).is_some() => After::CheckInThenPause(STEP_ASIDE),
        Err(_) => After::Pause(backoff(fails)),
    }
}

/// 5 s, then 30 s, then 60 s for every failure after that.
fn backoff(fails: u32) -> Duration {
    Duration::from_secs(match fails {
        0 => 5,
        1 => 30,
        _ => 60,
    })
}

/// Up to a fifth more, so devices behind one restart don't all come back
/// in the same second.
fn jittered(d: Duration) -> Duration {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    d + Duration::from_millis(u64::from(n) % (d.as_millis() as u64 / 5 + 1))
}

async fn run(coord: Arc<Coordinator>, wake: Arc<Notify>, mut seen: watch::Receiver<u64>) {
    let mut fails = 0u32;
    loop {
        let reply = match tokio::time::timeout(WAIT_TIMEOUT, coord.send_maybe::<(), WaitReply>("POST", WAIT_PATH, None)).await {
            Ok(r) => r,
            Err(e) => Err(e.into()),
        };
        if let Err(e) = &reply {
            debug!("waiting for news from the coordinator failed: {e:#}");
        }
        let next = after(&reply, fails);
        fails = if reply.is_ok() { 0 } else { fails.saturating_add(1) };
        match next {
            After::Again => {}
            After::CheckIn => {
                debug!("the coordinator has news: checking in now");
                checked_in_after_wake(&wake, &mut seen).await;
            }
            After::CheckInThenPause(d) => {
                checked_in_after_wake(&wake, &mut seen).await;
                tokio::time::sleep(jittered(d)).await;
            }
            After::Pause(d) => tokio::time::sleep(jittered(d)).await,
        }
    }
}

/// Wakes the check-in and returns once one has happened since, so the next
/// wait isn't answered again for the same news.
async fn checked_in_after_wake(wake: &Notify, seen: &mut watch::Receiver<u64>) {
    let before = *seen.borrow_and_update();
    wake.notify_one();
    // Ends with the daemon too (the sender is dropped).
    let _ = seen.wait_for(|n| *n > before).await;
}

/// How long the daemon still holds back an early check-in, given how long
/// ago the last one was.
pub fn hold_early(since_last: Duration) -> Duration {
    MIN_EARLY_GAP.saturating_sub(since_last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord::Refused;

    fn refusal(status: u16) -> anyhow::Result<Option<WaitReply>> {
        Err(Refused { method: "POST".into(), path: WAIT_PATH.into(), status, msg: "x".into(), body: vec![] }.into())
    }

    #[test]
    fn news_wakes_the_check_in_and_silence_waits_again() {
        assert_eq!(after(&Ok(Some(WaitReply { checkin: true })), 0), After::CheckIn);
        assert_eq!(after(&Ok(None), 3), After::Again);
        // A 200 without the flag is not news.
        assert_eq!(after(&Ok(Some(WaitReply { checkin: false })), 0), After::Again);
    }

    #[test]
    fn refusals_step_aside_and_failures_back_off() {
        assert_eq!(after(&refusal(404), 0), After::Pause(OLD_COORDINATOR));
        assert_eq!(after(&refusal(409), 0), After::Pause(STEP_ASIDE));
        // A removal is obeyed only by the check-in, which verifies it.
        assert_eq!(after(&refusal(410), 0), After::CheckInThenPause(STEP_ASIDE));
        assert_eq!(after(&refusal(401), 0), After::CheckInThenPause(STEP_ASIDE));
        assert_eq!(after(&refusal(502), 0), After::Pause(Duration::from_secs(5)));
        assert_eq!(after(&Err(anyhow::anyhow!("timed out")), 1), After::Pause(Duration::from_secs(30)));
        assert_eq!(after(&Err(anyhow::anyhow!("timed out")), 9), After::Pause(Duration::from_secs(60)));
    }

    #[test]
    fn early_check_ins_are_at_least_ten_seconds_apart() {
        assert_eq!(hold_early(Duration::from_secs(2)), Duration::from_secs(8));
        assert_eq!(hold_early(Duration::from_secs(10)), Duration::ZERO);
        assert_eq!(hold_early(Duration::from_secs(400)), Duration::ZERO);
    }

    #[test]
    fn jitter_adds_at_most_a_fifth() {
        let d = jittered(Duration::from_secs(60));
        assert!(d >= Duration::from_secs(60) && d <= Duration::from_secs(72));
    }

    #[tokio::test]
    async fn a_wake_up_returns_only_after_the_next_check_in() {
        let wake = Arc::new(Notify::new());
        let (tx, mut rx) = watch::channel(0u64);
        // A check-in that happened before the wake-up doesn't count.
        tx.send_modify(|n| *n += 1);
        let w = wake.clone();
        let waiter = tokio::spawn(async move { checked_in_after_wake(&w, &mut rx).await });
        // The daemon sees the wake-up...
        tokio::time::timeout(Duration::from_secs(1), wake.notified()).await.expect("woken");
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "must wait for the check-in itself");
        // ...and checks in.
        tx.send_modify(|n| *n += 1);
        tokio::time::timeout(Duration::from_secs(1), waiter).await.expect("returns").unwrap();
    }
}

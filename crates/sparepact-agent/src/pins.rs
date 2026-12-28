//! Keeps the blocks of a running restore (design correction 9.18): another
//! device of the account may carry out an order, or its daily cleanup, at the
//! very moment the user makes a last copy. A pinned block is deleted by no
//! device and not by the coordinator's own deletions, so a restore that has
//! started can finish even if the backup is deleted meanwhile.
//!
//! The coordinator has no call to end a pin early, so each one is short and
//! renewed while the restore runs: it is over within [`PIN_SECS`] of the end.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};

use anyhow::Result;
use sparepact_backup::{SnapshotHeader, blocks_to_restore};
use sparepact_core::MasterKey;
use sparepact_protocol::{MAX_PIN_IDS, PinRequest, PinResponse};
use tracing::{debug, warn};

use crate::{
    autobackup::{NetRepo, now},
    coord::{Coordinator, refused},
};

/// Long enough to live through a lost connection or a short sleep.
const PIN_SECS: i64 = 3600;
const RENEW_SECS: i64 = 900;
/// How often it looks whether anything is due. By the clock on the wall, so a
/// computer that slept renews as soon as it is awake.
const LOOK: Duration = Duration::from_secs(5);
/// What failed is tried again after 5 seconds, then twice as long each time.
const RETRY_SECS: i64 = 5;
const RETRY_AT_MOST_SECS: i64 = 300;

/// A pinned block is gone after all: the pin ran out while this computer
/// couldn't renew it, and another one deleted the backup.
const GONE: &str = "Part of this backup was deleted while it was being restored: this computer was asleep or offline for too long to keep it. What was restored so far is in the folder, but it isn't complete. Choose another backup for the rest";

/// The blocks of one request.
struct Part {
    ids: Vec<String>,
    /// When they were last pinned.
    at: Option<i64>,
    /// Missing from the start: the restore says itself what it can't read.
    never: HashSet<String>,
}

struct Keeper {
    coord: Arc<Coordinator>,
    parts: tokio::sync::Mutex<Vec<Part>>,
    /// A block that was pinned is gone.
    gone: AtomicBool,
    /// This coordinator can't pin (an old one).
    cant: AtomicBool,
    clock: fn() -> i64,
}

impl Keeper {
    /// Pins what hasn't been pinned for `renew` seconds. One part that fails
    /// doesn't hold up the others. Returns whether all of it worked.
    async fn pin(&self, renew: i64) -> bool {
        let mut all = true;
        for p in self.parts.lock().await.iter_mut() {
            let t = (self.clock)();
            if p.at.is_some_and(|at| (0..renew).contains(&(t - at))) {
                continue;
            }
            let req = PinRequest { block_ids: p.ids.clone(), secs: PIN_SECS };
            match self.coord.send::<_, PinResponse>("POST", "/v0/pins", Some(&req)).await {
                Ok(r) => {
                    if p.at.is_none() {
                        p.never = r.missing.into_iter().collect();
                    } else if r.missing.iter().any(|b| !p.never.contains(b)) {
                        self.gone.store(true, Relaxed);
                    }
                    p.at = Some(t);
                }
                Err(e) if refused(&e, 404).is_some() => {
                    self.cant.store(true, Relaxed);
                    return true;
                }
                Err(e) => {
                    warn!("couldn't keep the blocks of a restore: {e:#}");
                    all = false;
                }
            }
        }
        all
    }

    async fn run(self: Arc<Self>, mut worked: bool, renew: i64, look: Duration) {
        let (mut tried, mut wait) = ((self.clock)(), RETRY_SECS);
        while !self.cant.load(Relaxed) {
            tokio::time::sleep(look).await;
            let t = (self.clock)();
            if !worked && (0..wait).contains(&(t - tried)) {
                continue;
            }
            let failed_before = !worked;
            worked = self.pin(renew).await;
            tried = t;
            wait = if failed_before { (wait * 2).min(RETRY_AT_MOST_SECS) } else { RETRY_SECS };
        }
    }
}

/// Pins blocks for as long as it lives.
pub struct Hold {
    task: tokio::task::JoinHandle<()>,
    keeper: Arc<Keeper>,
    rt: tokio::runtime::Handle,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Hold {
    /// The result of a step of the restore. If it failed because blocks were
    /// deleted meanwhile, that is what the error says. Called from a blocking
    /// thread.
    fn explain<T>(&self, r: Result<T>) -> Result<T> {
        let Err(e) = r else { return r };
        // It may fail before the next look: asked now.
        let ask = async { tokio::time::timeout(Duration::from_secs(15), self.keeper.pin(0)).await };
        let _ = self.rt.block_on(ask);
        if !self.keeper.gone.load(Relaxed) {
            return Err(e);
        }
        warn!("a restore ended because its backup was deleted meanwhile: {e:#}");
        Err(anyhow::anyhow!(GONE))
    }
}

/// What [`for_restore`] keeps, if it could tell what to keep.
pub struct Held(Option<Hold>);

impl Held {
    /// See [`Hold::explain`].
    pub fn explain<T>(&self, r: Result<T>) -> Result<T> {
        match &self.0 {
            Some(h) => h.explain(r),
            None => r,
        }
    }
}

async fn hold(coord: Arc<Coordinator>, ids: Vec<String>, renew: i64, look: Duration, clock: fn() -> i64) -> Hold {
    let parts = ids.chunks(MAX_PIN_IDS).map(|c| Part { ids: c.to_vec(), at: None, never: HashSet::new() }).collect();
    let keeper = Arc::new(Keeper { coord, parts: tokio::sync::Mutex::new(parts), gone: false.into(), cant: false.into(), clock });
    // What fails is tried again soon; the restore itself needs the
    // coordinator too.
    let worked = keeper.pin(renew).await;
    debug!(blocks = ids.len(), worked, "a restore keeps its blocks");
    Hold { task: tokio::spawn(keeper.clone().run(worked, renew, look)), keeper, rt: tokio::runtime::Handle::current() }
}

/// Keeps what restoring `include` (none: everything) reads, until the result
/// is dropped. Never a reason not to restore. Called from a blocking thread.
pub fn for_restore(rt: &tokio::runtime::Handle, coord: Arc<Coordinator>, repo: &NetRepo, key: &MasterKey, header: &SnapshotHeader, include: Option<&str>) -> Held {
    match blocks_to_restore(repo, key, header, include) {
        Ok(ids) => Held(Some(rt.block_on(hold(coord, ids.into_iter().collect(), RENEW_SECS, LOOK, now)))),
        // The restore says itself what it can't read.
        Err(e) => {
            warn!("couldn't tell which blocks a restore needs: {e:#}");
            Held(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::auth::{DeviceKey, HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE};
    use std::{result::Result, sync::Mutex};

    /// The first request fails, as one can while the network comes up: asked
    /// again within seconds, and one part that fails doesn't hold up the
    /// others.
    #[tokio::test]
    async fn a_failed_pin_is_tried_again_soon() {
        let (coord, seen) = server(|n, _| if n == 0 { Err(500) } else { Ok(vec![]) }).await;
        let _h = hold(coord, ids(1500), RENEW_SECS, LOOK, now).await;
        let sizes = || seen.lock().unwrap().iter().map(|r| r.block_ids.len()).collect::<Vec<_>>();
        assert_eq!(sizes(), [1000, 500], "the second part is pinned at once");
        tokio::time::timeout(Duration::from_secs(30), async {
            while sizes().len() < 3 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("asked again soon");
        assert_eq!(sizes(), [1000, 500, 1000], "only what failed");
    }

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{i:032x}")).collect()
    }

    type Seen = Arc<Mutex<Vec<PinRequest>>>;

    /// A coordinator that takes pins: `answer` gets the number of the request
    /// and says which blocks are missing, or a status.
    async fn server(answer: impl Fn(usize, &PinRequest) -> Result<Vec<String>, u16> + Clone + Send + Sync + 'static) -> (Arc<Coordinator>, Seen) {
        let key = Arc::new(DeviceKey::generate());
        let seen: Seen = Arc::default();
        let (k, s) = (key.clone(), seen.clone());
        let app = axum::Router::new().fallback(move |h: axum::http::HeaderMap, body: axum::body::Bytes| {
            let (k, s, answer) = (k.clone(), s.clone(), answer.clone());
            async move {
                let r: PinRequest = serde_json::from_slice(&body).unwrap();
                let n = s.lock().unwrap().len();
                let (status, reply) = match answer(n, &r) {
                    Ok(missing) => (200, serde_json::to_string(&PinResponse { pinned: vec![], missing }).unwrap()),
                    Err(status) => (status, r#"{"error":"no"}"#.to_string()),
                };
                s.lock().unwrap().push(r);
                let get = |n: &str| h.get(n).unwrap().to_str().unwrap().to_string();
                let sig = k.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), "POST", "/v0/pins", status, reply.as_bytes());
                (axum::http::StatusCode::from_u16(status).unwrap(), [(HDR_RESPONSE_SIGNATURE, sig)], reply)
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (Arc::new(Coordinator::new(&base, DeviceKey::generate()).with_pinned(Some(key.device_id()))), seen)
    }

    /// Pinned before the restore starts, in requests the coordinator takes,
    /// renewed while it runs and not after. An old coordinator is asked once.
    #[tokio::test]
    async fn pins_are_renewed_until_the_restore_ends() {
        for old in [false, true] {
            let (coord, seen) = server(move |_, _| if old { Err(404) } else { Ok(vec![]) }).await;
            let count = || seen.lock().unwrap().len();
            // Renewed at every look.
            let h = hold(coord, ids(1500), 0, Duration::from_millis(50), now).await;
            if old {
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert_eq!(count(), 1);
                continue;
            }
            let sizes: Vec<_> = seen.lock().unwrap().iter().map(|r| (r.block_ids.len(), r.secs)).collect();
            assert_eq!(sizes[..2], [(1000, PIN_SECS), (500, PIN_SECS)], "before the restore starts");
            tokio::time::timeout(Duration::from_secs(20), async {
                while count() < 6 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("renewed");
            drop(h);
            tokio::time::sleep(Duration::from_millis(200)).await;
            let n = count();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(count(), n, "not after it ended");
        }
    }

    /// The computer slept for longer than the pins last: renewed at the first
    /// look after it. A block that is gone by then ends the restore with a
    /// message that says so, if the restore fails; one that was never there
    /// doesn't.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_long_sleep_the_restore_says_what_happened() {
        static CLOCK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1_000_000);
        let clock = || CLOCK.load(Relaxed);
        for (deleted, noticed) in [(true, true), (true, false), (false, true)] {
            let (coord, seen) = server(move |n, r| {
                let never = r.block_ids[0].clone();
                Ok(if n == 0 || !deleted { vec![never] } else { vec![never, r.block_ids[1].clone()] })
            })
            .await;
            let count = || seen.lock().unwrap().len();
            let look = if noticed { Duration::from_millis(20) } else { Duration::from_secs(3600) };
            let h = hold(coord, ids(5), RENEW_SECS, look, clock).await;
            CLOCK.fetch_add(RENEW_SECS - 1, Relaxed);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(count(), 1, "not due yet");
            CLOCK.fetch_add(9 * 3600, Relaxed);
            if noticed {
                tokio::time::timeout(Duration::from_secs(20), async {
                    while count() < 2 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .expect("renewed on waking");
            }
            let said = tokio::task::spawn_blocking(move || {
                assert_eq!(h.explain(Ok(7)).unwrap(), 7, "one that got everything it needed is fine");
                h.explain::<()>(Err(anyhow::anyhow!("no such block"))).unwrap_err().to_string()
            })
            .await
            .unwrap();
            assert_eq!(said, if deleted { GONE } else { "no such block" }, "noticed {noticed}");
        }
    }
}

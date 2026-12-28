//! A restore that goes on after the connection was away: a computer that
//! slept, a router that restarted, donors that are off for a moment.
//!
//! Only what can pass is tried again (nothing answered, a connection was
//! lost). A donor that refuses, or a piece that is gone, ends the restore as
//! fast as before. Time asleep doesn't count: whenever the computer wakes up,
//! the block it was fetching gets the whole time again.
//!
//! Restores only. Backups, prune, repack and repair have their own next run,
//! and what they can't read counts as "not read this time".

use std::{
    future::Future,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};

/// The connection was given up on: what the user reads, before the details.
pub const GAVE_UP: &str = "No connection for 10 minutes to enough of the computers that hold this backup. What was restored so far stays in the folder; restore it again into the same folder to go on";

#[derive(Clone, Copy, Debug)]
pub struct Waits {
    /// How long, awake and with nothing coming in, it goes on trying after
    /// something failed.
    pub total: Duration,
    /// Before the second try; twice as long each time, up to `longest`.
    pub first: Duration,
    pub longest: Duration,
    /// Nothing came in for this long: the user is told.
    pub tell: Duration,
    /// And after this the try is given up: a donor can keep a connection
    /// open and never answer.
    pub stall: Duration,
    /// A look at the clock this often. If one comes this much too late, the
    /// computer slept, or the program stood still.
    pub look: Duration,
    pub asleep: Duration,
    /// Milliseconds on the clock on the wall.
    pub wall: fn() -> u64,
}

impl Default for Waits {
    fn default() -> Self {
        let secs = Duration::from_secs;
        Self { total: secs(600), first: secs(2), longest: secs(60), tell: secs(10), stall: secs(90), look: secs(1), asleep: secs(15), wall }
    }
}

fn wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Nothing came in for [`Waits::stall`].
#[derive(Debug)]
pub struct Silent(Duration);

impl std::fmt::Display for Silent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nothing came for {} s", self.0.as_secs())
    }
}

impl std::error::Error for Silent {}

pub struct Patience {
    waits: Waits,
    /// Told when it starts and stops waiting for a connection.
    tell: Box<dyn Fn(bool) + Send + Sync>,
    waiting: AtomicBool,
    /// Time awake without data since something failed, until a try works again. Kept from
    /// one block to the next: the total is for the connection.
    failing: Mutex<Option<Duration>>,
}

/// Time as it passes, awake and asleep.
struct Clock<'a> {
    waits: &'a Waits,
    mono: Instant,
    wall: u64,
}

impl<'a> Clock<'a> {
    fn new(waits: &'a Waits) -> Self {
        Self { waits, mono: Instant::now(), wall: (waits.wall)() }
    }

    /// The time since the last call; `None`: the computer slept. Some systems
    /// stop the program's own clock during sleep, so the one on the wall
    /// counts too.
    fn passed(&mut self) -> Option<Duration> {
        let (mono, wall) = (Instant::now(), (self.waits.wall)());
        let d = (mono - self.mono).max(Duration::from_millis(wall.saturating_sub(self.wall)));
        (self.mono, self.wall) = (mono, wall);
        (d < self.waits.look + self.waits.asleep).then_some(d)
    }
}

impl Patience {
    pub fn new(waits: Waits, tell: impl Fn(bool) + Send + Sync + 'static) -> Self {
        Self { waits, tell: Box::new(tell), waiting: false.into(), failing: Mutex::default() }
    }

    fn say(&self, waiting: bool) {
        if self.waiting.swap(waiting, Relaxed) != waiting {
            (self.tell)(waiting);
        }
    }

    /// Counts the time, unless data is `coming` in; whether the computer
    /// slept since the last call.
    fn count(&self, clock: &mut Clock, coming: bool) -> (Duration, bool) {
        let mut failing = self.failing.lock().unwrap();
        match clock.passed() {
            Some(d) => {
                if let Some(f) = failing.as_mut().filter(|_| !coming) {
                    *f += d;
                }
                (d, false)
            }
            None => {
                *failing = failing.map(|_| Duration::ZERO);
                (Duration::ZERO, true)
            }
        }
    }

    /// One try, given up when nothing comes in for too long. Also whether the
    /// computer slept during it.
    pub async fn watch<T>(&self, work: impl Future<Output = Result<T>>) -> (Result<T>, bool) {
        let mut work = std::pin::pin!(work);
        let mut clock = Clock::new(&self.waits);
        let (mut quiet, mut slept, mut seen) = (Duration::ZERO, false, crate::limits::own_received());
        loop {
            tokio::select! {
                biased;
                r = &mut work => return (r, self.count(&mut clock, false).1 || slept),
                () = tokio::time::sleep(self.waits.look) => {}
            }
            let now = crate::limits::own_received();
            let (d, asleep) = self.count(&mut clock, now != seen);
            quiet = if asleep || now != seen { Duration::ZERO } else { quiet + d };
            slept |= asleep;
            if now != seen {
                self.say(false);
            } else if quiet >= self.waits.tell {
                self.say(true);
            }
            seen = now;
            if quiet >= self.waits.stall {
                return (Err(Silent(quiet).into()), slept);
            }
        }
    }

    /// Tries `work` until it works, fails for good, or the time is over.
    /// `passes`: whether a failure can pass. After a sleep any failure is
    /// tried once more: tickets have run out by then, for one. `before_again`
    /// hears whether it slept.
    pub async fn persist<T, F: Future<Output = Result<T>>>(
        &self,
        mut work: impl FnMut() -> F,
        passes: impl Fn(&anyhow::Error) -> bool,
        before_again: impl Fn(bool),
    ) -> Result<T> {
        let mut wait = self.waits.first;
        loop {
            let (r, slept) = self.watch(work()).await;
            let e = match r {
                Ok(v) => {
                    *self.failing.lock().unwrap() = None;
                    self.say(false);
                    return Ok(v);
                }
                Err(e) => e,
            };
            if !slept && !e.is::<Silent>() && !passes(&e) {
                self.say(false);
                return Err(e);
            }
            let tried = *self.failing.lock().unwrap().get_or_insert_default();
            if !slept && tried >= self.waits.total {
                self.say(false);
                return Err(e).context(GAVE_UP);
            }
            tracing::warn!("waiting for a connection, then trying again: {e:#}");
            self.say(true);
            before_again(slept);
            if slept {
                wait = self.waits.first;
            }
            wait = if self.pause(wait).await {
                before_again(true);
                self.waits.first
            } else {
                (wait * 2).min(self.waits.longest)
            };
        }
    }

    /// Waits, or until the computer wakes up from a sleep (`true`).
    async fn pause(&self, wait: Duration) -> bool {
        let mut clock = Clock::new(&self.waits);
        let mut left = wait;
        while !left.is_zero() {
            tokio::time::sleep(left.min(self.waits.look)).await;
            let (d, slept) = self.count(&mut clock, false);
            if slept {
                return true;
            }
            left = left.saturating_sub(d);
        }
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    use super::*;

    pub(crate) fn quick(total: u64) -> Waits {
        let ms = Duration::from_millis;
        Waits { total: ms(total), first: ms(50), longest: ms(200), tell: ms(100), stall: ms(2500), look: ms(20), asleep: Duration::from_secs(15), wall }
    }

    /// A slow line: time in which data comes in isn't "no connection".
    #[tokio::test(flavor = "multi_thread")]
    async fn time_while_data_arrives_does_not_count() {
        let p = Patience::new(quick(500), |_| {});
        let tries = AtomicUsize::new(0);
        let work = || async {
            match tries.fetch_add(1, Relaxed) {
                0 => anyhow::bail!("lost"),
                1 => {
                    for _ in 0..90 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        crate::limits::count_own_received(1);
                    }
                    anyhow::bail!("lost again")
                }
                n => Ok(n),
            }
        };
        assert_eq!(p.persist(work, |_| true, |_| {}).await.unwrap(), 2);
    }

    /// Time asleep doesn't count, and waking up gives the whole time again:
    /// also for a failure that wouldn't be tried again otherwise (a ticket
    /// that ran out), but for that only once.
    #[tokio::test(flavor = "multi_thread")]
    async fn waking_up_gives_a_fresh_try() {
        static WALL: AtomicU64 = AtomicU64::new(1_000_000);
        let w = Waits { wall: || WALL.load(Relaxed), ..quick(500) };
        // Without a sleep it ends after the time is over.
        let p = Patience::new(w, |_| {});
        let tries = AtomicUsize::new(0);
        let lost = || async {
            tries.fetch_add(1, Relaxed);
            anyhow::bail!("lost") as Result<()>
        };
        let t = Instant::now();
        let e = p.persist(lost, |_| true, |_| {}).await.unwrap_err();
        assert!(format!("{e:#}").contains(GAVE_UP) && t.elapsed() >= Duration::from_millis(500), "{e:#}");
        // The time is for the connection: the next block gets one try.
        tries.store(0, Relaxed);
        assert!(p.persist(lost, |_| true, |_| {}).await.is_err());
        assert_eq!(tries.load(Relaxed), 1);

        // Two hours asleep, twice, each shortly before the time is over.
        let p = Patience::new(w, |_| {});
        let t = Instant::now();
        let sleeps = tokio::spawn(async {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_millis(350)).await;
                WALL.fetch_add(7_200_000, Relaxed);
            }
        });
        let back = || async { if t.elapsed() < Duration::from_millis(900) { anyhow::bail!("lost") } else { Ok(5) } };
        assert_eq!(p.persist(back, |_| true, |_| {}).await.unwrap(), 5);
        sleeps.await.unwrap();

        // Asleep during a try that then fails for good.
        let p = Patience::new(w, |_| {});
        tries.store(0, Relaxed);
        let refused = || async {
            if tries.fetch_add(1, Relaxed) == 0 {
                WALL.fetch_add(7_200_000, Relaxed);
            }
            anyhow::bail!("ticket expired") as Result<()>
        };
        let e = p.persist(refused, |_| false, |_| {}).await.unwrap_err();
        assert_eq!((tries.load(Relaxed), e.to_string().as_str()), (2, "ticket expired"));
    }
}

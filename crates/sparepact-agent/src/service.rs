//! The background service: the app's web page (docs/research/app.md) plus
//! the device's work (`daemon::run`). Before the device is set up it only
//! serves the setup screens; afterwards it runs the work, and pauses it
//! briefly when the app changes something the work is using (donated space,
//! repair duty), all in one process (a Windows scheduled task doesn't
//! restart a program that exits).

use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use tokio::sync::{Notify, mpsc, oneshot};
use tracing::{info, warn};

use crate::{
    daemon::{self, RunOptions},
    setup,
    state::State,
};

/// A change to apply while the work is paused; replies with what happened.
pub type Change = Box<dyn FnOnce(&mut State) -> Result<String> + Send>;

pub enum Request {
    /// Pause the work, apply the change, resume.
    Apply(Change, oneshot::Sender<Result<String>>),
    /// The device was just set up: start the work.
    SetupDone,
    /// A new version is downloaded and checked: stop the work, swap it in
    /// and restart (`update.rs`).
    Update(crate::update::Staged),
}

/// The app's handle on the service.
#[derive(Clone)]
pub struct ServiceCtl {
    tx: mpsc::Sender<Request>,
}

impl ServiceCtl {
    /// A handle and the receiving end (the service loop, or a test).
    pub fn channel() -> (ServiceCtl, mpsc::Receiver<Request>) {
        let (tx, rx) = mpsc::channel(8);
        (ServiceCtl { tx }, rx)
    }

    /// Pauses the work, applies `f` to the device's state, resumes.
    pub async fn apply(&self, f: Change) -> Result<String> {
        let (reply, rx) = oneshot::channel();
        self.tx.send(Request::Apply(f, reply)).await.map_err(|_| anyhow::anyhow!("the service is stopping"))?;
        rx.await.map_err(|_| anyhow::anyhow!("the service stopped"))?
    }

    pub async fn setup_done(&self) {
        let _ = self.tx.send(Request::SetupDone).await;
    }
}

pub struct ServiceOptions {
    pub checkin_secs: Option<u64>,
    pub backups: bool,
    pub app: bool,
}

/// Runs until Ctrl-C (or the work stops on its own).
pub async fn run(dir: PathBuf, opts: ServiceOptions) -> Result<()> {
    let _one = crate::state::service_lock(&dir, std::time::Duration::from_secs(30))?;
    let (tx, mut rx) = mpsc::channel::<Request>(8);
    if let Err(e) = crate::update::on_start(&dir) {
        warn!("couldn't undo the update: {e:#}");
    }
    if crate::update::lab_break("start") {
        anyhow::bail!("lab: this version fails to start on purpose");
    }
    tokio::spawn(crate::update::run_loop(dir.clone(), tx.clone()));
    // The account's standing from the last check-in: the work keeps it, the
    // app shows it (the stars badge) without asking the coordinator.
    let standing: crate::autobackup::SharedStanding = Arc::default();
    if opts.app {
        if let Err(e) = crate::app::start(dir.clone(), ServiceCtl { tx: tx.clone() }, standing.clone()).await {
            warn!("the app's page isn't available: {e:#}");
        }
    }
    loop {
        if !setup::is_set_up(&dir) {
            info!(state = %dir.display(), "not set up yet: open the app (`sparepact-agent app`) to set this device up");
            tokio::select! {
                _ = crate::shutdown_signal() => return Ok(()),
                req = rx.recv() => match req {
                    Some(Request::Apply(_, reply)) => {
                        let _ = reply.send(Err(anyhow::anyhow!("this device isn't set up yet")));
                    }
                    Some(Request::SetupDone) => info!("set up: starting"),
                    // Not set up: nothing is running, so nothing to stop.
                    Some(Request::Update(staged)) => install_update(&dir, staged),
                    None => return Ok(()),
                },
            }
            continue;
        }
        let state = State::load(&dir)?;
        let had_left = state.config.left_at.is_some();
        let stop = Arc::new(Notify::new());
        let work = daemon::run(
            &state,
            RunOptions { checkin_secs: opts.checkin_secs, backups: opts.backups, stop: Some(stop.clone()), standing: Some(standing.clone()) },
        );
        tokio::pin!(work);
        let req = tokio::select! {
            r = &mut work => {
                // The device has just left the network: stay up and idle, as at
                // start-up, so the page can say so (and a service manager doesn't
                // restart the process in a loop).
                if !had_left && State::load(&dir).is_ok_and(|s| s.config.left_at.is_some()) {
                    info!("this device has left the network; the page stays up (the service can be disabled)");
                    crate::shutdown_signal().await;
                }
                return r;
            }
            req = rx.recv() => req,
        };
        stop.notify_one();
        if let Err(e) = work.await {
            warn!("the service's work stopped with an error: {e:#}");
        }
        match req {
            Some(Request::Apply(f, reply)) => {
                let r = State::load(&dir).and_then(|mut s| f(&mut s));
                if let Ok(msg) = &r {
                    info!("applied: {msg}");
                }
                let _ = reply.send(r);
            }
            Some(Request::SetupDone) => {}
            Some(Request::Update(staged)) => install_update(&dir, staged),
            None => return Ok(()),
        }
        info!("resuming the service's work");
    }
}

/// Returns only if the update couldn't be put in place (the old version
/// carries on).
fn install_update(dir: &std::path::Path, staged: crate::update::Staged) {
    let version = staged.version.clone();
    if let Err(e) = crate::update::install(dir, staged) {
        warn!(version, "couldn't install the new version: {e:#}");
    }
}

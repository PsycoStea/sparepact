//! Setting a device up: create an account, join one, or recover one with
//! the recovery kit. Shared by the commands (`init`, `join`, `recover`) and
//! the app's setup screens (docs/research/app.md §3).

use std::{path::Path, time::Duration};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountCreated, AccountStatus, CreateAccountRequest, DeviceRegistration, LinkDeviceRequest, RecoverRequest, Recovered,
    RecoveryCodeSet, SetRecoveryCode,
    auth::DeviceKey,
};

use crate::{
    coord::Coordinator,
    recovery::Kit,
    state::{Config, State},
};

/// Where new devices connect unless told otherwise.
pub const DEFAULT_COORDINATOR: &str = "https://sparepact.psyconet.co.za";

/// Whether `dir` already holds a device.
pub fn is_set_up(dir: &Path) -> bool {
    dir.join("config.json").exists()
}

/// The app's setup steps after the device exists (kit, folders, donate),
/// remembered so a reload or a closed tab resumes there. Holds only the
/// flow and the step's name, never the recovery kit.
const STEP_FILE: &str = "setup-step";

/// How the device was set up, and the step the app's setup is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Create,
    Join,
    Recover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Kit,
    Folders,
    Donate,
}

impl Flow {
    pub fn name(self) -> &'static str {
        match self {
            Flow::Create => "create",
            Flow::Join => "join",
            Flow::Recover => "recover",
        }
    }

    pub fn parse(s: &str) -> Option<Flow> {
        [Flow::Create, Flow::Join, Flow::Recover].into_iter().find(|f| f.name() == s)
    }

    /// The steps after the form, in order: a device that doesn't back up
    /// picks no folders; a recovery offers a restore instead.
    pub fn steps(self, backs_up: bool) -> Vec<Step> {
        let mut v = Vec::new();
        if self != Flow::Join {
            v.push(Step::Kit);
        }
        if backs_up && self != Flow::Recover {
            v.push(Step::Folders);
        }
        v.push(Step::Donate);
        v
    }
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Kit => "kit",
            Step::Folders => "folders",
            Step::Donate => "donate",
        }
    }

    pub fn parse(s: &str) -> Option<Step> {
        [Step::Kit, Step::Folders, Step::Donate].into_iter().find(|f| f.name() == s)
    }
}

/// The step the app's setup is at, if it isn't finished.
pub fn pending_step(dir: &Path) -> Option<(Flow, Step)> {
    let s = std::fs::read_to_string(dir.join(STEP_FILE)).ok()?;
    let (f, st) = s.trim().split_once(' ')?;
    Some((Flow::parse(f)?, Step::parse(st)?))
}

/// Remembers the step (`None`: setup is finished).
pub fn set_step(dir: &Path, at: Option<(Flow, Step)>) -> Result<()> {
    let p = dir.join(STEP_FILE);
    match at {
        Some((f, s)) => std::fs::write(&p, format!("{} {}\n", f.name(), s.name()))?,
        None => match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        },
    }
    Ok(())
}

/// What a new device does.
#[derive(Clone, Debug)]
pub struct NewDevice {
    pub name: String,
    pub can_backup: bool,
    /// Registered as a donor. The app's setup registers every device as one
    /// and asks how much later: the flag can't change after registration.
    pub donates: bool,
    /// Space to donate (0: none yet).
    pub donate_bytes: u64,
}

impl NewDevice {
    pub fn registration(&self) -> DeviceRegistration {
        DeviceRegistration {
            name: self.name.trim().to_string(),
            platform: std::env::consts::OS.to_string(),
            can_backup: self.can_backup,
            can_donate: self.donates,
        }
    }

    fn check(&self) -> Result<()> {
        if !self.can_backup && !self.donates {
            bail!("a device must back up, donate, or both");
        }
        if self.name.trim().is_empty() || self.name.len() > 100 {
            bail!("give the device a name (1-100 characters)");
        }
        Ok(())
    }
}

/// The kit's line in `text`: the line itself, or a saved kit's file.
pub fn kit_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| l.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("SPR1")))
}

/// This computer's name, for a new device's default name.
pub fn default_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "device".into())
}

pub fn config(coordinator: &str, c: &AccountCreated, reg: &DeviceRegistration, offered: u64) -> Config {
    Config {
        coordinator: coordinator.trim_end_matches('/').to_string(),
        account_id: c.account_id.clone(),
        device_id: c.device_id.clone(),
        name: reg.name.clone(),
        can_backup: reg.can_backup,
        can_donate: reg.can_donate,
        offered_bytes: if reg.can_donate { offered } else { 0 },
        locations: Vec::new(),
        share_lost_bytes: 0,
        share_lowered_at: None,
        trim_used: false,
        old_markers: Vec::new(),
        own_drive: None,
        repair_duty: true,
        left_at: None,
        coordinator_key: None,
        folders: Vec::new(),
        backup_interval_secs: None,
        limits: Default::default(),
        updates: Default::default(),
    }
}

/// What a setup produced.
pub struct SetupResult {
    pub account_id: String,
    pub device_id: String,
    /// A new recovery kit to show the user (create and recover).
    pub kit: Option<Kit>,
    /// Devices removed by a recovery.
    pub removed: usize,
}

fn not_set_up(dir: &Path) -> Result<()> {
    if is_set_up(dir) {
        bail!("{} already holds a device", dir.display());
    }
    Ok(())
}

/// The coordinator may or may not have done what it was asked: the request
/// went out and no answer that can be trusted came back, or this computer
/// couldn't save the outcome. `kit` may already be the account's only way
/// back in, so it must reach the user.
#[derive(Debug)]
pub struct Unsure {
    pub kit: Option<Kit>,
    why: String,
}

impl std::fmt::Display for Unsure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}, so it isn't known whether this worked", self.why)
    }
}

impl std::error::Error for Unsure {}

/// The kit of an unsure outcome.
pub fn unsure(e: &anyhow::Error) -> Option<&Unsure> {
    e.chain().find_map(|c| c.downcast_ref())
}

/// `e` from a call that changes something: as it is when the coordinator
/// itself said no, else [`Unsure`] with `kit`.
pub fn or_unsure(e: anyhow::Error, kit: Option<Kit>) -> anyhow::Error {
    if crate::coord::said_no(&e) { e } else { Unsure { kit, why: crate::coord::plain(&e) }.into() }
}

const ATTEMPT_FILE: &str = "setup.attempt";

/// How long the user waits for an answer; after that the outcome is
/// [`Unsure`].
const ANSWER: Duration = Duration::from_secs(60);

async fn answered<T>(call: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(ANSWER, call).await.context("the coordinator didn't answer in time")?
}

/// This device's account, if the coordinator has the device.
async fn already_in(coord: &Coordinator) -> Result<Option<AccountCreated>> {
    match answered(coord.get::<AccountStatus>("/v0/account")).await {
        Ok(s) => Ok(Some(AccountCreated { account_id: s.account_id, device_id: coord.device_id() })),
        Err(e) if crate::coord::said_no(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A setup under way, saved (owner-only) before it's sent, until the device
/// is set up or the coordinator refuses it. The same setup tried again is
/// then the same device with the same new kit: one that had worked after all
/// is found and finished.
#[derive(Serialize, Deserialize)]
struct Attempt {
    /// What was asked for (a fingerprint; an old kit is in it).
    what: String,
    /// The coordinator's key, known before anything is sent.
    coordinator_key: String,
    device_key: String,
    kit: Option<String>,
    device: DeviceRegistration,
}

impl Attempt {
    fn load(dir: &Path) -> Option<Attempt> {
        serde_json::from_slice(&std::fs::read(dir.join(ATTEMPT_FILE)).ok()?).ok()
    }

    fn key(&self) -> Result<DeviceKey> {
        let b: [u8; 32] = hex::decode(&self.device_key)?.try_into().map_err(|_| anyhow::anyhow!("a damaged {ATTEMPT_FILE}"))?;
        Ok(DeviceKey::from_bytes(b))
    }

    fn kit(&self) -> Result<Option<Kit>> {
        self.kit.as_deref().map(Kit::decode).transpose()
    }
}

/// Forgets a setup that didn't happen, or is finished.
pub fn forget_attempt(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(ATTEMPT_FILE));
}

fn fingerprint(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// What the coordinator is asked, by flow.
enum Ask {
    Create { email: String, invite: Option<String> },
    Join { code: String },
    Recover { old_code: String, keep_devices: bool },
}

impl Ask {
    /// Sends it, signed with the new device's key: the account the device is
    /// in now, and how many others were removed.
    async fn send(&self, coord: &Coordinator, device: DeviceRegistration, kit: Option<&Kit>) -> Result<(AccountCreated, usize)> {
        match self {
            Ask::Create { email, invite } => {
                let req = CreateAccountRequest { email: email.clone(), device, invite: invite.clone(), recovery_code: kit.map(Kit::code_hex) };
                Ok((coord.send("POST", "/v0/accounts", Some(&req)).await?, 0))
            }
            Ask::Join { code } => Ok((coord.send("POST", "/v0/devices/link", Some(&LinkDeviceRequest { code: code.clone(), device })).await?, 0)),
            Ask::Recover { old_code, keep_devices } => {
                let new_recovery_code = kit.context("no new kit")?.code_hex();
                let req = RecoverRequest { recovery_code: old_code.clone(), new_recovery_code, device, keep_devices: *keep_devices };
                let r: Recovered = coord.send("POST", "/v0/recover", Some(&req)).await?;
                Ok((AccountCreated { account_id: r.account_id, device_id: r.device_id }, r.removed.len()))
            }
        }
    }
}

/// One setup, whichever flow.
struct Setup<'a> {
    dir: &'a Path,
    coordinator: &'a str,
    dev: &'a NewDevice,
    ask: Ask,
    what: String,
    /// A new kit is made with this master key (create, recover).
    new_kit: Option<Option<MasterKey>>,
    /// The key this device backs up with; `None`: the new kit's.
    master: Option<MasterKey>,
}

impl Setup<'_> {
    async fn run(self) -> Result<SetupResult> {
        let before = Attempt::load(self.dir).filter(|a| a.what == self.what);
        // Tried before: is this device in after all?
        if let Some(a) = &before {
            let coord = Coordinator::new(self.coordinator, a.key()?).with_pinned(Some(a.coordinator_key.clone()));
            match already_in(&coord).await {
                Ok(Some(c)) => return self.finish(a, c, 0),
                Ok(None) => {}
                Err(e) => return Err(Unsure { kit: a.kit()?, why: crate::coord::plain(&e) }.into()),
            }
        }
        let key = match &before {
            Some(a) => a.key()?,
            None => DeviceKey::generate(),
        };
        // Its key first: whatever it answers later can then be checked, and
        // one that can't be reached is asked for nothing.
        let coord = Coordinator::new(self.coordinator, DeviceKey::from_bytes(key.to_bytes()));
        let coordinator_key = answered(coord.learn_key()).await?;
        let kit = match (&before, &self.new_kit) {
            (Some(a), Some(_)) => a.kit()?,
            (_, Some(m)) => Some(Kit::new(m.clone())),
            _ => None,
        };
        let a = Attempt {
            what: self.what.clone(),
            coordinator_key,
            device_key: hex::encode(key.to_bytes()),
            kit: kit.as_ref().map(Kit::encode),
            device: self.dev.registration(),
        };
        crate::state::prepare_dir(self.dir)?;
        crate::state::replace_secret(self.dir, ATTEMPT_FILE, &serde_json::to_vec(&a)?)?;
        match answered(self.ask.send(&coord, self.dev.registration(), kit.as_ref())).await {
            Ok((created, removed)) => self.finish(&a, created, removed),
            Err(e) => {
                if !crate::coord::said_no(&e) {
                    return Err(or_unsure(e, kit));
                }
                // Refused because an earlier try, still on its way when this
                // one asked, was taken after all?
                match already_in(&coord).await {
                    Ok(Some(c)) => self.finish(&a, c, 0),
                    Ok(None) => {
                        forget_attempt(self.dir);
                        Err(e)
                    }
                    Err(_) if before.is_some() => Err(Unsure { kit, why: crate::coord::plain(&e) }.into()),
                    Err(_) => Err(e),
                }
            }
        }
    }

    /// The device exists: saves it here.
    fn finish(&self, a: &Attempt, c: AccountCreated, removed: usize) -> Result<SetupResult> {
        let kit = a.kit()?;
        let saved = (|| {
            let master = match (&self.master, &kit) {
                (Some(m), _) => Some(m.clone()),
                (None, Some(k)) => k.master.clone(),
                (None, None) => None,
            };
            let master = if a.device.can_backup { Some(master.context("this device backs up, so it needs the account's recovery kit")?) } else { None };
            let mut cfg = config(self.coordinator, &c, &a.device, self.dev.donate_bytes);
            cfg.coordinator_key = Some(a.coordinator_key.clone());
            State::create(self.dir, cfg, &a.key()?, master.as_ref())
        })();
        match saved {
            Ok(_) => {
                forget_attempt(self.dir);
                Ok(SetupResult { account_id: c.account_id, device_id: c.device_id, kit, removed })
            }
            Err(e) => Err(Unsure { kit, why: format!("this device is in the account, but couldn't be saved here ({e:#})") }.into()),
        }
    }
}

/// A new account with this device as its first device.
pub async fn create(
    dir: &Path,
    coordinator: &str,
    email: &str,
    invite: Option<String>,
    dev: &NewDevice,
) -> Result<SetupResult> {
    not_set_up(dir)?;
    dev.check()?;
    let email = email.trim().to_string();
    let what = fingerprint(&["create", coordinator.trim_end_matches('/'), &email]);
    let ask = Ask::Create { email, invite: invite.filter(|i| !i.trim().is_empty()) };
    // Tried before: the kit saved then has that one's master key.
    let master = dev.can_backup.then(MasterKey::generate);
    Setup { dir, coordinator, dev, ask, what, new_kit: Some(master), master: None }.run().await
}

/// Joins an account with a link code from one of its devices. A backup
/// device also needs the account's master key (from the recovery kit, or a
/// copy of `master.key`).
pub async fn join(
    dir: &Path,
    coordinator: &str,
    code: &str,
    master: Option<MasterKey>,
    dev: &NewDevice,
) -> Result<SetupResult> {
    not_set_up(dir)?;
    dev.check()?;
    if dev.can_backup && master.is_none() {
        bail!(
            "a device that backs up needs the account's recovery kit: it carries the key your backups are encrypted with. \
             Lost it? Make a new one on a device that's already set up: open Sparepact there, Devices, Recovery kit \
             (or `sparepact-agent recovery-kit`). Or set this one up without backing up: untick \"back up folders on this device\", or `--no-backup`"
        );
    }
    let code = code.trim().to_string();
    let what = fingerprint(&["join", coordinator.trim_end_matches('/'), &code]);
    Setup { dir, coordinator, dev, ask: Ask::Join { code }, what, new_kit: None, master }.run().await
}

/// Every device lost: back into the account with the recovery kit. Unless
/// `keep_devices`, the other devices are removed; a new kit is issued.
pub async fn recover(
    dir: &Path,
    coordinator: &str,
    kit: &str,
    keep_devices: bool,
    dev: &NewDevice,
) -> Result<SetupResult> {
    not_set_up(dir)?;
    dev.check()?;
    let old = Kit::decode(kit)?;
    if dev.can_backup && old.master.is_none() {
        bail!("this kit has no master key (a donate-only account): this device can only donate");
    }
    let old_code = old.code_hex();
    let what = fingerprint(&["recover", coordinator.trim_end_matches('/'), &old_code]);
    Setup { dir, coordinator, dev, ask: Ask::Recover { old_code, keep_devices }, what, new_kit: Some(old.master.clone()), master: None }.run().await
}

/// A new kit for this device's account, sent to the coordinator. The first
/// kit takes effect at once; a replacement waits 24 hours. `Err` with
/// [`Unsure`]: the kit may count, so it's shown all the same.
pub async fn new_kit(state: &State) -> Result<(Kit, RecoveryCodeSet)> {
    // A donate-only account's kit holds just the code; the coordinator
    // refuses a donate-only device when the account has backup devices (the
    // kit must carry their master key).
    let kit = Kit::new(if state.config.can_backup { Some(state.master_key()?) } else { None });
    let c = Coordinator::for_state(state)?;
    answered(c.learn_key()).await?;
    let req = SetRecoveryCode { recovery_code: kit.code_hex() };
    match answered(c.send("POST", "/v0/recovery-code", Some(&req))).await {
        Ok(set) => Ok((kit, set)),
        Err(e) => Err(or_unsure(e, Some(kit))),
    }
}

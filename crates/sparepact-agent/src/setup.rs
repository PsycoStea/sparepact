//! Setting a device up: create an account, join one, or recover one with
//! the recovery kit. Shared by the commands (`init`, `join`, `recover`) and
//! the app's setup screens (docs/research/app.md §3).

use std::path::Path;

use anyhow::{Result, bail};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountCreated, CreateAccountRequest, DeviceRegistration, LinkDeviceRequest, RecoverRequest, Recovered,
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
    let reg = dev.registration();
    let key = DeviceKey::generate();
    let coord = Coordinator::new(coordinator, DeviceKey::from_bytes(key.to_bytes()));
    let master = reg.can_backup.then(MasterKey::generate);
    let kit = Kit::new(master.clone());
    let created: AccountCreated = coord
        .send(
            "POST",
            "/v0/accounts",
            Some(&CreateAccountRequest {
                email: email.trim().to_string(),
                device: reg.clone(),
                invite: invite.filter(|i| !i.trim().is_empty()),
                recovery_code: Some(kit.code_hex()),
            }),
        )
        .await?;
    let state = State::create(dir, config(coordinator, &created, &reg, dev.donate_bytes), &key, master.as_ref())?;
    crate::pinned_coordinator_key(&state, &coord).await;
    Ok(SetupResult { account_id: created.account_id, device_id: created.device_id, kit: Some(kit), removed: 0 })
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
    let reg = dev.registration();
    if reg.can_backup && master.is_none() {
        bail!(
            "a device that backs up needs the account's recovery kit: it carries the key your backups are encrypted with. \
             Lost it? Make a new one on a device that's already set up: open Sparepact there, Devices, Recovery kit \
             (or `sparepact-agent recovery-kit`). Or set this one up without backing up: untick \"back up folders on this device\", or `--no-backup`"
        );
    }
    let key = DeviceKey::generate();
    let coord = Coordinator::new(coordinator, DeviceKey::from_bytes(key.to_bytes()));
    let joined: AccountCreated = coord
        .send("POST", "/v0/devices/link", Some(&LinkDeviceRequest { code: code.trim().to_string(), device: reg.clone() }))
        .await?;
    let master = if reg.can_backup { master } else { None };
    let state = State::create(dir, config(coordinator, &joined, &reg, dev.donate_bytes), &key, master.as_ref())?;
    crate::pinned_coordinator_key(&state, &coord).await;
    Ok(SetupResult { account_id: joined.account_id, device_id: joined.device_id, kit: None, removed: 0 })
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
    let reg = dev.registration();
    if reg.can_backup && old.master.is_none() {
        bail!("this kit has no master key (a donate-only account): this device can only donate");
    }
    let new = Kit::new(old.master.clone());
    let key = DeviceKey::generate();
    let coord = Coordinator::new(coordinator, DeviceKey::from_bytes(key.to_bytes()));
    let r: Recovered = coord
        .send(
            "POST",
            "/v0/recover",
            Some(&RecoverRequest {
                recovery_code: old.code_hex(),
                new_recovery_code: new.code_hex(),
                device: reg.clone(),
                keep_devices,
            }),
        )
        .await?;
    let created = AccountCreated { account_id: r.account_id, device_id: r.device_id };
    let master = if reg.can_backup { old.master.clone() } else { None };
    let state = State::create(dir, config(coordinator, &created, &reg, dev.donate_bytes), &key, master.as_ref())?;
    crate::pinned_coordinator_key(&state, &coord).await;
    Ok(SetupResult {
        account_id: created.account_id,
        device_id: created.device_id,
        kit: Some(new),
        removed: r.removed.len(),
    })
}

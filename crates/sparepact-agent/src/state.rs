//! The agent's state directory (default: the platform's local data dir +
//! `sparepact`):
//!
//! ```text
//! config.json   coordinator URL, account, device, roles, offered space
//! device.key    this device's ed25519 key (its identity everywhere)   0600
//! master.key    the account's master key; backup devices only         0600
//! pieces/       other people's pieces this device holds (donors)
//! tmp/          blocks being uploaded or fetched
//! lock          held while a backup or prune runs
//! ```
//!
//! Keys are never printed or logged. Losing `master.key` (and every copy of
//! it) means the account's backups can never be decrypted.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_core::MasterKey;
use sparepact_protocol::auth::DeviceKey;

use crate::{
    locations::LocationConfig,
    state_file::{self, Content},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub coordinator: String,
    pub account_id: String,
    pub device_id: String,
    pub name: String,
    pub can_backup: bool,
    pub can_donate: bool,
    /// Space offered to the network, in bytes (donors). Used for the default
    /// location when `locations` is empty.
    pub offered_bytes: u64,
    /// Where donated space lives (see `locations.rs`). Empty means one
    /// location: `<state>/pieces` with `offered_bytes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<LocationConfig>,
    /// [`LocationConfig::id`] of the default location, while `locations` is
    /// empty: it isn't written down there, because the state folder may move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_drive: Option<String>,
    /// Running total, only ever growing: donated space given up on a drive
    /// that was offline ([`sparepact_protocol::ShareReport::lost_bytes`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub share_lost_bytes: u64,
    /// When this device last gave up donated space that was there: a choice
    /// made here. It never deletes a backup for one it knows nothing about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_lowered_at: Option<i64>,
    /// There has been a `trim.json`: if it's gone, something happened to it
    /// (see [`crate::trim`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trim_used: bool,
    /// Markers of drives that were given up while they were away: such a
    /// drive may come back to this computer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old_markers: Vec<String>,
    /// Repair duty: help rebuild other people's blocks when their owners are
    /// away (docs/research/leave-and-peer-repair.md). On unless the user opts
    /// out (`sparepact-agent repair-duty off`).
    #[serde(default = "yes")]
    pub repair_duty: bool,
    /// When this device left the network (or was removed). The service then
    /// does nothing, and never reserves donated space again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_at: Option<i64>,
    /// The coordinator's public key (hex), pinned at setup or on first use:
    /// only tickets it signed are accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_key: Option<String>,
    /// Folders backed up automatically by the service
    /// (docs/research/automatic-backups.md).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<crate::autobackup::FolderConfig>,
    /// How often the service checks the folders (default 1 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_interval_secs: Option<u64>,
    /// Bandwidth limits and their schedule (none: unlimited).
    #[serde(default, skip_serializing_if = "crate::limits::Limits::is_default")]
    pub limits: crate::limits::Limits,
    /// Install new versions automatically (default) or only say they exist
    /// (docs/research/packaging.md).
    #[serde(default, skip_serializing_if = "crate::update::Mode::is_default")]
    pub updates: crate::update::Mode,
}

fn yes() -> bool {
    true
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn name_all(c: &mut Config) -> bool {
    if c.locations.is_empty() {
        let new = c.own_drive.is_none();
        c.own_drive.get_or_insert_with(crate::locations::new_id);
        return new;
    }
    crate::locations::name(&mut c.locations)
}

/// Atomic replace; each write has its own temporary file (the app and the
/// service write from one process).
fn write_config(dir: &Path, c: &Config) -> Result<()> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!("config.json.{}-{n}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(c)?)?;
    fs::rename(&tmp, dir.join("config.json")).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

pub struct State {
    pub dir: PathBuf,
    pub config: Config,
}

impl State {
    pub fn default_dir() -> PathBuf {
        dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")).join("sparepact")
    }

    /// Creates a fresh state directory. Refuses to overwrite an existing one.
    pub fn create(dir: &Path, config: Config, device: &DeviceKey, master: Option<&MasterKey>) -> Result<Self> {
        if dir.join("config.json").exists() {
            bail!("{} already holds a Sparepact device; use a different --state folder", dir.display());
        }
        prepare_dir(dir)?;
        write_key(&dir.join("device.key"), &device.to_bytes())?;
        if let Some(m) = master {
            write_key(&dir.join("master.key"), m.as_bytes())?;
        }
        let state = Self { dir: dir.to_path_buf(), config };
        state.save_config()?;
        Ok(state)
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("config.json");
        let config = serde_json::from_slice(
            &state_file::bytes(&path)?.with_context(|| format!("no Sparepact device in {} (run init or join)", dir.display()))?,
        )?;
        // The relay list is one per process (the agent has one state folder).
        // Unit tests load many folders at once, and only the relays tests set
        // it, taking turns.
        #[cfg(not(test))]
        crate::relays::load(dir);
        Ok(Self { dir: dir.to_path_buf(), config })
    }

    pub fn save_config(&self) -> Result<()> {
        write_config(&self.dir, &self.config)
    }

    /// Changes one thing in the config as saved now, not as loaded: the app
    /// edits folders and donated space while the service runs on its copy.
    pub(crate) fn update_saved_config(&self, f: impl FnOnce(&mut Config)) -> Result<()> {
        let mut c = match state_file::read(&self.dir.join("config.json"))? {
            Content::Good(c) => c,
            Content::None | Content::Damaged => self.config.clone(),
        };
        f(&mut c);
        write_config(&self.dir, &c)
    }

    pub fn device_key(&self) -> Result<DeviceKey> {
        Ok(DeviceKey::from_bytes(read_key(&self.dir.join("device.key"))?))
    }

    pub fn master_key(&self) -> Result<MasterKey> {
        let path = self.dir.join("master.key");
        if !path.exists() {
            bail!("this device has no master key (it is donate-only, or was joined without --master-key)");
        }
        Ok(MasterKey::from_bytes(read_key(&path)?))
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.dir.join("master.key")
    }

    pub fn pieces_dir(&self) -> PathBuf {
        self.dir.join("pieces")
    }

    /// This device's storage locations (none for backup-only devices).
    pub fn donation_locations(&self) -> Vec<LocationConfig> {
        if !self.config.can_donate {
            return Vec::new();
        }
        if !self.config.locations.is_empty() {
            let own = self.pieces_dir();
            let make = |l: &LocationConfig| LocationConfig { make: l.path == own, ..l.clone() };
            let mut all: Vec<_> = self.config.locations.iter().map(make).collect();
            crate::locations::find_moved(&mut all);
            return all;
        }
        vec![LocationConfig { id: self.config.own_drive.clone(), ..LocationConfig::new(self.pieces_dir(), self.config.offered_bytes) }]
    }

    /// Gives every storage location its ID, once, in the saved config.
    pub fn name_drives(&self) -> Result<()> {
        let mut c = Self::load(&self.dir)?.config;
        if !c.can_donate || !name_all(&mut c) {
            return Ok(());
        }
        // The very same IDs, in the config as it is by now.
        self.update_saved_config(|saved| {
            if saved.locations.len() == c.locations.len() {
                saved.locations.iter_mut().zip(&c.locations).for_each(|(s, c)| s.id = c.id.clone());
            }
            saved.own_drive = c.own_drive.clone();
        })
    }

    /// Saves where drives are that changed places.
    pub fn save_moved_locations(&self) -> Result<()> {
        if crate::locations::find_moved(&mut Self::load(&self.dir)?.config.locations) {
            self.update_saved_config(|c| {
                crate::locations::find_moved(&mut c.locations);
            })?;
        }
        Ok(())
    }

    /// The storage locations as they are now, to look at only
    /// ([`Locations::view`](crate::locations::Locations::view)).
    pub fn view_locations(&self) -> crate::locations::Locations {
        crate::locations::Locations::view(&self.donation_locations(), &self.pieces_dir())
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// Pins the coordinator's public key in the config.
    pub fn save_coordinator_key(&self, key: &str) -> Result<()> {
        self.update_saved_config(|c| c.coordinator_key = Some(key.to_string()))
    }

    /// Records that this device has left the network (or was removed), so
    /// the service stays idle from now on, even after a restart.
    pub fn mark_left(&self, at: i64) -> Result<()> {
        self.update_saved_config(|c| c.left_at = Some(at))
    }

    /// Exclusive lock for backup/prune on this device. An OS file lock, so
    /// it's released when the process ends however it ends: a backup killed
    /// mid-run can't leave it stuck (lab test 6, 2026-10-05). The file itself
    /// stays and records who holds the lock.
    pub fn lock(&self, what: &str) -> Result<Lock> {
        let path = self.dir.join("lock");
        let mut f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
        match fs4::FileExt::try_lock(&f) {
            Ok(()) => {
                f.set_len(0)?;
                writeln!(f, "{} {what}", std::process::id())?;
                Ok(Lock { _file: f })
            }
            Err(fs4::TryLockError::WouldBlock) => {
                let holder = fs::read_to_string(&path).unwrap_or_default();
                bail!("another backup or prune is running ({})", holder.trim())
            }
            Err(fs4::TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

/// One service per state folder (`service.lock`): two would donate the same
/// pieces and run the same backups. Waits up to `wait` for the holder to go,
/// since a restarted agent can start just before the old one has exited
/// (the Windows update watcher). An OS file lock like `State::lock`; closed
/// on `exec` (CLOEXEC), so an update on Unix takes it over.
pub fn service_lock(dir: &Path, wait: std::time::Duration) -> Result<Lock> {
    fs::create_dir_all(dir)?;
    let path = dir.join("service.lock");
    // The holder's process ID goes in a file of its own: Windows won't let
    // another process read a locked file.
    let pid = dir.join("service.pid");
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
    let until = std::time::Instant::now() + wait;
    loop {
        match fs4::FileExt::try_lock(&f) {
            Ok(()) => {
                fs::write(&pid, format!("{}\n", std::process::id()))?;
                return Ok(Lock { _file: f });
            }
            Err(fs4::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            Err(fs4::TryLockError::WouldBlock) => {
                let holder = fs::read_to_string(&pid).unwrap_or_default();
                let holder = match holder.trim() {
                    "" => String::new(),
                    pid => format!(" (process {pid})"),
                };
                bail!("another Sparepact service is already running on {}{holder}: stop it first", dir.display())
            }
            Err(fs4::TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

/// Held while a backup or prune runs; closing the file releases the lock.
pub struct Lock {
    _file: fs::File,
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    bytes.try_into().map_err(|_| anyhow::anyhow!("{} must be exactly 32 bytes", path.display()))
}

/// Writes a key file readable only by the owner. Never overwrites.
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f: File = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// The state folder, readable only by its owner.
pub(crate) fn prepare_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    restrict_dir(dir)
}

/// [`write_secret`], unless a setup that was cut short left this same key.
fn write_key(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::read(path).is_ok_and(|b| b == bytes) { Ok(()) } else { write_secret(path, bytes) }
}

/// Writes `name` in `dir` whole or not at all, readable only by its owner,
/// over one that's there.
pub(crate) fn replace_secret(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.new"));
    // One left by a crash.
    let _ = fs::remove_file(&tmp);
    write_secret(&tmp, bytes)?;
    fs::rename(&tmp, dir.join(name)).with_context(|| format!("writing {name}"))
}

/// Only the owner may read the state folder (it holds the keys). Done before
/// any key is written, so key files inherit it.
fn restrict_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        crate::winacl::own_only(dir).with_context(|| format!("couldn't restrict permissions on {}", dir.display()))?;
    }
    let _ = dir;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn cfg() -> Config {
        Config {
            coordinator: "http://c".into(),
            account_id: "a".into(),
            device_id: "d".into(),
            name: "n".into(),
            can_backup: true,
            can_donate: false,
            offered_bytes: 0,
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

    #[test]
    fn create_load_and_keys() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("state");
        let dk = DeviceKey::generate();
        let mk = MasterKey::generate();
        State::create(&dir, cfg(), &dk, Some(&mk)).unwrap();
        let s = State::load(&dir).unwrap();
        assert_eq!(s.config, cfg());
        assert_eq!(s.device_key().unwrap().device_id(), dk.device_id());
        assert_eq!(s.master_key().unwrap().as_bytes(), mk.as_bytes());
        assert!(State::create(&dir, cfg(), &dk, None).is_err(), "never overwrite a device");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(dir.join("device.key")).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn donate_only_has_no_master_key_and_lock_is_exclusive() {
        let t = tempfile::tempdir().unwrap();
        let s = State::create(t.path(), cfg(), &DeviceKey::generate(), None).unwrap();
        assert!(s.master_key().is_err());
        let l = s.lock("backup").unwrap();
        assert!(s.lock("prune").is_err());
        drop(l);
        assert!(s.lock("prune").is_ok());
    }

    #[test]
    fn the_lock_is_exclusive_and_a_leftover_file_does_not_block() {
        let t = tempfile::tempdir().unwrap();
        let st = State { dir: t.path().to_path_buf(), config: cfg() };
        // A file left by a killed backup (the old lock's failure mode).
        fs::write(t.path().join("lock"), "351018 backup\n").unwrap();
        let held = st.lock("backup").expect("a leftover file doesn't block");
        let err = st.lock("prune").err().expect("second lock refused");
        assert!(err.to_string().contains("another backup or prune is running"), "{err}");
        drop(held);
        st.lock("prune").expect("released when dropped");
    }

    #[test]
    fn one_service_per_state_folder() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("not-yet-created");
        let held = service_lock(&dir, std::time::Duration::ZERO).expect("creates the folder");
        let err = service_lock(&dir, std::time::Duration::from_millis(600)).err().expect("second service refused");
        assert!(err.to_string().contains(&format!("already running on {} (process {})", dir.display(), std::process::id())), "{err}");
        // The holder exits while the next one waits: it takes over.
        let waiter = std::thread::spawn({
            let dir = dir.clone();
            move || service_lock(&dir, std::time::Duration::from_secs(10)).map(|_| ())
        });
        std::thread::sleep(std::time::Duration::from_millis(700));
        drop(held);
        waiter.join().unwrap().expect("takes the lock once it's free");
    }

    #[test]
    fn the_service_keeps_what_the_app_saved_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let service = State::create(t.path(), cfg(), &DeviceKey::generate(), None).unwrap();
        // The app adds a folder while the service runs on its own copy.
        let mut app = State::load(t.path()).unwrap();
        app.config.folders.push(crate::autobackup::FolderConfig::new("/docs".into()));
        app.save_config().unwrap();
        service.save_coordinator_key("k").unwrap();
        service.mark_left(5).unwrap();
        let c = State::load(t.path()).unwrap().config;
        assert_eq!((c.folders.len(), c.coordinator_key.as_deref(), c.left_at), (1, Some("k"), Some(5)));
        let leftovers: Vec<_> = fs::read_dir(t.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(leftovers.is_empty());
    }
}

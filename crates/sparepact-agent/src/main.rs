//! sparepact-agent: set up a device, run the background service, back up and
//! restore over the network.
//!
//!   sparepact-agent init --coordinator https://coordinator.example --email me@example.com [--donate-gb 50] [--no-backup]
//!   sparepact-agent link-code                         (on an existing device)
//!   sparepact-agent join --coordinator URL --code 123456 [--master-key FILE] [--donate-gb 50] [--no-backup]
//!   sparepact-agent run                               (always-on: donate + check in)
//!   sparepact-agent folder add <folder> [--skip PATTERN] | remove | list | skip | every <minutes>
//!   sparepact-agent backup [folder]                   (now; the service also runs them on schedule)
//!   sparepact-agent snapshots | ls <snapshot> | restore <snapshot> --to <dir> [--path p] | prune
//!   sparepact-agent status
//!   sparepact-agent recovery-kit                      (new kit; replaces the old one after 24 h)
//!   sparepact-agent recover --coordinator URL --kit SPR1-... [--keep-devices] (every device lost)
//!   sparepact-agent remove-device <id> | cancel <change-id> | delete-account [--yes|--cancel]
//!
//! `--state <dir>` picks the state folder (default: platform data dir + "sparepact").

use std::{
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sparepact_agent::{
    autobackup::{self, FolderConfig},
    coord::Coordinator,
    daemon::{RunOptions, run},
    locations::{LocationConfig, Locations, Reservation},
    netstore::{CoordIndex, NetworkStore},
    recovery::{Kit, describe},
    state::{Config, State},
};
use sparepact_backup::{DEFAULT_RETENTION_SECS, Kind, Repo, TreeReader, prune, restore, walk};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountCreated, AccountStatus, CreateAccountRequest, DeviceList, DeviceRegistration, LeaveStatus, LinkCode,
    LinkDeviceRequest, PendingChange, RecoverRequest, Recovered, RecoveryCodeSet, SetRecoveryCode, auth::DeviceKey,
    change,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "Sparepact background service and backup tool")]
struct Cli {
    /// State folder for this device.
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new account with this device as its first device.
    Init {
        #[arg(long)]
        coordinator: String,
        #[arg(long)]
        email: String,
        /// Invite code (sign-up is invite-only).
        #[arg(long)]
        invite: Option<String>,
        #[command(flatten)]
        device: DeviceArgs,
    },
    /// Show a one-time code that lets another device join this account.
    LinkCode,
    /// Join an existing account using a code from one of its devices.
    Join {
        #[arg(long)]
        coordinator: String,
        #[arg(long)]
        code: String,
        /// The account's master.key (copied from a backup device). Required
        /// to back up; donate-only devices don't need it.
        #[arg(long)]
        master_key: Option<PathBuf>,
        #[command(flatten)]
        device: DeviceArgs,
    },
    /// This device and its account's devices.
    Status,
    /// Run the background service: hold pieces for others, check in, and
    /// back up this device's folders on schedule.
    Run {
        /// Check in this often (seconds) instead of the coordinator's interval.
        #[arg(long)]
        checkin_secs: Option<u64>,
        /// Don't run automatic backups (e.g. a test donor).
        #[arg(long)]
        no_backups: bool,
    },
    /// Back up now: every folder added with `folder add`, or just `folder`.
    Backup { folder: Option<PathBuf> },
    /// The folders this device backs up automatically, and how often.
    Folder {
        #[command(subcommand)]
        cmd: FolderCmd,
    },
    /// List this account's snapshots.
    Snapshots,
    /// List the files in a snapshot.
    Ls { snapshot: String },
    /// Restore a snapshot (or one file/folder of it) and verify every file.
    Restore {
        snapshot: String,
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        path: Option<String>,
    },
    /// Manage where donated space lives (one or more drives). Stop the
    /// running agent first; restart it afterwards.
    Location {
        #[command(subcommand)]
        cmd: LocationCmd,
    },
    /// Leave the network properly: this device stops getting pieces and moves
    /// the ones it holds to other donors first (the running service does the
    /// moving), then it's removed. Shows progress until done.
    Leave {
        /// Only show how far a leave has got.
        #[arg(long)]
        status: bool,
        /// Change your mind: stay on as a donor.
        #[arg(long)]
        cancel: bool,
        /// Start the leave and return straight away.
        #[arg(long)]
        no_wait: bool,
    },
    /// Repair duty: help rebuild other people's backups when their owners
    /// are away (uses some bandwidth; you never see their files). Shows the
    /// setting, or turns it on/off. Restart the service to apply.
    RepairDuty {
        #[arg(value_parser = ["on", "off"])]
        setting: Option<String>,
    },
    /// Make a new recovery kit for this account (a backup device only). The
    /// first one takes effect at once; a replacement after 24 h, so a stolen
    /// device can't quietly swap it (your other devices can cancel it).
    RecoveryKit,
    /// Every device lost: get back into the account on this new device with
    /// the recovery kit. Your other devices are removed (they're lost or
    /// stolen) unless --keep-devices, and you get a new kit.
    Recover {
        #[arg(long)]
        coordinator: String,
        /// The kit, SPR1-... (case and dashes don't matter).
        #[arg(long)]
        kit: String,
        #[arg(long)]
        keep_devices: bool,
        #[command(flatten)]
        device: DeviceArgs,
    },
    /// Remove a device from this account (ID or its first characters, see
    /// `status`). Removing another backup device takes effect after 24 h.
    RemoveDevice { device: String },
    /// Cancel a pending account change (its ID is shown by `status`).
    Cancel { id: String },
    /// Delete this account and everything it has backed up, after 7 days
    /// (cancellable from any device until then).
    DeleteAccount {
        /// Confirm.
        #[arg(long)]
        yes: bool,
        /// Cancel a pending deletion instead.
        #[arg(long, conflicts_with = "yes")]
        cancel: bool,
    },
    /// Drop expired snapshots and delete blocks nothing needs.
    Prune {
        #[arg(long, default_value_t = DEFAULT_RETENTION_SECS / 86_400)]
        keep_days: i64,
    },
}

#[derive(Subcommand)]
enum FolderCmd {
    /// Back this folder up automatically. Junk (OS files, caches, temp
    /// files, build output) is left out unless --no-builtin-skips.
    Add {
        path: PathBuf,
        /// Also leave out entries matching this pattern (repeatable), e.g.
        /// '*.iso' or 'Videos/Raw'.
        #[arg(long)]
        skip: Vec<String>,
        #[arg(long)]
        no_builtin_skips: bool,
    },
    /// Stop backing this folder up (its existing backups stay until they expire).
    Remove { path: PathBuf },
    /// The folders, their skip lists and backup status.
    List,
    /// Add a skip pattern to a folder (or remove one with --remove).
    Skip {
        path: PathBuf,
        pattern: String,
        #[arg(long)]
        remove: bool,
    },
    /// How often the service checks the folders, in minutes (15-1440).
    Every { minutes: u64 },
}

#[derive(Subcommand)]
enum LocationCmd {
    /// Show each location: size, used, reservation, status.
    List,
    /// Donate space in another folder (e.g. on another drive).
    Add {
        path: PathBuf,
        #[arg(long)]
        gb: f64,
    },
    /// Change how much a location donates (not below what it holds).
    Set {
        path: PathBuf,
        #[arg(long)]
        gb: f64,
    },
    /// Move a location's pieces to the others, then stop using it.
    Remove { path: PathBuf },
}

#[derive(clap::Args)]
struct DeviceArgs {
    /// A name for this device.
    #[arg(long)]
    name: Option<String>,
    /// Space to offer the network, in GB (0 = don't donate).
    #[arg(long, default_value_t = 0.0)]
    donate_gb: f64,
    /// This device only donates; it doesn't back up its own files.
    #[arg(long)]
    no_backup: bool,
}

impl DeviceArgs {
    fn registration(&self) -> DeviceRegistration {
        DeviceRegistration {
            name: self.name.clone().unwrap_or_else(default_name),
            platform: std::env::consts::OS.to_string(),
            can_backup: !self.no_backup,
            can_donate: self.donate_gb > 0.0,
        }
    }

    fn offered_bytes(&self) -> u64 {
        (self.donate_gb.max(0.0) * 1e9) as u64
    }
}

fn default_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "device".into())
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn mb(b: u64) -> f64 {
    b as f64 / 1e6
}


/// The one-off commands' endpoint, closed gracefully however `main` ends.
static NET_ENDPOINT: std::sync::OnceLock<iroh::Endpoint> = std::sync::OnceLock::new();

#[tokio::main]
async fn main() -> Result<()> {
    let result = real_main().await;
    if let Some(ep) = NET_ENDPOINT.get() {
        ep.close().await;
    }
    result
}

async fn real_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,iroh=warn,noq=warn")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    let cli = Cli::parse();
    let dir = cli.state.clone().unwrap_or_else(State::default_dir);

    match cli.cmd {
        Cmd::Init { coordinator, email, invite, device } => {
            if dir.join("config.json").exists() {
                bail!("{} already holds a device", dir.display());
            }
            let reg = device.registration();
            if !reg.can_backup && !reg.can_donate {
                bail!("a device must back up, donate (--donate-gb), or both");
            }
            let key = DeviceKey::generate();
            let coord = Coordinator::new(&coordinator, DeviceKey::from_bytes(key.to_bytes()));
            let master = reg.can_backup.then(MasterKey::generate);
            let kit = Kit::new(master.clone());
            let created: AccountCreated = coord
                .send(
                    "POST",
                    "/v0/accounts",
                    Some(&CreateAccountRequest {
                        email,
                        device: reg.clone(),
                        invite,
                        recovery_code: Some(kit.code_hex()),
                    }),
                )
                .await?;
            let state = State::create(
                &dir,
                config(&coordinator, &created, &reg, device.offered_bytes()),
                &key,
                master.as_ref(),
            )?;
            sparepact_agent::pinned_coordinator_key(&state, &coord).await;
            println!("account {} created; this device is {}", &created.account_id[..8], &created.device_id[..8]);
            println!("state: {}", dir.display());
            print_kit(&kit);
            if master.is_some() {
                println!("(The master key alone is also in {}.)", state.master_key_path().display());
            }
        }
        Cmd::LinkCode => {
            let state = State::load(&dir)?;
            let code: LinkCode = coordinator(&state)?.send::<(), _>("POST", "/v0/link-codes", None).await?;
            println!("link code: {}  (valid 10 minutes, single use)", code.code);
            if state.config.can_backup {
                println!("A new backup device also needs a copy of {}", state.master_key_path().display());
            }
        }
        Cmd::Join { coordinator, code, master_key, device } => {
            if dir.join("config.json").exists() {
                bail!("{} already holds a device", dir.display());
            }
            let reg = device.registration();
            let master = match (&master_key, reg.can_backup) {
                (Some(p), _) => Some(read_master(p)?),
                (None, true) => {
                    bail!("a backup device needs the account's master key: --master-key <file> (or --no-backup)")
                }
                (None, false) => None,
            };
            let key = DeviceKey::generate();
            let coord = Coordinator::new(&coordinator, DeviceKey::from_bytes(key.to_bytes()));
            let joined: AccountCreated =
                coord.send("POST", "/v0/devices/link", Some(&LinkDeviceRequest { code, device: reg.clone() })).await?;
            let state = State::create(
                &dir,
                config(&coordinator, &joined, &reg, device.offered_bytes()),
                &key,
                master.as_ref(),
            )?;
            sparepact_agent::pinned_coordinator_key(&state, &coord).await;
            println!("joined account {}; this device is {}", &joined.account_id[..8], &joined.device_id[..8]);
        }
        Cmd::Status => {
            let state = State::load(&dir)?;
            let c = &state.config;
            println!(
                "device {} \"{}\" on account {} via {}",
                &c.device_id[..8],
                c.name,
                &c.account_id[..8],
                c.coordinator
            );
            println!(
                "roles: backup={} donate={} (offering {:.1} GB)",
                c.can_backup,
                c.can_donate,
                c.offered_bytes as f64 / 1e9
            );
            let list: DeviceList = coordinator(&state)?.get("/v0/devices").await?;
            for d in &list.devices {
                println!(
                    "  {} {:<20} {:<8} backup={} donate={} uptime={}% last_seen={}",
                    &d.device_id[..8],
                    d.name,
                    d.platform,
                    d.can_backup,
                    d.can_donate,
                    d.uptime_pct,
                    d.last_seen.map_or("never".into(), |t| format!("{}s ago", now() - t))
                );
            }
            for line in autobackup::describe(&state, now()) {
                println!("{line}");
            }
            // Older coordinators have no /v0/account: say nothing then.
            if let Ok(acct) = coordinator(&state)?.get::<AccountStatus>("/v0/account").await {
                if let Some(st) = &acct.standing {
                    for line in sparepact_agent::standing::describe(st, &c.device_id, now()) {
                        println!("{line}");
                    }
                }
                if !acct.has_recovery_code {
                    let here = c.can_backup || !list.devices.iter().any(|d| d.can_backup);
                    let where_ = if here { "here" } else { "on one of your backup devices" };
                    println!("! no recovery kit yet: run `sparepact-agent recovery-kit` {where_}");
                }
                for p in &acct.pending {
                    println!("! pending: {}", describe(p, &c.device_id, now()));
                }
            }
        }
        Cmd::Run { checkin_secs, no_backups } => {
            let state = State::load(&dir)?;
            run(&state, RunOptions { checkin_secs, backups: !no_backups }).await?;
        }
        Cmd::Backup { folder } => {
            let state = State::load(&dir)?;
            let folders: Vec<FolderConfig> = match folder {
                Some(p) => {
                    let p = p.canonicalize().with_context(|| format!("opening {}", p.display()))?;
                    vec![state.config.folders.iter().find(|f| f.path == p).cloned().unwrap_or(FolderConfig {
                        path: p,
                        skip: Vec::new(),
                        builtin_skips: true,
                    })]
                }
                None if state.config.folders.is_empty() => bail!("no folders yet: sparepact-agent folder add <folder>"),
                None => state.config.folders.clone(),
            };
            let interval = state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS);
            let mut failed = 0;
            for f in &folders {
                let t = Instant::now();
                let outcome = autobackup::run_folder(&state, f).await;
                if state.config.folders.iter().any(|c| c.path == f.path) {
                    let mut statuses = autobackup::Statuses::load(&state);
                    autobackup::record(
                        statuses.folders.entry(autobackup::folder_key(&f.path)).or_default(),
                        &outcome,
                        now(),
                        interval,
                    );
                    statuses.save(&state)?;
                }
                let r = match outcome {
                    Ok(r) => r,
                    Err(e) => {
                        println!("{}: FAILED: {}", f.path.display(), autobackup::plain(&e));
                        failed += 1;
                        continue;
                    }
                };
                let s = &r.stats;
                for w in &s.warnings {
                    println!("warning: {w}");
                }
                let secs = t.elapsed().as_secs_f64();
                if s.new_snapshot {
                    println!("snapshot {} of {} in {secs:.1}s", r.snapshot.id, r.header.source);
                } else {
                    println!("{}: no changes since snapshot {} (checked in {secs:.1}s)", f.path.display(), r.snapshot.id);
                }
                println!(
                    "  {} files ({:.1} MB), {} folders, {} skipped, {} left out by skip patterns | {} unchanged, {} deduplicated, {} packed ({:.1} MB){}",
                    s.files,
                    mb(s.bytes),
                    s.dirs,
                    s.skipped,
                    s.excluded,
                    s.unchanged,
                    s.deduplicated,
                    s.packed_files,
                    mb(s.packed_bytes),
                    if s.checkpoints > 0 { format!(", {} checkpoint(s)", s.checkpoints) } else { String::new() }
                );
                print_net(&r.net);
            }
            if failed > 0 {
                bail!("{failed} folder(s) failed");
            }
        }
        Cmd::Folder { cmd } => {
            let mut state = State::load(&dir)?;
            if !state.config.can_backup {
                bail!("this device is donate-only: it doesn't back up folders");
            }
            match cmd {
                FolderCmd::Add { path, skip, no_builtin_skips } => {
                    let path = path.canonicalize().with_context(|| format!("opening {}", path.display()))?;
                    if !path.is_dir() {
                        bail!("{} is not a folder", path.display());
                    }
                    if state.config.folders.iter().any(|f| f.path == path) {
                        bail!("{} is already backed up", path.display());
                    }
                    if let Some(f) = state.config.folders.iter().find(|f| path.starts_with(&f.path) || f.path.starts_with(&path)) {
                        bail!("{} overlaps {} (already backed up); back up one or the other", path.display(), f.path.display());
                    }
                    state.config.folders.push(FolderConfig { path: path.clone(), skip, builtin_skips: !no_builtin_skips });
                    state.save_config()?;
                    println!("added {}: the service backs it up within a minute, then every {} min", path.display(),
                        state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60);
                    println!("(back it up right now: sparepact-agent backup)");
                }
                FolderCmd::Remove { path } => {
                    let path = path.canonicalize().unwrap_or(path);
                    let before = state.config.folders.len();
                    state.config.folders.retain(|f| f.path != path);
                    if state.config.folders.len() == before {
                        bail!("{} isn't backed up", path.display());
                    }
                    state.save_config()?;
                    println!("removed {}; its backups stay restorable until they expire", path.display());
                }
                FolderCmd::List => {
                    let every = state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60;
                    println!("checked every {every} min; uploads only when something changed");
                    for f in &state.config.folders {
                        println!("{}", f.path.display());
                        let mut skips = f.skip.clone();
                        if f.builtin_skips {
                            skips.push(format!("(built-in: {})", sparepact_backup::backup::BUILTIN_SKIPS.join(" ")));
                        }
                        println!("  skips: {}", if skips.is_empty() { "nothing".to_string() } else { skips.join(", ") });
                    }
                    for line in autobackup::describe(&state, now()) {
                        println!("{line}");
                    }
                }
                FolderCmd::Skip { path, pattern, remove } => {
                    let path = path.canonicalize().unwrap_or(path);
                    let Some(f) = state.config.folders.iter_mut().find(|f| f.path == path) else {
                        bail!("{} isn't backed up (sparepact-agent folder add)", path.display());
                    };
                    if remove {
                        f.skip.retain(|p| p != &pattern);
                    } else if !f.skip.contains(&pattern) {
                        f.skip.push(pattern.clone());
                    }
                    let now_skips = f.skip.join(", ");
                    state.save_config()?;
                    println!("{} skips: {}", path.display(), if now_skips.is_empty() { "built-in list only".to_string() } else { now_skips });
                }
                FolderCmd::Every { minutes } => {
                    if !(15..=1440).contains(&minutes) {
                        bail!("choose 15 to 1440 minutes");
                    }
                    state.config.backup_interval_secs = Some(minutes * 60);
                    state.save_config()?;
                    println!("folders are checked every {minutes} min (applies from the next run)");
                }
            }
        }
        Cmd::Snapshots => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let key = state.master_key()?;
            let lines = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
                let mut out = Vec::new();
                for s in net.repo.snapshots()? {
                    let h = net.repo.load_header(&key, &s).ok();
                    out.push(format!(
                        "{}  {}  {}{}",
                        s.id,
                        s.created,
                        h.as_ref().map_or(format!("folder {}", &s.source_tag[..8]), |h| h.source.clone()),
                        if h.as_ref().is_some_and(|h| h.partial) { "  (partial: an unfinished backup)" } else { "" }
                    ));
                }
                Ok(out)
            })
            .await??;
            for l in lines {
                println!("{l}");
            }
        }
        Cmd::Ls { snapshot } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let key = state.master_key()?;
            tokio::task::spawn_blocking(move || -> Result<()> {
                let h = net.repo.load_header(&key, &net.repo.find(&snapshot)?)?;
                println!(
                    "snapshot {} of {} ({} files, {} folders, {:.1} MB)",
                    h.id,
                    h.source,
                    h.files,
                    h.dirs,
                    mb(h.bytes)
                );
                walk(&mut TreeReader::new(net.repo.store(), &key), &h.root, &mut |path, e| match e.kind {
                    Kind::File => println!("{:>12}  {path}", e.size),
                    Kind::Dir => println!("{:>12}  {path}/", ""),
                })
            })
            .await??;
        }
        Cmd::Restore { snapshot, to, path } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let key = state.master_key()?;
            let t = Instant::now();
            let (repo, result) = tokio::task::spawn_blocking(move || {
                let r = (|| {
                    let h = net.repo.load_header(&key, &net.repo.find(&snapshot)?)?;
                    restore(&net.repo, &key, &h, &to, path.as_deref()).map(|s| (s, to))
                })();
                (net.repo, r)
            })
            .await?;
            let (s, to) = result?;
            println!(
                "restored {} files ({:.1} MB) and {} folders to {} in {:.1}s",
                s.files,
                mb(s.bytes),
                s.dirs,
                to.display(),
                t.elapsed().as_secs_f64()
            );
            println!("  verified {} of {} files", s.verified, s.files);
            for w in &s.warnings {
                println!("  warning: {w}");
            }
            for f in &s.failed {
                println!("  FAILED {f}");
            }
            print_net(&repo.store().stats());
            if !s.failed.is_empty() {
                bail!("{} file(s) failed verification", s.failed.len());
            }
        }
        Cmd::Location { cmd } => location(&dir, cmd)?,
        Cmd::Leave { status, cancel, no_wait } => leave(&dir, status, cancel, no_wait).await?,
        Cmd::RepairDuty { setting } => {
            let mut state = State::load(&dir)?;
            if !state.config.can_donate {
                bail!("this device doesn't donate space, so it has no repair duty");
            }
            if let Some(s) = setting {
                state.config.repair_duty = s == "on";
                state.save_config()?;
                println!("repair duty is now {s}; restart the Sparepact service to apply");
            } else {
                println!("repair duty is {}", if state.config.repair_duty { "on" } else { "off" });
            }
        }
        Cmd::RecoveryKit => {
            let state = State::load(&dir)?;
            // A donate-only account's kit holds just the code; the
            // coordinator refuses a donate-only device when the account has
            // backup devices (the kit must carry their master key).
            let master = if state.config.can_backup { Some(state.master_key()?) } else { None };
            let kit = Kit::new(master);
            let r: RecoveryCodeSet = coordinator(&state)?
                .send("POST", "/v0/recovery-code", Some(&SetRecoveryCode { recovery_code: kit.code_hex() }))
                .await?;
            print_kit(&kit);
            match r.pending {
                None => println!("This kit is in effect now."),
                Some(p) => {
                    println!("This kit replaces your old one in 24 h; until then the old one still works, so keep both.");
                    println!("Didn't mean to? sparepact-agent cancel {}", p.id);
                }
            }
        }
        Cmd::Recover { coordinator, kit, keep_devices, device } => {
            if dir.join("config.json").exists() {
                bail!("{} already holds a device", dir.display());
            }
            let old = Kit::decode(&kit)?;
            let reg = device.registration();
            if reg.can_backup && old.master.is_none() {
                bail!("this kit has no master key (a donate-only account): add --no-backup");
            }
            let new = Kit::new(old.master.clone());
            let key = DeviceKey::generate();
            let coord = Coordinator::new(&coordinator, DeviceKey::from_bytes(key.to_bytes()));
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
            let state =
                State::create(&dir, config(&coordinator, &created, &reg, device.offered_bytes()), &key, master.as_ref())?;
            sparepact_agent::pinned_coordinator_key(&state, &coord).await;
            println!("recovered account {}; this device is {}", &created.account_id[..8], &created.device_id[..8]);
            if !r.removed.is_empty() {
                println!("removed {} other device(s); their pieces will be rebuilt elsewhere", r.removed.len());
            }
            println!("Your old recovery kit no longer works.");
            print_kit(&new);
        }
        Cmd::RemoveDevice { device } => {
            let state = State::load(&dir)?;
            let coord = coordinator(&state)?;
            let list: DeviceList = coord.get("/v0/devices").await?;
            let wanted = device.to_ascii_lowercase();
            let matches: Vec<_> = list.devices.iter().filter(|d| d.device_id.starts_with(&wanted)).collect();
            let d = match matches.as_slice() {
                [d] => d,
                [] => bail!("no device {device} on this account (see `sparepact-agent status`)"),
                _ => bail!("{device} matches several devices; give more of its ID"),
            };
            let path = format!("/v0/devices/{}", d.device_id);
            match coord.send_maybe::<(), PendingChange>("DELETE", &path, None).await? {
                None => println!("removed {} \"{}\"", &d.device_id[..8], d.name),
                Some(p) => {
                    println!("{} \"{}\" is a backup device: it will be removed in 24 h.", &d.device_id[..8], d.name);
                    println!("Your other devices see this and can cancel it: sparepact-agent cancel {}", p.id);
                }
            }
        }
        Cmd::Cancel { id } => {
            let state = State::load(&dir)?;
            coordinator(&state)?.send_empty::<()>("DELETE", &format!("/v0/pending/{id}"), None).await?;
            println!("cancelled");
        }
        Cmd::DeleteAccount { yes, cancel } => {
            let state = State::load(&dir)?;
            let coord = coordinator(&state)?;
            if cancel {
                let acct: AccountStatus = coord.get("/v0/account").await?;
                let Some(p) = acct.pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT) else {
                    bail!("no account deletion is pending");
                };
                coord.send_empty::<()>("DELETE", &format!("/v0/pending/{}", p.id), None).await?;
                println!("account deletion cancelled");
                return Ok(());
            }
            if !yes {
                println!("This deletes your account and everything it has backed up, for good, after 7 days.");
                println!("During those days everything keeps working, and any of your devices can cancel.");
                println!("To go ahead: sparepact-agent delete-account --yes");
                return Ok(());
            }
            let p: PendingChange = coord.send::<(), _>("DELETE", "/v0/account", None).await?;
            println!("Your account will be deleted in 7 days. Your donating devices start moving");
            println!("other people's pieces away now. Changed your mind? sparepact-agent delete-account --cancel");
            println!("(change {})", p.id);
        }
        Cmd::Prune { keep_days } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let lock = state.lock("prune")?;
            let key = state.master_key()?;
            let p = tokio::task::spawn_blocking(move || {
                let _lock = lock;
                prune(&net.repo, &key, keep_days * 86_400, now())
            })
            .await??;
            println!(
                "snapshots: kept {}, removed {} | blocks: kept {}, removed {}, too new to remove {}",
                p.snapshots_kept, p.snapshots_removed, p.blocks_kept, p.blocks_removed, p.blocks_too_new
            );
        }
    }
    Ok(())
}

fn config(coordinator: &str, c: &AccountCreated, reg: &DeviceRegistration, offered: u64) -> Config {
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
    }
}

fn gb(bytes: u64) -> f64 {
    bytes as f64 / 1e9
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn location(dir: &Path, cmd: LocationCmd) -> Result<()> {
    let mut state = State::load(dir)?;
    if !state.config.can_donate {
        bail!("this device was registered as backup-only, so it doesn't donate space");
    }
    // Make the default location explicit before changing anything.
    if state.config.locations.is_empty() {
        state.config.locations = state.donation_locations();
    }
    let cfgs = state.config.locations.clone();
    let find = |p: &Path| cfgs.iter().position(|c| same_path(&c.path, p));
    match cmd {
        LocationCmd::List => {
            let locs = Locations::open(&cfgs);
            for l in locs.locations() {
                let reservation = match &l.reservation {
                    Reservation::Held(r) => format!("reserved {:.2} GB", gb(*r)),
                    Reservation::QuotaOnly(why) => format!("quota only ({why})"),
                };
                println!(
                    "{}  donating {:.2} GB, holding {:.2} GB, {}, {}{}",
                    l.dir.display(),
                    gb(l.quota),
                    gb(l.used),
                    reservation,
                    if l.online { "online" } else { "OFFLINE" },
                    l.problem.as_ref().map(|p| format!(" ({p})")).unwrap_or_default()
                );
            }
            println!(
                "total: donating {:.2} GB, holding {:.2} GB, free {:.2} GB",
                gb(locs.offered()),
                gb(locs.used()),
                gb(locs.free())
            );
            return Ok(());
        }
        LocationCmd::Add { path, gb: size } => {
            if find(&path).is_some() {
                bail!("{} is already a location", path.display());
            }
            let cfg = LocationConfig { path: path.clone(), bytes: (size.max(0.0) * 1e9) as u64 };
            let probe = Locations::open(std::slice::from_ref(&cfg));
            let l = &probe.locations()[0];
            if !l.online {
                bail!("can't use {}: {}", path.display(), l.problem.as_deref().unwrap_or("unavailable"));
            }
            println!("added {} ({:.2} GB, {:?})", path.display(), size, l.reservation);
            state.config.locations.push(cfg);
        }
        LocationCmd::Set { path, gb: size } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            let bytes = (size.max(0.0) * 1e9) as u64;
            let used = Locations::open(&cfgs[i..=i]).used();
            if bytes < used {
                bail!("{} holds {:.2} GB of pieces; can't donate less than that", path.display(), gb(used));
            }
            state.config.locations[i].bytes = bytes;
            let l = Locations::open(&state.config.locations[i..=i]);
            println!("{} now donates {:.2} GB ({:?})", path.display(), size, l.locations()[0].reservation);
        }
        LocationCmd::Remove { path } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            if cfgs.len() == 1 {
                bail!("that's the only location; add another first (or stop donating)");
            }
            let mut locs = Locations::open(&cfgs);
            let (moved, bytes) = locs.drain(i)?;
            state.config.locations.remove(i);
            println!("moved {moved} pieces ({:.2} GB) off {}; it's no longer used", gb(bytes), path.display());
        }
    }
    state.config.offered_bytes = state.config.locations.iter().map(|l| l.bytes).sum();
    state.save_config()?;
    println!("Restart the agent (`run`, or the Sparepact donor task) to apply.");
    Ok(())
}

async fn leave(dir: &Path, status: bool, cancel: bool, no_wait: bool) -> Result<()> {
    let state = State::load(dir)?;
    let coord = coordinator(&state)?;
    let path = format!("/v0/devices/{}/leave", state.config.device_id);
    let show = |s: &LeaveStatus| {
        println!(
            "{}: {} pieces ({:.2} GB) still here",
            if s.leaving_since.is_some() { "leaving" } else { "not leaving" },
            s.pieces_left,
            gb(s.bytes_left)
        )
    };
    let first: LeaveStatus = if cancel {
        coord.send::<(), _>("DELETE", &path, None).await?
    } else if status {
        coord.get(&path).await?
    } else {
        coord.send::<(), _>("POST", &path, None).await?
    };
    show(&first);
    if cancel || status || no_wait {
        return Ok(());
    }
    println!("the Sparepact service moves the pieces; keep it running (Ctrl-C here only stops watching)");
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        match coord.get::<LeaveStatus>(&path).await {
            Ok(s) => show(&s),
            Err(e) if format!("{e:#}").contains("unknown or removed device") => {
                println!("done: this device has left the network");
                return Ok(());
            }
            Err(e) => println!("couldn't check progress ({e:#}); retrying"),
        }
    }
}

/// The recovery kit, shown once: the user's only way back in if every
/// device is lost.
fn print_kit(kit: &Kit) {
    println!();
    println!("IMPORTANT: your recovery kit (shown only now):");
    println!();
    println!("    {}", kit.encode());
    println!();
    if kit.master.is_some() {
        println!("Keep it somewhere safe: a password manager, or on paper. If every device is lost,");
        println!("it gets you back into your account and decrypts your backups. Without it nobody can,");
        println!("not you and not us. Anyone who has it can do the same, so keep it private.");
    } else {
        println!("Keep it somewhere safe: if every device is lost, it gets you back into your account.");
    }
    println!();
}

fn coordinator(state: &State) -> Result<Coordinator> {
    Ok(Coordinator::new(&state.config.coordinator, state.device_key()?))
}

fn read_master(path: &Path) -> Result<MasterKey> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("{} is not a master key file", path.display()))?;
    Ok(MasterKey::from_bytes(arr))
}

/// A repository on the network, for one-off commands. Uses a throwaway iroh
/// identity so it never clashes with a running daemon's endpoint.
struct Net {
    repo: Repo<NetworkStore, CoordIndex>,
}

impl Net {
    async fn open(state: &State) -> Result<Self> {
        let (repo, ep) = autobackup::open_repo(state).await?;
        let _ = NET_ENDPOINT.set(ep);
        Ok(Self { repo })
    }
}

fn print_net(s: &sparepact_agent::netstore::NetStats) {
    println!(
        "  network: {} block(s) stored ({} pieces, {:.1} MB up), {} block(s) fetched ({} pieces, {:.1} MB down), {} from local cache",
        s.blocks_stored,
        s.pieces_up,
        mb(s.bytes_up),
        s.blocks_fetched,
        s.pieces_down,
        mb(s.bytes_down),
        s.cache_hits
    );
}

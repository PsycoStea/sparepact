//! sparepact-agent: set up a device, run the background service, back up and
//! restore over the network.
//!
//!   sparepact-agent init --coordinator https://coordinator.example --email me@example.com [--donate-gb 50] [--no-backup]
//!   sparepact-agent link-code                         (on an existing device)
//!   sparepact-agent join --coordinator URL --code 123456 [--master-key FILE] [--donate-gb 50] [--no-backup]
//!   sparepact-agent run                               (always-on: donate + check in)
//!   sparepact-agent backup <folder>
//!   sparepact-agent snapshots | ls <snapshot> | restore <snapshot> --to <dir> [--path p] | prune
//!   sparepact-agent status
//!
//! `--state <dir>` picks the state folder (default: platform data dir + "sparepact").

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sparepact_agent::{
    cache::BlockCache,
    coord::Coordinator,
    daemon::{RunOptions, run},
    ephemeral_endpoint,
    locations::{LocationConfig, Locations, Reservation},
    netstore::{CoordIndex, NetworkStore},
    state::{Config, State},
};
use sparepact_backup::{BackupOptions, DEFAULT_RETENTION_SECS, Kind, Repo, TreeReader, backup, prune, restore, walk};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountCreated, CreateAccountRequest, DeviceList, DeviceRegistration, LeaveStatus, LinkCode, LinkDeviceRequest,
    auth::DeviceKey,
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
    /// Run the background service: hold pieces for others and check in.
    Run {
        /// Check in this often (seconds) instead of the coordinator's interval.
        #[arg(long)]
        checkin_secs: Option<u64>,
    },
    /// Back up a folder to the network.
    Backup { folder: PathBuf },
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
    /// Drop expired snapshots and delete blocks nothing needs.
    Prune {
        #[arg(long, default_value_t = DEFAULT_RETENTION_SECS / 86_400)]
        keep_days: i64,
    },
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

/// Local cache of this account's tree blocks (folder lists).
const TREE_CACHE_BYTES: u64 = 512 * 1024 * 1024;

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
            let created: AccountCreated = coord
                .send("POST", "/v0/accounts", Some(&CreateAccountRequest { email, device: reg.clone(), invite }))
                .await?;
            let master = reg.can_backup.then(MasterKey::generate);
            let state = State::create(
                &dir,
                config(&coordinator, &created, &reg, device.offered_bytes()),
                &key,
                master.as_ref(),
            )?;
            sparepact_agent::pinned_coordinator_key(&state, &coord).await;
            println!("account {} created; this device is {}", &created.account_id[..8], &created.device_id[..8]);
            println!("state: {}", dir.display());
            if master.is_some() {
                println!();
                println!("IMPORTANT: your master key is in {}", state.master_key_path().display());
                println!("Copy it somewhere safe (another disk, a password manager). Without it your backups");
                println!("can never be decrypted: not by you, not by anyone.");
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
            for d in list.devices {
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
        }
        Cmd::Run { checkin_secs } => {
            let state = State::load(&dir)?;
            run(&state, RunOptions { checkin_secs }).await?;
        }
        Cmd::Backup { folder } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let lock = state.lock("backup")?;
            let key = state.master_key()?;
            let t = Instant::now();
            let (repo, result) = tokio::task::spawn_blocking(move || {
                let _lock = lock;
                let r = backup(&net.repo, &key, &folder, &BackupOptions::default(), now());
                (net.repo, r)
            })
            .await?;
            let (r, h, s) = result?;
            for w in &s.warnings {
                println!("warning: {w}");
            }
            let secs = t.elapsed().as_secs_f64();
            if s.new_snapshot {
                println!("snapshot {} of {} in {secs:.1}s", r.id, h.source);
            } else {
                println!("no changes since snapshot {} (checked in {secs:.1}s)", r.id);
            }
            println!(
                "  {} files ({:.1} MB), {} folders, {} skipped | {} unchanged, {} deduplicated, {} packed ({:.1} MB)",
                s.files,
                mb(s.bytes),
                s.dirs,
                s.skipped,
                s.unchanged,
                s.deduplicated,
                s.packed_files,
                mb(s.packed_bytes)
            );
            print_net(&repo.store().stats());
        }
        Cmd::Snapshots => {
            let state = State::load(&dir)?;
            let net = Net::open(&state).await?;
            let snaps = tokio::task::spawn_blocking(move || net.repo.snapshots()).await??;
            for s in snaps {
                println!("{}  {}  folder {}", s.id, s.created, &s.source_tag[..8]);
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
        if !state.config.can_backup {
            bail!("this device is donate-only");
        }
        let coord = Arc::new(coordinator(state)?);
        let rt = tokio::runtime::Handle::current();
        let ep = ephemeral_endpoint().await?;
        let _ = NET_ENDPOINT.set(ep.clone());
        let cache = BlockCache::open(state.dir.join("cache"), TREE_CACHE_BYTES)?;
        let store = NetworkStore::new(rt.clone(), coord.clone(), ep, state.tmp_dir(), Some(cache))?;
        Ok(Self { repo: Repo::new(store, CoordIndex::new(rt, coord)) })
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

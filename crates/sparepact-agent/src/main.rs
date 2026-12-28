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
//!   sparepact-agent app                               (open the Sparepact page in the browser)
//!   sparepact-agent status
//!   sparepact-agent recovery-kit                      (new kit; replaces the old one after 24 h)
//!   sparepact-agent recover --coordinator URL [--kit-file FILE] [--keep-devices] (every device lost; asks for the kit)
//!   sparepact-agent remove-device <id> | cancel <change-id> | delete-account [--yes|--cancel]
//!
//! `--state <dir>` picks the state folder (default: platform data dir + "sparepact").

use std::{
    io::{BufRead, IsTerminal, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sparepact_agent::{
    account_actions,
    autobackup::{self, FolderConfig},
    donate::{self, LocationChange},
    limits::{self, Lane},
    setup,
    coord::Coordinator,
    locations::{Locations, Reservation},
    netstore::{CoordIndex, NetworkStore},
    recovery::{Kit, describe},
    state::State,
};
use sparepact_backup::{Kind, Repo, TreeReader, ask, restore_choosing, scan, walk};
use sparepact_core::MasterKey;
use sparepact_protocol::{
    AccountStatus, DeviceList, DeviceRegistration, LeaveStatus, LinkCode, PendingChange,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version = sparepact_agent::update::VERSION, about = "Sparepact background service and backup tool")]
struct Cli {
    /// State folder for this device (else `SPAREPACT_STATE`, else the default).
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
        /// to back up (or --kit-file); donate-only devices don't need it.
        #[arg(long, conflicts_with = "kit_file")]
        master_key: Option<PathBuf>,
        /// A file with the account's recovery kit (SPR1-...), which holds the
        /// master key; "-" reads it from standard input. On a terminal you're
        /// asked for it when it's needed.
        #[arg(long)]
        kit_file: Option<PathBuf>,
        /// Not taken any more: other users of this computer can see it.
        #[arg(long, hide = true)]
        kit: Option<String>,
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
        /// Don't serve the app's page (a headless box).
        #[arg(long)]
        no_app: bool,
        /// Log to agent.log in the state folder (kept to 10 MB, one old
        /// file) instead of stderr.
        #[arg(long)]
        log_file: bool,
    },
    /// Open the app (the Sparepact page) in the browser.
    App {
        /// Only print the address.
        #[arg(long)]
        print: bool,
        /// Wait up to this many seconds for the service's page (it was just
        /// started, e.g. by an installer).
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Back up now: every folder added with `folder add`, or just `folder`.
    Backup { folder: Option<PathBuf> },
    /// The folders this device backs up automatically, and how often.
    Folder {
        #[command(subcommand)]
        cmd: FolderCmd,
    },
    /// List this account's snapshots, or delete a folder's backups.
    Snapshots {
        #[command(subcommand)]
        cmd: Option<SnapshotsCmd>,
    },
    /// List the files in a snapshot.
    Ls { snapshot: String },
    /// Restore a snapshot (or one file/folder of it) and verify every file.
    Restore {
        snapshot: String,
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        path: Option<String>,
        /// Restore it even if it can't be confirmed (made by an older version).
        #[arg(long)]
        yes: bool,
    },
    /// Manage where donated space lives (one or more drives). Stop the
    /// Sparepact service first and start it again afterwards (the app's
    /// Donating page does this for you).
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
        /// Go ahead, even if your backup won't fit any more.
        #[arg(long)]
        yes: bool,
    },
    /// Bandwidth limits: show them, or set them. One upload and one
    /// download limit for all of Sparepact's traffic on this device, plus up
    /// to 4 time rules. Restores you start aren't limited. Applies within
    /// 15 seconds, no restart needed.
    Limits {
        #[command(subcommand)]
        cmd: Option<LimitsCmd>,
    },
    /// Repair duty: help rebuild other people's backups when their owners
    /// are away (uses some bandwidth; you never see their files). Shows the
    /// setting, or turns it on/off. Restart the service to apply.
    RepairDuty {
        #[arg(value_parser = ["on", "off"])]
        setting: Option<String>,
    },
    /// Make a new recovery kit for this account (on a backup device, if the
    /// account has one). The
    /// first one takes effect at once; a replacement after 24 h, so a stolen
    /// device can't quietly swap it (your other devices can cancel it).
    RecoveryKit,
    /// Updates: shows this version and what's available, or sets whether new
    /// versions install themselves (`auto`, the default) or are only
    /// announced (`notify`). Applies at the next update check.
    Updates {
        #[arg(value_parser = ["auto", "notify"])]
        setting: Option<String>,
    },
    /// Every device lost: get back into the account on this new device with
    /// the recovery kit. Your other devices are removed (they're lost or
    /// stolen) unless --keep-devices, and you get a new kit.
    Recover {
        #[arg(long)]
        coordinator: String,
        /// A file with the kit, SPR1-... (case and dashes don't matter);
        /// "-" reads it from standard input. Without it, you're asked.
        #[arg(long)]
        kit_file: Option<PathBuf>,
        /// Not taken any more: other users of this computer can see it.
        #[arg(long, hide = true)]
        kit: Option<String>,
        #[arg(long)]
        keep_devices: bool,
        #[command(flatten)]
        device: DeviceArgs,
    },
    /// Remove a device from this account (ID or its first characters, see
    /// `status`). Removing another backup device takes effect after 24 h.
    RemoveDevice {
        device: String,
        /// Go ahead, even if your backup won't fit any more.
        #[arg(long)]
        yes: bool,
    },
    /// Your backup doesn't fit the space you share: what happens and when,
    /// and what to keep.
    Shortfall {
        #[command(subcommand)]
        cmd: Option<ShortfallCmd>,
    },
    /// Cancel a pending account change (its ID is shown by `status`).
    Cancel { id: String },
    /// The account's email address: whether it's confirmed. `--send` emails a
    /// new code, `--confirm CODE` confirms the address with it, and `--change
    /// ADDRESS` corrects one that isn't confirmed yet (and sends a code)
    Email {
        #[arg(long, conflicts_with_all = ["confirm", "change"])]
        send: bool,
        #[arg(long, value_name = "CODE", conflicts_with = "change")]
        confirm: Option<String>,
        #[arg(long, value_name = "ADDRESS")]
        change: Option<String>,
    },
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
    /// Remove versions older than the retention (14 days, 30 at ★3+), delete
    /// blocks nothing needs, then repack partly-empty blocks.
    Prune {
        /// Days to keep replaced versions (default: this account's
        /// retention, as the service uses).
        #[arg(long)]
        keep_days: Option<i64>,
    },
    /// Remove Sparepact from this Mac (installed with the .pkg): stops the
    /// service and removes it, the program and the app shortcut. Your
    /// settings, keys and donated pieces stay in the state folder; to leave
    /// the network properly first, use `leave`.
    Uninstall,
    /// Internal (account control P3): the root side of a removal's
    /// uninstall, run by the deb unit (`<user>`) or the Mac LaunchDaemon
    /// (`--user U [--state S]`). Does nothing unless the user's
    /// uninstall.request verifies against the key it trusts.
    #[command(hide = true)]
    RemovedHelper {
        /// The user (deb: the unit's instance name).
        user: Option<String>,
        #[arg(long = "user")]
        user_flag: Option<String>,
        /// macOS: the state folder the LaunchAgent uses, if not the default.
        #[arg(long = "agent-state")]
        agent_state: Option<PathBuf>,
        /// Labs: the key file to trust instead of the default override path
        /// (it must still be root's alone).
        #[arg(long)]
        r#override: Option<PathBuf>,
    },
    /// Internal (account control P3): run as the user by `removed-helper`
    /// to delete what Sparepact keeps in their folders.
    #[command(hide = true)]
    RemoveOwnFiles {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        home: PathBuf,
        #[arg(long = "agent-state")]
        agent_state: PathBuf,
    },
    /// Internal (Windows updates): run by the previous version to start the
    /// new one, and put itself back if the new one stops before checking in.
    #[command(hide = true)]
    UpdateWatch {
        #[arg(long)]
        exe: PathBuf,
        #[arg(long)]
        to: String,
        /// The service's arguments.
        #[arg(last = true)]
        args: Vec<std::ffi::OsString>,
    },
}

#[derive(Subcommand)]
enum SnapshotsCmd {
    /// Delete every version of the folder this snapshot belongs to (that
    /// path, from the computer that made it), then clean up so the space
    /// comes back. Only folders this device no longer backs up, and removed
    /// devices' folders. They can't be restored after this.
    DeleteFolder {
        snapshot: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ShortfallCmd {
    /// Delete these folders' backups last (replaces an earlier choice; none:
    /// no preference). Paths as they were backed up on this computer.
    Keep { folders: Vec<PathBuf> },
    /// "It wasn't me": gives your account more time, once.
    NotMe,
}

#[derive(Subcommand)]
enum FolderCmd {
    /// Back a folder up again whose backup was deleted because it no longer
    /// fit the space you share.
    Resume { path: PathBuf },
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
    /// Stop backing this folder up. Its older versions expire as usual; its
    /// latest backup stays restorable and keeps counting toward the allowance
    /// until deleted (`snapshots delete-folder`).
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
enum LimitsCmd {
    /// The normal limits, in Mbps ("unlimited" to clear one). A limit can't
    /// be below 1 Mbps, or 2 Mbps while this device donates.
    Set {
        #[arg(long)]
        up: Option<String>,
        #[arg(long)]
        down: Option<String>,
    },
    /// Time rules: other limits at set times (the first matching rule wins).
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
}

#[derive(Subcommand)]
enum RuleCmd {
    /// e.g. `rule add --days weekdays --from 07:00 --to 18:00 --up 5`. A rule
    /// whose end is before its start runs overnight.
    Add {
        /// everyday, weekdays, weekends, or a day (mon … sun).
        #[arg(long, default_value = "everyday")]
        days: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        up: Option<String>,
        #[arg(long)]
        down: Option<String>,
    },
    /// Remove rule N (as numbered by `limits`).
    Remove { n: usize },
}

#[derive(Subcommand)]
enum LocationCmd {
    /// Show each location: size, used, reservation, status.
    List,
    /// Donate space in another folder (e.g. on another drive). Don't copy a
    /// shared drive to a new one: remove it, then add the new one.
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
        /// Go ahead, even if your backup won't fit any more.
        #[arg(long)]
        yes: bool,
    },
    /// "This is the right drive": use the folder there, though its Sparepact
    /// marker is missing or another computer's.
    Accept {
        path: PathBuf,
        /// Go ahead, after the warning.
        #[arg(long)]
        yes: bool,
    },
    /// Move a location's pieces to the others, then stop using it.
    Remove {
        path: PathBuf,
        /// Go ahead, even if your backup won't fit any more.
        #[arg(long)]
        yes: bool,
    },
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
    fn new_device(&self) -> setup::NewDevice {
        let reg = self.registration();
        setup::NewDevice { name: reg.name, can_backup: reg.can_backup, donates: reg.can_donate, donate_bytes: self.offered_bytes() }
    }

    fn registration(&self) -> DeviceRegistration {
        DeviceRegistration {
            name: self.name.clone().unwrap_or_else(setup::default_name),
            platform: std::env::consts::OS.to_string(),
            can_backup: !self.no_backup,
            can_donate: self.donate_gb > 0.0,
        }
    }

    fn offered_bytes(&self) -> u64 {
        (self.donate_gb.max(0.0) * 1e9) as u64
    }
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
    // Before anything can rename the running binary (update.rs).
    sparepact_agent::update::remember_exe();
    let cli = Cli::parse();
    // The Docker image sets SPAREPACT_STATE=/data, so `docker exec` commands
    // find the container's state without `--state`.
    let dir = cli
        .state
        .clone()
        .or_else(|| std::env::var_os("SPAREPACT_STATE").filter(|v| !v.is_empty()).map(PathBuf::from))
        .unwrap_or_else(State::default_dir);
    // The uninstall helper's commands run before anything else (no log
    // file, no limiter, no state folder of root's).
    #[cfg(unix)]
    match &cli.cmd {
        Cmd::RemovedHelper { user, user_flag, agent_state, r#override } => {
            let user = user.as_deref().or(user_flag.as_deref()).context("which user?")?;
            let default = if cfg!(target_os = "macos") { sparepact_agent::helper::MAC_OVERRIDE } else { sparepact_agent::helper::DEB_OVERRIDE };
            let key = r#override.clone().unwrap_or_else(|| PathBuf::from(default));
            return if cfg!(target_os = "macos") {
                sparepact_agent::helper::run_mac(user, agent_state.as_deref(), &key)
            } else {
                sparepact_agent::helper::run_deb(user, &key)
            };
        }
        Cmd::RemoveOwnFiles { kind, home, agent_state } => return sparepact_agent::helper::remove_own_files(kind, home, agent_state),
        _ => {}
    }
    #[cfg(not(unix))]
    if matches!(cli.cmd, Cmd::RemovedHelper { .. } | Cmd::RemoveOwnFiles { .. }) {
        anyhow::bail!("on Windows the Sparepact service does this");
    }
    let filter = || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,iroh=warn,noq=warn"));
    if matches!(cli.cmd, Cmd::Run { log_file: true, .. }) {
        let log = sparepact_agent::logfile::LogFile::open(&dir.join("agent.log"), sparepact_agent::logfile::MAX_BYTES)
            .with_context(|| format!("opening {}", dir.join("agent.log").display()))?;
        tracing_subscriber::fmt().with_env_filter(filter()).with_ansi(false).with_writer(std::sync::Mutex::new(log)).init();
        // Nothing reads stderr under the Windows service: panics go to the log too.
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            tracing::error!("panic: {info}");
            default(info);
        }));
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .init();
    }
    limits::start(dir.clone());

    match cli.cmd {
        Cmd::Init { coordinator, email, invite, device } => {
            let r = setup::create(&dir, &coordinator, &email, invite, &device.new_device()).await.map_err(show_unsure_kit)?;
            println!("account {} created; this device is {}", sparepact_agent::short(&r.account_id), sparepact_agent::short(&r.device_id));
            println!("state: {}", dir.display());
            if let Some(kit) = &r.kit {
                print_kit(kit);
            }
            if device.new_device().can_backup {
                println!("(The master key alone is also in {}.)", dir.join("master.key").display());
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
        Cmd::Join { coordinator, code, master_key, kit_file, kit, device } => {
            no_kit_argument(&kit)?;
            let dev = device.new_device();
            let master = match (&master_key, &kit_file) {
                (Some(p), _) => Some(read_master(p)?),
                (None, None) if !(dev.can_backup && std::io::stdin().is_terminal()) => None,
                (None, f) => Kit::decode(&read_kit(f.as_deref())?)?.master,
            };
            let r = setup::join(&dir, &coordinator, &code, master, &dev).await?;
            println!("joined account {}; this device is {}", sparepact_agent::short(&r.account_id), sparepact_agent::short(&r.device_id));
        }
        Cmd::Status => {
            let state = State::load(&dir)?;
            let c = &state.config;
            println!(
                "device {} \"{}\" on account {} via {}",
                sparepact_agent::short(&c.device_id),
                c.name,
                sparepact_agent::short(&c.account_id),
                c.coordinator
            );
            println!(
                "roles: backup={} donate={} (offering {:.1} GB)",
                c.can_backup,
                c.can_donate,
                c.offered_bytes as f64 / 1e9
            );
            println!("speed: {}", limits::describe_now(&c.limits, c.can_donate));
            let list: DeviceList = coordinator(&state)?.get("/v0/devices").await?;
            for d in &list.devices {
                println!(
                    "  {} {:<20} {:<8} {:<7} backup={} donate={} uptime={}% last_seen={}{}",
                    sparepact_agent::short(&d.device_id),
                    d.name,
                    d.platform,
                    d.client_version.as_deref().map_or("v?".to_string(), |v| format!("v{v}")),
                    d.can_backup,
                    d.can_donate,
                    d.uptime_pct,
                    d.last_seen.map_or("never".into(), |t| format!("{}s ago", now() - t)),
                    d.serve_kbps.map_or(String::new(), |k| format!(" serves={}", limits::mbps(Some(k))))
                );
            }
            for line in autobackup::describe(&state, now()) {
                println!("{line}");
            }
            for line in sparepact_agent::update::describe(&dir, &state.config.updates, &c.coordinator, now()) {
                println!("{line}");
            }
            // Set by an admin (account-control-p2b.md).
            let controls = sparepact_agent::controls::Controls::load(&dir);
            if let Some(line) = sparepact_agent::controls::cap_line(&controls, now()) {
                println!("{line}");
            }
            if let Some(m) = controls.moved.as_ref().filter(|m| now() - m.at < 30 * 86_400) {
                println!("{}", sparepact_agent::controls::moved_line(m));
            }
            match coordinator(&state)?.get::<AccountStatus>("/v0/account").await {
                Err(e) => println!("! couldn't get this account's standing: {}", sparepact_agent::coord::plain(&e)),
                Ok(acct) => {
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
                    if let Some(e) = acct.email.as_ref().filter(|e| !e.confirmed) {
                        let wait = if e.required && c.can_backup { " (new backups wait until it is)" } else { "" };
                        println!("! email address {} isn't confirmed{wait}: run `sparepact-agent email --send`", e.hint);
                    }
                    let cases = sparepact_agent::shortfall::shown(&acct.shortfalls);
                    for (title, _) in sparepact_agent::shortfall::describe_all(&cases, now(), &|t| t.to_string()) {
                        println!("! {title}: see `sparepact-agent shortfall`");
                    }
                    for p in &acct.pending {
                        println!("! pending: {}", describe(p, &c.device_id, now()));
                    }
                }
            }
        }
        Cmd::Run { checkin_secs, no_backups, no_app, log_file: _ } => {
            sparepact_agent::service::run(
                dir.clone(),
                sparepact_agent::service::ServiceOptions { checkin_secs, backups: !no_backups, app: !no_app },
            )
            .await?;
        }
        Cmd::App { print, wait } => {
            let until = Instant::now() + Duration::from_secs(wait);
            let mut url = sparepact_agent::app::url(&dir);
            while url.is_err() && Instant::now() < until {
                std::thread::sleep(Duration::from_secs(1));
                url = sparepact_agent::app::url(&dir);
            }
            let url = url.map_err(|e| {
                // Installed from the .deb: its service is per user and enabled once.
                if std::path::Path::new("/usr/lib/systemd/system/sparepact-agent@.service").exists() {
                    let user = std::env::var("USER").unwrap_or_else(|_| "<your user name>".into());
                    e.context(format!("start the service for you with: sudo systemctl enable --now sparepact-agent@{user}"))
                } else {
                    e
                }
            })?;
            if print || !open_browser(&url) {
                println!("open this address in your browser (it's only for you; don't share it):");
                println!("{url}");
            }
        }
        Cmd::Backup { folder } => {
            let state = State::load(&dir)?;
            let folders: Vec<FolderConfig> = match folder {
                Some(p) => {
                    let p = p.canonicalize().with_context(|| format!("opening {}", p.display()))?;
                    vec![sparepact_agent::autobackup::find_folder(&state.config.folders, &p).map(|i| state.config.folders[i].clone()).unwrap_or(FolderConfig::new(p))]
                }
                None if state.config.folders.is_empty() => bail!("no folders yet: sparepact-agent folder add <folder>"),
                None => autobackup::active(&state.config.folders),
            };
            let mut failed = 0;
            let waiting = |p: &Path| println!("{}: waiting for another backup or cleanup on this device to finish…", autobackup::shown_path(p));
            for (path, outcome) in autobackup::run_now(&state, &folders, &waiting).await {
                let r = match outcome {
                    Ok(r) => r,
                    Err(e) => {
                        println!("{}: FAILED: {}", autobackup::shown_path(&path), autobackup::plain(&e));
                        failed += 1;
                        continue;
                    }
                };
                let s = &r.stats;
                for w in &s.warnings {
                    println!("warning: {w}");
                }
                let secs = r.elapsed.as_secs_f64();
                if s.new_snapshot {
                    println!("snapshot {} of {} in {secs:.1}s", r.snapshot.id, autobackup::shown_path(Path::new(&r.header.source)));
                } else {
                    println!("{}: no changes since snapshot {} (checked in {secs:.1}s)", autobackup::shown_path(&path), r.snapshot.id);
                }
                println!(
                    "  {} files ({:.1} MB), {} folders, {}{} skipped{}, {} left out by skip patterns | {} unchanged{}, {} deduplicated, {} packed ({:.1} MB){}",
                    s.files,
                    mb(s.bytes),
                    s.dirs,
                    if s.links > 0 { format!("{} symbolic link(s), ", s.links) } else { String::new() },
                    s.skipped,
                    if s.online_only > 0 { format!(" ({} online-only)", s.online_only) } else { String::new() },
                    s.excluded,
                    s.unchanged,
                    if s.rechecked > 0 { format!(", {} read again to check ({} same content)", s.rechecked, s.rechecked_same) } else { String::new() },
                    s.deduplicated,
                    s.packed_files,
                    mb(s.packed_bytes),
                    if s.checkpoints > 0 { format!(", {} checkpoint(s)", s.checkpoints) } else { String::new() }
                );
                if s.deduplicated_other > 0 {
                    println!(
                        "  {} file(s) ({:.1} MB) already stored in another folder, not uploaded again",
                        s.deduplicated_other,
                        mb(s.deduplicated_other_bytes)
                    );
                }
                if s.deduplicated_history > 0 {
                    println!(
                        "  {} file(s) ({:.1} MB) found in an earlier backup, not uploaded again",
                        s.deduplicated_history,
                        mb(s.deduplicated_history_bytes)
                    );
                }
                if s.deduplicated_device > 0 {
                    println!(
                        "  {} file(s) ({:.1} MB) already stored by another device, not uploaded again",
                        s.deduplicated_device,
                        mb(s.deduplicated_device_bytes)
                    );
                }
                if s.reused_files > 0 {
                    println!(
                        "  {} changed file(s) kept {:.1} MB of their previous version, not uploaded again",
                        s.reused_files,
                        mb(s.reused_bytes)
                    );
                }
                if s.no_file_ids > 0 {
                    println!("  {} folder(s) without file IDs: their files compared by size and modified time only", s.no_file_ids);
                }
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
                    let path = autobackup::add_folder(&mut state, &path, skip, !no_builtin_skips)?;
                    println!("added {}: the service backs it up within a minute, then every {} min", autobackup::shown_path(&path),
                        state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60);
                    println!("(back it up right now: sparepact-agent backup)");
                }
                FolderCmd::Resume { path } => {
                    let path = autobackup::resume_folder(&mut state, &path)?;
                    println!("{} is backed up again, within a minute", autobackup::shown_path(&path));
                }
                FolderCmd::Remove { path } => {
                    autobackup::remove_folder(&mut state, &path)?;
                    println!(
                        "removed {}; its older versions expire as usual, its latest backup stays restorable (and counts toward the allowance) until you delete it: `sparepact-agent snapshots` lists its ID, `snapshots delete-folder <id>` deletes it",
                        path.display()
                    );
                }
                FolderCmd::List => {
                    let every = state.config.backup_interval_secs.unwrap_or(autobackup::DEFAULT_INTERVAL_SECS) / 60;
                    println!("checked every {every} min; uploads only when something changed{}",
                        if every >= autobackup::DEFAULT_INTERVAL_SECS / 60 { "; small changes (under 4 MB) wait up to 4 h (`sparepact-agent backup` sends them now)" } else { "" });
                    for f in &state.config.folders {
                        println!("{}", autobackup::shown_path(&f.path));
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
                    let skips = autobackup::set_skip(&mut state, &path, Some(&pattern), remove, None)?;
                    println!("{} skips: {}", path.display(), if skips.is_empty() { "built-in list only".to_string() } else { skips.join(", ") });
                }
                FolderCmd::Every { minutes } => {
                    autobackup::set_interval(&mut state, minutes)?;
                    println!("folders are checked every {minutes} min (counted from each folder's last check)");
                }
            }
        }
        Cmd::Snapshots { cmd: None } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state, Lane::Free).await?;
            let key = state.master_key()?;
            let me = state.config.device_id.clone();
            let lines = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
                let mut out = Vec::new();
                for s in net.repo.snapshots()? {
                    let h = net.repo.load_header(&key, &s);
                    let why = match &h {
                        Err(e) if e.is::<sparepact_backup::NotGenuine>() => "  (NOT GENUINE: don't restore it)",
                        Err(_) => "  (can't be read right now)",
                        Ok(h) if h.proof.is_none() => "  (not confirmed: made by an older version)",
                        Ok(_) => "",
                    };
                    let h = h.ok();
                    let from = match h.as_ref().map(|h| h.device.as_deref()) {
                        Some(Some(d)) if d == me => "  [this device]".to_string(),
                        Some(Some(d)) => format!("  [device {}]", d.get(..8).unwrap_or(d)),
                        Some(None) => "  [device not recorded]".to_string(),
                        None => String::new(),
                    };
                    out.push(format!(
                        "{}  {}  {}{from}{}",
                        s.id,
                        s.created,
                        h.as_ref().map_or(format!("folder {}", sparepact_agent::short(&s.source_tag)), |h| h.source.clone()),
                        if h.as_ref().is_some_and(|h| h.partial) { format!("  (partial: an unfinished backup){why}") } else { why.to_string() }
                    ));
                }
                Ok(out)
            })
            .await??;
            for l in lines {
                println!("{l}");
            }
        }
        Cmd::Snapshots { cmd: Some(SnapshotsCmd::DeleteFolder { snapshot, yes }) } => {
            use sparepact_agent::autobackup::{cant_forget_text, forget_devices, forget_folder_now, may_forget};
            let state = State::load(&dir)?;
            let devices = forget_devices(&state).await?;
            let net = Net::open(&state, Lane::Free).await?;
            let key = state.master_key()?;
            let id = snapshot.clone();
            let (h, made) = tokio::task::spawn_blocking(move || -> Result<_> {
                let h = net.repo.load_header(&key, &net.repo.find(&id)?)?;
                let mut made = Vec::new();
                for r in net.repo.snapshots()? {
                    if let Ok(o) = net.repo.load_header(&key, &r)
                        && o.source == h.source
                        && o.device == h.device
                    {
                        made.push(o.created);
                    }
                }
                made.sort();
                Ok((h, made))
            })
            .await??;
            if let Err(why) = may_forget(&state, &h.source, h.device.as_deref(), &devices) {
                bail!("{}", cant_forget_text(&why, None));
            }
            let from = match h.device.as_deref() {
                Some(d) if d == state.config.device_id => "this device".to_string(),
                Some(d) => format!("removed device {}", d.get(..8).unwrap_or(d)),
                None => "an unrecorded device".to_string(),
            };
            let day = |t: i64| chrono::DateTime::from_timestamp(t, 0).map_or(t.to_string(), |d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string());
            println!(
                "{} version(s) of {} from {from}, made {} to {}; they can't be restored after this",
                made.len(),
                h.source,
                day(made.first().copied().unwrap_or(h.created)),
                day(made.last().copied().unwrap_or(h.created))
            );
            if !yes {
                bail!("Nothing deleted. To go ahead: sparepact-agent snapshots delete-folder {snapshot} --yes");
            }
            let standing = match coordinator(&state)?.get::<AccountStatus>("/v0/account").await {
                Ok(a) => a.standing,
                Err(_) => None,
            };
            let f = forget_folder_now(&state, &snapshot, standing.as_ref()).await?;
            let p = &f.prune;
            println!("deleted {} version(s) of {}", f.versions, f.source);
            println!(
                "cleanup: blocks removed {}, kept {}, too new to remove {} (freed by tomorrow's cleanup){}",
                p.blocks_removed,
                p.blocks_kept,
                p.blocks_too_new,
                if p.blocks_pinned > 0 { format!(", in use by a backup {}", p.blocks_pinned) } else { String::new() }
            );
            match &f.repack {
                Ok(s) => println!("{}", sparepact_agent::autobackup::repack_line(s)),
                Err(e) => println!("repack failed (nothing lost): {e:#}"),
            }
        }
        Cmd::Ls { snapshot } => {
            let state = State::load(&dir)?;
            let net = Net::open(&state, Lane::Free).await?;
            let key = state.master_key()?;
            tokio::task::spawn_blocking(move || -> Result<()> {
                let h = net.repo.load_header(&key, &net.repo.find(&snapshot)?)?;
                println!(
                    "snapshot {} of {} ({} files, {} folders, {:.1} MB)",
                    h.id,
                    ask::plain(&h.source),
                    h.files,
                    h.dirs,
                    mb(h.bytes)
                );
                walk(&mut TreeReader::new(net.repo.store(), &key), &h.root, &mut |path, e| match e.kind {
                    Kind::File => match &e.link {
                        Some(l) => println!("{:>12}  {} -> {}", "link", ask::plain(path), ask::plain(&l.target)),
                        None => println!("{:>12}  {}", e.size, ask::plain(path)),
                    },
                    Kind::Dir => println!("{:>12}  {}/", "", ask::plain(path)),
                })
            })
            .await??;
        }
        Cmd::Restore { snapshot, to, path, yes } => {
            let state = State::load(&dir)?;
            let me = state.config.device_id.clone();
            let net = Net::open(&state, Lane::Free).await?;
            let key = state.master_key()?;
            let (rt, coord) = (tokio::runtime::Handle::current(), std::sync::Arc::new(coordinator(&state)?));
            let (repo, result) = tokio::task::spawn_blocking(move || {
                net.repo.store().be_patient(|waiting| {
                    eprintln!("{}", if waiting { "waiting for a connection to the computers that hold this backup; it goes on by itself once they answer" } else { "going on" });
                });
                let r = (|| {
                    let h = net.repo.load_header(&key, &net.repo.find(&snapshot)?)?;
                    // `latest` is the newest of all folders and computers.
                    let made = chrono::DateTime::from_timestamp(h.created, 0).map_or(h.created.to_string(), |d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string());
                    let from = match h.device.as_deref() {
                        Some(d) if d == me => "this device".to_string(),
                        Some(d) => format!("device {}", sparepact_agent::short(d)),
                        None => "a device that isn't recorded".to_string(),
                    };
                    println!("backup {} of {}, made {made} by {from}{}", h.id, ask::plain(&h.source), if h.partial { " (unfinished)" } else { "" });
                    if h.proof.is_none() && !yes {
                        bail!("this backup was made by an older version of Sparepact, so we can't confirm that one of your computers made it. It is most likely fine; to restore it, add --yes");
                    }
                    // Kept until the restore ends, whatever is deleted meanwhile.
                    let held = sparepact_agent::pins::for_restore(&rt, coord, &net.repo, &key, &h, path.as_deref());
                    // Conflicts are found and answered before anything is written.
                    let scan = held.explain(scan(&net.repo, &key, &h, &to, path.as_deref()))?;
                    let keep = ask::on_terminal(&scan.conflicts);
                    let t = Instant::now();
                    held.explain(restore_choosing(&net.repo, &key, &h, &to, path.as_deref(), &scan, &keep)).map(|s| (s, to, t.elapsed()))
                })();
                (net.repo, r)
            })
            .await?;
            let (s, to, took) = result?;
            println!(
                "restored {} files ({:.1} MB) and {} folders to {} in {:.1}s",
                s.files,
                mb(s.bytes),
                s.dirs,
                to.display(),
                took.as_secs_f64()
            );
            for l in s.lines() {
                println!("  {}", ask::plain(&l));
            }
            print_net(&repo.store().stats());
            if !s.failed.is_empty() {
                bail!("{} file(s) or folder(s) not restored or not verified", s.failed.len());
            }
        }
        Cmd::Location { cmd } => location(&dir, cmd).await?,
        Cmd::Shortfall { cmd } => shortfall_cmd(&dir, cmd).await?,
        Cmd::Limits { cmd } => limits_cmd(&dir, cmd)?,
        Cmd::Leave { status, cancel, no_wait, yes } => leave(&dir, status, cancel, no_wait, yes).await?,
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
        Cmd::Updates { setting } => {
            let mut state = State::load(&dir)?;
            if let Some(s) = setting {
                state.config.updates =
                    if s == "auto" { sparepact_agent::update::Mode::Auto } else { sparepact_agent::update::Mode::Notify };
                state.save_config()?;
                println!("updates: {s}; applies at the next update check");
            }
            for line in sparepact_agent::update::describe(&dir, &state.config.updates, &state.config.coordinator, now()) {
                println!("{line}");
            }
        }
        Cmd::Uninstall => sparepact_agent::uninstall::run(&dir)?,
        Cmd::RemovedHelper { .. } | Cmd::RemoveOwnFiles { .. } => unreachable!("handled first"),
        Cmd::UpdateWatch { exe, to, args } => sparepact_agent::update::watch(&dir, &exe, &to, &args)?,
        Cmd::RecoveryKit => {
            let state = State::load(&dir)?;
            let (kit, r) = setup::new_kit(&state).await.map_err(show_unsure_kit)?;
            print_kit(&kit);
            match r.pending {
                None => println!("This kit is in effect now."),
                Some(p) => {
                    println!("This kit replaces your old one in 24 h; until then the old one still works, so keep both.");
                    println!("Didn't mean to? sparepact-agent cancel {}", p.id);
                }
            }
        }
        Cmd::Recover { coordinator, kit_file, kit, keep_devices, device } => {
            no_kit_argument(&kit)?;
            let kit = read_kit(kit_file.as_deref())?;
            let r = setup::recover(&dir, &coordinator, &kit, keep_devices, &device.new_device()).await.map_err(show_unsure_kit)?;
            println!("recovered account {}; this device is {}", sparepact_agent::short(&r.account_id), sparepact_agent::short(&r.device_id));
            if r.removed > 0 {
                println!("removed {} other device(s); their pieces will be rebuilt elsewhere", r.removed);
            }
            println!("Your old recovery kit no longer works.");
            if let Some(kit) = &r.kit {
                print_kit(kit);
            }
        }
        Cmd::RemoveDevice { device, yes } => {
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
            if d.device_id == state.config.device_id
                && let Some(why) = account_actions::own_removal_refused(state.config.can_donate)
            {
                bail!("{why}");
            }
            if d.can_donate && !sure(&state, &coord, &d.device_id, None, 0, yes).await? {
                return Ok(());
            }
            let path = format!("/v0/devices/{}", d.device_id);
            match coord.send_maybe::<(), PendingChange>("DELETE", &path, None).await? {
                None => println!("removed {} \"{}\"", sparepact_agent::short(&d.device_id), d.name),
                Some(p) => {
                    println!("{} \"{}\" is a backup device: it will be removed in 24 h.", sparepact_agent::short(&d.device_id), d.name);
                    println!("Your other devices see this and can cancel it: sparepact-agent cancel {}", p.id);
                }
            }
        }
        Cmd::Cancel { id } => {
            let state = State::load(&dir)?;
            coordinator(&state)?.send_empty::<()>("DELETE", &format!("/v0/pending/{id}"), None).await?;
            println!("cancelled");
        }
        Cmd::Email { send, confirm, change } => {
            let state = State::load(&dir)?;
            let coord = coordinator(&state)?;
            if let Some(code) = confirm {
                account_actions::email_confirm(&coord, &code).await?;
                println!("email address confirmed");
                return Ok(());
            }
            if let Some(address) = &change {
                account_actions::email_change(&coord, address).await?;
            }
            if send || change.is_some() {
                let s = account_actions::email_code(&coord).await?;
                println!("code sent to {}; then run: sparepact-agent email --confirm CODE", s.hint);
                return Ok(());
            }
            match coord.get::<AccountStatus>("/v0/account").await?.email {
                None => println!("Sparepact doesn't send email yet, so there is nothing to confirm"),
                Some(e) if e.confirmed => println!("{}: confirmed", e.hint),
                Some(e) => println!("{}: not confirmed yet; run: sparepact-agent email --send", e.hint),
            }
        }
        Cmd::DeleteAccount { yes, cancel } => {
            let state = State::load(&dir)?;
            let coord = coordinator(&state)?;
            if cancel {
                account_actions::delete_cancel(&coord).await?;
                println!("account deletion cancelled");
                return Ok(());
            }
            if !yes {
                println!("This deletes your account and everything it has backed up, for good, after 7 days.");
                println!("During those days everything keeps working, and any of your devices can cancel.");
                println!("Then every device of the account deletes the account's keys and any pieces it holds for others (never your own files).");
                println!("To go ahead: sparepact-agent delete-account --yes");
                return Ok(());
            }
            let p = account_actions::delete_start(&coord).await?;
            println!("Your account will be deleted in 7 days. Your donating devices start moving");
            println!("other people's pieces away now. Changed your mind? sparepact-agent delete-account --cancel");
            println!("(change {})", p.id);
        }
        Cmd::Prune { keep_days } => {
            let state = State::load(&dir)?;
            let keep_days = match keep_days {
                Some(d) => d,
                // The service's retention for this account's stars; if the
                // coordinator can't say, the longest one: never delete what
                // the service would keep.
                None => match coordinator(&state)?.get::<AccountStatus>("/v0/account").await {
                    Ok(AccountStatus { standing: Some(st), .. }) => sparepact_agent::autobackup::keep_days(st.stars),
                    _ => {
                        let days = sparepact_agent::autobackup::LONGEST_KEEP_DAYS;
                        println!("couldn't get this account's level: keeping {days} days");
                        days
                    }
                },
            };
            let net = Net::open(&state, Lane::Own).await?;
            let lock = state.lock("prune")?;
            let key = state.master_key()?;
            let opts = sparepact_agent::autobackup::repack_options(&state, &key);
            let waits = sparepact_agent::autobackup::repack_waits_for(&state).await;
            let (p, r) = tokio::task::spawn_blocking(move || {
                let _lock = lock;
                let p = autobackup::prune_remembering(&net.repo, &key, keep_days * 86_400, &state.dir)?;
                let r = sparepact_agent::autobackup::run_repack(&net.repo, &key, &opts, waits);
                anyhow::Ok((p, r))
            })
            .await??;
            println!(
                "snapshots: kept {}, removed {} | blocks: kept {}, removed {}, too new to remove {}{}",
                p.snapshots_kept,
                p.snapshots_removed,
                p.blocks_kept,
                p.blocks_removed,
                p.blocks_too_new,
                if p.blocks_pinned > 0 { format!(", in use by a backup {}", p.blocks_pinned) } else { String::new() }
            );
            match r {
                Ok(s) => {
                    println!("{}", sparepact_agent::autobackup::repack_line(&s));
                    for w in &s.warnings {
                        println!("  {w}");
                    }
                }
                Err(e) => println!("repack failed (nothing lost): {e:#}"),
            }
        }
    }
    // Measured transfers wait for the service's next check-in.
    sparepact_agent::transfers::save(&dir);
    Ok(())
}


fn gb(bytes: u64) -> f64 {
    bytes as f64 / 1e9
}


fn limits_cmd(dir: &Path, cmd: Option<LimitsCmd>) -> Result<()> {
    let mut state = State::load(dir)?;
    let opt = |v: Option<String>| v.as_deref().map(limits::parse_mbps).transpose();
    match cmd {
        None => {}
        Some(LimitsCmd::Set { up, down }) => {
            let old = state.config.limits.normal;
            let rate = limits::Rate {
                up_kbps: opt(up)?.unwrap_or(old.up_kbps),
                down_kbps: opt(down)?.unwrap_or(old.down_kbps),
            };
            println!("{}", limits::set_normal(&mut state, rate)?);
        }
        Some(LimitsCmd::Rule { cmd: RuleCmd::Add { days, from, to, up, down } }) => {
            let rate = limits::Rate { up_kbps: opt(up)?.flatten(), down_kbps: opt(down)?.flatten() };
            println!("{}", limits::add_rule(&mut state, limits::Days::parse(&days)?, &from, &to, rate)?);
        }
        Some(LimitsCmd::Rule { cmd: RuleCmd::Remove { n } }) => println!("{}", limits::remove_rule(&mut state, n)?),
    }
    let l = &state.config.limits;
    println!("normal: {}", limits::rate_text(l.normal));
    for (i, r) in l.rules.iter().enumerate() {
        println!("rule {}: {}", i + 1, r.describe());
    }
    println!("now: {}", limits::describe_now(l, state.config.can_donate));
    Ok(())
}

/// Before sharing less: says so if the backup won't fit any more, and goes
/// ahead only with `--yes`.
async fn sure(state: &State, coord: &Coordinator, device: &str, set: Option<u64>, lost: u64, yes: bool) -> Result<bool> {
    let p = sparepact_agent::shortfall::preview(coord, device, set, lost).await;
    let st = coord.get::<AccountStatus>("/v0/account").await.ok().and_then(|a| a.standing);
    let Some((title, text)) = p.question(st.as_ref()) else { return Ok(true) };
    println!("{title}");
    println!("  {text}");
    for (name, bytes, may) in p.folders(state) {
        println!("  {name}  {}{}", sparepact_agent::standing::size(bytes), if may { "  (may be deleted)" } else { "" });
    }
    if p.folders(state).iter().any(|f| f.2) {
        println!("  {}", sparepact_agent::shortfall::Preview::OTHERS_TOO);
    }
    if !yes {
        // An error, so that a script doesn't take it for done.
        bail!("Nothing changed. To go ahead, run it again with --yes");
    }
    Ok(true)
}

async fn shortfall_cmd(dir: &Path, cmd: Option<ShortfallCmd>) -> Result<()> {
    use sparepact_agent::shortfall;
    let state = State::load(dir)?;
    let coord = coordinator(&state)?;
    let cases = shortfall::shown(&coord.get::<AccountStatus>("/v0/account").await?.shortfalls);
    let date = |t: i64| chrono::DateTime::from_timestamp(t, 0).map_or(t.to_string(), |d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string());
    if cases.is_empty() {
        // Also from a server that doesn't know the rule: no more than this is
        // known then.
        println!("nothing is open: no backup is going to be deleted for sharing too little space");
        return Ok(());
    }
    match cmd {
        None => {
            for (c, (title, text)) in cases.iter().zip(shortfall::describe_all(&cases, now(), &date)) {
                println!("{title}\n  {text}");
                if c.can_dispute {
                    println!("  Didn't you change this? sparepact-agent shortfall not-me");
                }
            }
        }
        Some(ShortfallCmd::Keep { folders }) => {
            let key = state.master_key()?;
            let tag = |p: &PathBuf| {
                let p = p.canonicalize().unwrap_or_else(|_| p.clone());
                sparepact_backup::repo::source_tag(&key, &p.to_string_lossy())
            };
            let mut tags: Vec<String> = folders.iter().map(tag).collect();
            tags.sort();
            tags.dedup();
            // A mistyped path must not look like a choice that was saved.
            let known: sparepact_protocol::SnapshotList = coord.get("/v0/snapshots").await?;
            for (p, t) in folders.iter().map(|p| (p, tag(p))) {
                if !known.snapshots.iter().any(|s| s.source_tag == t) {
                    bail!("{} has no backup", p.display());
                }
            }
            if let Err(why) = shortfall::keep_everywhere(&coord, dir, &cases, &tags).await {
                bail!("{why}");
            }
            println!("saved: {}", if tags.is_empty() { "no preference any more".to_string() } else { format!("{} folder(s) go last", tags.len()) });
        }
        Some(ShortfallCmd::NotMe) => {
            let Some(c) = cases.iter().find(|c| c.can_dispute) else { bail!("this can't be said from here, or was said already") };
            let first = shortfall::not_me(&coord, dir, c).await?;
            println!("Thanks. {} Check your devices (sparepact-agent status) and remove any you don't recognise", shortfall::not_before(first, now(), &date));
        }
    }
    Ok(())
}

async fn location(dir: &Path, cmd: LocationCmd) -> Result<()> {
    let mut state = State::load(dir)?;
    if !state.config.can_donate {
        bail!("this device was registered as backup-only, so it doesn't donate space");
    }
    // Make the default location explicit before changing anything.
    state.config.locations = state.donation_locations();
    let cfgs = state.config.locations.clone();
    match cmd {
        LocationCmd::List => {
            let locs = Locations::view(&cfgs, &state.pieces_dir());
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
        LocationCmd::Add { path, gb } => println!("{}", donate::change(&mut state, LocationChange::Add { path, gb })?),
        LocationCmd::Set { path, gb, yes } => {
            let c = LocationChange::Set { path, gb };
            if !less(&state, &c, yes).await? {
                return Ok(());
            }
            println!("{}", donate::change(&mut state, c)?)
        }
        LocationCmd::Accept { path, yes } => {
            println!("{}", donate::ACCEPT_WARNING);
            if !yes {
                bail!("Nothing changed. To go ahead, run it again with --yes");
            }
            println!("{}", donate::change(&mut state, LocationChange::Accept { path })?)
        }
        LocationCmd::Remove { path, yes } => {
            let c = LocationChange::Remove { path };
            if !less(&state, &c, yes).await? {
                return Ok(());
            }
            println!("{}", donate::change(&mut state, c)?)
        }
    }
    println!("Start the Sparepact service again to apply.");
    Ok(())
}

/// [`sure`], for a change to the drives.
async fn less(state: &State, c: &LocationChange, yes: bool) -> Result<bool> {
    match donate::shares_less(state, c) {
        Some((set, lost)) => sure(state, &coordinator(state)?, &state.config.device_id, Some(set), lost, yes).await,
        None => Ok(true),
    }
}

async fn leave(dir: &Path, status: bool, cancel: bool, no_wait: bool, yes: bool) -> Result<()> {
    let state = State::load(dir)?;
    let coord = coordinator(&state)?;
    let id = state.config.device_id.as_str();
    let show = |s: &LeaveStatus| println!("{}", account_actions::leave_summary(s));
    let first: LeaveStatus = if cancel {
        account_actions::leave_cancel(&coord, id).await?
    } else if status {
        account_actions::leave_status(&coord, id).await?
    } else {
        // What leaving means for a backup device, before it starts (the app
        // shows the same note). Only when the device list is known.
        if let Ok(list) = coord.get::<DeviceList>("/v0/devices").await {
            let others = list.devices.iter().filter(|d| d.can_backup && d.device_id != id).count();
            if let Some(note) = account_actions::leave_note(state.config.can_backup, others) {
                println!("{note}");
            }
        }
        if state.config.can_donate && !sure(&state, &coord, id, None, 0, yes).await? {
            return Ok(());
        }
        account_actions::leave_start(&coord, id).await?
    };
    show(&first);
    if cancel || status || no_wait {
        return Ok(());
    }
    println!("the Sparepact service moves the pieces; keep it running (Ctrl-C here only stops watching)");
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        match account_actions::leave_status(&coord, id).await {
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

/// Shows the kit of a request that may have worked before the error is.
fn show_unsure_kit(e: anyhow::Error) -> anyhow::Error {
    let Some(kit) = setup::unsure(&e).and_then(|u| u.kit.as_ref()) else { return e };
    print_kit(kit);
    e.context("save the recovery kit above and keep any older one too: one of them works. Then run the same command again; if it had worked, it carries on from there")
}

/// Opens `url` in the default browser.
fn open_browser(url: &str) -> bool {
    let r = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).status()
    } else if cfg!(windows) {
        std::process::Command::new("cmd").args(["/C", "start", "", url]).status()
    } else {
        std::process::Command::new("xdg-open").arg(url).status()
    };
    r.is_ok_and(|s| s.success())
}

fn coordinator(state: &State) -> Result<Coordinator> {
    Coordinator::for_state(state)
}

/// A program's arguments are visible to every user of the computer, and stay
/// in the shell's history; the kit unlocks the account and its backups.
fn no_kit_argument(kit: &Option<String>) -> Result<()> {
    if kit.is_some() {
        bail!(
            "--kit isn't taken any more: other users of this computer can see a program's arguments, and your shell may have saved this line \
             in its history (delete it there). Run the command without --kit and paste the kit when asked, or use --kit-file FILE"
        );
    }
    Ok(())
}

/// The recovery kit's line, from `file` ("-" and no terminal: standard
/// input), else asked for.
fn read_kit(file: Option<&Path>) -> Result<String> {
    // A saved kit's file (the app's download) is a few hundred bytes.
    const MAX: u64 = 64 * 1024;
    let mut text = String::new();
    match file {
        Some(p) if p != Path::new("-") => {
            std::fs::File::open(p).and_then(|f| f.take(MAX).read_to_string(&mut text)).with_context(|| format!("reading {}", p.display()))?;
        }
        None if std::io::stdin().is_terminal() => {
            eprint!("Your recovery kit (SPR1-...): ");
            std::io::stdin().lock().take(MAX).read_line(&mut text)?;
        }
        _ => {
            std::io::stdin().lock().take(MAX).read_to_string(&mut text)?;
        }
    }
    setup::kit_line(&text).map(str::to_string).context("there's no recovery kit in that (a line that starts with SPR1-)")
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
    async fn open(state: &State, lane: Lane) -> Result<Self> {
        let (repo, ep) = autobackup::open_repo(state, lane).await?;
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
    if s.pieces_replaced > 0 {
        println!("  {} piece(s) sent to another donor: theirs couldn't be reached", s.pieces_replaced);
    }
    if s.ranged_blocks > 0 {
        println!(
            "  {} block(s) read only in the part needed: {:.1} MB instead of {:.1} MB",
            s.ranged_blocks,
            mb(s.ranged_bytes),
            mb(s.ranged_whole_bytes)
        );
    }
    if s.spares > 0 || s.cut_short_bytes > 0 {
        println!(
            "  {} spare piece(s) fetched because others were slow or failed; {:.1} MB of fetches cut short",
            s.spares,
            mb(s.cut_short_bytes)
        );
    }
    for line in s.speeds.summary() {
        println!("  speed: {line}");
    }
}

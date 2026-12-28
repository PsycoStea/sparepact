//! Updates (docs/research/packaging.md): the service checks the coordinator's
//! `/download/manifest.json` once a day, verifies its minisign signature
//! against the release keys built in here, and, when it can write to its own
//! binary, installs a newer version itself:
//!
//! 1. download the file for this computer beside the running binary, check
//!    its size and BLAKE3, and run it with `--version`;
//! 2. stop the work, keep the running binary as `.prev`, rename the new one
//!    into place (never written over in place: macOS kills a binary whose
//!    file changed under it), restart;
//! 3. the new version is confirmed by its first good check-in. If it keeps
//!    failing to start, or can't check in while the coordinator is up, the
//!    `.prev` binary is put back and that version is skipped.
//!
//! Never to the same or an older version: an old manifest stays validly
//! signed. Where the binary isn't writable (`.deb`, lab donors), in Docker
//! (`SPAREPACT_PACKAGE=docker`) or with updates set to `notify`, it only tells.
//!
//! ```text
//! update.json   last check, latest version, an update waiting for its
//!               first check-in, the last update or undo
//! ```

use std::{
    collections::BTreeMap,
    fs,
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::state_file::{self, Content};

/// This build's version (`SPAREPACT_BUILD_VERSION` at build time overrides
/// Cargo's, for lab builds).
pub const VERSION: &str = match option_env!("SPAREPACT_BUILD_VERSION") {
    // Set but empty counts as unset.
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// minisign public keys whose signatures are accepted (a new key ships in a
/// release signed by an old one; docs/research/release-key.md): release
/// key 2 (passphrase) and the offline spare. Release key 1 (no passphrase)
/// signed up to 0.2.18 and is no longer trusted (release B). The same keys
/// are in `packaging/keys/` for anyone to check against, with
/// `release-1.pub` kept for checking the older releases.
const PRODUCTION_KEYS: &[&str] = &[
    "RWTDkWOHSKNwT+mt73SUqSWbFMnLc8Worf3mK3vc8c71j7TpWT+vIAem",
    "RWR/YyeVM2bqw7x8NF3W6Q+YL6kvX/+gRYqG6Yd6rBYjH02TbPoYCopV",
];

/// The keys this build trusts: [`PRODUCTION_KEYS`], or in a lab build
/// (`release.sh --lab` sets `SPAREPACT_LAB_RELEASE_KEY` while it compiles)
/// that one key alone. So a lab build never needs the real key's signature,
/// and no real agent takes a lab build. release.sh refuses to make a real
/// release while the variable is set.
pub const RELEASE_KEYS: &[&str] = match option_env!("SPAREPACT_LAB_RELEASE_KEY") {
    Some(k) if !k.is_empty() => &[k],
    _ => PRODUCTION_KEYS,
};

/// Starts of a new version without a good check-in before it's undone.
const MAX_STARTS: u32 = 3;
/// A new version that runs but can't check in this long, while the
/// coordinator answers, is undone (`SPAREPACT_UPDATE_CONFIRM_SECS` in the lab).
fn confirm_within_secs() -> i64 {
    std::env::var("SPAREPACT_UPDATE_CONFIRM_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(15 * 60)
}

/// Failed check-ins of a new version, past the confirm window, after which
/// it's undone although the coordinator doesn't answer it either: the old
/// version reached the coordinator just before (it downloaded the update
/// from there), so the new one is the likely problem (on a Mac, the Local
/// Network permission doesn't carry over to an unsigned new build). Counted
/// attempts, not time, so a laptop asleep since the update isn't undone the
/// moment it wakes.
fn unreachable_fails() -> u32 {
    std::env::var("SPAREPACT_UPDATE_UNREACHABLE_FAILS").ok().and_then(|v| v.parse().ok()).unwrap_or(10)
}

/// How often the updater checks (`SPAREPACT_UPDATE_CHECK_SECS` in the lab);
/// also when a version undone for being unreachable is tried again.
fn check_every_secs() -> i64 {
    std::env::var("SPAREPACT_UPDATE_CHECK_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(86400)
}

/// Lab only: `SPAREPACT_LAB_BREAK=<version>:start` makes that version fail
/// to start, `<version>:checkin` never check in (the coordinator still
/// answers), `<version>:offline` reach no coordinator at all, to exercise
/// the undo.
pub fn lab_break(stage: &str) -> bool {
    std::env::var("SPAREPACT_LAB_BREAK").is_ok_and(|v| v == format!("{VERSION}:{stage}"))
}

/// Lab only: `SPAREPACT_LAB_CUT_DOWNLOAD=<bytes>` stops each update download
/// try after that many bytes, to exercise resuming through the real path.
fn lab_cut_download() -> Option<u64> {
    std::env::var("SPAREPACT_LAB_CUT_DOWNLOAD").ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0)
}
/// Largest download accepted (the agent is ~35 MB).
const MAX_SIZE: u64 = 200 << 20;

/// This computer, as the manifest names it: `x86_64-linux`, `aarch64-macos`,
/// `x86_64-windows`.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// The system package this agent was installed from, if any: the `.deb`'s
/// unit sets `SPAREPACT_PACKAGE=deb`. Packaged installs never replace their
/// own binary (the package manager owns it); the notice names the package.
pub fn package() -> Option<String> {
    std::env::var("SPAREPACT_PACKAGE").ok().filter(|p| !p.is_empty())
}

/// The Docker image (Docker Hub), as `release.sh --docker` pushes it.
pub const DOCKER_IMAGE: &str = "psycostea/sparepact-agent";

/// The `.deb` file for `version` on this computer, as `release.sh` names it.
pub fn deb_name(version: &str) -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    format!("sparepact-agent_{version}_{arch}.deb")
}

/// Where the `sparepact` deb puts the desktop app (docs/research/desktop-app.md).
pub const DESKTOP_DEB_BIN: &str = "/usr/bin/sparepact-desktop";

/// The desktop app's `.deb` for `version`, as `release.sh` names it: built for
/// 64-bit PCs only.
pub fn desktop_deb_name(version: &str) -> Option<String> {
    (std::env::consts::ARCH == "x86_64").then(|| format!("sparepact_{version}_amd64.deb"))
}

/// How to update a `.deb` install to `version`: the agent's package, and the
/// app's too when it's installed (they go together: the app needs an agent at
/// least as new).
fn deb_update(base: &str, version: &str, with_app: bool) -> String {
    let deb = deb_name(version);
    match desktop_deb_name(version).filter(|_| with_app) {
        Some(app) => format!("get {deb} and {app} from {base}/download and install them with `sudo apt install ./{deb} ./{app}`"),
        None => format!("get it from {base}/download/{deb} and install it with `sudo apt install ./{deb}`"),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Install new versions automatically (where the binary is writable).
    #[default]
    Auto,
    /// Only say a new version is available.
    Notify,
}

impl Mode {
    pub fn is_default(&self) -> bool {
        *self == Mode::Auto
    }
}

/// What `/download/manifest.json` holds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub published_at: i64,
    /// Per platform (see `platform()`).
    pub files: BTreeMap<String, FileEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    /// File name under `/download/`.
    pub name: String,
    pub size: u64,
    /// BLAKE3 of the file, hex.
    pub blake3: String,
}

/// `a.b.c` as numbers; anything else is refused.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().split('.').map(|p| p.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

/// True when `a` is a newer version than `b` (false if either is malformed).
pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse_version(a), parse_version(b)), (Some(x), Some(y)) if x > y)
}

/// Checks the manifest against `keys`; only then reads it.
pub fn verify_manifest(json: &[u8], sig: &str, keys: &[&str]) -> Result<Manifest> {
    let sig = minisign_verify::Signature::decode(sig).context("the update's signature is malformed")?;
    let ok = keys.iter().any(|k| {
        minisign_verify::PublicKey::from_base64(k).is_ok_and(|pk| pk.verify(json, &sig, false).is_ok())
    });
    if !ok {
        bail!("the update isn't signed with Sparepact's release key: ignored");
    }
    let m: Manifest = serde_json::from_slice(json).context("reading the update manifest")?;
    if parse_version(&m.version).is_none() {
        bail!("the update manifest has a malformed version {:?}", m.version);
    }
    Ok(m)
}

/// What to do about a verified manifest.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    UpToDate,
    /// A version that was undone here before.
    Skipped,
    /// Newer, but not built for this computer.
    NoBuild,
    Install(FileEntry),
}

pub fn decide(m: &Manifest, current: &str, skip: Option<&str>, platform: &str) -> Decision {
    if !newer(&m.version, current) {
        return Decision::UpToDate;
    }
    if skip == Some(m.version.as_str()) {
        return Decision::Skipped;
    }
    match m.files.get(platform) {
        Some(f) => Decision::Install(f.clone()),
        None => Decision::NoBuild,
    }
}

// ------------------------------------------------------------------ status

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Done {
    pub from: String,
    pub to: String,
    pub at: i64,
    /// Undone because it couldn't reach the coordinator: skipped only until
    /// then, since an outage looks the same (absent: skipped for good).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pending {
    pub from: String,
    pub to: String,
    pub at: i64,
    /// Starts of `to` so far.
    pub starts: u32,
    /// Check-ins `to` tried and couldn't make.
    #[serde(default)]
    pub failed_checkins: u32,
    /// One of them was refused, or its answer not understood: not an
    /// outage, but this version.
    #[serde(default)]
    pub at_fault: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// After a failed check: when the next one is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<i64>,
    /// The coordinator's minimum version, as of the last check-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<Done>,
    /// The last update that was undone; its version is skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone: Option<Done>,
    /// The service's `package()`, recorded at start for `status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

static STATUS_LOCK: Mutex<()> = Mutex::new(());

impl Status {
    pub fn load(dir: &Path) -> Status {
        Self::read(dir).unwrap_or_default()
    }

    /// An error: it can't be read now. What it says of an update that waits
    /// for its first check-in, or was undone, still counts.
    pub fn read(dir: &Path) -> std::io::Result<Status> {
        Ok(if let Content::Good(s) = state_file::read(&dir.join("update.json"))? { s } else { Status::default() })
    }

    /// Read-modify-write under one lock (the check-in loop and the updater
    /// both write). When it can't be read now, nothing is saved: an update
    /// waiting to be confirmed or one that was undone would be forgotten.
    pub fn change<T>(dir: &Path, f: impl FnOnce(&mut Status) -> T) -> T {
        let _g = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = match Status::read(dir) {
            Ok(s) => s,
            Err(e) => {
                warn!("{e}");
                return f(&mut Status::default());
            }
        };
        let r = f(&mut s);
        if let Err(e) = s.save(dir) {
            warn!("saving update.json: {e}");
        }
        r
    }

    /// [`change`](Self::change), or an error if it isn't written.
    fn must_change(dir: &Path, f: impl FnOnce(&mut Status)) -> std::io::Result<()> {
        let _g = STATUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = Status::read(dir)?;
        f(&mut s);
        s.save(dir)
    }

    fn save(&self, dir: &Path) -> std::io::Result<()> {
        let tmp = dir.join(format!("update.json.{}.tmp", std::process::id()));
        let b = serde_json::to_vec_pretty(self)?;
        state_file::replace_with(&dir.join("update.json"), &tmp, &b).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
    }
}

/// How updates work on this device: off, notify, or auto.
pub fn effective_mode(cfg: &Mode) -> Option<Mode> {
    match std::env::var("SPAREPACT_UPDATES").ok().as_deref() {
        Some("off") => None,
        Some("notify") => Some(Mode::Notify),
        _ if package().is_some() => Some(Mode::Notify),
        _ if cfg == &Mode::Auto && exe().is_some_and(|e| can_replace(&e)) => Some(Mode::Auto),
        _ => Some(Mode::Notify),
    }
}

/// `update.json` can't be read, and hasn't been written for a day (it is at
/// every check-in): this device doesn't update itself.
fn stuck(dir: &Path, now: i64) -> Option<String> {
    Status::read(dir).err()?;
    let file = dir.join("update.json");
    let written = fs::metadata(&file).and_then(|m| m.modified()).ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
    (now - written > 86_400).then(|| {
        format!(
            "Sparepact can't read its own file update.json, so it can't update itself. Check that no other program uses {}, and that this computer's user may read it",
            file.display()
        )
    })
}

/// Plain-words lines for `status` and the app (`!` marks a warning).
pub fn describe(dir: &Path, cfg: &Mode, base: &str, now: i64) -> Vec<String> {
    let s = Status::load(dir);
    // `status` in a terminal doesn't have the service's environment: the
    // service records its package in update.json.
    let pkg = package().or_else(|| s.package.clone());
    let mode = match effective_mode(cfg) {
        Some(Mode::Auto) if pkg.is_some() => Some(Mode::Notify),
        m => m,
    };
    let mut out = Vec::new();
    let how = match &mode {
        None => "updates are off here".to_string(),
        Some(Mode::Auto) => "updates install themselves".to_string(),
        Some(Mode::Notify) => "updates are announced only".to_string(),
    };
    let checked = s.checked_at.map_or("not checked yet".to_string(), |t| format!("checked {}", ago(now - t)));
    match s.latest.as_deref() {
        Some(l) if newer(l, VERSION) && s.undone.as_ref().is_some_and(|u| u.from == l) => match s.undone.as_ref().and_then(|u| retry_at(&s, u).map(|t| (t, u.retry_after.is_some()))) {
            Some((t, unreachable)) => out.push(format!(
                "version {VERSION} · {l} {} and was undone · trying it again {} · {how}",
                if unreachable { "couldn't reach the coordinator after updating" } else { "didn't work properly here" },
                later(t - now)
            )),
            None => out.push(format!("version {VERSION} · {l} didn't work properly here and was undone · {how}")),
        },
        Some(l) if newer(l, VERSION) => {
            let base = base.trim_end_matches('/');
            let what = match (&mode, pkg.as_deref()) {
                (Some(Mode::Auto), _) => "it installs itself shortly".to_string(),
                (_, Some("deb")) => deb_update(base, l, Path::new(DESKTOP_DEB_BIN).exists()),
                (_, Some("docker")) => format!("`docker pull {DOCKER_IMAGE}:latest`, then recreate the container (same /data volume)"),
                _ => format!("get it from {base}/download"),
            };
            out.push(format!("version {VERSION} · {l} is available: {what}"));
        }
        _ => out.push(format!("version {VERSION} · up to date ({checked}) · {how}")),
    }
    if let Some(why) = stuck(dir, now) {
        // Nothing is known of the last check then.
        out = vec![format!("version {VERSION} · {how}"), format!("! {why}")];
    }
    if let Some(m) = s.min_version.as_deref()
        && newer(m, VERSION)
    {
        out.push(format!("! this version is older than the network's minimum ({m}): please update"));
    }
    if let Some(e) = &s.error {
        let when = s.retry_at.map(|t| format!(" · trying again {}", later(t - now))).unwrap_or_default();
        out.push(format!("! couldn't check for updates: {e}{when}"));
    }
    if let Some(d) = &s.last
        && d.to == VERSION
        && now - d.at < 7 * 86400
    {
        out.push(format!("updated from {} {}", d.from, ago(now - d.at)));
    }
    if let Some(d) = &s.undone
        && now - d.at < 7 * 86400
    {
        if d.retry_after.is_some() {
            let hint = if cfg!(target_os = "macos") {
                " (on a Mac: allow sparepact-agent under System Settings → Privacy & Security → Local Network)"
            } else {
                ""
            };
            out.push(format!("! version {} was undone {}: after updating it couldn't reach the coordinator{hint}", d.from, ago(now - d.at)));
        } else {
            out.push(format!("! version {} was undone {}: it didn't work properly here (details in the log)", d.from, ago(now - d.at)));
        }
    }
    out
}

fn later(secs: i64) -> String {
    match secs {
        s if s < 120 => "shortly".into(),
        s if s < 7200 => format!("in {} min", s / 60),
        s => format!("in {} h", s / 3600),
    }
}

fn ago(secs: i64) -> String {
    match secs.max(0) {
        s if s < 120 => "just now".into(),
        s if s < 7200 => format!("{} min ago", s / 60),
        s if s < 2 * 86400 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86400),
    }
}

// --------------------------------------------------------------- binaries

static EXE: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Remembers where the running binary is, before anything can rename it.
pub fn remember_exe() {
    EXE.get_or_init(|| std::env::current_exe().and_then(|p| p.canonicalize()).ok());
}

pub fn exe() -> Option<PathBuf> {
    EXE.get_or_init(|| std::env::current_exe().and_then(|p| p.canonicalize()).ok()).clone()
}

fn prev_path(exe: &Path) -> PathBuf {
    let name = exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    match name.strip_suffix(".exe") {
        Some(stem) => exe.with_file_name(format!("{stem}.prev.exe")),
        None => exe.with_file_name(format!("{name}.prev")),
    }
}

/// True if this user can replace `exe` (its folder is writable).
pub fn can_replace(exe: &Path) -> bool {
    let Some(dir) = exe.parent() else { return false };
    let probe = dir.join(format!(".sparepact-write-test-{}", std::process::id()));
    let ok = fs::File::create(&probe).is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

/// A verified new binary beside the running one, waiting to be swapped in.
#[derive(Debug, Clone)]
pub struct Staged {
    pub path: PathBuf,
    pub version: String,
}

/// Checks a downloaded binary: size, hash, and that it runs and answers
/// `--version` with the manifest's version.
fn check_staged(path: &Path, entry: &FileEntry, version: &str) -> Result<()> {
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != entry.size {
        bail!("the download is {} bytes, the manifest says {}", bytes.len(), entry.size);
    }
    let h = blake3::hash(&bytes).to_hex().to_string();
    if !h.eq_ignore_ascii_case(&entry.blake3) {
        bail!("the download doesn't match the manifest's fingerprint");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    let out = std::process::Command::new(path).arg("--version").output().context("running the new version")?;
    let said = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || said.split_whitespace().nth(1) != Some(version) {
        bail!("the new binary says {:?}, expected version {version}", said.trim());
    }
    Ok(())
}

/// The temporary name a download gets, beside the running binary.
fn staging_path(exe: &Path, version: &str) -> PathBuf {
    let ext = if exe.extension().is_some_and(|e| e == "exe") { ".exe" } else { "" };
    exe.with_file_name(format!(".sparepact-agent-{version}.download{ext}"))
}

/// Swaps `staged` in for `exe`, keeping the old binary as `.prev`.
pub fn swap(exe: &Path, staged: &Staged) -> Result<()> {
    let prev = prev_path(exe);
    let _ = fs::remove_file(&prev);
    #[cfg(unix)]
    {
        // The running path stays valid throughout: link the old one aside,
        // then one rename puts the new one in place.
        if fs::hard_link(exe, &prev).is_err() {
            fs::copy(exe, &prev).context("keeping the old version")?;
        }
        fs::rename(&staged.path, exe).context("putting the new version in place")?;
    }
    #[cfg(windows)]
    {
        // A running .exe can be renamed but not replaced.
        fs::rename(exe, &prev).context("moving the running version aside")?;
        if let Err(e) = fs::rename(&staged.path, exe) {
            let _ = fs::rename(&prev, exe);
            return Err(e).context("putting the new version in place");
        }
    }
    Ok(())
}

/// Puts `.prev` back in place of `exe`.
fn undo_swap(exe: &Path) -> Result<()> {
    let prev = prev_path(exe);
    if !prev.exists() {
        bail!("no previous version to go back to ({})", prev.display());
    }
    // Copied, not moved: .prev stays in case going back is needed by hand.
    #[cfg(unix)]
    {
        let back = exe.with_file_name(".sparepact-agent.undo");
        fs::copy(&prev, &back)?;
        fs::rename(&back, exe)?;
    }
    #[cfg(windows)]
    {
        // The failed version may still be running: move it aside first.
        let aside = exe.with_extension("bad.exe");
        // Already moved aside if a try before this one failed at the copy.
        if exe.exists() {
            let _ = fs::remove_file(&aside);
            fs::rename(exe, &aside)?;
        }
        fs::copy(&prev, exe)?;
    }
    Ok(())
}

/// Set to `1` by the Windows service (`sparepact-service`) for the agent it
/// starts. Part of what the service relies on and can't change without a new
/// installer (docs/research/windows-installer.md, "What must stay stable").
pub const SUPERVISED_ENV: &str = "SPAREPACT_SUPERVISED";
/// Exit code asking the service to start the agent again at once (an update
/// or an undo). Any other exit, 0 included, makes it wait first. Also part of
/// the stable contract.
pub const EXIT_RESTART: i32 = 75;

/// Started by the Windows service, which restarts this program itself.
pub fn supervised() -> bool {
    std::env::var_os(SUPERVISED_ENV).is_some_and(|v| v == "1")
}

/// Restarts into the binary now at the running binary's path, with the same
/// arguments. Unix replaces this process (same PID: the service manager
/// doesn't notice). Windows under the service exits with `EXIT_RESTART`;
/// otherwise it starts the new one and exits, since a scheduled task doesn't
/// restart a program that exits.
pub fn restart() -> Result<()> {
    let exe = exe().context("can't tell where this program is")?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&exe).args(&args).exec();
        Err(e).context("restarting")
    }
    #[cfg(windows)]
    {
        // A second agent started here would race the service's own restart
        // for service.lock.
        if supervised() {
            info!("exiting for the service to start the new version");
            std::process::exit(EXIT_RESTART)
        }
        // The new process waits for this one to let go of the app's port.
        std::process::Command::new(&exe).args(&args).env("SPAREPACT_RESTARTED", "1").spawn().context("restarting")?;
        std::process::exit(0)
    }
}

/// At the start of `run`: counts starts of a new version, and puts the old
/// one back after too many.
pub fn on_start(dir: &Path) -> Result<()> {
    STARTED.get_or_init(std::time::Instant::now);
    if std::env::var_os("SPAREPACT_RESTARTED").is_some() {
        std::thread::sleep(Duration::from_secs(3));
    }
    let undo = Status::change(dir, |s| {
        s.package = package();
        match &mut s.pending {
            Some(p) if p.to == VERSION => {
                p.starts += 1;
                p.starts > MAX_STARTS
            }
            Some(_) => {
                // Running something else (put back by hand): nothing to confirm.
                s.pending = None;
                false
            }
            None => false,
        }
    });
    if undo {
        undo_update(dir, "it kept failing to start", None)?;
    }
    Ok(())
}

/// The first good check-in confirms a new version; also records the
/// coordinator's minimum. While this version is below it, nudges the updater
/// (which checks at most hourly) and warns once.
pub fn after_checkin(dir: &Path, min: Option<&str>, now: i64) -> bool {
    let (below, changed) = Status::change(dir, |s| {
        if let Some(p) = s.pending.take_if(|p| p.to == VERSION) {
            info!(from = %p.from, to = %p.to, "the new version checked in: update confirmed");
            s.last = Some(Done { from: p.from, to: p.to, at: now, retry_after: None });
        }
        // This version was undone before (a retry, or installed by hand) and
        // works now: no longer worth a warning.
        s.undone.take_if(|u| u.from == VERSION);
        let changed = s.min_version.as_deref() != min;
        s.min_version = min.map(str::to_string);
        (min.is_some_and(|m| newer(m, VERSION)), changed)
    });
    if below {
        if changed {
            warn!(minimum = min.unwrap_or(""), "this version is older than the network's minimum: checking for an update");
        }
        NUDGE.notify_one();
    }
    below
}

/// `retry_after`: try this version again from then (see `Done`).
fn undo_update(dir: &Path, why: &str, retry_after: Option<i64>) -> Result<()> {
    let exe = exe().context("can't tell where this program is")?;
    warn!(version = VERSION, "undoing the update: {why}");
    undo_noted(dir, &exe, VERSION, retry_after, NOTE_FOR, 1)?;
    restart()
}

/// How long an undo tries to note itself before it goes ahead without.
const NOTE_FOR: Duration = Duration::from_secs(60);

/// Puts the version before `from` back at `exe`, trying `tries` times. Noted
/// first, or `from` would be installed again; `pending` goes last, so an undo
/// that is cut off between the two is made again. A bad version isn't kept
/// for a note that can't be made: after `note_for` it goes without.
fn undo_noted(dir: &Path, exe: &Path, from: &str, retry_after: Option<i64>, note_for: Duration, tries: u32) -> Result<()> {
    let note = |s: &mut Status| {
        let to = s.pending.as_ref().map(|p| p.from.clone()).unwrap_or_default();
        s.undone = Some(Done { from: from.to_string(), to, at: now_secs(), retry_after });
    };
    let until = std::time::Instant::now() + note_for;
    let noted = loop {
        match Status::must_change(dir, note) {
            Ok(()) => break true,
            Err(e) if std::time::Instant::now() >= until => {
                warn!("undoing the update without noting it: {e}");
                break false;
            }
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    };
    let mut n = 1;
    while let Err(e) = undo_swap(exe) {
        if n >= tries {
            return Err(e).context("putting the previous version back");
        }
        n += 1;
        std::thread::sleep(Duration::from_secs(1));
    }
    Status::change(dir, |s| {
        if !noted {
            note(s);
        }
        s.pending = None;
    });
    Ok(())
}

/// A check-in this version couldn't make: counted while it's a new version
/// waiting for its first good check-in, and whether it was this version's
/// own fault.
pub fn checkin_failed(dir: &Path, e: &anyhow::Error) {
    if Status::load(dir).pending.is_some_and(|p| p.to == VERSION) {
        Status::change(dir, |s| {
            if let Some(p) = s.pending.as_mut().filter(|p| p.to == VERSION) {
                p.failed_checkins += 1;
                p.at_fault |= !crate::coord::passing(e);
            }
        });
    }
}

/// The version not to install (again) now: the last one undone, unless its
/// retry time has come (see [`retry_at`]).
pub fn skipped(s: &Status, now: i64) -> Option<String> {
    s.undone.as_ref().filter(|d| retry_at(s, d).is_none_or(|t| now < t)).map(|d| d.from.clone())
}

/// When the undone `d` is tried again. One undone for being unreachable has
/// its own time. One that didn't work is skipped for good, but not while this
/// version is below the network's minimum: staying on it would shut this
/// device out, so it's tried once a day.
fn retry_at(s: &Status, d: &Done) -> Option<i64> {
    let below = s.min_version.as_deref().is_some_and(|m| newer(m, VERSION));
    d.retry_after.or_else(|| below.then(|| d.at + check_every_secs()))
}

/// What to do about a new version still waiting for its first check-in.
#[derive(Debug, PartialEq, Eq)]
pub enum Unconfirmed {
    Wait,
    /// The coordinator answers but this version can't check in, by its own
    /// fault: undo, skip it for good.
    Undo,
    /// Nothing answers this version, or the coordinator was busy or broken,
    /// after enough tries: undo, retry later.
    UndoRetry,
}

/// When this process started. The confirm window counts time awake in this
/// process: `Instant` stops while the computer sleeps (Linux, macOS), so a
/// laptop that slept since the update isn't judged the moment it wakes.
static STARTED: OnceLock<std::time::Instant> = OnceLock::new();

fn awake_secs() -> i64 {
    STARTED.get_or_init(std::time::Instant::now).elapsed().as_secs() as i64
}

/// `awake`: seconds this process (the new version) has been running awake.
/// `coordinator_up`: it answered with its own signature.
pub fn unconfirmed(p: &Pending, awake: i64, coordinator_up: bool) -> Unconfirmed {
    if p.to != VERSION || awake <= confirm_within_secs() {
        Unconfirmed::Wait
    } else if coordinator_up && (p.at_fault || p.failed_checkins == 0) {
        Unconfirmed::Undo
    } else if p.failed_checkins >= unreachable_fails() {
        Unconfirmed::UndoRetry
    } else {
        Unconfirmed::Wait
    }
}

// ------------------------------------------------------------------- busy

/// App jobs (Back up now, restore) running in this process: an update waits
/// for them, since restarting would cut them off.
static APP_JOBS: AtomicUsize = AtomicUsize::new(0);

/// Held while an app job runs.
pub struct JobGuard(());

impl JobGuard {
    pub fn new() -> Self {
        APP_JOBS.fetch_add(1, Ordering::SeqCst);
        JobGuard(())
    }
}

impl Default for JobGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        APP_JOBS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The backup lock, if nothing is running that an update would cut off (no
/// app job, no backup or prune here or in another process).
pub(crate) fn idle_lock(dir: &Path) -> Option<crate::state::Lock> {
    idle_lock_with(APP_JOBS.load(Ordering::SeqCst), dir)
}

/// [`idle_lock`] given how many app jobs run (a count of its own in tests:
/// the app's tests start real jobs at the same time).
fn idle_lock_with(app_jobs: usize, dir: &Path) -> Option<crate::state::Lock> {
    if app_jobs > 0 {
        return None;
    }
    crate::state::State::load(dir).ok()?.lock("update").ok()
}

// ------------------------------------------------------------------- check

/// Nudged when the coordinator's minimum is newer than this version.
pub static NUDGE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

fn http() -> reqwest::Client {
    crate::coord::Coordinator::install_tls();
    reqwest::Client::builder().timeout(Duration::from_secs(600)).build().unwrap_or_default()
}

/// The manifest and its signature are read before they can be checked: no
/// more than this of either (both are under 2 KB).
const MAX_MANIFEST: usize = 64 * 1024;
const MAX_SIGNATURE: usize = 4 * 1024;

/// Fetches and verifies the manifest. `None`: none published yet.
pub async fn fetch_manifest(base: &str, keys: &[&str]) -> Result<Option<Manifest>> {
    let base = base.trim_end_matches('/');
    let get = |path: &'static str, most: usize| {
        let url = format!("{base}/download/{path}");
        async move {
            let r = http()
                .get(&url)
                .header("cache-control", "no-cache")
                .timeout(Duration::from_secs(60))
                .send()
                .await
                .with_context(|| format!("contacting {base}"))?;
            match r.status().as_u16() {
                200 => crate::coord::read_capped(r, most).await.with_context(|| url.clone()).map(Some),
                404 => Ok(None),
                s => bail!("{url}: HTTP {s}"),
            }
        }
    };
    let (Some(json), Some(sig)) = (get("manifest.json", MAX_MANIFEST).await?, get("manifest.json.minisig", MAX_SIGNATURE).await?) else {
        return Ok(None);
    };
    // A manifest and signature from different releases (one cached, one
    // fresh) fail here; the next check tries again.
    verify_manifest(&json, &String::from_utf8_lossy(&sig), keys).map(Some)
}

/// An update that arrived whole but isn't the release the manifest names
/// (fingerprint, `--version`, size): checked again at the daily check, not
/// hourly, so a bad release isn't fetched over and over.
#[derive(Debug)]
struct BadDownload(String);

impl std::fmt::Display for BadDownload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadDownload {}

fn is_bad_download(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<BadDownload>())
}

/// Waits between the tries of one download, each continuing where the last
/// stopped (3 tries).
const DOWNLOAD_WAITS: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(60)];

/// For release files: no limit on the whole download (a slow link
/// finishes), but one that stalls is given up.
fn download_client() -> reqwest::Client {
    crate::coord::Coordinator::install_tls();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()
        .unwrap_or_default()
}

fn mb(n: u64) -> String {
    format!("{:.1}", n as f64 / 1e6)
}

/// `Content-Range: bytes <first>-<last>/<total>`.
fn content_range(v: &str) -> Option<(u64, u64, u64)> {
    let (range, total) = v.strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    Some((first.parse().ok()?, last.parse().ok()?, total.parse().ok()?))
}

/// Fetches `entry` into `dest`, continuing what earlier tries (or an
/// earlier check) left there. A partial file is kept when a try fails, so
/// the next one asks only for the rest.
async fn download(base: &str, entry: &FileEntry, dest: &Path) -> Result<()> {
    if entry.size > MAX_SIZE {
        return Err(BadDownload(format!("the update is too large ({} bytes)", entry.size)).into());
    }
    let url = format!("{}/download/{}", base.trim_end_matches('/'), entry.name);
    fetch_resuming(&download_client(), &url, entry.size, dest, &DOWNLOAD_WAITS).await
}

async fn fetch_resuming(client: &reqwest::Client, url: &str, size: u64, dest: &Path, waits: &[Duration]) -> Result<()> {
    let mut tries = 0;
    loop {
        match fetch_once(client, url, size, dest).await {
            Ok(()) => return Ok(()),
            Err(e) if tries < waits.len() => {
                warn!("update download (try {} of {}): {e:#}", tries + 1, waits.len() + 1);
                tokio::time::sleep(waits[tries]).await;
                tries += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// One try: asks for the bytes `dest` doesn't have yet. A server that
/// ignores the range (`200`, the coordinator itself) means starting over;
/// a wrong range or a body longer than `size` empties the file, so the next
/// try starts clean.
async fn fetch_once(client: &reqwest::Client, url: &str, size: u64, dest: &Path) -> Result<()> {
    let mut f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dest)?;
    let mut have = f.metadata()?.len();
    if have > size {
        f.set_len(0)?;
        have = 0;
    }
    if have == size {
        return Ok(());
    }
    let mut req = client.get(url);
    if have > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={have}-"));
    }
    let mut r = req.send().await.with_context(|| format!("downloading {url}"))?;
    match r.status().as_u16() {
        206 if have > 0 => {
            let got = r.headers().get(reqwest::header::CONTENT_RANGE).and_then(|v| v.to_str().ok()).and_then(content_range);
            if got != Some((have, size - 1, size)) {
                f.set_len(0)?;
                bail!("{url}: the server sent the wrong part of the file ({got:?}); starting over");
            }
        }
        200 => {
            f.set_len(0)?;
            have = 0;
        }
        416 => {
            f.set_len(0)?;
            bail!("{url}: the server can't continue the download (HTTP 416); starting over");
        }
        s => bail!("{url}: HTTP {s}"),
    }
    f.seek(SeekFrom::Start(have))?;
    let cut = lab_cut_download().map(|c| have + c);
    let mut n = have;
    let stopped = |n: u64| format!("the download stopped at {} of {} MB (continues from there next time)", mb(n), mb(size));
    loop {
        let chunk = match r.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => {
                f.sync_all()?;
                return Err(e).context(stopped(n));
            }
        };
        n += chunk.len() as u64;
        if n > size {
            f.set_len(0)?;
            bail!("the download is larger than the manifest says");
        }
        f.write_all(&chunk)?;
        if cut.is_some_and(|c| n >= c) && n < size {
            f.sync_all()?;
            bail!("lab: {}", stopped(n));
        }
    }
    f.sync_all()?;
    if n < size {
        bail!("{}", stopped(n));
    }
    Ok(())
}

/// Removes partial downloads of other versions left beside the binary.
fn remove_other_partials(exe: &Path, keep: &Path) {
    let Some(Ok(entries)) = exe.parent().map(fs::read_dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".sparepact-agent-") && name.contains(".download") && e.path() != keep {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Seconds to the next check after one that `failed`: an hour after a
/// failure (it continues a cut download), a day after a bad download (a bad
/// release isn't fetched every hour) or a good check.
fn next_check_secs(every: i64, failed: bool, bad: bool) -> i64 {
    if failed && !bad { every.min(3600) } else { every }
}

/// One check: records what's available and, in auto mode, stages it. Also
/// returns the seconds to the next check (`next_check_secs`).
pub async fn check(dir: &Path, base: &str, cfg: &Mode, now: i64) -> (Option<Staged>, i64) {
    let every = check_every_secs().max(1);
    let Some(mode) = effective_mode(cfg) else { return (None, every) };
    let r = check_inner(dir, base, &mode).await;
    let next = next_check_secs(every, r.is_err(), r.as_ref().err().is_some_and(is_bad_download));
    Status::change(dir, |s| {
        s.checked_at = Some(now);
        match &r {
            Ok((latest, _)) => {
                s.latest = latest.clone();
                s.error = None;
                s.retry_at = None;
            }
            Err(e) => {
                s.error = Some(format!("{e:#}"));
                s.retry_at = Some(now + next);
            }
        }
    });
    match r {
        Ok((_, staged)) => (staged, next),
        Err(e) => {
            warn!("update check: {e:#}");
            (None, next)
        }
    }
}

async fn check_inner(dir: &Path, base: &str, mode: &Mode) -> Result<(Option<String>, Option<Staged>)> {
    let Some(m) = fetch_manifest(base, RELEASE_KEYS).await? else {
        return Ok((None, None));
    };
    // Not known now which version was undone: nothing is installed.
    let skip = skipped(&Status::read(dir)?, now_secs());
    let entry = match decide(&m, VERSION, skip.as_deref(), &platform()) {
        Decision::Install(e) if *mode == Mode::Auto => e,
        Decision::NoBuild => {
            info!(latest = %m.version, platform = %platform(), "a newer version exists, but not for this computer yet");
            return Ok((Some(m.version), None));
        }
        _ => return Ok((Some(m.version), None)),
    };
    let exe = exe().context("can't tell where this program is")?;
    let path = staging_path(&exe, &m.version);
    remove_other_partials(&exe, &path);
    let have = fs::metadata(&path).map_or(0, |md| md.len());
    info!(version = %m.version, size = entry.size, have, "downloading the new version");
    // A cut download keeps its file for the next try; a bad one doesn't.
    download(base, &entry, &path).await?;
    if let Err(e) = check_staged(&path, &entry, &m.version) {
        let _ = fs::remove_file(&path);
        return Err(BadDownload(format!("{e:#}")).into());
    }
    Ok((Some(m.version.clone()), Some(Staged { path, version: m.version })))
}

/// Swaps in a staged version (the work is stopped) and restarts into it.
/// Returns only on failure, with the old version still in place.
pub fn install(dir: &Path, staged: Staged) -> Result<()> {
    // Held through the restart, so no backup starts in between (the lock's
    // file is closed by exec).
    let Some(_lock) = idle_lock(dir) else {
        let _ = fs::remove_file(&staged.path);
        bail!("a backup or restore is running: the update waits for it");
    };
    let exe = exe().context("can't tell where this program is")?;
    install_noted(dir, &exe, &staged)?;
    info!(from = VERSION, to = %staged.version, "updated: restarting into the new version");
    restart_into(dir, &staged.version)
}

/// Puts `staged` in place of `exe`. Noted first: without the note a version
/// that doesn't work wouldn't be undone. If it can't be noted now, nothing
/// changes, and the download stays for the next check. Cut off between the
/// two, the old version finds a note about another one and drops it
/// ([`on_start`]).
fn install_noted(dir: &Path, exe: &Path, staged: &Staged) -> Result<()> {
    Status::must_change(dir, |s| {
        s.pending = Some(Pending { from: VERSION.to_string(), to: staged.version.clone(), at: now_secs(), starts: 0, failed_checkins: 0, at_fault: false })
    })
    .context("the update waits: it can't be noted now")?;
    if let Err(e) = swap(exe, staged) {
        Status::change(dir, |s| s.pending = None);
        let _ = fs::remove_file(&staged.path);
        return Err(e);
    }
    Ok(())
}

/// Restarts into a version just swapped in. Unix: `exec`, and systemd or
/// launchd start it again if it stops. Windows: a scheduled task doesn't
/// restart a program that stops, so a new version that stops before its
/// first check-in stayed down until started by hand 3 more times (lab
/// 2026-10-10). So this version stays on as a watcher (`update-watch`, run
/// from `.prev.exe`) that starts the new one and puts itself back if the new
/// one stops first; this process exits, letting go of the app's port. Under
/// the Windows service there's no watcher: the service starts the new version
/// and `on_start` undoes it after `MAX_STARTS`, as on Linux.
fn restart_into(dir: &Path, to: &str) -> Result<()> {
    #[cfg(windows)]
    if !supervised() {
        let exe = exe().context("can't tell where this program is")?;
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let watcher = std::process::Command::new(prev_path(&exe))
            .arg("--state")
            .arg(dir)
            .args(["update-watch", "--to", to, "--exe"])
            .arg(&exe)
            .arg("--")
            .args(&args)
            .spawn();
        match watcher {
            Ok(_) => std::process::exit(0),
            // Unwatched is still better than not restarting.
            Err(e) => warn!("starting the update's watcher: {e:#}; restarting without one"),
        }
    }
    let _ = (dir, to);
    restart()
}

/// What the watcher does next.
#[derive(Debug, PartialEq, Eq)]
pub enum WatchStep {
    Wait,
    /// The update to `to` checked in (or was undone by the new version
    /// itself), or the confirm window passed: nothing left to watch.
    Done,
    /// The new version stopped before its first check-in.
    Undo,
}

pub fn watch_step(pending: Option<&Pending>, to: &str, exited: bool, timed_out: bool) -> WatchStep {
    if !pending.is_some_and(|p| p.to == to) {
        return WatchStep::Done;
    }
    if exited {
        WatchStep::Undo
    } else if timed_out {
        WatchStep::Done
    } else {
        WatchStep::Wait
    }
}

/// `update-watch` (Windows, see `restart_into`): starts the new version at
/// `exe` with the service's arguments and waits for its first check-in. If
/// it stops first, puts this version back, skips the new one, and starts
/// this one. Stops watching after the confirm window: from then on the new
/// version undoes itself if it can't check in (`run_loop`).
pub fn watch(dir: &Path, exe: &Path, to: &str, args: &[std::ffi::OsString]) -> Result<()> {
    let start = || std::process::Command::new(exe).args(args).env("SPAREPACT_RESTARTED", "1").spawn();
    let mut child = start().context("starting the new version")?;
    let until = std::time::Instant::now() + Duration::from_secs(confirm_within_secs().max(0) as u64 + 120);
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let exited = child.try_wait()?.is_some();
        let timed_out = std::time::Instant::now() >= until;
        let status = match Status::read(dir) {
            Ok(s) => s,
            Err(_) if !timed_out => continue,
            Err(e) => return Err(e).context("watching the new version"),
        };
        match watch_step(status.pending.as_ref(), to, exited, timed_out) {
            WatchStep::Wait => {}
            WatchStep::Done => return Ok(()),
            WatchStep::Undo => break,
        }
    }
    warn!(version = to, "undoing the update: the new version stopped before its first check-in");
    // The stopped version's file can stay locked for a moment.
    undo_noted(dir, exe, to, None, NOTE_FOR, 10)?;
    start().context("starting the previous version again")?;
    Ok(())
}

/// The service's updater: checks a few minutes after start, then daily (or
/// when nudged), and hands a staged version to the service loop. Also undoes
/// a new version that can't check in while the coordinator is reachable.
pub async fn run_loop(dir: PathBuf, tx: tokio::sync::mpsc::Sender<crate::service::Request>) {
    let every = check_every_secs().max(1) as u64;
    // Spread checks out so releases don't arrive everywhere at once.
    let first = if every < 86400 { every } else { 120 + jitter() % 600 };
    let mut next = tokio::time::Instant::now() + Duration::from_secs(first);
    loop {
        let wake = if Status::load(&dir).pending.is_some() { Duration::from_secs(60) } else { Duration::from_secs(3600) };
        tokio::select! {
            _ = tokio::time::sleep(wake.min(next.saturating_duration_since(tokio::time::Instant::now()))) => {}
            // Below the minimum: every check-in nudges, at most hourly checks
            // (not before `retry_at`: a bad download waits for the daily check).
            _ = NUDGE.notified() => {
                let s = Status::load(&dir);
                if s.checked_at.is_none_or(|t| now_secs() - t >= 3600) && s.retry_at.is_none_or(|t| now_secs() >= t) {
                    next = tokio::time::Instant::now();
                }
            }
        }
        let Ok(state) = crate::state::State::load(&dir) else { continue };
        let base = state.config.coordinator.clone();
        if let Some(p) = Status::load(&dir).pending
            && p.to == VERSION
            && awake_secs() > confirm_within_secs()
        {
            let undone = match unconfirmed(&p, awake_secs(), coordinator_up(&state).await) {
                Unconfirmed::Wait => None,
                Unconfirmed::Undo => Some(undo_update(&dir, "it couldn't check in", None)),
                Unconfirmed::UndoRetry => {
                    let why = format!("it couldn't reach the coordinator after {} tries", p.failed_checkins);
                    Some(undo_update(&dir, &why, Some(now_secs() + check_every_secs())))
                }
            };
            if let Some(r) = undone {
                if let Err(e) = r {
                    warn!("{e:#}");
                }
                continue;
            }
        }
        if tokio::time::Instant::now() < next {
            continue;
        }
        // A backup or restore is running: look again in 15 min.
        if idle_lock(&dir).is_none() {
            next = tokio::time::Instant::now() + Duration::from_secs(every.min(900));
            continue;
        }
        let (staged, after) = check(&dir, &base, &state.config.updates, now_secs()).await;
        next = tokio::time::Instant::now() + Duration::from_secs(after.max(1) as u64);
        if let Some(staged) = staged {
            if tx.send(crate::service::Request::Update(staged)).await.is_err() {
                return;
            }
            // Installing restarts this process; if it fails, try again in an hour.
            next = tokio::time::Instant::now() + Duration::from_secs(every.min(3600));
        }
    }
}

/// Is the coordinator well? Only its own signed answer counts: a hotel's
/// login page, or anyone on the way, can say "200 OK" too, and would have
/// this version skipped for good.
async fn coordinator_up(state: &crate::state::State) -> bool {
    if lab_break("offline") || state.config.coordinator_key.is_none() {
        return false;
    }
    let Ok(c) = crate::coord::Coordinator::for_state(state) else { return false };
    tokio::time::timeout(Duration::from_secs(20), c.health()).await.is_ok_and(|h| h.is_ok())
}

/// Good enough to spread start times: the clock's nanoseconds and the PID.
fn jitter() -> u64 {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    u64::from(n ^ std::process::id().rotate_left(16))
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Signed with a throwaway test key (`minisign -G -W`), not a release key.
    const TEST_KEY: &str = include_str!("../tests/fixtures/update/test.pub");
    const MANIFEST: &[u8] = include_bytes!("../tests/fixtures/update/manifest.json");
    const SIG: &str = include_str!("../tests/fixtures/update/manifest.json.minisig");

    // A second throwaway key, for moving from one key to the next.
    const TEST_KEY_2: &str = include_str!("../tests/fixtures/update/test2.pub");
    const SIG_2: &str = include_str!("../tests/fixtures/update/manifest.json.minisig2");

    fn test_key() -> &'static str {
        TEST_KEY.lines().last().unwrap().trim()
    }

    fn test_key_2() -> &'static str {
        TEST_KEY_2.lines().last().unwrap().trim()
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("0.2.1"), Some((0, 2, 1)));
        assert_eq!(parse_version("0.2"), None);
        assert_eq!(parse_version("0.2.1.4"), None);
        assert_eq!(parse_version("0.2.x"), None);
        assert!(newer("0.10.0", "0.9.9"));
        assert!(newer("1.0.0", "0.99.99"));
        assert!(!newer("0.2.0", "0.2.0"));
        assert!(!newer("0.1.9", "0.2.0"));
        assert!(!newer("junk", "0.1.0"));
    }

    #[test]
    fn signed_manifest_is_read() {
        let m = verify_manifest(MANIFEST, SIG, &[test_key()]).unwrap();
        assert_eq!(m.version, "0.2.1");
        assert!(m.files.contains_key("x86_64-linux"));
    }

    #[test]
    fn tampered_manifest_is_refused() {
        let mut t = MANIFEST.to_vec();
        let at = t.iter().position(|&b| b == b'1').unwrap();
        t[at] = b'9';
        let e = verify_manifest(&t, SIG, &[test_key()]).unwrap_err();
        assert!(format!("{e:#}").contains("release key"), "{e:#}");
    }

    #[test]
    fn other_keys_are_refused() {
        let e = verify_manifest(MANIFEST, SIG, RELEASE_KEYS).unwrap_err();
        assert!(format!("{e:#}").contains("release key"), "{e:#}");
        assert!(verify_manifest(MANIFEST, "not a signature", &[test_key()]).is_err());
    }

    #[test]
    fn a_new_key_is_accepted_beside_the_old_and_alone_once_the_old_is_dropped() {
        // Release A: trusts both, so agents on it follow whichever signs.
        assert!(verify_manifest(MANIFEST, SIG, &[test_key(), test_key_2()]).is_ok());
        assert!(verify_manifest(MANIFEST, SIG_2, &[test_key(), test_key_2()]).is_ok());
        // Release B: the old key is dropped, so its signature no longer counts.
        assert!(verify_manifest(MANIFEST, SIG_2, &[test_key_2()]).is_ok());
        let e = verify_manifest(MANIFEST, SIG, &[test_key_2()]).unwrap_err();
        assert!(format!("{e:#}").contains("release key"), "{e:#}");
    }

    #[test]
    fn release_keys_are_the_published_ones_and_all_valid() {
        let published: Vec<&str> = [
            include_str!("../../../packaging/keys/release-2.pub"),
            include_str!("../../../packaging/keys/release-spare.pub"),
        ]
        .iter()
        .map(|f| f.lines().last().unwrap().trim())
        .collect();
        assert_eq!(RELEASE_KEYS, published.as_slice());
        // A typo would quietly trust one key fewer: each must parse, and no two alike.
        for k in RELEASE_KEYS {
            assert!(minisign_verify::PublicKey::from_base64(k).is_ok(), "{k}");
        }
        let mut distinct = RELEASE_KEYS.to_vec();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), RELEASE_KEYS.len());
        // Release B: the unprotected release key 1 signs nothing an agent accepts.
        let retired = include_str!("../../../packaging/keys/release-1.pub").lines().last().unwrap().trim();
        assert!(!RELEASE_KEYS.contains(&retired));
    }

    #[test]
    fn decisions() {
        let m = verify_manifest(MANIFEST, SIG, &[test_key()]).unwrap();
        assert_eq!(decide(&m, "0.2.1", None, "x86_64-linux"), Decision::UpToDate);
        // A replayed older manifest never downgrades.
        assert_eq!(decide(&m, "0.3.0", None, "x86_64-linux"), Decision::UpToDate);
        assert_eq!(decide(&m, "0.2.0", Some("0.2.1"), "x86_64-linux"), Decision::Skipped);
        assert_eq!(decide(&m, "0.2.0", None, "riscv64-linux"), Decision::NoBuild);
        assert!(matches!(decide(&m, "0.2.0", Some("0.2.0"), "x86_64-linux"), Decision::Install(f) if f.size > 0));
    }

    #[cfg(unix)]
    #[test]
    fn stage_swap_and_undo() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("sparepact-agent");
        fs::write(&exe, "#!/bin/sh\necho sparepact-agent 0.2.0\n").unwrap();
        let new = b"#!/bin/sh\necho sparepact-agent 0.2.1\n".to_vec();
        let entry = FileEntry { name: "x".into(), size: new.len() as u64, blake3: blake3::hash(&new).to_hex().to_string() };
        let path = staging_path(&exe, "0.2.1");
        fs::write(&path, &new).unwrap();
        // The wrong version is refused even with the right hash.
        assert!(check_staged(&path, &entry, "0.2.2").is_err());
        check_staged(&path, &entry, "0.2.1").unwrap();
        let bad = FileEntry { blake3: "00".repeat(32), ..entry.clone() };
        assert!(check_staged(&path, &bad, "0.2.1").is_err());

        swap(&exe, &Staged { path: path.clone(), version: "0.2.1".into() }).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), new);
        assert!(fs::read_to_string(prev_path(&exe)).unwrap().contains("0.2.0"));
        assert!(!path.exists());

        undo_swap(&exe).unwrap();
        assert!(fs::read_to_string(&exe).unwrap().contains("0.2.0"));
        assert!(prev_path(&exe).exists());
    }

    /// A lock just let go, once it's free. Another test starting a process
    /// at that moment can hold a copy of the lock file until the child execs
    /// (and drops it), which keeps the lock for a few milliseconds.
    fn soon<T>(take: impl Fn() -> Option<T>) -> T {
        for _ in 0..100 {
            if let Some(t) = take() {
                return t;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        take().expect("still held after 2 s")
    }

    #[test]
    fn updates_wait_for_backups_and_app_jobs() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("dev");
        let st = crate::state::State::create(&dir, crate::state::tests::cfg(), &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        assert!(idle_lock_with(0, &dir).is_some());
        assert!(idle_lock_with(1, &dir).is_none(), "an app job is running");
        // A job counts while its guard lives (other tests' jobs may count too).
        let job = JobGuard::new();
        assert!(APP_JOBS.load(Ordering::SeqCst) >= 1);
        assert!(idle_lock(&dir).is_none());
        drop(job);
        let backup = soon(|| st.lock("backup").ok());
        assert!(idle_lock_with(0, &dir).is_none(), "a backup holds the lock");
        drop(backup);
        let held = soon(|| idle_lock_with(0, &dir));
        assert!(st.lock("backup").is_err(), "no backup starts during the swap");
        drop(held);
    }

    #[test]
    fn watch_steps() {
        let p = Pending { from: "1.0.0".into(), to: "1.0.1".into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false };
        assert_eq!(watch_step(Some(&p), "1.0.1", false, false), WatchStep::Wait);
        assert_eq!(watch_step(Some(&p), "1.0.1", true, false), WatchStep::Undo, "stopped before checking in");
        assert_eq!(watch_step(Some(&p), "1.0.1", true, true), WatchStep::Undo);
        assert_eq!(watch_step(Some(&p), "1.0.1", false, true), WatchStep::Done, "past the confirm window");
        assert_eq!(watch_step(None, "1.0.1", true, false), WatchStep::Done, "checked in, then stopped");
        assert_eq!(watch_step(Some(&p), "1.0.2", true, false), WatchStep::Done, "some other update");
    }

    /// In use by another program: an update that waits for its first check-in
    /// and one that was undone aren't forgotten.
    #[cfg(unix)]
    #[test]
    fn an_update_status_in_use_is_not_written_over() {
        use crate::state_file::tests::lock;
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.pending = Some(Pending { from: "1.0.0".into(), to: VERSION.into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false });
            s.undone = Some(Done { from: "99.0.0".into(), to: VERSION.into(), at: 5, retry_after: None });
        });
        let (file, was) = (d.path().join("update.json"), Status::load(d.path()));
        lock(&file, true);
        Status::change(d.path(), |s| s.checked_at = Some(7));
        after_checkin(d.path(), Some("0.0.1"), 9);
        lock(&file, false);
        assert_eq!(Status::load(d.path()), was);
        after_checkin(d.path(), Some("0.0.1"), 10);
        assert_eq!(Status::load(d.path()).pending, None, "confirmed at the next check-in");
    }

    /// A program and a downloaded version, each a small file, and their
    /// state folder.
    #[cfg(unix)]
    fn installed(d: &Path) -> (PathBuf, PathBuf, Staged) {
        let (dir, bin) = (d.join("state"), d.join("bin"));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("sparepact-agent");
        fs::write(&exe, "old").unwrap();
        let staged = Staged { path: bin.join("download"), version: "99.0.0".into() };
        fs::write(&staged.path, "new").unwrap();
        Status::change(&dir, |s| s.checked_at = Some(5));
        (dir, exe, staged)
    }

    #[cfg(unix)]
    fn text(p: &Path) -> String {
        fs::read_to_string(p).unwrap()
    }

    /// The ordinary way: installed, it doesn't work, undone, and not
    /// installed again.
    #[cfg(unix)]
    #[test]
    fn an_update_that_does_not_work_is_undone_and_skipped() {
        let d = tempfile::tempdir().unwrap();
        let (dir, exe, staged) = installed(d.path());
        install_noted(&dir, &exe, &staged).unwrap();
        let p = Status::load(&dir).pending.unwrap();
        assert_eq!((text(&exe).as_str(), p.from.as_str(), p.to.as_str()), ("new", VERSION, "99.0.0"));
        undo_noted(&dir, &exe, "99.0.0", None, Duration::ZERO, 1).unwrap();
        let s = Status::load(&dir);
        assert_eq!((text(&exe).as_str(), &s.pending, s.undone.as_ref().unwrap().to.as_str()), ("old", &None, VERSION));
        assert_eq!(skipped(&s, now_secs()).as_deref(), Some("99.0.0"));
    }

    /// Nothing is installed while the note that makes the undo possible
    /// can't be read or written. The download stays, and the next try works.
    #[cfg(unix)]
    #[test]
    fn nothing_is_installed_without_the_note() {
        use std::os::unix::fs::PermissionsExt;

        use crate::state_file::tests::lock;
        let d = tempfile::tempdir().unwrap();
        let (dir, exe, staged) = installed(d.path());
        let file = dir.join("update.json");
        let was = text(&file);
        let mode = |m| fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
        for unreadable in [true, false] {
            if unreadable { lock(&file, true) } else { mode(0o500) }
            let r = install_noted(&dir, &exe, &staged);
            if unreadable { lock(&file, false) } else { mode(0o700) }
            assert!(r.is_err(), "unreadable {unreadable}");
            assert_eq!((text(&exe).as_str(), text(&staged.path).as_str(), &text(&file)), ("old", "new", &was));
            assert!(!prev_path(&exe).exists());
        }
        install_noted(&dir, &exe, &staged).unwrap();
        assert_eq!(text(&exe), "new");
        // The new file can't be put in place: no note of it stays.
        assert!(install_noted(&dir, &exe, &staged).is_err());
        assert_eq!(Status::load(&dir).pending, None);
    }

    /// Cut off between the note and the swap: the old version starts again.
    /// It doesn't undo what was never installed, and tries it again.
    #[cfg(unix)]
    #[test]
    fn cut_off_before_the_swap_nothing_is_undone_or_skipped() {
        let d = tempfile::tempdir().unwrap();
        let (dir, exe, staged) = installed(d.path());
        Status::change(&dir, |s| {
            s.pending = Some(Pending { from: VERSION.into(), to: "99.0.0".into(), at: 1, starts: 0, failed_checkins: 0, at_fault: false })
        });
        for _ in 0..5 {
            on_start(&dir).unwrap();
            checkin_failed(&dir, &anyhow::anyhow!("x"));
        }
        let s = Status::load(&dir);
        assert_eq!((&s.pending, &s.undone, skipped(&s, now_secs())), (&None, &None, None));
        install_noted(&dir, &exe, &staged).unwrap();
        assert_eq!((text(&exe).as_str(), Status::load(&dir).pending.unwrap().starts), ("new", 0));
    }

    /// The undo waits for its note, but not for ever. Cut off after the note,
    /// it is still due.
    #[cfg(unix)]
    #[test]
    fn an_undo_waits_for_its_note_but_not_for_ever() {
        use crate::state_file::tests::lock;
        for free_again in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let (dir, exe, staged) = installed(d.path());
            install_noted(&dir, &exe, &staged).unwrap();
            let file = dir.join("update.json");
            let was = Status::load(&dir);
            lock(&file, true);
            let f = file.clone();
            let free = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                free_again.then(|| lock(&f, false));
            });
            let wait = Duration::from_secs(if free_again { 30 } else { 0 });
            undo_noted(&dir, &exe, "99.0.0", None, wait, 1).unwrap();
            free.join().unwrap();
            lock(&file, false);
            assert_eq!(text(&exe), "old", "undone either way");
            let s = Status::load(&dir);
            if free_again {
                assert_eq!((&s.pending, skipped(&s, now_secs()).as_deref()), (&None, Some("99.0.0")));
            } else {
                assert_eq!(s, was, "not written over");
            }
        }
        // It can't be put back (no previous version): noted, and still
        // waiting for its undo.
        let d = tempfile::tempdir().unwrap();
        let (dir, exe, staged) = installed(d.path());
        install_noted(&dir, &exe, &staged).unwrap();
        fs::remove_file(prev_path(&exe)).unwrap();
        assert!(undo_noted(&dir, &exe, "99.0.0", None, Duration::ZERO, 1).is_err());
        let s = Status::load(&dir);
        assert!(s.pending.is_some() && s.undone.is_some());
    }

    /// Said once it has lasted for a day.
    #[cfg(unix)]
    #[test]
    fn updates_that_are_stuck_are_said() {
        use crate::state_file::tests::lock;
        let d = tempfile::tempdir().unwrap();
        let (dir, _, _) = installed(d.path());
        let says = |at: i64| describe(&dir, &Mode::Auto, "https://c.example", at).iter().any(|l| l.starts_with("! ") && l.contains("update.json"));
        let t = now_secs();
        assert!(!says(t + 90_000), "it can be read");
        lock(&dir.join("update.json"), true);
        assert_eq!((says(t), says(t + 90_000)), (false, true));
        lock(&dir.join("update.json"), false);
    }

    #[cfg(unix)]
    #[test]
    fn watcher_puts_the_previous_version_back() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("sparepact-agent");
        let script = |path: &Path, body: &str| {
            fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        // The new version fails at once; the previous one leaves a mark.
        script(&exe, "exit 1");
        let mark = d.path().join("previous-started");
        script(&prev_path(&exe), &format!("touch {}", mark.display()));
        Status::change(d.path(), |s| {
            s.pending = Some(Pending { from: VERSION.into(), to: "99.0.0".into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false })
        });
        watch(d.path(), &exe, "99.0.0", &[]).unwrap();
        let s = Status::load(d.path());
        assert_eq!(s.pending, None);
        let undone = s.undone.unwrap();
        assert_eq!((undone.from.as_str(), undone.to.as_str()), ("99.0.0", VERSION));
        assert_eq!(fs::read(&exe).unwrap(), fs::read(prev_path(&exe)).unwrap(), "previous version back in place");
        for _ in 0..50 {
            if mark.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the previous version wasn't started again");
    }

    #[test]
    fn prev_names() {
        assert_eq!(prev_path(Path::new("/a/sparepact-agent")), Path::new("/a/sparepact-agent.prev"));
        assert_eq!(prev_path(Path::new("C:/a/sparepact-agent.exe")), Path::new("C:/a/sparepact-agent.prev.exe"));
    }

    #[test]
    fn status_lines() {
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.checked_at = Some(1000);
            s.latest = Some("99.0.0".into());
            s.min_version = Some("98.0.0".into());
        });
        let lines = describe(d.path(), &Mode::Notify, "https://c.example/", 1060);
        assert!(lines[0].contains("99.0.0 is available: get it from https://c.example/download"), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("! this version is older")), "{lines:?}");
        assert!(after_checkin(d.path(), Some("98.0.0"), 2000));
        assert!(!after_checkin(d.path(), None, 2000));
    }

    #[test]
    fn a_new_version_nothing_answers_is_undone_after_enough_tries_and_retried_later() {
        let p = |failed| Pending { from: "1.0.0".into(), to: VERSION.into(), at: 0, starts: 1, failed_checkins: failed, at_fault: false };
        let window = confirm_within_secs();
        // Awake in this process for less than the window (however long ago
        // the swap was, e.g. a laptop that slept since): wait.
        assert_eq!(unconfirmed(&p(50), window, true), Unconfirmed::Wait);
        assert_eq!(unconfirmed(&p(50), window, false), Unconfirmed::Wait);
        // The coordinator answers: the old, permanent undo.
        assert_eq!(unconfirmed(&p(0), window + 1, true), Unconfirmed::Undo);
        // Nothing answers: time alone isn't enough...
        assert_eq!(unconfirmed(&p(0), window * 100, false), Unconfirmed::Wait);
        assert_eq!(unconfirmed(&p(unreachable_fails() - 1), window + 1, false), Unconfirmed::Wait);
        // ...enough failed check-ins are.
        assert_eq!(unconfirmed(&p(unreachable_fails()), window + 1, false), Unconfirmed::UndoRetry);
        // Another version's pending update isn't this one's business.
        let other = Pending { to: "0.0.1".into(), ..p(99) };
        assert_eq!(unconfirmed(&other, window * 100, true), Unconfirmed::Wait);

        // Skipped until the retry time; an undo for good stays skipped.
        let mut s = Status {
            undone: Some(Done { from: "9.9.9".into(), to: "1.0.0".into(), at: 100, retry_after: Some(200) }),
            ..Default::default()
        };
        assert_eq!(skipped(&s, 199).as_deref(), Some("9.9.9"));
        assert_eq!(skipped(&s, 200), None);
        s.undone.as_mut().unwrap().retry_after = None;
        assert_eq!(skipped(&s, 1_000_000).as_deref(), Some("9.9.9"));

        // The retried version checks in: the undo is forgotten.
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.pending = Some(Pending { from: "1.0.0".into(), to: VERSION.into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false });
            s.undone = Some(Done { from: VERSION.into(), to: "1.0.0".into(), at: 0, retry_after: Some(10) });
        });
        after_checkin(d.path(), None, 100);
        let st = Status::load(d.path());
        assert_eq!((st.pending, st.undone), (None, None));
        assert!(!describe(d.path(), &Mode::Auto, "https://c.example", 100).iter().any(|l| l.contains("undone")));
    }

    #[test]
    fn failed_checkins_count_only_for_this_version() {
        let d = tempfile::tempdir().unwrap();
        checkin_failed(d.path(), &anyhow::anyhow!("x"));
        assert_eq!(Status::load(d.path()), Status::default(), "nothing pending: nothing written");
        Status::change(d.path(), |s| {
            s.pending = Some(Pending { from: "1.0.0".into(), to: VERSION.into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false })
        });
        checkin_failed(d.path(), &anyhow::anyhow!("x"));
        checkin_failed(d.path(), &anyhow::anyhow!("x"));
        assert_eq!(Status::load(d.path()).pending.unwrap().failed_checkins, 2);
        Status::change(d.path(), |s| s.pending.as_mut().unwrap().to = "0.0.1".into());
        checkin_failed(d.path(), &anyhow::anyhow!("x"));
        assert_eq!(Status::load(d.path()).pending.unwrap().failed_checkins, 2);
    }

    #[test]
    fn an_unreachable_undo_says_so_and_when_it_tries_again() {
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.checked_at = Some(1000);
            s.latest = Some("99.0.0".into());
            s.undone = Some(Done { from: "99.0.0".into(), to: VERSION.into(), at: 1000, retry_after: Some(1000 + 3 * 3600) });
        });
        let lines = describe(d.path(), &Mode::Auto, "https://c.example", 1060);
        assert!(lines[0].contains("99.0.0 couldn't reach the coordinator after updating and was undone · trying it again in 2 h"), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("! version 99.0.0 was undone just now: after updating it couldn't reach the coordinator")), "{lines:?}");
    }

    #[test]
    fn a_deb_install_names_the_package() {
        let d = tempfile::tempdir().unwrap();
        // Recorded by the service; `status` in a terminal has no SPAREPACT_PACKAGE.
        Status::change(d.path(), |s| {
            s.checked_at = Some(1000);
            s.latest = Some("99.0.0".into());
            s.package = Some("deb".into());
        });
        let lines = describe(d.path(), &Mode::Auto, "https://c.example", 1060);
        let deb = deb_name("99.0.0");
        assert!(deb == "sparepact-agent_99.0.0_amd64.deb" || deb == "sparepact-agent_99.0.0_arm64.deb", "{deb}");
        assert!(
            lines[0].contains(&format!("99.0.0 is available: get it from https://c.example/download/{deb} and install it with `sudo apt install ./{deb}`")),
            "{lines:?}"
        );
        Status::change(d.path(), |s| s.latest = None);
        assert!(describe(d.path(), &Mode::Auto, "https://c.example", 1060)[0].contains("updates are announced only"));
    }

    #[test]
    fn a_deb_install_with_the_app_names_both_packages() {
        let agent = deb_name("99.0.0");
        let with = deb_update("https://c.example", "99.0.0", true);
        if std::env::consts::ARCH == "x86_64" {
            assert_eq!(
                with,
                format!("get {agent} and sparepact_99.0.0_amd64.deb from https://c.example/download and install them with `sudo apt install ./{agent} ./sparepact_99.0.0_amd64.deb`")
            );
        } else {
            // No app package for other computers: the agent's alone.
            assert_eq!(with, deb_update("https://c.example", "99.0.0", false));
        }
        assert_eq!(
            deb_update("https://c.example", "99.0.0", false),
            format!("get it from https://c.example/download/{agent} and install it with `sudo apt install ./{agent}`")
        );
    }

    #[test]
    fn a_docker_install_names_the_image() {
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.checked_at = Some(1000);
            s.latest = Some("99.0.0".into());
            s.package = Some("docker".into());
        });
        let lines = describe(d.path(), &Mode::Auto, "https://c.example", 1060);
        assert!(
            lines[0].contains("99.0.0 is available: `docker pull psycostea/sparepact-agent:latest`, then recreate the container (same /data volume)"),
            "{lines:?}"
        );
    }

    // ------------------------------------------------------- downloads

    /// How the test server answers one request.
    #[derive(Clone, Copy)]
    enum Reply {
        /// Honours `Range`; sends at most this many body bytes, then hangs up.
        Range(Option<usize>),
        /// Ignores `Range`: the whole file, `200`.
        Whole,
        /// `206` starting at the wrong byte.
        WrongRange,
        /// `200` with one byte more than the file.
        TooLong,
    }

    /// A one-file HTTP server on 127.0.0.1: request `i` gets `plan[i]`. Returns
    /// the URL and each request's `Range` header.
    fn serve(data: Vec<u8>, plan: Vec<Reply>) -> (String, std::sync::Arc<Mutex<Vec<Option<String>>>>) {
        use std::io::{BufRead, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/download/f", l.local_addr().unwrap());
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for reply in plan {
                let Ok((mut c, _)) = l.accept() else { return };
                let mut range = None;
                let mut r = BufReader::new(c.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        range = Some(v.trim().trim_end_matches('-').to_string());
                    }
                }
                seen2.lock().unwrap().push(range.clone());
                let from: usize = range.as_deref().map_or(0, |v| v.parse().unwrap());
                let total = data.len();
                let (head, body): (String, Vec<u8>) = match reply {
                    Reply::Range(cut) if from > 0 => {
                        let body = &data[from..];
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\ncontent-length: {}\r\ncontent-range: bytes {from}-{}/{total}\r\n",
                            body.len(),
                            total - 1
                        );
                        (head, body[..cut.unwrap_or(body.len()).min(body.len())].to_vec())
                    }
                    Reply::Range(cut) => (format!("HTTP/1.1 200 OK\r\ncontent-length: {total}\r\n"), data[..cut.unwrap_or(total).min(total)].to_vec()),
                    Reply::Whole => (format!("HTTP/1.1 200 OK\r\ncontent-length: {total}\r\n"), data.clone()),
                    Reply::WrongRange => (
                        format!("HTTP/1.1 206 Partial Content\r\ncontent-length: {total}\r\ncontent-range: bytes 0-{}/{total}\r\n", total - 1),
                        data.clone(),
                    ),
                    Reply::TooLong => {
                        let mut b = data.clone();
                        b.push(0);
                        (format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n", b.len()), b)
                    }
                };
                let _ = c.write_all(format!("{head}connection: close\r\n\r\n").as_bytes());
                let _ = c.write_all(&body);
                let _ = c.flush();
            }
        });
        (url, seen)
    }

    fn test_data() -> Vec<u8> {
        (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect()
    }

    const NO_WAIT: [Duration; 2] = [Duration::ZERO, Duration::ZERO];

    #[tokio::test]
    async fn a_cut_download_continues_where_it_stopped() {
        let data = test_data();
        let (url, seen) = serve(data.clone(), vec![Reply::Range(Some(100_000)), Reply::Range(Some(50_000)), Reply::Range(None)]);
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("f");
        fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &NO_WAIT).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert_eq!(*seen.lock().unwrap(), vec![None, Some("100000".into()), Some("150000".into())]);
    }

    #[tokio::test]
    async fn a_cut_download_is_kept_for_the_next_check() {
        let data = test_data();
        let (url, _) = serve(data.clone(), vec![Reply::Range(Some(70_000))]);
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("f");
        let e = fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap_err();
        assert!(format!("{e:#}").contains("the download stopped at 0.1 of 0.3 MB (continues from there next time)"), "{e:#}");
        assert!(!is_bad_download(&e));
        assert_eq!(fs::read(&dest).unwrap(), data[..70_000]);
        // The next check (another process, say) continues it.
        let (url, seen) = serve(data.clone(), vec![Reply::Range(None)]);
        fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert_eq!(*seen.lock().unwrap(), vec![Some("70000".into())]);
    }

    #[tokio::test]
    async fn a_server_that_ignores_the_range_starts_over() {
        let data = test_data();
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("f");
        fs::write(&dest, &data[..1000]).unwrap();
        let (url, seen) = serve(data.clone(), vec![Reply::Whole]);
        fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert_eq!(*seen.lock().unwrap(), vec![Some("1000".into())]);
    }

    #[tokio::test]
    async fn a_wrong_range_or_a_long_body_empties_the_file() {
        let data = test_data();
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("f");
        fs::write(&dest, &data[..1000]).unwrap();
        let (url, _) = serve(data.clone(), vec![Reply::WrongRange, Reply::TooLong, Reply::Range(None)]);
        let e = fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap_err();
        assert!(format!("{e:#}").contains("wrong part of the file"), "{e:#}");
        assert_eq!(fs::metadata(&dest).unwrap().len(), 0);
        let e = fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap_err();
        assert!(format!("{e:#}").contains("larger than the manifest"), "{e:#}");
        assert_eq!(fs::metadata(&dest).unwrap().len(), 0);
        fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
    }

    #[tokio::test]
    async fn a_whole_file_already_there_fetches_nothing() {
        let data = test_data();
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("f");
        fs::write(&dest, &data).unwrap();
        // Nothing listens here: a request would fail.
        fetch_resuming(&download_client(), "http://127.0.0.1:9/download/f", data.len() as u64, &dest, &[]).await.unwrap();
        // A longer file is emptied first.
        fs::write(&dest, [&data[..], &[1, 2, 3]].concat()).unwrap();
        let (url, seen) = serve(data.clone(), vec![Reply::Range(None)]);
        fetch_resuming(&download_client(), &url, data.len() as u64, &dest, &[]).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert_eq!(*seen.lock().unwrap(), vec![None]);
    }

    #[test]
    fn content_ranges() {
        assert_eq!(content_range("bytes 1000-1999/24900480"), Some((1000, 1999, 24900480)));
        for bad in ["", "bytes */100", "bytes 1-2", "items 1-2/3", "bytes a-2/3"] {
            assert_eq!(content_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_failed_check_is_retried_in_an_hour_but_a_bad_download_waits_a_day() {
        assert_eq!(next_check_secs(86400, false, false), 86400);
        assert_eq!(next_check_secs(86400, true, false), 3600);
        assert_eq!(next_check_secs(86400, true, true), 86400);
        // Lab: checking more often than hourly stays as it is.
        assert_eq!(next_check_secs(60, true, false), 60);
        let e: anyhow::Error = BadDownload("the download doesn't match".into()).into();
        assert!(is_bad_download(&e.context("checking")));
        assert!(!is_bad_download(&anyhow::anyhow!("HTTP 502")));
    }

    #[test]
    fn other_versions_partials_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("sparepact-agent");
        let keep = staging_path(&exe, "1.2.3");
        for f in [".sparepact-agent-1.2.2.download", ".sparepact-agent-1.2.1.download.exe", "sparepact-agent", "sparepact-agent.prev", "other.download"] {
            fs::write(d.path().join(f), b"x").unwrap();
        }
        fs::write(&keep, b"partial").unwrap();
        remove_other_partials(&exe, &keep);
        let mut left: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(left, [".sparepact-agent-1.2.3.download", "other.download", "sparepact-agent", "sparepact-agent.prev"]);
    }

    #[test]
    fn a_failed_check_says_when_it_tries_again() {
        let d = tempfile::tempdir().unwrap();
        Status::change(d.path(), |s| {
            s.checked_at = Some(1000);
            s.error = Some("the download stopped at 12.3 of 24.9 MB (continues from there next time)".into());
            s.retry_at = Some(1000 + 3600);
        });
        let lines = describe(d.path(), &Mode::Auto, "https://c.example", 1060);
        assert!(
            lines.iter().any(|l| l == "! couldn't check for updates: the download stopped at 12.3 of 24.9 MB (continues from there next time) · trying again in 59 min"),
            "{lines:?}"
        );
    }

    fn refused(status: u16) -> anyhow::Error {
        crate::coord::Refused { method: "POST".into(), path: "/v0/checkin".into(), status, msg: String::new(), body: vec![] }.into()
    }

    /// An outage or a busy coordinator never skips a version for good, also
    /// when health answers; a refusal of this version does.
    #[test]
    fn only_this_versions_own_fault_skips_it_for_good() {
        let unverified = || crate::coord::Unverified { method: "POST".into(), path: "/v0/checkin".into(), status: 200, why: "x".into() }.into();
        let window = confirm_within_secs();
        for (e, fault) in [(refused(500), false), (refused(503), false), (refused(429), false), (unverified(), false), (refused(400), true), (refused(401), true), (anyhow::anyhow!("unexpected response"), true)] {
            let d = tempfile::tempdir().unwrap();
            Status::change(d.path(), |s| {
                s.pending = Some(Pending { from: "1.0.0".into(), to: VERSION.into(), at: 0, starts: 1, failed_checkins: 0, at_fault: false })
            });
            for _ in 0..unreachable_fails() {
                checkin_failed(d.path(), &e);
            }
            let p = Status::load(d.path()).pending.unwrap();
            let want = if fault { Unconfirmed::Undo } else { Unconfirmed::UndoRetry };
            assert_eq!(unconfirmed(&p, window + 1, true), want, "{e:#}");
            assert_eq!(unconfirmed(&p, window + 1, false), Unconfirmed::UndoRetry, "{e:#}");
        }
    }

    #[test]
    fn the_networks_minimum_overrides_a_skip_once_a_day() {
        let day = check_every_secs();
        let mut s = Status { undone: Some(Done { from: "99.0.0".into(), to: VERSION.into(), at: 1000, retry_after: None }), ..Status::default() };
        assert_eq!(skipped(&s, 1000 + 100 * day).as_deref(), Some("99.0.0"));
        s.min_version = Some(VERSION.into());
        assert_eq!(skipped(&s, 1000 + 100 * day).as_deref(), Some("99.0.0"), "at the minimum: no need");
        s.min_version = Some("99.0.0".into());
        assert_eq!(skipped(&s, 1000 + day - 1).as_deref(), Some("99.0.0"));
        assert_eq!(skipped(&s, 1000 + day), None);
    }

    /// Only the coordinator's own signed answer says it's up.
    #[tokio::test]
    async fn a_login_page_that_says_ok_is_not_the_coordinator() {
        use axum::{Router, http::HeaderMap, routing::get};
        let key = sparepact_protocol::auth::DeviceKey::generate();
        let (genuine, k) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), key.device_id());
        let key = std::sync::Arc::new(key);
        let g = genuine.clone();
        let app = Router::new().route("/v0/health", get(move |h: HeaderMap| {
            let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
            let body = br#"{"status":"ok"}"#.to_vec();
            use sparepact_protocol::auth::{HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE};
            let sig = key.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), "GET", "/v0/health", 200, &body);
            let sig = if g.load(std::sync::atomic::Ordering::SeqCst) { sig } else { "00".repeat(64) };
            async move { ([(HDR_RESPONSE_SIGNATURE, sig)], body) }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        let d = tempfile::tempdir().unwrap();
        let created = sparepact_protocol::AccountCreated { account_id: "a".repeat(32), device_id: "d".repeat(64) };
        let dev = crate::setup::NewDevice { name: "x".into(), can_backup: false, donates: true, donate_bytes: 1 };
        let mut cfg = crate::setup::config(&base, &created, &dev.registration(), 1);
        cfg.coordinator_key = Some(k);
        let state = crate::state::State::create(&d.path().join("s"), cfg, &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        assert!(!coordinator_up(&state).await);
        genuine.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(coordinator_up(&state).await);
    }

    /// R3-F1: whatever is served as the manifest or its signature, only a
    /// little of it is read. The body here never ends.
    #[tokio::test]
    async fn an_endless_manifest_is_given_up_at_once() {
        use axum::{Router, body::Body, routing::get};
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let endless = |sent: std::sync::Arc<std::sync::atomic::AtomicUsize>| {
            Body::from_stream(futures::stream::repeat_with(move || {
                sent.fetch_add(16 * 1024, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, std::io::Error>(vec![b' '; 16 * 1024])
            }))
        };
        for bad in ["manifest", "signature"] {
            let (a, b) = (sent.clone(), sent.clone());
            let app = Router::new()
                .route("/download/manifest.json", get(move || async move { if bad == "manifest" { endless(a) } else { Body::from("{}") } }))
                .route("/download/manifest.json.minisig", get(move || async move { if bad == "signature" { endless(b) } else { Body::from("x") } }));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", l.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(l, app).await });
            let r = tokio::time::timeout(Duration::from_secs(10), fetch_manifest(&base, &[test_key()])).await.expect("given up");
            assert!(format!("{:#}", r.unwrap_err()).contains("longer than"), "{bad}");
            server.abort();
        }
        // What the sockets buffered, not what a slow reader would take.
        assert!(sent.load(std::sync::atomic::Ordering::SeqCst) < 32 << 20);
    }
}

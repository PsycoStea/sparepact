//! `sparepact-agent removed-helper`: the privileged half of a removal's
//! uninstall on Linux (deb) and macOS (pkg) (account control P3,
//! docs/research/account-control-p3.md). It runs as root from a root-owned
//! copy of this program (`/usr/bin`, or inside `/Applications/Sparepact.app`),
//! never the copy in the user's folders, which updates itself.
//!
//! The rules:
//! - **Only the signature counts.** What woke it (an exit code, a watched
//!   file) proves nothing. It checks the user's `uninstall.request` against
//!   the key built in, or an override only root can write, never the key in
//!   the user's `config.json`.
//! - **It never follows the user's files as root.** They are read with
//!   `O_NOFOLLOW` and only if that user owns them; everything the user owns
//!   is deleted *as the user* (`remove-own-files`, run through `runuser` or
//!   `sudo -u`), so a symlink can only point the user at their own files.
//! - **Shared parts stay while anyone else uses them.** If another user on
//!   this machine runs Sparepact, only this user's service is removed; the
//!   package (deb) or the app (macOS) stays.

use std::{
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};
use sparepact_protocol::{RemovalInstruction, removal_kind, uninstall};

/// Largest file the helper reads from the user's folder.
const MAX_READ: u64 = 64 * 1024;

/// The user whose Sparepact is removed.
#[derive(Clone, Debug)]
pub struct Target {
    pub user: String,
    pub uid: u32,
    pub home: PathBuf,
    pub state: PathBuf,
}

impl Target {
    /// `user`'s entry in the password database; `state` defaults to the
    /// agent's default folder in their home.
    pub fn of(user: &str, state: Option<&Path>) -> Result<Target> {
        let (uid, home) = passwd(user)?;
        if uid == 0 {
            bail!("refusing to act for root");
        }
        let state = match state {
            Some(s) => s.to_path_buf(),
            None if cfg!(target_os = "macos") => home.join("Library/Application Support/sparepact"),
            None => home.join(".local/share/sparepact"),
        };
        Ok(Target { user: user.to_string(), uid, home, state })
    }
}

fn passwd(user: &str) -> Result<(u32, PathBuf)> {
    use std::ffi::{CStr, CString};
    let name = CString::new(user).context("a user name with a NUL")?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        bail!("no user {user:?}");
    }
    let home = unsafe { CStr::from_ptr(pw.pw_dir) }.to_string_lossy().into_owned();
    Ok((pw.pw_uid, PathBuf::from(home)))
}

/// A regular file owned by `uid`, opened without following a symlink.
pub fn read_owned(path: &Path, uid: u32) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {} (a symlink is refused)", path.display()))?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("{} isn't a regular file", path.display());
    }
    if m.uid() != uid {
        bail!("{} isn't owned by the user", path.display());
    }
    if m.len() > MAX_READ {
        bail!("{} is too large", path.display());
    }
    let mut v = Vec::new();
    f.take(MAX_READ).read_to_end(&mut v)?;
    Ok(v)
}

/// The key to trust: the override at `path` if it exists (it must be a
/// regular file owned by root in a root-owned folder, neither writable by
/// anyone else), otherwise the built-in one.
pub fn trusted_key(path: &Path) -> Result<String> {
    let m = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return uninstall::trusted_key(None).map_err(anyhow::Error::msg),
        r => r?,
    };
    let root_only = |m: &std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
    if !m.is_file() || !root_only(&m) {
        bail!("{}: must be a regular file owned by root and writable only by root", path.display());
    }
    let parent = path.parent().context("no parent folder")?;
    let pm = std::fs::symlink_metadata(parent)?;
    if !pm.is_dir() || !root_only(&pm) {
        bail!("{}: must be a folder owned by root and writable only by root", parent.display());
    }
    let text = std::fs::read_to_string(path)?;
    uninstall::trusted_key(Some(&text)).map_err(anyhow::Error::msg)
}

/// The checked instruction in the user's state folder.
pub fn verify(t: &Target, key: &str) -> Result<RemovalInstruction> {
    let config = read_owned(&t.state.join("config.json"), t.uid)?;
    let request = read_owned(&t.state.join(uninstall::REQUEST_FILE), t.uid)?;
    let device = uninstall::device_id_in(&config).map_err(anyhow::Error::msg)?;
    uninstall::check_request(&request, &device, key, crate::daemon::now_secs()).map_err(anyhow::Error::msg)
}

/// Runs this (root-owned) program as the user to delete what they own.
fn remove_own_files_as_user(t: &Target, kind: &str) -> Result<()> {
    let me = std::env::current_exe()?;
    let mut c = if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/sudo");
        c.args(["-u", &t.user, "-H", "--"]);
        c
    } else {
        let mut c = Command::new("runuser");
        c.args(["-u", &t.user, "--"]);
        c
    };
    c.arg(&me).args(["remove-own-files", "--kind", kind, "--home"]).arg(&t.home).arg("--agent-state").arg(&t.state);
    let st = c.env_clear().env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").status().context("starting the removal as the user")?;
    if !st.success() {
        bail!("removing the user's Sparepact files failed ({st})");
    }
    Ok(())
}

// ---------------------------------------------------------------- Linux (deb)

/// The deb unit's `ExecStopPost=+… removed-helper <user>`: acts only when the
/// agent stopped with [`uninstall::EXIT_REMOVED`] (systemd's `EXIT_CODE` and
/// `EXIT_STATUS`) and the request verifies.
pub fn run_deb(user: &str, override_key: &Path) -> Result<()> {
    let exited = std::env::var("EXIT_CODE").is_ok_and(|c| c == "exited");
    if !exited || std::env::var("EXIT_STATUS").ok() != Some(uninstall::EXIT_REMOVED.to_string()) {
        return Ok(());
    }
    let t = Target::of(user, None)?;
    let r = verify(&t, &trusted_key(override_key)?)?;
    println!("Sparepact: {user}'s device was removed ({}): uninstalling", r.kind);
    remove_own_files_as_user(&t, &r.kind)?;
    let unit = format!("sparepact-agent@{user}.service");
    let others = other_deb_users(Path::new(WANTS), user);
    if !others.is_empty() {
        // Others still use the package: only this user's service goes.
        run(Command::new("systemctl").args(["disable", &unit]))?;
        println!("Sparepact: kept the package for {} other user(s); {unit} disabled", others.len());
        return Ok(());
    }
    let pkgs = installed(&["sparepact", "sparepact-agent"]);
    if pkgs.is_empty() {
        return Ok(());
    }
    // Outside this unit: the package's prerm stops sparepact-agent@*, which
    // would end a purge started from inside it.
    let mut c = Command::new("systemd-run");
    c.args(["--no-block", "--collect", "--unit=sparepact-uninstall", "--description=Sparepact removes itself"])
        .args(["--setenv=DEBIAN_FRONTEND=noninteractive", "--setenv=SPAREPACT_REMOVED=1", "apt-get", "-o", "DPkg::Lock::Timeout=900", "-y", "purge"])
        .args(&pkgs);
    run(&mut c)?;
    println!("Sparepact: purging {}", pkgs.join(" "));
    Ok(())
}

const WANTS: &str = "/etc/systemd/system/multi-user.target.wants";

/// Other users with an enabled `sparepact-agent@<user>` unit.
pub fn other_deb_users(wants: &Path, me: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(wants) else { return vec![] };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_prefix("sparepact-agent@")?.strip_suffix(".service").map(str::to_string)
        })
        .filter(|u| u != me)
        .collect();
    v.sort();
    v
}

fn installed(pkgs: &[&str]) -> Vec<String> {
    pkgs.iter()
        .filter(|p| {
            Command::new("dpkg-query")
                .args(["-W", "-f", "${Status}", p])
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).ends_with(" installed"))
        })
        .map(|p| p.to_string())
        .collect()
}

fn run(c: &mut Command) -> Result<()> {
    let st = c.status().with_context(|| format!("starting {c:?}"))?;
    if !st.success() {
        bail!("{c:?} failed ({st})");
    }
    Ok(())
}

// ---------------------------------------------------------------- macOS (pkg)

/// The LaunchDaemon's label for `uid` (one per user who installed).
pub fn mac_daemon_label(uid: u32) -> String {
    format!("org.sparepact.uninstall.{uid}")
}

/// Where the Mac's override key lives (root-owned).
pub const MAC_OVERRIDE: &str = "/Library/Application Support/Sparepact/coordinator.pub";
/// And Linux's.
pub const DEB_OVERRIDE: &str = "/etc/sparepact/coordinator.pub";

/// The LaunchDaemon's `removed-helper --user U --state S`: woken when the
/// user's `uninstall.request` changes. Does nothing unless it verifies.
pub fn run_mac(user: &str, state: Option<&Path>, override_key: &Path) -> Result<()> {
    let t = Target::of(user, state)?;
    if std::fs::symlink_metadata(t.state.join(uninstall::REQUEST_FILE)).is_err() {
        return Ok(());
    }
    let r = verify(&t, &trusted_key(override_key)?)?;
    println!("Sparepact: {user}'s device was removed ({}): uninstalling", r.kind);
    let uid = t.uid.to_string();
    // The service first (as root: no file of the user's is touched).
    // (Fails harmlessly when the user isn't signed in: no session to stop.)
    let _ = Command::new("launchctl").args(["bootout", &format!("gui/{uid}/{}", crate::uninstall::LABEL)]).output();
    remove_own_files_as_user(&t, &r.kind)?;
    let others = other_mac_users(Path::new("/Users"), &t.home);
    if others.is_empty() {
        let _ = std::fs::remove_dir_all(crate::uninstall::APP);
        let _ = Command::new("pkgutil").args(["--forget", crate::uninstall::PKG_ID]).output();
    } else {
        println!("Sparepact: kept {} for {} other account(s)", crate::uninstall::APP, others.len());
    }
    // Last: this daemon itself (booting it out ends this process).
    let label = mac_daemon_label(t.uid);
    let _ = std::fs::remove_file(format!("/Library/LaunchDaemons/{label}.plist"));
    let _ = Command::new("launchctl").args(["bootout", &format!("system/{label}")]).status();
    Ok(())
}

/// Other accounts on this Mac that may use Sparepact (its LaunchAgent is
/// there). In doubt (a folder that can't be read), an account counts as
/// using it: the shared app is kept rather than taken from someone.
pub fn other_mac_users(users: &Path, my_home: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(users) else { return vec![users.to_path_buf()] };
    rd.flatten()
        .map(|e| e.path())
        // Account folders only: not /Users/Shared, nor dot-files (.localized).
        .filter(|h| h != my_home && std::fs::symlink_metadata(h).is_ok_and(|m| m.is_dir()))
        .filter(|h| h.file_name().and_then(|n| n.to_str()).is_some_and(|n| n != "Shared" && !n.starts_with('.')))
        .filter(|h| {
            match std::fs::symlink_metadata(h.join("Library/LaunchAgents").join(format!("{}.plist", crate::uninstall::LABEL))) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => true,
            }
        })
        .collect()
}

/// `remove-own-files` (run as the user by the helper): what Sparepact keeps
/// in the user's own folders. The state folder only for a deleted account.
pub fn remove_own_files(kind: &str, home: &Path, state: &Path) -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        bail!("remove-own-files runs as the user, never as root");
    }
    let mut paths = crate::uninstall::own_files(home);
    if kind == removal_kind::ACCOUNT_DELETED {
        paths.push(state.to_path_buf());
    }
    for p in paths {
        let r = match std::fs::symlink_metadata(&p) {
            Err(_) => continue,
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
            Ok(_) => std::fs::remove_file(&p),
        };
        match r {
            Ok(()) => println!("removed {}", p.display()),
            Err(e) => eprintln!("couldn't remove {}: {e}", p.display()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::auth::DeviceKey;

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    #[test]
    fn reads_only_the_users_own_regular_files() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("config.json");
        std::fs::write(&f, b"{}").unwrap();
        assert_eq!(read_owned(&f, me()).unwrap(), b"{}");
        assert!(read_owned(&f, me() + 1).is_err(), "another owner");
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read_owned(&link, me()).is_err(), "a symlink is never followed");
        assert!(read_owned(d.path(), me()).is_err(), "a folder");
    }

    fn target(dir: &Path) -> Target {
        Target { user: "u".into(), uid: me(), home: dir.to_path_buf(), state: dir.join("state") }
    }

    #[test]
    fn a_key_planted_in_the_config_does_nothing() {
        let d = tempfile::tempdir().unwrap();
        let t = target(d.path());
        std::fs::create_dir_all(&t.state).unwrap();
        let dev = DeviceKey::generate().device_id();
        // The user plants their own key and an instruction signed with it.
        let planted = DeviceKey::generate();
        std::fs::write(t.state.join("config.json"), format!(r#"{{"device_id":"{dev}","coordinator_key":"{}"}}"#, planted.device_id())).unwrap();
        let r = planted.sign_removal(&dev, removal_kind::ACCOUNT_DELETED, crate::daemon::now_secs());
        std::fs::write(t.state.join(uninstall::REQUEST_FILE), serde_json::to_vec(&r).unwrap()).unwrap();
        let real = DeviceKey::generate();
        assert!(verify(&t, &real.device_id()).is_err(), "the trusted key, not the config's");
        // The control: the coordinator's own instruction passes.
        let good = real.sign_removal(&dev, removal_kind::REMOVED, crate::daemon::now_secs());
        std::fs::write(t.state.join(uninstall::REQUEST_FILE), serde_json::to_vec(&good).unwrap()).unwrap();
        assert_eq!(verify(&t, &real.device_id()).unwrap(), good);
        // A request swapped for a symlink to a genuine one elsewhere: refused.
        let elsewhere = d.path().join("elsewhere");
        std::fs::rename(t.state.join(uninstall::REQUEST_FILE), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, t.state.join(uninstall::REQUEST_FILE)).unwrap();
        assert!(verify(&t, &real.device_id()).is_err());
    }

    #[test]
    fn an_override_key_must_be_roots_alone() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(trusted_key(&d.path().join("none.pub")).unwrap(), uninstall::PRODUCTION_COORDINATOR_KEY);
        // Written by this (non-root) test user: refused, never a fallback.
        let p = d.path().join("coordinator.pub");
        std::fs::write(&p, "ab".repeat(32)).unwrap();
        if me() != 0 {
            assert!(trusted_key(&p).is_err());
        }
    }

    #[test]
    fn other_users_keep_the_package() {
        let d = tempfile::tempdir().unwrap();
        for n in ["sparepact-agent@ann.service", "sparepact-agent@bob.service", "other.service"] {
            std::fs::write(d.path().join(n), b"").unwrap();
        }
        assert_eq!(other_deb_users(d.path(), "ann"), ["bob"]);
        assert!(other_deb_users(&d.path().join("missing"), "ann").is_empty());
        std::fs::remove_file(d.path().join("sparepact-agent@bob.service")).unwrap();
        assert!(other_deb_users(d.path(), "ann").is_empty());
    }

    #[test]
    fn other_mac_accounts_keep_the_app() {
        let d = tempfile::tempdir().unwrap();
        let (ann, bob) = (d.path().join("ann"), d.path().join("bob"));
        for h in [&ann, &bob] {
            std::fs::create_dir_all(h.join("Library/LaunchAgents")).unwrap();
        }
        std::fs::write(bob.join("Library/LaunchAgents/org.sparepact.agent.plist"), b"").unwrap();
        assert_eq!(other_mac_users(d.path(), &ann), std::slice::from_ref(&bob));
        assert!(other_mac_users(d.path(), &bob).is_empty());
        // Not accounts: a dot-file and Shared.
        std::fs::write(d.path().join(".localized"), b"").unwrap();
        std::fs::create_dir_all(d.path().join("Shared/Library")).unwrap();
        assert!(other_mac_users(d.path(), &bob).is_empty(), "only real account folders count");
        // In doubt, the app stays: /Users unreadable counts as someone else.
        assert_eq!(other_mac_users(&d.path().join("missing"), &ann).len(), 1);
        if me() != 0 {
            // A home whose Library can't be read: counted as using it.
            let carol = d.path().join("carol");
            std::fs::create_dir_all(carol.join("Library")).unwrap();
            std::fs::set_permissions(carol.join("Library"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
            assert!(other_mac_users(d.path(), &bob).contains(&carol));
            std::fs::set_permissions(carol.join("Library"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn the_user_side_keeps_the_state_unless_the_account_is_deleted() {
        if me() == 0 {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let state = d.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        // A link the user planted from their folder to a "system" folder:
        // removed as a link, the folder it points at stays.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("sentinel"), b"x").unwrap();
        let own = crate::uninstall::own_files(d.path());
        std::fs::create_dir_all(own[0].parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.path(), &own[0]).unwrap();
        remove_own_files(removal_kind::REMOVED, d.path(), &state).unwrap();
        assert!(state.exists(), "a plain removal keeps the account's folder");
        assert!(std::fs::symlink_metadata(&own[0]).is_err(), "the link is gone");
        assert!(outside.path().join("sentinel").exists(), "what it pointed at is not");
        remove_own_files(removal_kind::ACCOUNT_DELETED, d.path(), &state).unwrap();
        assert!(!state.exists());
    }
}

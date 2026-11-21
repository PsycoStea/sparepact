//! `sparepact-agent uninstall`: removes what the Mac `.pkg` installed
//! (docs/research/mac-pkg-and-docker.md, "Uninstall"). The state folder
//! (settings, keys, donated pieces) stays; leaving the network is `leave`.

use std::path::Path;

use anyhow::{Result, bail};

/// The LaunchAgent the `.pkg` writes (packaging/mac/postinstall).
pub const LABEL: &str = "org.sparepact.agent";
/// The app shortcut, shared by every account on the Mac.
pub const APP: &str = "/Applications/Sparepact.app";
/// The package's receipt (`pkgutil --pkgs`).
pub const PKG_ID: &str = "org.sparepact.pkg";
/// Launch Services' tool, to forget the app once it's deleted.
#[cfg(target_os = "macos")]
const LSREGISTER: &str =
    "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
/// The desktop app's identifier (crates/sparepact-desktop/tauri.conf.json),
/// which names its folders in the account's Library.
pub const DESKTOP_ID: &str = "org.sparepact.desktop";
/// The desktop app's process name (`Contents/MacOS/sparepact-desktop`).
pub const DESKTOP_EXE: &str = "sparepact-desktop";
/// The LaunchAgent that starts the app's menu-bar icon at login
/// (`sparepact-desktop --tray`, written by the `.pkg` from 0.2.46).
pub const DESKTOP_LABEL: &str = "org.sparepact.desktop";

/// What the desktop app's window leaves in an account's Library: its log,
/// the WebKit data (the agent's login cookie), caches, saved window state.
/// None of it is the agent's state.
pub fn desktop_leftovers(home: &Path) -> Vec<std::path::PathBuf> {
    let lib = home.join("Library");
    let mut v: Vec<_> = ["Logs", "WebKit", "Caches", "HTTPStorages", "Application Support"]
        .iter()
        .map(|d| lib.join(d).join(DESKTOP_ID))
        .collect();
    v.push(lib.join("HTTPStorages").join(format!("{DESKTOP_ID}.binarycookies")));
    v.push(lib.join("Saved Application State").join(format!("{DESKTOP_ID}.savedState")));
    v.push(lib.join("Preferences").join(format!("{DESKTOP_ID}.plist")));
    v
}

/// What Sparepact keeps in the user's own folders, besides the state folder
/// (account-control-p3.md): the uninstall helper deletes these as the user.
/// macOS: the LaunchAgent, the agent and its logs, the window's data. Not
/// `Application Support/Sparepact` itself: on a case-insensitive disk it is
/// the same folder as the state folder (`…/sparepact`).
pub fn own_files(home: &Path) -> Vec<std::path::PathBuf> {
    if cfg!(target_os = "macos") {
        let mut v = vec![
            home.join("Library/LaunchAgents").join(format!("{LABEL}.plist")),
            home.join("Library/LaunchAgents").join(format!("{DESKTOP_LABEL}.plist")),
            home.join("Library/Application Support/Sparepact/bin"),
            home.join("Library/Logs/Sparepact"),
        ];
        v.extend(desktop_leftovers(home));
        v
    } else {
        // The desktop app's folders (Tauri: data, cache, config).
        [".local/share", ".cache", ".config"].iter().map(|d| home.join(d).join(DESKTOP_ID)).collect()
    }
}

/// How this setup is removed, for a device whose removal no helper can
/// carry out (decision D3): one line with the exact command where we know
/// it, for the app's Home and `status`.
pub fn how_to_remove() -> String {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "sparepact-agent".into());
    let package = std::env::var("SPAREPACT_PACKAGE").unwrap_or_default();
    if package == "docker" {
        return "Remove this container and its volume (docker rm -f <container>, then docker volume rm <volume>).".into();
    }
    if package == "deb" {
        return "Remove it with: sudo apt purge sparepact-agent sparepact".into();
    }
    if cfg!(windows) {
        return "Remove it in Settings → Apps → Installed apps → Sparepact → Uninstall.".into();
    }
    if cfg!(target_os = "macos") && exe.contains("/Library/Application Support/Sparepact/bin/") {
        return format!("Remove it with: \"{exe}\" uninstall");
    }
    let unit = dirs::config_dir().map(|c| c.join("systemd/user/sparepact-agent.service"));
    if cfg!(target_os = "linux") && unit.as_ref().is_some_and(|u| u.exists()) {
        return format!("Remove it with: systemctl --user disable --now sparepact-agent && rm \"{exe}\"");
    }
    format!("Stop the service you set up for it, then delete {exe}.")
}

#[cfg(target_os = "macos")]
pub fn run(state: &Path) -> Result<()> {
    use std::{
        fs,
        process::{Command, Stdio},
    };

    use anyhow::Context;

    let home = dirs::home_dir().context("no home folder")?;
    let plist = home.join("Library/LaunchAgents").join(format!("{LABEL}.plist"));
    let bin = home.join("Library/Application Support/Sparepact/bin");
    let logs = home.join("Library/Logs/Sparepact");
    let receipt = Command::new("pkgutil").args(["--pkg-info", PKG_ID]).output().is_ok_and(|o| o.status.success());
    if !plist.exists() && !bin.exists() && !Path::new(APP).exists() && !receipt {
        bail!("Sparepact isn't installed for this account (no {}, no {})", plist.display(), bin.display());
    }

    let uid = String::from_utf8(Command::new("id").arg("-u").output()?.stdout)?.trim().to_string();
    // The window first (its data folders go below, and it would only show
    // "isn't running" once the service stops); then the service, which
    // fails harmlessly if it isn't loaded.
    let running = || {
        Command::new("pgrep").args(["-x", "-U", &uid, DESKTOP_EXE]).output().is_ok_and(|o| o.status.success())
    };
    if running() {
        let _ = Command::new("pkill").args(["-x", "-U", &uid, DESKTOP_EXE]).status();
        for _ in 0..50 {
            if !running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        println!("closed the Sparepact window");
    }
    let service = plist.exists() || bin.exists() || logs.exists();
    // (Its "Boot-out failed: 3: No such process" when nothing runs isn't news.)
    let _ = Command::new("launchctl")
        .args(["bootout", &format!("gui/{uid}/{LABEL}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if plist.exists() {
        fs::remove_file(&plist).with_context(|| format!("removing {}", plist.display()))?;
    }
    // The menu-bar icon's login item (not kept alive, so no boot-out needed).
    let icon_plist = home.join("Library/LaunchAgents").join(format!("{DESKTOP_LABEL}.plist"));
    if icon_plist.exists() {
        fs::remove_file(&icon_plist).with_context(|| format!("removing {}", icon_plist.display()))?;
    }
    for d in [&bin, &logs] {
        if d.exists() {
            fs::remove_dir_all(d).with_context(|| format!("removing {}", d.display()))?;
        }
    }
    if service {
        println!("stopped and removed the service, the program ({}) and its logs", bin.display());
    }
    let mut window = false;
    for p in desktop_leftovers(&home) {
        let gone = if p.is_dir() { fs::remove_dir_all(&p) } else if p.exists() { fs::remove_file(&p) } else { continue };
        gone.with_context(|| format!("removing {}", p.display()))?;
        window = true;
    }
    if window {
        println!("removed the Sparepact window's data and log");
    }

    if Path::new(APP).exists() || receipt {
        // macOS's own administrator window, not `sudo`: it takes any admin's
        // name and password, so it works from a standard account too (sudo
        // only takes this account's password, and only if it's an admin).
        println!("removing {APP} needs an administrator: macOS asks for an admin's name and password");
        // And this account's removal helper (account-control-p3.md).
        let helper = format!("org.sparepact.uninstall.{uid}");
        let script = format!(
            "do shell script \"/bin/launchctl bootout system/{helper} >/dev/null 2>&1; /bin/rm -f '/Library/LaunchDaemons/{helper}.plist'; /bin/rm -rf '{APP}'; /usr/sbin/pkgutil --forget {PKG_ID} >/dev/null 2>&1; exit 0\" with administrator privileges"
        );
        // Its own error text ("execution error: User cancelled. (-128)") stays
        // out of the output; the line below says what happened.
        let out = Command::new("osascript").args(["-e", &script]).stdin(Stdio::null()).output();
        let cancelled = out.as_ref().is_ok_and(|o| String::from_utf8_lossy(&o.stderr).contains("(-128)"));
        let ok = out.is_ok_and(|o| o.status.success());
        if ok && !Path::new(APP).exists() {
            // Launch Services would keep listing the deleted app otherwise.
            let _ = Command::new(LSREGISTER).args(["-u", APP]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            println!("removed {APP}");
        } else {
            let why = if cancelled { "cancelled, so it's still there" } else { "not removed" };
            println!("{APP}: {why}; run this again, or an administrator can do it in Terminal: sudo rm -rf {APP} && sudo pkgutil --forget {PKG_ID}");
        }
    }
    println!();
    println!("Kept: {} (your settings, keys and donated pieces).", state.display());
    println!("Delete it yourself once you've left the network (`leave`) and don't need it.");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn run(_state: &Path) -> Result<()> {
    if cfg!(windows) {
        bail!("on Windows, remove Sparepact in Settings → Apps → Installed apps");
    }
    if Path::new("/usr/lib/systemd/system/sparepact-agent@.service").exists() {
        bail!("installed from the .deb: remove it with `sudo apt remove sparepact-agent`");
    }
    bail!("this removes the Mac package; on Linux, stop and remove the service you set up");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_leftovers_stay_in_the_apps_own_folders() {
        let home = Path::new("/Users/someone");
        let v = desktop_leftovers(home);
        assert!(v.contains(&home.join("Library/WebKit/org.sparepact.desktop")));
        assert!(v.contains(&home.join("Library/Logs/org.sparepact.desktop")));
        assert!(v.contains(&home.join("Library/Caches/org.sparepact.desktop")));
        for p in &v {
            // Never the agent's state (Application Support/sparepact) or its
            // folders (Application Support/Sparepact, Logs/Sparepact): every
            // path is the app's identifier itself or a file named after it.
            let name = p.file_name().unwrap().to_str().unwrap();
            assert!(name == DESKTOP_ID || name.starts_with(&format!("{DESKTOP_ID}.")), "{}", p.display());
            assert_eq!(p.parent().unwrap().parent().unwrap(), home.join("Library"), "{}", p.display());
        }
    }
}

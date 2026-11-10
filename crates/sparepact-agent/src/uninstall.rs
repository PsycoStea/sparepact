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
        let script = format!(
            "do shell script \"/bin/rm -rf '{APP}'; /usr/sbin/pkgutil --forget {PKG_ID} >/dev/null 2>&1; exit 0\" with administrator privileges"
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

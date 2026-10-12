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

#[cfg(target_os = "macos")]
pub fn run(state: &Path) -> Result<()> {
    use std::{fs, process::Command};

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
    // Stops the service; fails harmlessly if it isn't loaded.
    let _ = Command::new("launchctl").args(["bootout", &format!("gui/{uid}/{LABEL}")]).status();
    if plist.exists() {
        fs::remove_file(&plist).with_context(|| format!("removing {}", plist.display()))?;
    }
    for d in [&bin, &logs] {
        if d.exists() {
            fs::remove_dir_all(d).with_context(|| format!("removing {}", d.display()))?;
        }
    }
    println!("stopped and removed the service, the program ({}) and its logs", bin.display());

    if Path::new(APP).exists() || receipt {
        println!("removing the app shortcut needs an administrator password:");
        let app = !Path::new(APP).exists() || Command::new("sudo").args(["rm", "-rf", APP]).status().is_ok_and(|s| s.success());
        let pkg = !receipt || Command::new("sudo").args(["pkgutil", "--forget", PKG_ID]).status().is_ok_and(|s| s.success());
        if app && pkg {
            println!("removed {APP}");
        } else {
            println!("not removed; to do it later: sudo rm -rf {APP} && sudo pkgutil --forget {PKG_ID}");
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

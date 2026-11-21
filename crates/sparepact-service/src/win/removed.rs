//! The service's half of a removal (account control P3,
//! docs/research/account-control-p3.md). The agent, removed by Sparepact
//! and done (acknowledged), writes `uninstall.request` and exits with
//! `EXIT_REMOVED`. The service then:
//!
//! 1. checks the request itself, against the coordinator key built in (or an
//!    administrator's override, `HKLM\Software\Sparepact\CoordinatorKey`),
//!    never the key in the user's `config.json`;
//! 2. deletes what the user owns (the agent's folder, the window's data, the
//!    shortcut, and for a deleted account the state folder) **as the user**,
//!    by running this program's `remove-own-files` with the user's token;
//! 3. starts the uninstaller detached with `/S /HELPER`. It stops and deletes
//!    this service, so the service never waits for it.

use std::{
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
};

use sparepact_protocol::uninstall::{REQUEST_FILE, check_request, device_id_in, trusted_key};

use super::{Log, Params, Result, account_of, launch, reg_get_in};
use crate::logic::{UNINSTALL_ARGS, command_line, own_paths};

/// What the installer records for the uninstaller (sparepact.nsi `OWN`).
const OWN_KEY: &str = r"Software\Sparepact";
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn own(name: &str) -> Result<String> {
    Ok(reg_get_in(OWN_KEY, name)?.unwrap_or_default())
}

/// A small regular file, its last component not followed if it is a link.
fn read_plain(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| format!("opening {}: {e}", path.display()))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > 64 * 1024 {
        return Err(format!("{} isn't a small regular file", path.display()));
    }
    let mut v = vec![];
    f.take(64 * 1024).read_to_end(&mut v).map_err(|e| e.to_string())?;
    Ok(v)
}

/// Steps 1-3 above. An error leaves everything installed (logged).
pub fn handle(log: &Log, p: &Params) -> Result<()> {
    let state = if p.state_path.is_empty() { PathBuf::from(own("StateDir")?) } else { PathBuf::from(&p.state_path) };
    if state.as_os_str().is_empty() {
        return Err("no state folder recorded: nothing checked, nothing removed".into());
    }
    let over = reg_get_in(OWN_KEY, "CoordinatorKey")?;
    let key = trusted_key(over.as_deref())?;
    let config = read_plain(&state.join("config.json"))?;
    let request = read_plain(&state.join(REQUEST_FILE))?;
    let device = device_id_in(&config)?;
    let r = check_request(&request, &device, &key)?;
    log.say(&format!("this device was removed by Sparepact ({}): uninstalling", r.kind));

    let paths = own_paths(&r.kind, &own("AgentDir")?, &own("AppDataDir")?, &own("Shortcut")?, &own("StartupShortcut")?, &state.to_string_lossy());
    if !paths.is_empty() {
        let (domain, user) = account_of(&p.user_sid)?;
        let full = launch::s4u_logon(&domain, &user).map_err(|e| e.to_string())?;
        let token = launch::filter_token(&full)?;
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut args = vec!["remove-own-files".to_string()];
        for p in &paths {
            args.push("--path".into());
            args.push(p.clone());
        }
        let line = command_line(&me.to_string_lossy(), &args);
        let (code, out) = launch::output(&token, &line, 120_000)?;
        log.say(&format!("removed as {user} (exit {code}): {}", out.trim().replace('\n', "; ")));
    }

    let dir = std::env::current_exe().map_err(|e| e.to_string())?.parent().map(Path::to_path_buf).unwrap_or_default();
    let uninstaller = dir.join("uninstall.exe");
    std::process::Command::new(&uninstaller)
        .args(UNINSTALL_ARGS)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(|e| format!("starting {}: {e}", uninstaller.display()))?;
    log.say("started the uninstaller");
    Ok(())
}

/// `remove-own-files --path P...`: run as the user by [`handle`]. Refuses to
/// run as SYSTEM. `remove_dir_all` removes a junction or link, never what it
/// points at.
pub fn remove_own_files(paths: &[String]) -> Result<i32> {
    let sid = super::process_user_sid()?;
    if sid == "S-1-5-18" {
        return Err("remove-own-files runs as the user, never as SYSTEM".into());
    }
    for p in paths {
        let path = Path::new(p);
        let r = match std::fs::symlink_metadata(path) {
            Err(_) => continue,
            // A junction or link (Rust reports both as symlinks): the link
            // goes, never what it points at. A directory link needs
            // RemoveDirectory, a file link DeleteFile.
            Ok(m) if m.file_type().is_symlink() => std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path)),
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
            Ok(_) => std::fs::remove_file(path),
        };
        match r {
            Ok(()) => println!("removed {p}"),
            Err(e) => println!("couldn't remove {p}: {e}"),
        }
    }
    Ok(0)
}

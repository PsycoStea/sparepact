//! The installer's helper commands (run elevated by the NSIS script; see
//! main.rs for the list).

use std::{
    ffi::OsString,
    net::{SocketAddr, TcpStream},
    path::Path,
    process::Command,
    ptr::null_mut,
    time::{Duration, Instant},
};

use windows_service::{
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, GetLastError},
    Security::TOKEN_QUERY,
    System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
    UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
};

use super::{Handle, Params, Result, SERVICE_NAME, default_state_dir, exists, flag, launch, last_error, token_user_sid};
use crate::logic::{OldTask, app_port, command_line, donates, newer, parse_task_action, version_in};

/// The hand install's task (the Windows PC, docs/research/windows-installer.md).
const OLD_TASK: &str = "Sparepact donor";

pub fn run(cmd: &str, args: &[String]) -> i32 {
    let r = match cmd {
        "check-user" => check_user(flag(args, "--user-sid")),
        "stop" => stop_service(false).map(|()| 0),
        "uninstall" => stop_service(true).map(|()| 0),
        "keep-agent" => match (flag(args, "--agent"), flag(args, "--version")) {
            (Some(a), Some(v)) => keep_agent(a, v),
            _ => return usage(),
        },
        "install" => match (flag(args, "--agent"), flag(args, "--user-sid")) {
            (Some(a), Some(s)) => install(a, s, flag(args, "--state")).map(|()| 0),
            _ => return usage(),
        },
        "wait-page" => Ok(wait_page(flag(args, "--secs").and_then(|s| s.parse().ok()).unwrap_or(120))),
        "is-donor" => {
            let dir = flag(args, "--state").map_or_else(state_dir, std::path::PathBuf::from);
            Ok(if donates(&std::fs::read(dir.join("config.json")).unwrap_or_default()) { 0 } else { 1 })
        }
        _ => return usage(),
    };
    r.unwrap_or_else(|e| {
        eprintln!("{e}");
        1
    })
}

fn usage() -> i32 {
    eprintln!("bad arguments (see sparepact-service's source for its commands)");
    2
}

/// The state folder: the installed service's, else the default.
fn state_dir() -> std::path::PathBuf {
    Params::load().map_or_else(|_| default_state_dir(), |p| p.state_dir())
}

/// Prints the elevated user's SID if it's the user signed in at this
/// desktop. An administrator who approved UAC is both; a standard user who
/// typed an administrator's password isn't (10), and the service would run
/// as the wrong account. `--user-sid` skips the check (no desktop: the lab).
fn check_user(given: Option<&str>) -> Result<i32> {
    if let Some(sid) = given {
        print!("{sid}");
        return Ok(0);
    }
    let me = unsafe {
        let mut t = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        token_user_sid(Handle(t).0)?
    };
    let shell = unsafe { GetShellWindow() };
    if shell.is_null() {
        eprintln!("no signed-in desktop found");
        return Ok(11);
    }
    // Refused access to the desktop's own process: someone else's (the user's
    // own token can always open their shell).
    let other = |what: &str| -> Result<i32> {
        eprintln!("{what}: refused, so the desktop belongs to someone else");
        Ok(10)
    };
    let signed_in = unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(shell, &mut pid);
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return if GetLastError() == ERROR_ACCESS_DENIED { other("opening the desktop's process") } else { Err(last_error("opening the desktop's process")) };
        }
        let p = Handle(p);
        let mut t = null_mut();
        if OpenProcessToken(p.0, TOKEN_QUERY, &mut t) == 0 {
            return if GetLastError() == ERROR_ACCESS_DENIED { other("reading the desktop's user") } else { Err(last_error("reading the desktop's user")) };
        }
        let t = Handle(t);
        token_user_sid(t.0)?
    };
    if signed_in != me {
        eprintln!("installing as {me}, but {signed_in} is signed in");
        return Ok(10);
    }
    print!("{me}");
    Ok(0)
}

fn manager() -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("opening the service manager: {e}"))
}

fn not_installed(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(1060))
}

/// Stops the service (which ends the agent) and waits; `delete` removes it.
fn stop_service(delete: bool) -> Result<()> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let svc = match manager()?.open_service(SERVICE_NAME, access) {
        Ok(s) => s,
        Err(e) if not_installed(&e) => return Ok(()),
        Err(e) => return Err(format!("opening the service: {e}")),
    };
    let st = svc.query_status().map_err(|e| format!("reading the service's state: {e}"))?;
    if st.current_state != ServiceState::Stopped {
        if st.current_state != ServiceState::StopPending {
            svc.stop().map_err(|e| format!("stopping the service: {e}"))?;
        }
        let until = Instant::now() + Duration::from_secs(60);
        while svc.query_status().map_err(|e| e.to_string())?.current_state != ServiceState::Stopped {
            if Instant::now() > until {
                return Err("the service didn't stop within a minute".into());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    if delete {
        svc.delete().map_err(|e| format!("deleting the service: {e}"))?;
    }
    Ok(())
}

/// Whether the agent already at `agent` is newer than the installer's
/// `version` (it updated itself since): then the installer keeps it. Runs
/// it with this process's token filtered: never elevated, since a program
/// the user can write to would get the administrator's rights.
fn keep_agent(agent: &str, version: &str) -> Result<i32> {
    if !exists(agent) {
        return Ok(1);
    }
    let token = launch::own_filtered_token()?;
    let (code, out) = launch::output(&token, &command_line(agent, &["--version".to_string()]), 120_000)?;
    let current = version_in(&out).filter(|_| code == 0);
    Ok(match current {
        Some(v) if newer(&v, version) => {
            println!("keeping the installed agent {v} (newer than {version})");
            0
        }
        _ => 1,
    })
}

/// The hand install's task, if there is one.
fn old_task() -> Option<OldTask> {
    let script = format!(
        "$t = Get-ScheduledTask -TaskName '{OLD_TASK}' -ErrorAction SilentlyContinue; if ($t) {{ $t.Actions | % {{ $_.Execute + ' ' + $_.Arguments }} }}"
    );
    let out = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &script]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(parse_task_action)
}

/// Stops a hand install for good: its task first (so nothing starts the agent
/// again), then its agent and update watcher, then its firewall rule. Its
/// files stay where they are.
fn take_over(old: &OldTask) {
    let quiet = |prog: &str, args: &[&str]| {
        let _ = Command::new(prog).args(args).output();
    };
    quiet("schtasks.exe", &["/Change", "/TN", OLD_TASK, "/DISABLE"]);
    quiet("schtasks.exe", &["/End", "/TN", OLD_TASK]);
    let bin = old.exe.parent().map(|p| p.display().to_string()).unwrap_or_default().replace('\'', "''");
    quiet(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Get-Process 'sparepact-agent*' -ErrorAction SilentlyContinue | ? {{ $_.Path -and $_.Path.StartsWith('{bin}\\', 'OrdinalIgnoreCase') }} | Stop-Process -Force"
            ),
        ],
    );
    quiet("schtasks.exe", &["/Delete", "/TN", OLD_TASK, "/F"]);
    quiet(
        "netsh.exe",
        &["advfirewall", "firewall", "delete", "rule", "name=all", &format!("program={}", old.exe.display())],
    );
}

/// Gives the user back their state folder: the hand install's agent ran
/// elevated, so what it wrote can belong to Administrators, which is
/// deny-only for the agent now.
fn fix_state(dir: &Path, sid: &str) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let d = dir.display().to_string();
    for args in [vec![d.as_str(), "/setowner", &format!("*{sid}"), "/T", "/C", "/Q"], vec![
        d.as_str(),
        "/grant",
        &format!("*{sid}:(OI)(CI)F"),
        "/T",
        "/C",
        "/Q",
    ]] {
        let out = Command::new("icacls.exe").args(&args).output().map_err(|e| format!("icacls: {e}"))?;
        if !out.status.success() {
            return Err(format!("icacls {}: {}", args.join(" "), String::from_utf8_lossy(&out.stdout).trim()));
        }
    }
    Ok(())
}

/// Registers (or updates) and starts the service.
fn install(agent: &str, sid: &str, state: Option<&str>) -> Result<()> {
    let old = old_task();
    if let Some(o) = &old {
        println!("taking over the task \"{OLD_TASK}\" ({})", o.exe.display());
        take_over(o);
    }
    // A reinstall keeps the folder the service used.
    let state_path = state
        .map(str::to_string)
        .or_else(|| old.as_ref().and_then(|o| o.state.clone()))
        .or_else(|| Params::load().ok().map(|p| p.state_path))
        .unwrap_or_default();
    let params = Params { user_sid: sid.to_string(), agent_path: agent.to_string(), state_path };
    if old.is_some() {
        fix_state(&params.state_dir(), sid)?;
    }
    // A page file left from an earlier run would end wait-page early.
    let _ = std::fs::remove_file(params.state_dir().join("app.json"));

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Sparepact".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let m = manager()?;
    let svc = match m.open_service(SERVICE_NAME, access) {
        Ok(s) => {
            s.change_config(&info).map_err(|e| format!("updating the service: {e}"))?;
            s
        }
        Err(e) if not_installed(&e) => m.create_service(&info, access).map_err(|e| format!("creating the service: {e}"))?,
        Err(e) => return Err(format!("opening the service: {e}")),
    };
    let _ = svc.set_description("Runs Sparepact for the person who installed it, from startup.");
    // If the service itself crashes, Windows starts it again after a minute.
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })
    .map_err(|e| format!("setting the service's recovery: {e}"))?;
    params.save()?;
    if svc.query_status().map_err(|e| e.to_string())?.current_state == ServiceState::Stopped {
        svc.start::<&str>(&[]).map_err(|e| format!("starting the service: {e}"))?;
    }
    Ok(())
}

/// 0 once the app's page answers (up to `secs`), else 1.
fn wait_page(secs: u64) -> i32 {
    let file = state_dir().join("app.json");
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if let Some(port) = std::fs::read(&file).ok().and_then(|b| app_port(&b)) {
            if TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(1)).is_ok() {
                return 0;
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    1
}

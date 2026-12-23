//! The Sparepact desktop app: this account's agent's pages in a window of
//! their own (docs/research/desktop-app.md).
//!
//!   sparepact-desktop [--state DIR] [--tray]
//!
//! `--tray` (the sign-in entry): the tray / menu-bar icon only, the window
//! when asked for; it stops at once when "Start at sign-in" is off, when
//! Sparepact isn't set up for this account, or (Linux) when there's no
//! tray to sit in. Otherwise the window opens, with the icon beside it;
//! closing the window then leaves the icon (src/tray.rs).
//!
//! It finds the agent (`--state`; on a Mac the LaunchAgent's; else the
//! agent's default folder), logs in with `app.json` + `app.secret` once the
//! page has proven it's the agent's (`page.rs`), logs in
//! again whenever the agent starts anew (it rewrites `app.json` each time;
//! sessions don't survive), back on the page it was on. Only the agent's
//! pages stay in the window; web links go to the browser. The recovery
//! kit's file goes to Downloads (else home), readable by its owner only,
//! and the page is told where. The pages get nothing else from the app.
//!
//! Log: the app's log folder, `sparepact-desktop.log`, addresses without
//! their query (login tokens never land there).
#![cfg_attr(windows, windows_subsystem = "windows")]

mod logic;
mod page;
mod platform;
mod tray;

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use logic::Nav;
use tauri::{AppHandle, Manager, ipc::CapabilityBuilder, RunEvent, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent, webview::{DownloadEvent, PageLoadEvent}};

/// The app's own screens' origin (Tauri serves `ui/` there).
#[cfg(windows)]
const OWN: &str = "http://tauri.localhost/";
#[cfg(not(windows))]
const OWN: &str = "tauri://localhost/";

/// How long "Starting Sparepact…" waits before saying what's wrong (the Mac
/// launcher's `app --wait 20`), and how long the agent may be gone (a
/// restart, an update) before the window says it isn't running.
const START_WAIT: Duration = Duration::from_secs(20);
const GONE_WAIT: Duration = Duration::from_secs(8);
/// How long `--tray` waits at sign-in for the panel's tray to appear.
const TRAY_WAIT: Duration = Duration::from_secs(30);

const LOG_MAX: u64 = 1024 * 1024;

struct Log(Option<Mutex<fs::File>>);

impl Log {
    /// Never fails: without a log the app still runs.
    fn open(dir: Option<PathBuf>) -> Log {
        let file = dir.and_then(|d| {
            fs::create_dir_all(&d).ok()?;
            let p = d.join("sparepact-desktop.log");
            if fs::metadata(&p).is_ok_and(|m| m.len() > LOG_MAX) {
                let _ = fs::rename(&p, d.join("sparepact-desktop.old.log"));
            }
            fs::OpenOptions::new().create(true).append(true).open(p).ok()
        });
        Log(file.map(Mutex::new))
    }

    fn line(&self, s: impl AsRef<str>) {
        let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
        let l = format!("{t} {}\n", s.as_ref());
        eprint!("{l}");
        if let Some(f) = &self.0
            && let Ok(mut f) = f.lock()
        {
            let _ = f.write_all(l.as_bytes());
        }
    }
}

/// What the window's handlers, the agent watcher and the tray share.
struct Shared {
    log: Log,
    /// A tray icon exists: closing the window hides it instead.
    tray: AtomicBool,
    /// A window was just made: the watcher logs it in.
    fresh: AtomicBool,
    own: Url,
    /// The agent's page port; 0 until it answers.
    port: AtomicU16,
    /// The agent page the window last showed (path and query), to come back to.
    page: Mutex<Option<String>>,
    /// Downloads in progress: address -> where the app put the file.
    /// Downloads under way, by address: the file being written and where it goes.
    saving: Mutex<HashMap<String, (PathBuf, PathBuf)>>,
}

/// The release's version: `SPAREPACT_BUILD_VERSION` when a lab build sets
/// it (as the agent does), else the crate's.
const VERSION: &str = match option_env!("SPAREPACT_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version") {
        println!("sparepact-desktop {VERSION}");
        return;
    }
    let state = logic::state_arg(&args).or_else(launch_agent_state).unwrap_or_else(default_state);
    let tray_only = logic::tray_arg(&args);
    if tray_only && !logic::tray_start_goes_on(tray::sign_in_off(), !not_set_up(&state)) {
        Log::open(fallback_log_dir()).line(format!("start {VERSION} --tray: not starting (start at sign-in off: {}, set up: {})", tray::sign_in_off(), !not_set_up(&state)));
        return;
    }
    // At sign-in the panel may come up after us: wait for it a while.
    let has_tray = platform::tray_host() || (tray_only && wait_for_tray_host());
    if tray_only && !has_tray {
        Log::open(fallback_log_dir()).line(format!("start {VERSION} --tray: no tray to sit in; not starting"));
        return;
    }
    // Without WebView2 Tauri shows its own error and ends inside its setup,
    // never coming back here: check first, and use the browser instead.
    #[cfg(windows)]
    if let Err(e) = tauri::webview_version() {
        in_the_browser(&state, &format!("no WebView2: {e}"));
        return;
    }
    let fallback_state = state.clone();

    let built = tauri::Builder::default()
        // Opening Sparepact again (the Start menu, Applications, the app
        // menu) shows the window, made now if only the icon was running.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _| {
            // A second sign-in start (session restore plus autostart) leaves
            // the window alone.
            if logic::tray_arg(&argv) {
                return;
            }
            if let Some(sh) = app.try_state::<Arc<Shared>>() {
                sh.log.line("opened again: the window comes forward");
            }
            open_window(app);
        }))
        .setup(move |app| {
            let sh = Arc::new(Shared {
                log: Log::open(app.path().app_log_dir().ok()),
                tray: AtomicBool::new(false),
                fresh: AtomicBool::new(false),
                own: Url::parse(OWN).expect("a fixed address"),
                port: AtomicU16::new(0),
                page: Mutex::new(None),
                saving: Mutex::new(HashMap::new()),
            });
            sh.log.line(format!("start {VERSION} os={} state={} tray={has_tray} window={}", std::env::consts::OS, state.display(), !tray_only));
            app.manage(sh.clone());
            if has_tray {
                match tray::start(app.handle(), sh.clone(), state.clone()) {
                    Ok(t) => {
                        app.manage(t);
                        sh.tray.store(true, Ordering::SeqCst);
                    }
                    // Without the icon the window works as before (closing it quits).
                    Err(e) => sh.log.line(format!("tray: couldn't show the icon: {e}")),
                }
            }
            if tray_only && sh.tray.load(Ordering::SeqCst) {
                // No window, so no Dock icon until it opens.
                #[cfg(target_os = "macos")]
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            } else {
                open_window(app.handle());
            }
            let handle = app.handle().clone();
            std::thread::spawn(move || follow_agent(&handle, &sh, &state));
            Ok(())
        })
        .build(tauri::generate_context!());
    match built {
        // With the icon, closing the window (or the last one) doesn't end
        // the app: Quit in the icon's menu does.
        Ok(app) => app.run(|app, ev| match ev {
            RunEvent::ExitRequested { api, code: None, .. } if app.try_state::<Arc<Shared>>().is_some_and(|sh| sh.tray.load(Ordering::SeqCst)) => {
                api.prevent_exit();
            }
            // macOS hands opening Sparepact again (Applications, the Dock,
            // Spotlight) to this process instead of starting a second one.
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => open_window(app),
            _ => {}
        }),
        Err(e) => in_the_browser(&fallback_state, &e.to_string()),
    }
}

/// `--tray` at sign-in: the panel's tray may register after this starts.
fn wait_for_tray_host() -> bool {
    let started = Instant::now();
    while started.elapsed() < TRAY_WAIT {
        std::thread::sleep(Duration::from_secs(2));
        if platform::tray_host() {
            return true;
        }
    }
    false
}

/// Shows the window, making it first when only the icon was running (it
/// then logs in to the agent). macOS: its Dock icon comes with it. Called
/// from event handlers (the tray's menu and click, a second launch), where
/// building a window deadlocks on Windows (WebView2): a new one is built on
/// a thread of its own.
pub(crate) fn open_window(app: &AppHandle) {
    let Some(sh) = app.try_state::<Arc<Shared>>().map(|s| s.inner().clone()) else { return };
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    let show = |w: &WebviewWindow| {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    };
    if let Some(w) = app.get_webview_window("main") {
        show(&w);
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || match window(&app, &sh) {
        Ok(w) => {
            sh.fresh.store(true, Ordering::SeqCst);
            show(&w);
        }
        // Two quick opens: the other one made it.
        Err(_) if app.get_webview_window("main").is_some() => {}
        Err(e) => sh.log.line(format!("couldn't open the window: {e}")),
    });
}

/// The window couldn't start (on Windows: no WebView2): open the agent's
/// page in the browser instead, as `sparepact-agent app` does, so the
/// Start menu entry still opens Sparepact (the browser stays a fallback).
fn in_the_browser(state: &Path, why: &str) {
    let log = Log::open(fallback_log_dir());
    log.line(format!("start {VERSION}: the window didn't start ({why}); opening the browser"));
    let started = Instant::now();
    while started.elapsed() < START_WAIT {
        if let Some((port, token)) = page::agent(state).and_then(|mut a| Some((a.port, a.login_token(false)?))) {
            if let Err(e) = tauri_plugin_opener::open_url(logic::login_url(port, &token, None).as_str(), None::<&str>) {
                log.line(format!("couldn't open the browser: {e}"));
            }
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    log.line(format!("the agent isn't answering (state {})", state.display()));
}

/// Tauri's log folder for this app, without Tauri (it didn't start).
fn fallback_log_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    return dirs::home_dir().map(|h| h.join("Library/Logs/org.sparepact.desktop"));
    #[cfg(not(target_os = "macos"))]
    return dirs::data_local_dir().map(|d| d.join("org.sparepact.desktop").join("logs"));
}

fn window(app: &AppHandle, sh: &Arc<Shared>) -> tauri::Result<WebviewWindow> {
    let (nav, dl, load) = (sh.clone(), sh.clone(), sh.clone());
    let w = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Sparepact")
        .inner_size(1100.0, 780.0)
        .min_inner_size(380.0, 500.0)
        .on_navigation(move |u| match logic::nav(u, &nav.own, nav.port.load(Ordering::SeqCst)) {
            Nav::Stay => true,
            Nav::Browser => {
                nav.log.line(format!("to the browser: {}", logic::bare(u)));
                if let Err(e) = tauri_plugin_opener::open_url(u.as_str(), None::<&str>) {
                    nav.log.line(format!("couldn't open the browser: {e}"));
                }
                false
            }
            Nav::Drop => {
                nav.log.line(format!("ignored: {}", u.scheme()));
                false
            }
        })
        .on_download(move |w, ev| download(&dl, &w, ev))
        .on_page_load(move |_, p| {
            if p.event() == PageLoadEvent::Finished {
                load.log.line(format!("page {}", logic::bare(p.url())));
                if let Some(page) = logic::page_of(p.url()) {
                    *load.page.lock().unwrap() = Some(page);
                }
            }
        })
        .build()?;
    // With the icon, closing hides the window (and on macOS its Dock icon).
    let (hide, close) = (w.clone(), sh.clone());
    w.on_window_event(move |ev| {
        if let WindowEvent::CloseRequested { api, .. } = ev
            && close.tray.load(Ordering::SeqCst)
        {
            api.prevent_close();
            let _ = hide.hide();
            #[cfg(target_os = "macos")]
            let _ = hide.app_handle().set_activation_policy(tauri::ActivationPolicy::Accessory);
            close.log.line("window closed: the icon stays");
        }
    });
    Ok(w)
}

/// The kit's "Download as a file": to Downloads (else home) under a clean,
/// unused name, owner-only from the start, then the page hears where.
fn download(sh: &Shared, w: &tauri::Webview, ev: DownloadEvent<'_>) -> bool {
    match ev {
        DownloadEvent::Requested { url, destination } => {
            if !logic::download_ok(&url, sh.port.load(Ordering::SeqCst)) {
                sh.log.line(format!("download refused: {}", logic::bare(&url)));
                return false;
            }
            let name = logic::clean_name(&destination.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
            let to = logic::download_dir(dirs::download_dir(), dirs::home_dir(), Path::is_dir)
                .and_then(|d| logic::free_path(&d, &name, |p| fs::symlink_metadata(p).is_ok()));
            let Some(to) = to else {
                sh.log.line("download: no Downloads or home folder");
                let _ = w.eval(logic::saved_js(None, Some("there's no Downloads or home folder to save it in")));
                return false;
            };
            let part = match private_part(&to) {
                Ok(p) => p,
                Err(e) => {
                    sh.log.line(format!("download: couldn't make a private folder: {e}"));
                    let _ = w.eval(logic::saved_js(None, Some("couldn't write there")));
                    return false;
                }
            };
            sh.log.line(format!("download to {}", to.display()));
            sh.saving.lock().unwrap().insert(url.to_string(), (part.clone(), to));
            *destination = part;
            true
        }
        DownloadEvent::Finished { url, success, .. } => {
            let saved = {
                let mut saving = sh.saving.lock().unwrap();
                saving.remove(url.as_str()).or_else(|| (saving.len() == 1).then(|| saving.drain().next().map(|(_, p)| p)).flatten())
            };
            let saved = saved.map(|(part, to)| if success { place(&part, &to) } else { let _ = fs::remove_dir_all(part.parent().unwrap_or(&part)); Err(std::io::Error::other("cut off")) });
            match saved {
                Some(Ok(to)) => {
                    sh.log.line(format!("download saved: {}", to.display()));
                    let _ = w.eval(logic::saved_js(Some(&to), None));
                }
                other => {
                    sh.log.line(format!("download failed: success={success} {other:?}"));
                    let _ = w.eval(logic::saved_js(None, Some("the download didn't finish")));
                }
            }
            true
        }
        _ => true,
    }
}

/// The file a download is written to: in a new folder beside `to` that only
/// this user can open, since the kit in it unlocks the backups and the web
/// view makes files others can read.
fn private_part(to: &Path) -> std::io::Result<PathBuf> {
    let name = to.file_name().unwrap_or_default();
    let mut n = [0u8; 8];
    getrandom::fill(&mut n).map_err(|e| std::io::Error::other(e.to_string()))?;
    let dir = to.with_file_name(format!(".sparepact-{:016x}", u64::from_ne_bytes(n)));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&dir)?;
    Ok(dir.join(name))
}

/// Moves the finished download to `to` (or the next free name, never over
/// another file), readable by its owner only. Windows: the user's own
/// Downloads folder already is.
fn place(part: &Path, to: &Path) -> std::io::Result<PathBuf> {
    owner_only(part)?;
    let (dir, name) = (to.parent().unwrap_or(to), to.file_name().unwrap_or_default().to_string_lossy());
    let free = logic::free_path(dir, &name, |p| fs::symlink_metadata(p).is_ok()).ok_or_else(|| std::io::Error::other("no free name"))?;
    // A hard link never replaces a file; not every disk has them.
    if fs::hard_link(part, &free).is_err() {
        fs::rename(part, &free)?;
    }
    if let Some(d) = part.parent() {
        let _ = fs::remove_dir_all(d);
    }
    Ok(free)
}

fn owner_only(p: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}

/// The agent's state folder when none is given: the agent's own default
/// (the deb's service, the Windows installer's default).
fn default_state() -> PathBuf {
    dirs::data_local_dir().unwrap_or_default().join("sparepact")
}

/// Mac: the `--state` the .pkg wrote into this account's LaunchAgent.
#[cfg(target_os = "macos")]
fn launch_agent_state() -> Option<PathBuf> {
    let plist = dirs::home_dir()?.join("Library/LaunchAgents/org.sparepact.agent.plist");
    let v = plist::Value::from_file(plist).ok()?;
    let args: Vec<String> = v.as_dictionary()?.get("ProgramArguments")?.as_array()?.iter().filter_map(|a| a.as_string().map(str::to_string)).collect();
    logic::state_arg(&args)
}

#[cfg(not(target_os = "macos"))]
fn launch_agent_state() -> Option<PathBuf> {
    None
}

/// Nothing of Sparepact for this account: on a Mac the .pkg's agent isn't
/// in this account; elsewhere the agent has never run with this folder.
fn not_set_up(state: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if !dirs::data_dir().is_some_and(|d| d.join("Sparepact/bin/sparepact-agent").exists()) {
        return true;
    }
    !state.is_dir()
}

/// Lets the agent's pages, and nothing else on this computer, print
/// (WKWebView routes `window.print()` through Tauri). The only thing a page
/// may ask of the app.
fn may_print(app: &AppHandle, port: u16) -> tauri::Result<()> {
    app.add_capability(CapabilityBuilder::new(format!("agent-pages-print-{port}")).local(false).window("main").remote(format!("http://127.0.0.1:{port}/*")).permission("core:webview:allow-print"))
}

fn stamp(state: &Path) -> Option<SystemTime> {
    fs::metadata(state.join("app.json")).and_then(|m| m.modified()).ok()
}

fn go(win: &WebviewWindow, sh: &Shared, u: Url) {
    sh.log.line(format!("open {}", logic::bare(&u)));
    if let Err(e) = win.navigate(u) {
        sh.log.line(format!("couldn't open it: {e}"));
    }
}

/// Logs in when the agent's page answers, and again whenever the agent
/// starts anew; says so when it isn't set up or isn't running, and keeps
/// watching so the window recovers by itself. Without a window (only the
/// icon) it waits; a new window is logged in at once.
fn follow_agent(app: &AppHandle, sh: &Shared, state: &Path) {
    let os = std::env::consts::OS;
    let user = std::env::var("USER").ok().filter(|u| !u.is_empty());
    let started = Instant::now();
    let mut seen: Option<SystemTime> = None;
    let mut on_agent = false;
    let mut gone_since: Option<Instant> = None;
    let mut screen = "starting";
    loop {
        let Some(win) = app.get_webview_window("main") else {
            (on_agent, screen, gone_since) = (false, "", None);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        if sh.fresh.swap(false, Ordering::SeqCst) {
            (on_agent, screen) = (false, "starting");
        }
        let win = &win;
        let now = stamp(state);
        match page::agent(state) {
            Some(mut agent) => {
                gone_since = None;
                if !on_agent || now != seen {
                    let port = agent.port;
                    // Tried again in a second; the agent may have just stopped.
                    let Some(token) = agent.login_token(true) else {
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    };
                    let next = sh.page.lock().unwrap().clone();
                    sh.log.line(format!(
                        "{} on port {port} after {:.1}s, back to {}",
                        if seen.is_some() { "agent started anew: logging in again" } else { "agent answers: logging in" },
                        started.elapsed().as_secs_f32(),
                        next.as_deref().unwrap_or("Home")
                    ));
                    seen = now;
                    on_agent = true;
                    screen = "";
                    if sh.port.swap(port, Ordering::SeqCst) != port {
                        let _ = may_print(app, port).inspect_err(|e| sh.log.line(format!("the page can't print: {e}")));
                    }
                    go(win, sh, logic::login_url(port, &token, next.as_deref()));
                }
            }
            None => {
                let waited = if on_agent { gone_since.get_or_insert_with(Instant::now).elapsed() >= GONE_WAIT } else { started.elapsed() >= START_WAIT };
                let want = if not_set_up(state) { "notsetup" } else { "notrunning" };
                // A Mac without the .pkg's agent can say so at once; elsewhere a
                // first install's service may still be creating its folder.
                if (waited || (want == "notsetup" && cfg!(target_os = "macos"))) && screen != want {
                    sh.log.line(format!("agent: {want} (state {})", state.display()));
                    on_agent = false;
                    screen = want;
                    go(win, sh, logic::screen_url(&sh.own, want, os, user.as_deref()));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloads_are_private_from_the_start_and_replace_nothing() {
        let dir = std::env::temp_dir().join(format!("sp-desktop-dl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let to = dir.join("kit.txt");
        let part = private_part(&to).unwrap();
        fs::write(&part, "SPR1").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(part.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // One made under that name while it was saving.
        fs::write(&to, "mine").unwrap();
        let at = place(&part, &to).unwrap();
        assert_eq!((fs::read_to_string(&to).unwrap(), fs::read_to_string(&at).unwrap()), ("mine".into(), "SPR1".into()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&at).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "nothing left behind");
        fs::remove_dir_all(&dir).unwrap();
    }
}

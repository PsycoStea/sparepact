//! The tray / menu-bar icon (docs/research/tray-and-icon.md): Sparepact's
//! mark, normal, backing up (a light running round the devices) or needing
//! attention (a "!" badge), and a menu: the agent's status line, Open
//! Sparepact, Back up now, Start at sign-in, Quit. Quit ends the app (the
//! window and the icon), never the background service.
//!
//! The status comes from the agent's `GET /tray.json` every few seconds
//! (agent 0.2.46; an older agent answers 404 and the menu shows no status
//! and no Back up now), authorised with `app.secret` like the window's
//! login.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tauri::{
    AppHandle, Manager, Wry,
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{TrayIcon, TrayIconBuilder},
};

use crate::{
    Shared,
    logic::{self, TrayKind, TrayStatus},
};

/// The icon files, by state, in colour (orange links and centre) with the
/// devices black (light bars) or white (dark bars); macOS has its own size
/// (18 pt @2x). scripts/make-icons.sh makes them.
macro_rules! icon_set {
    ($dir:literal, $sfx:literal) => {
        &[
            ("normal", include_bytes!(concat!("../icons/tray/", $dir, "normal", $sfx, ".png")).as_slice()),
            ("attn", include_bytes!(concat!("../icons/tray/", $dir, "attn", $sfx, ".png")).as_slice()),
            ("busy-0", include_bytes!(concat!("../icons/tray/", $dir, "busy-0", $sfx, ".png")).as_slice()),
            ("busy-1", include_bytes!(concat!("../icons/tray/", $dir, "busy-1", $sfx, ".png")).as_slice()),
            ("busy-2", include_bytes!(concat!("../icons/tray/", $dir, "busy-2", $sfx, ".png")).as_slice()),
            ("busy-3", include_bytes!(concat!("../icons/tray/", $dir, "busy-3", $sfx, ".png")).as_slice()),
            ("busy-4", include_bytes!(concat!("../icons/tray/", $dir, "busy-4", $sfx, ".png")).as_slice()),
        ]
    };
}
#[cfg(not(target_os = "macos"))]
const BLACK: &[(&str, &[u8])] = icon_set!("", "");
#[cfg(not(target_os = "macos"))]
const WHITE: &[(&str, &[u8])] = icon_set!("", "-white");
#[cfg(target_os = "macos")]
const BLACK: &[(&str, &[u8])] = icon_set!("mac/", "");
#[cfg(target_os = "macos")]
const WHITE: &[(&str, &[u8])] = icon_set!("mac/", "-white");

/// How often the status is asked for, and how fast the running light runs
/// (one round of five frames in 1.2 s, as tuned).
const POLL: Duration = Duration::from_secs(5);
const FRAME: Duration = Duration::from_millis(240);
/// While backing up, the reduced-motion setting is asked again this often
/// (a process on macOS and Linux), so switching it either way takes effect
/// within that time.
const MOTION_EVERY: Duration = Duration::from_secs(10);
/// Linux asks the settings portal (a process) for light or dark this often.
#[cfg(target_os = "linux")]
const THEME_EVERY: Duration = Duration::from_secs(60);

fn icon(name: &str, white: bool) -> Option<Image<'static>> {
    let set = if white { WHITE } else { BLACK };
    let bytes = set.iter().find(|(n, _)| *n == name)?.1;
    Image::from_bytes(bytes).ok()
}

/// What the icon and menu show now.
struct Shown {
    status: TrayStatus,
    white: bool,
}

pub struct Tray {
    icon: TrayIcon,
    status: MenuItem<Wry>,
    backup: MenuItem<Wry>,
    shown: Mutex<Shown>,
    /// Ask the agent again now (after Back up now).
    poke: AtomicBool,
}

/// "Start at sign-in" off: a file in the app's config folder (the sign-in
/// entry itself stays installed; `--tray` reads this and stops).
pub fn sign_in_off_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("org.sparepact.desktop").join("no-sign-in"))
}

pub fn sign_in_off() -> bool {
    sign_in_off_file().is_some_and(|f| f.exists())
}

/// Builds the icon and its menu, and starts asking the agent for its status.
pub fn start(app: &AppHandle, sh: Arc<Shared>, state: PathBuf) -> tauri::Result<Arc<Tray>> {
    let status = MenuItem::with_id(app, "status", "Sparepact", false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "Open Sparepact", true, None::<&str>)?;
    let backup = MenuItem::with_id(app, "backup", "Back up now", false, None::<&str>)?;
    let sign_in = CheckMenuItem::with_id(app, "signin", "Start at sign-in", true, !sign_in_off(), None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Sparepact", true, None::<&str>)?;
    let sep = || PredefinedMenuItem::separator(app);
    let menu = Menu::with_items(app, &[&status, &sep()?, &open, &backup, &sep()?, &sign_in, &sep()?, &quit])?;
    let white = crate::platform::bar_is_dark();
    let mut b = TrayIconBuilder::with_id("sparepact").tooltip("Sparepact").menu(&menu);
    if let Some(i) = icon("normal", white) {
        b = b.icon(i);
    }
    // In colour everywhere, so never a macOS template image. Windows: a left
    // click opens the window, the right one the menu, as Windows apps do.
    // Linux (AppIndicator): any click opens the menu.
    b = b.icon_as_template(false).show_menu_on_left_click(!cfg!(windows));
    let (st, log) = (state.clone(), sh.clone());
    let sign = sign_in.clone();
    b = b.on_menu_event(move |app, ev| match ev.id().as_ref() {
        "open" => crate::open_window(app),
        "backup" => {
            log.log.line("tray: Back up now");
            let (st, app) = (st.clone(), app.clone());
            std::thread::spawn(move || {
                let r = crate::agent_page(&st).and_then(|(port, secret)| http(port, "POST", "/tray/backup-now", &secret));
                if let Some(sh) = app.try_state::<Arc<Shared>>() {
                    sh.log.line(format!("tray: Back up now answered {:?}", r.map(|r| r.0)));
                }
                if let Some(t) = app.try_state::<Arc<Tray>>() {
                    t.poke.store(true, Ordering::SeqCst);
                }
            });
        }
        "signin" => {
            let on = sign.is_checked().unwrap_or(true);
            let r = match sign_in_off_file() {
                Some(f) if on => std::fs::remove_file(&f).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }),
                Some(f) => f.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|_| std::fs::write(&f, b"")),
                None => Ok(()),
            };
            log.log.line(format!("tray: start at sign-in {} ({r:?})", if on { "on" } else { "off" }));
        }
        "quit" => {
            log.log.line("tray: quit (the service keeps running)");
            app.exit(0);
        }
        _ => {}
    });
    #[cfg(windows)]
    {
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
        b = b.on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                crate::open_window(tray.app_handle());
            }
        });
    }
    let icon = b.build(app)?;
    let tray = Arc::new(Tray { icon, status, backup, shown: Mutex::new(Shown { status: TrayStatus::old_agent(), white }), poke: AtomicBool::new(false) });
    sh.log.line(format!("tray: icon shown ({})", if white { "white" } else { "black" }));
    let t = tray.clone();
    std::thread::spawn(move || ask(&t, &sh, &state));
    let t = tray.clone();
    std::thread::spawn(move || animate(&t));
    Ok(tray)
}

/// Asks the agent for its status every few seconds (sooner when poked)
/// and updates the menu; the animator updates the icon.
fn ask(t: &Tray, sh: &Shared, state: &Path) {
    #[cfg(target_os = "linux")]
    let mut theme_at = Instant::now();
    let mut last: Option<TrayStatus> = None;
    let mut misses = 0;
    loop {
        let answer = crate::agent_page(state).and_then(|(port, secret)| http(port, "GET", "/tray.json", &secret));
        let status = TrayStatus::after_poll(last.as_ref(), answer, &mut misses);
        if last.as_ref() != Some(&status) {
            sh.log.line(format!("tray: {:?}: {}", status.kind, status.line));
            let _ = t.status.set_text(&status.line);
            let _ = t.backup.set_enabled(status.backup_now);
            let _ = t.icon.set_tooltip(Some(if status.line == "Sparepact" { "Sparepact".to_string() } else { format!("Sparepact: {}", status.line) }));
            last = Some(status.clone());
        }
        #[cfg(windows)]
        let white = crate::platform::bar_is_dark();
        #[cfg(target_os = "linux")]
        let white = if theme_at.elapsed() >= THEME_EVERY {
            theme_at = Instant::now();
            crate::platform::bar_is_dark()
        } else {
            t.shown.lock().unwrap().white
        };
        // The menu bar's own appearance (it follows the wallpaper, not only
        // dark mode); kept when it can't be read.
        #[cfg(target_os = "macos")]
        let white = menu_bar_dark(&t.icon).unwrap_or_else(|| t.shown.lock().unwrap().white);
        {
            let mut s = t.shown.lock().unwrap();
            if s.white != white {
                sh.log.line(format!("tray: the bar is {} now", if white { "dark" } else { "light" }));
            }
            s.status = status;
            s.white = white;
        }
        let until = Instant::now() + POLL;
        while Instant::now() < until && !t.poke.swap(false, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Puts the right icon up: the state's, and while backing up the running
/// light's next frame (not when the system asks for reduced motion).
fn animate(t: &Tray) {
    let (mut frame, mut on_icon) = (0usize, String::new());
    let mut motion: Option<(bool, Instant)> = None;
    loop {
        let (kind, white) = {
            let s = t.shown.lock().unwrap();
            (s.status.kind, s.white)
        };
        // Asked when backing up starts, then every MOTION_EVERY while it runs.
        if kind == TrayKind::Busy {
            if motion.is_none_or(|(_, at)| at.elapsed() >= MOTION_EVERY) {
                motion = Some((crate::platform::motion_ok(), Instant::now()));
            }
        } else {
            motion = None;
        }
        let name = logic::tray_icon_name(kind, frame, motion.is_some_and(|(ok, _)| ok));
        let key = format!("{name}/{white}");
        if key != on_icon {
            if let Some(i) = icon(&name, white) {
                #[cfg(target_os = "macos")]
                let _ = t.icon.set_icon_with_as_template(Some(i), false);
                #[cfg(not(target_os = "macos"))]
                let _ = t.icon.set_icon(Some(i));
            }
            on_icon = key;
        }
        frame = if kind == TrayKind::Busy { frame.wrapping_add(1) } else { 0 };
        std::thread::sleep(FRAME);
    }
}

/// macOS: whether the menu bar behind the icon is dark, from the status
/// item's own appearance (the menu bar's, which follows the wallpaper as
/// well as dark mode). `None` when it can't be read.
#[cfg(target_os = "macos")]
fn menu_bar_dark(icon: &TrayIcon) -> Option<bool> {
    icon.with_inner_tray_icon(|t| {
        use objc2_app_kit::{NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua};
        use objc2_foundation::{MainThreadMarker, NSArray};
        let mtm = MainThreadMarker::new()?;
        let button = t.ns_status_item()?.button(mtm)?;
        // SAFETY: AppKit's appearance name constants, read on the main thread.
        let (light, dark) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
        let best = button.effectiveAppearance().bestMatchFromAppearancesWithNames(&NSArray::from_slice(&[light, dark]))?;
        Some(&*best == dark)
    })
    .ok()
    .flatten()
}

/// One HTTP/1.1 request to the agent's page on this computer, with the
/// app's secret. `None` when it doesn't answer.
fn http(port: u16, method: &str, path: &str, secret: &str) -> Option<(u16, Vec<u8>)> {
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(s, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").ok()?;
    let mut buf = Vec::new();
    s.take(1 << 20).read_to_end(&mut buf).ok()?;
    logic::parse_http(&buf)
}

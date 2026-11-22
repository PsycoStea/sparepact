//! What the tray asks of each system (docs/research/tray-and-icon.md):
//! is there a tray to sit in, is the bar dark, may an icon move. Every
//! question has a safe answer when the system doesn't say.

/// A tray exists to put the icon in. Linux: the indicator library loads
/// and a StatusNotifier host is on the session bus (plain GNOME has
/// neither; Tauri's tray panics without the library). Windows and macOS:
/// always.
#[cfg(target_os = "linux")]
pub fn tray_host() -> bool {
    indicator_library() && notifier_host()
}

#[cfg(not(target_os = "linux"))]
pub fn tray_host() -> bool {
    true
}

#[cfg(target_os = "linux")]
fn indicator_library() -> bool {
    // The names Tauri's tray (libappindicator-sys) tries, in its order.
    ["libayatana-appindicator3.so.1", "libappindicator3.so.1", "libayatana-appindicator3.so", "libappindicator3.so"]
        .iter()
        // SAFETY: loading a system library with no initialisers we depend
        // on; it's dropped (unloaded) at once.
        .any(|n| unsafe { libloading::Library::new(n) }.is_ok())
}

#[cfg(target_os = "linux")]
fn notifier_host() -> bool {
    gdbus(&[
        "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
        "--method", "org.freedesktop.DBus.NameHasOwner", "org.kde.StatusNotifierWatcher",
    ])
    .is_some_and(|o| o.contains("true"))
}

#[cfg(target_os = "linux")]
fn gdbus(args: &[&str]) -> Option<String> {
    run("gdbus", args)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The bar the icon sits in is dark, so the icon is white. Windows: the
/// taskbar's own setting (absent on old systems: dark, as theirs was).
/// Linux: the desktop's colour scheme from the settings portal; without
/// one, dark (Xfce's and KDE's default panels are; a guess elsewhere).
/// macOS: dark mode, the first guess only; once the icon is up the tray
/// reads the menu bar's own appearance (`tray::menu_bar_dark`).
#[cfg(windows)]
pub fn bar_is_dark() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (key, value) = (wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"), wide("SystemUsesLightTheme"));
    let (mut light, mut size) = (0u32, 4u32);
    // SAFETY: valid NUL-terminated strings, a 4-byte buffer and its size.
    let err = unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&raw mut light).cast(), &mut size) };
    err != 0 || light == 0
}

#[cfg(target_os = "linux")]
pub fn bar_is_dark() -> bool {
    gdbus(&[
        "call", "--session", "--dest", "org.freedesktop.portal.Desktop", "--object-path", "/org/freedesktop/portal/desktop",
        "--method", "org.freedesktop.portal.Settings.ReadOne", "org.freedesktop.appearance", "color-scheme",
    ])
    .and_then(|o| crate::logic::portal_dark(&o))
    .unwrap_or(true)
}

#[cfg(target_os = "macos")]
pub fn bar_is_dark() -> bool {
    run("defaults", &["read", "-g", "AppleInterfaceStyle"]).is_some_and(|o| o.trim() == "Dark")
}

/// The system doesn't ask for reduced motion, so the running light may run.
#[cfg(windows)]
pub fn motion_ok() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW};
    let mut on: i32 = 1;
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL.
    let ok = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    ok == 0 || on != 0
}

#[cfg(target_os = "macos")]
pub fn motion_ok() -> bool {
    run("defaults", &["read", "com.apple.universalaccess", "reduceMotion"]).is_none_or(|o| o.trim() != "1")
}

#[cfg(target_os = "linux")]
pub fn motion_ok() -> bool {
    run("gsettings", &["get", "org.gnome.desktop.interface", "enable-animations"]).is_none_or(|o| o.trim() != "false")
}

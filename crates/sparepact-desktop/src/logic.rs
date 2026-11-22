//! The app's decisions, apart from the window so they can be tested:
//! what may open in the window, what a download is called and where it
//! goes, the addresses the app builds, and what the tray shows.

use std::path::{Path, PathBuf};

use tauri::Url;

/// What happens to an address the window is asked to open.
#[derive(Debug, PartialEq, Eq)]
pub enum Nav {
    /// Opens in the window.
    Stay,
    /// Opens in the browser instead (`http`/`https` only).
    Browser,
    /// Ignored.
    Drop,
}

/// The agent's page on this computer: exactly `http://127.0.0.1:<port>`.
/// Not `localhost`, not `https`, not another port.
pub fn is_agent(u: &Url, port: u16) -> bool {
    port != 0 && u.scheme() == "http" && u.host_str() == Some("127.0.0.1") && u.port() == Some(port)
}

/// A `blob:` address made by the agent's page (the kit's download).
fn is_agent_blob(u: &Url, port: u16) -> bool {
    u.scheme() == "blob" && Url::parse(u.path()).is_ok_and(|inner| is_agent(&inner, port))
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme() && a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
}

/// The window keeps the agent's pages (on its current port) and the app's
/// own screens (`own`); other web links go to the browser; anything else
/// (`file:`, other schemes, other blobs) is ignored.
pub fn nav(u: &Url, own: &Url, port: u16) -> Nav {
    if is_agent(u, port) || same_origin(u, own) || is_agent_blob(u, port) || u.as_str() == "about:blank" {
        Nav::Stay
    } else if matches!(u.scheme(), "http" | "https") {
        Nav::Browser
    } else {
        Nav::Drop
    }
}

/// Downloads only from the agent's page (the kit's file is a `blob:` it makes).
pub fn download_ok(u: &Url, port: u16) -> bool {
    is_agent(u, port) || is_agent_blob(u, port)
}

/// A safe file name from the page's suggestion: no folders, no `..`, no
/// characters Windows refuses, not a Windows device name, not too long.
pub fn clean_name(suggested: &str) -> String {
    let last = suggested.rsplit(['/', '\\']).next().unwrap_or("");
    let kept: String = last.chars().filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')).collect();
    let trimmed = kept.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let mut name: String = trimmed.chars().take(120).collect();
    name = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace()).to_string();
    if name.is_empty() {
        return "download".into();
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit());
    if device { format!("_{name}") } else { name }
}

/// `dir/name`, or `dir/name (2).ext`, `(3)`… if it's taken: never overwrites.
pub fn free_path(dir: &Path, name: &str, taken: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let first = dir.join(name);
    if !taken(&first) {
        return Some(first);
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    (2..1000).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !taken(p))
}

/// Where downloads go: the Downloads folder, else the home folder; never a
/// temporary folder (it can be cleared, and others may read it).
pub fn download_dir(downloads: Option<PathBuf>, home: Option<PathBuf>, is_dir: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    downloads.filter(|d| is_dir(d)).or_else(|| home.filter(|h| is_dir(h)))
}

/// The page to come back to after logging in again: an agent page's path
/// and query (no fragment), never the login page itself.
pub fn page_of(u: &Url) -> Option<String> {
    if u.scheme() != "http" || u.host_str() != Some("127.0.0.1") || u.path().starts_with("/login") {
        return None;
    }
    Some(match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    })
}

/// `http://127.0.0.1:<port>/login?t=<secret>[&next=<page>]`, each value
/// encoded as one query value. Home needs no `next`.
pub fn login_url(port: u16, secret: &str, next: Option<&str>) -> Url {
    let mut u = Url::parse(&format!("http://127.0.0.1:{port}/login")).expect("a fixed address");
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("t", secret);
        if let Some(n) = next.filter(|n| *n != "/") {
            q.append_pair("next", n);
        }
    }
    u
}

/// One of the app's own screens (`ui/screen.js`).
pub fn screen_url(own: &Url, screen: &str, os: &str, user: Option<&str>) -> Url {
    let mut u = own.join("index.html").unwrap_or_else(|_| own.clone());
    u.set_query(None);
    u.set_fragment(None);
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("s", screen).append_pair("os", os);
        if let Some(user) = user {
            q.append_pair("u", user);
        }
    }
    u
}

/// The script that tells the kit page where its file went (or why not):
/// both values JSON-encoded, never pasted in as text.
pub fn saved_js(path: Option<&Path>, error: Option<&str>) -> String {
    let path = path.map(|p| p.to_string_lossy().into_owned());
    let path = serde_json::to_string(&path).unwrap_or_else(|_| "null".into());
    let error = serde_json::to_string(&error).unwrap_or_else(|_| "null".into());
    format!("if (window.sparepactSaved) window.sparepactSaved({path}, {error});")
}

/// The value after `--state`, in the app's own arguments or the agent's
/// LaunchAgent arguments on a Mac.
pub fn state_arg(args: &[String]) -> Option<PathBuf> {
    args.iter().position(|a| a == "--state").and_then(|i| args.get(i + 1)).filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// `--tray`: started at sign-in, the icon only, no window.
pub fn tray_arg(args: &[String]) -> bool {
    args.iter().any(|a| a == "--tray")
}

/// Whether a `--tray` start carries on: the user hasn't turned "Start at
/// sign-in" off, and Sparepact is set up for this account (an account that
/// doesn't use it gets nothing at sign-in).
pub fn tray_start_goes_on(sign_in_off: bool, set_up: bool) -> bool {
    !sign_in_off && set_up
}

/// What the tray shows (from the agent's `/tray.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayStatus {
    pub kind: TrayKind,
    /// The menu's status line.
    pub line: String,
    /// The menu may offer Back up now.
    pub backup_now: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayKind {
    /// All is well, or nothing to report: the plain icon.
    Normal,
    /// Backing up: the running light.
    Busy,
    /// Something needs attention: the "!" badge.
    Attention,
}

/// The longest status line a menu shows; longer ones end in "…".
const LINE_MAX: usize = 60;

impl TrayStatus {
    /// The agent's answer. `None` when it isn't the expected JSON.
    pub fn from_json(body: &[u8]) -> Option<TrayStatus> {
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        let kind = match v.get("kind")?.as_str()? {
            "live" => TrayKind::Busy,
            "bad" => TrayKind::Attention,
            _ => TrayKind::Normal,
        };
        let mut line: String = v.get("line")?.as_str()?.chars().filter(|c| !c.is_control()).collect();
        if line.chars().count() > LINE_MAX {
            line = line.chars().take(LINE_MAX - 1).collect::<String>().trim_end().to_string() + "…";
        }
        Some(TrayStatus { kind, line, backup_now: v.get("backup_now").and_then(|b| b.as_bool()).unwrap_or(false) })
    }

    /// The agent doesn't answer (stopped, restarting, updating).
    pub fn not_running() -> TrayStatus {
        TrayStatus { kind: TrayKind::Normal, line: "Sparepact isn't running".into(), backup_now: false }
    }

    /// An agent older than 0.2.46 (no `/tray.json`): no status to show.
    pub fn old_agent() -> TrayStatus {
        TrayStatus { kind: TrayKind::Normal, line: "Sparepact".into(), backup_now: false }
    }

    /// From an HTTP answer to `GET /tray.json`.
    pub fn from_answer(answer: Option<(u16, Vec<u8>)>) -> TrayStatus {
        match answer {
            None => TrayStatus::not_running(),
            Some((200, body)) => TrayStatus::from_json(&body).unwrap_or_else(TrayStatus::old_agent),
            Some(_) => TrayStatus::old_agent(),
        }
    }

    /// One poll's status, given the one shown (`last`) and how many polls
    /// in a row the agent didn't answer (`misses`, kept here): a single
    /// late answer (a busy computer: an installer, a virus scan) keeps
    /// what's shown; only `MISSES_BEFORE_NOT_RUNNING` in a row say
    /// "isn't running". Nothing shown yet: says so at once.
    pub fn after_poll(last: Option<&TrayStatus>, answer: Option<(u16, Vec<u8>)>, misses: &mut u32) -> TrayStatus {
        if answer.is_some() {
            *misses = 0;
            return TrayStatus::from_answer(answer);
        }
        *misses = misses.saturating_add(1);
        match last {
            Some(l) if *misses < MISSES_BEFORE_NOT_RUNNING => l.clone(),
            _ => TrayStatus::not_running(),
        }
    }
}

/// Polls in a row without an answer before the tray says the agent isn't
/// running (15 s at one poll every 5 s).
pub const MISSES_BEFORE_NOT_RUNNING: u32 = 3;

/// How many frames the running light has (one per device in the logo).
pub const BUSY_FRAMES: usize = 5;

/// The icon to show: its file name in `icons/tray/` (`normal`, `attn`,
/// `busy-<frame>`). Without motion, backing up shows the plain icon (the
/// status line still says so).
pub fn tray_icon_name(kind: TrayKind, frame: usize, motion: bool) -> String {
    match kind {
        TrayKind::Attention => "attn".into(),
        TrayKind::Busy if motion => format!("busy-{}", frame % BUSY_FRAMES),
        _ => "normal".into(),
    }
}

/// The status code and body of an HTTP/1.1 answer (`Connection: close`),
/// chunked or not. `None` when it isn't one.
pub fn parse_http(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.strip_prefix("HTTP/1.")?.get(2..)?.split(' ').next()?.parse().ok()?;
    let chunked = lines.any(|l| l.split_once(':').is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("transfer-encoding") && v.trim().eq_ignore_ascii_case("chunked")));
    let mut body = &raw[end + 4..];
    if !chunked {
        return Some((status, body.to_vec()));
    }
    let mut out = Vec::new();
    loop {
        let nl = body.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&body[..nl]).ok()?.split(';').next()?.trim(), 16).ok()?;
        body = &body[nl + 2..];
        if size == 0 {
            return Some((status, out));
        }
        out.extend_from_slice(body.get(..size)?);
        body = body.get(size + 2..)?;
    }
}

/// The XDG settings portal's `color-scheme` from `gdbus call ... ReadOne`
/// ("(<<uint32 1>>,)"): `Some(true)` dark, `Some(false)` light, `None` no
/// preference or not understood. (Only Linux asks the portal.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn portal_dark(out: &str) -> Option<bool> {
    let n: u32 = out.rsplit("uint32").next()?.trim_start().split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    match n {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// An address for the log: without its query (the login secret) or fragment.
pub fn bare(u: &Url) -> String {
    let mut c = u.clone();
    c.set_query(None);
    c.set_fragment(None);
    c.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn the_tray_starts_at_sign_in_only_when_wanted_and_set_up() {
        assert!(tray_arg(&["--tray".into()]) && !tray_arg(&["--state".into(), "x".into()]));
        assert!(tray_start_goes_on(false, true));
        assert!(!tray_start_goes_on(true, true), "Start at sign-in turned off");
        assert!(!tray_start_goes_on(false, false), "an account that doesn't use Sparepact");
    }

    #[test]
    fn the_tray_status_comes_from_the_agents_answer() {
        let s = TrayStatus::from_answer(Some((200, br#"{"kind":"live","line":"Backing up Documents \u00b7 42%","pct":42,"backup_now":false}"#.to_vec())));
        assert_eq!(s, TrayStatus { kind: TrayKind::Busy, line: "Backing up Documents · 42%".into(), backup_now: false });
        let s = TrayStatus::from_answer(Some((200, br#"{"kind":"bad","line":"Pictures couldn't back up","backup_now":true}"#.to_vec())));
        assert_eq!((s.kind, s.backup_now), (TrayKind::Attention, true));
        assert_eq!(TrayStatus::from_answer(Some((200, br#"{"kind":"ok","line":"x"}"#.to_vec()))).kind, TrayKind::Normal);
        assert_eq!(TrayStatus::from_answer(Some((200, br#"{"kind":"none","line":"x"}"#.to_vec()))).kind, TrayKind::Normal);
        assert!(!TrayStatus::from_json(br#"{"kind":"ok","line":"x"}"#).unwrap().backup_now, "Back up now only when the agent offers it");
        // An agent without /tray.json, a refusal, or something else: no status, no Back up now.
        assert_eq!(TrayStatus::from_answer(Some((404, vec![]))), TrayStatus::old_agent());
        assert_eq!(TrayStatus::from_answer(Some((403, vec![]))), TrayStatus::old_agent());
        assert_eq!(TrayStatus::from_answer(Some((200, b"<html>".to_vec()))), TrayStatus::old_agent());
        assert_eq!(TrayStatus::from_answer(None), TrayStatus::not_running());
    }

    /// A late answer or two keeps what's shown; the third in a row says the
    /// agent isn't running; an answer starts the count again.
    #[test]
    fn tray_waits_three_polls_before_not_running() {
        let ok = || Some((200, br#"{"kind":"bad","line":"4 folders couldn't back up","backup_now":true}"#.to_vec()));
        let mut misses = 0;
        let shown = TrayStatus::after_poll(None, ok(), &mut misses);
        assert_eq!(shown.line, "4 folders couldn't back up");
        assert_eq!(TrayStatus::after_poll(Some(&shown), None, &mut misses), shown);
        assert_eq!(TrayStatus::after_poll(Some(&shown), None, &mut misses), shown);
        assert_eq!(TrayStatus::after_poll(Some(&shown), None, &mut misses), TrayStatus::not_running());
        assert_eq!(TrayStatus::after_poll(Some(&TrayStatus::not_running()), None, &mut misses), TrayStatus::not_running());
        assert_eq!(TrayStatus::after_poll(Some(&TrayStatus::not_running()), ok(), &mut misses), shown);
        assert_eq!(misses, 0);
        assert_eq!(TrayStatus::after_poll(Some(&shown), None, &mut misses), shown, "counting again from 0");
        // At the start nothing is shown yet: no answer says so at once.
        assert_eq!(TrayStatus::after_poll(None, None, &mut 0), TrayStatus::not_running());
        // A menu never gets a huge or multi-line item.
        let long = format!(r#"{{"kind":"bad","line":"{}\nx"}}"#, "a".repeat(200));
        let s = TrayStatus::from_json(long.as_bytes()).unwrap();
        assert!(s.line.chars().count() == LINE_MAX && s.line.ends_with('…') && !s.line.contains('\n'));
        assert_eq!(TrayStatus::from_json(br#"{"kind":"ok","line":"a\nb\tc"}"#).unwrap().line, "abc", "no line breaks in a menu item");
    }

    #[test]
    fn the_icon_follows_the_state_and_the_motion_setting() {
        assert_eq!(tray_icon_name(TrayKind::Normal, 3, true), "normal");
        assert_eq!(tray_icon_name(TrayKind::Attention, 3, true), "attn");
        assert_eq!(tray_icon_name(TrayKind::Busy, 0, true), "busy-0");
        assert_eq!(tray_icon_name(TrayKind::Busy, 7, true), "busy-2", "frames go round");
        assert_eq!(tray_icon_name(TrayKind::Busy, 7, false), "normal", "reduced motion: no running light");
    }

    #[test]
    fn http_answers_are_read_plain_or_chunked() {
        assert_eq!(parse_http(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}"), Some((200, b"{}".to_vec())));
        assert_eq!(parse_http(b"HTTP/1.1 404 Not Found\r\n\r\n"), Some((404, vec![])));
        assert_eq!(parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), Some((200, b"abcde".to_vec())));
        assert_eq!(parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab"), None, "cut short");
        assert_eq!(parse_http(b"garbage"), None);
        assert_eq!(parse_http(b"SSH-2.0\r\n\r\n"), None);
    }

    #[test]
    fn the_portal_colour_scheme_is_read() {
        assert_eq!(portal_dark("(<<uint32 1>>,)\n"), Some(true));
        assert_eq!(portal_dark("(<<uint32 2>>,)"), Some(false));
        assert_eq!(portal_dark("(<<uint32 0>>,)"), None);
        assert_eq!(portal_dark("Error: GDBus.Error:org.freedesktop.portal.Error.NotFound"), None);
        assert_eq!(portal_dark(""), None);
    }

    const OWN_MAC_LINUX: &str = "tauri://localhost/index.html";
    const OWN_WINDOWS: &str = "http://tauri.localhost/index.html";

    #[test]
    fn the_window_keeps_only_the_agents_pages_and_its_own() {
        for own in [OWN_MAC_LINUX, OWN_WINDOWS] {
            let own = url(own);
            for stay in [
                "http://127.0.0.1:7450/",
                "http://127.0.0.1:7450/setup/kit?x=1",
                "blob:http://127.0.0.1:7450/5c3c1f0e-1111-2222-3333-444455556666",
                "about:blank",
            ] {
                assert_eq!(nav(&url(stay), &own, 7450), Nav::Stay, "{stay}");
            }
            assert_eq!(nav(&own.join("index.html?s=notrunning").unwrap(), &own, 7450), Nav::Stay);
            for browser in [
                "https://sparepact.psyconet.co.za/download/",
                "http://example.com/",
                "http://localhost:7450/",
                "https://127.0.0.1:7450/",
                "http://127.0.0.1:7451/",
                "http://127.0.0.2:7450/",
                "http://127.0.0.1/",
            ] {
                assert_eq!(nav(&url(browser), &own, 7450), Nav::Browser, "{browser}");
            }
            for drop in [
                "file:///etc/passwd",
                "file:///C:/Windows/System32/calc.exe",
                "ms-settings:privacy",
                "javascript:alert(1)",
                "data:text/html,<p>hi",
                "blob:https://evil.example/abc",
                "blob:http://127.0.0.1:9999/abc",
                "about:config",
                "smb://host/share",
            ] {
                assert_eq!(nav(&url(drop), &own, 7450), Nav::Drop, "{drop}");
            }
        }
        // Before the agent's port is known nothing of it stays.
        assert_eq!(nav(&url("http://127.0.0.1:7450/"), &url(OWN_MAC_LINUX), 0), Nav::Browser);
        assert_eq!(nav(&url("http://127.0.0.1:0/"), &url(OWN_MAC_LINUX), 0), Nav::Browser);
        // The app's own origin is its scheme, host and port together.
        assert_eq!(nav(&url("http://localhost/x"), &url("tauri://localhost/"), 7450), Nav::Browser);
        assert_eq!(nav(&url("foo://localhost/x"), &url("tauri://localhost/"), 7450), Nav::Drop);
        assert_eq!(nav(&url("https://tauri.localhost:80/x"), &url(OWN_WINDOWS), 7450), Nav::Browser);
        assert_eq!(nav(&url("tauri://localhost:8080/x"), &url("tauri://localhost/"), 7450), Nav::Drop);
        assert_eq!(nav(&url("http://tauri.localhost:8080/x"), &url(OWN_WINDOWS), 7450), Nav::Browser);
        // The other OS's own origin is not ours.
        assert_eq!(nav(&url("tauri://localhost/x"), &url(OWN_WINDOWS), 7450), Nav::Drop);
        assert_eq!(nav(&url("http://tauri.localhost/x"), &url(OWN_MAC_LINUX), 7450), Nav::Browser);
    }

    #[test]
    fn downloads_come_only_from_the_agents_page() {
        assert!(download_ok(&url("blob:http://127.0.0.1:7450/abc"), 7450));
        assert!(download_ok(&url("http://127.0.0.1:7450/file"), 7450));
        for no in ["blob:http://127.0.0.1:7451/abc", "blob:https://evil.example/abc", "https://evil.example/kit.txt", "data:text/plain,hi", "http://localhost:7450/f"] {
            assert!(!download_ok(&url(no), 7450), "{no}");
        }
        assert!(!download_ok(&url("blob:http://127.0.0.1:7450/abc"), 0));
    }

    #[test]
    fn download_names_are_cleaned() {
        for (given, want) in [
            ("sparepact-recovery-kit.txt", "sparepact-recovery-kit.txt"),
            ("../../.bashrc", "bashrc"),
            ("/etc/passwd", "passwd"),
            ("..\\..\\Windows\\win.ini", "win.ini"),
            ("C:\\Users\\x\\a.txt", "a.txt"),
            ("a:b*c?d\"e<f>g|h.txt", "abcdefgh.txt"),
            ("..", "download"),
            (".", "download"),
            ("", "download"),
            ("  ...  ", "download"),
            ("name.txt. . ", "name.txt"),
            ("tab\there\n.txt", "tabhere.txt"),
            ("CON", "_CON"),
            ("nul.txt", "_nul.txt"),
            ("com1.log", "_com1.log"),
            ("LPT9", "_LPT9"),
            ("console.txt", "console.txt"),
            ("com10.txt", "com10.txt"),
            ("Résumé kit.txt", "Résumé kit.txt"),
        ] {
            assert_eq!(clean_name(given), want, "{given:?}");
        }
        let long = "x".repeat(500) + ".txt";
        assert_eq!(clean_name(&long).chars().count(), 120);
    }

    #[test]
    fn a_download_never_overwrites() {
        let dir = Path::new("/home/u/Downloads");
        let taken = |names: &'static [&'static str]| move |p: &Path| names.iter().any(|n| p == dir.join(n));
        assert_eq!(free_path(dir, "kit.txt", taken(&[])), Some(dir.join("kit.txt")));
        assert_eq!(free_path(dir, "kit.txt", taken(&["kit.txt"])), Some(dir.join("kit (2).txt")));
        assert_eq!(free_path(dir, "kit.txt", taken(&["kit.txt", "kit (2).txt"])), Some(dir.join("kit (3).txt")));
        assert_eq!(free_path(dir, "kit", taken(&["kit"])), Some(dir.join("kit (2)")));
        assert_eq!(free_path(dir, "a.tar.gz", taken(&["a.tar.gz"])), Some(dir.join("a.tar (2).gz")));
        assert_eq!(free_path(dir, "kit.txt", |_| true), None);
    }

    #[test]
    fn downloads_go_to_downloads_else_home_never_temp() {
        let d = Some(PathBuf::from("/home/u/Downloads"));
        let h = Some(PathBuf::from("/home/u"));
        assert_eq!(download_dir(d.clone(), h.clone(), |_| true), d);
        assert_eq!(download_dir(d.clone(), h.clone(), |p| p == Path::new("/home/u")), h);
        assert_eq!(download_dir(None, h.clone(), |_| true), h);
        assert_eq!(download_dir(None, None, |_| true), None);
        assert_eq!(download_dir(d, h, |_| false), None);
    }

    #[test]
    fn the_page_to_come_back_to() {
        assert_eq!(page_of(&url("http://127.0.0.1:7450/")).as_deref(), Some("/"));
        assert_eq!(page_of(&url("http://127.0.0.1:7450/restore?f=a%20b&x=1#top")).as_deref(), Some("/restore?f=a%20b&x=1"));
        assert_eq!(page_of(&url("http://127.0.0.1:7451/folders")).as_deref(), Some("/folders"));
        for none in ["http://127.0.0.1:7450/login?t=SECRET", "http://127.0.0.1:7450/login", "tauri://localhost/index.html?s=notrunning", "http://tauri.localhost/index.html", "https://example.com/x", "http://localhost:7450/"] {
            assert_eq!(page_of(&url(none)), None, "{none}");
        }
    }

    #[test]
    fn the_login_address_carries_next_as_one_value() {
        let u = login_url(7450, "s3cr3t", Some("/restore?f=a%20b&x=1"));
        assert_eq!(u.host_str(), Some("127.0.0.1"));
        assert_eq!(u.port(), Some(7450));
        assert_eq!(u.path(), "/login");
        let q: Vec<(String, String)> = u.query_pairs().into_owned().collect();
        assert_eq!(q, vec![("t".into(), "s3cr3t".into()), ("next".into(), "/restore?f=a%20b&x=1".into())]);
        assert!(!u.as_str().contains("&x=1"), "next must not split into two values: {u}");
        assert_eq!(login_url(7450, "s", Some("/")).query(), Some("t=s"));
        assert_eq!(login_url(7450, "s", None).query(), Some("t=s"));
    }

    #[test]
    fn screens_are_the_apps_own_page() {
        let own = url(OWN_MAC_LINUX);
        let u = screen_url(&own, "notsetup", "linux", Some("ann&s=x"));
        assert_eq!(u.scheme(), "tauri");
        assert_eq!(u.path(), "/index.html");
        let q: Vec<(String, String)> = u.query_pairs().into_owned().collect();
        assert_eq!(q, vec![("s".into(), "notsetup".into()), ("os".into(), "linux".into()), ("u".into(), "ann&s=x".into())]);
        assert_eq!(nav(&u, &own, 7450), Nav::Stay);
        let w = screen_url(&url("http://tauri.localhost/"), "notrunning", "windows", None);
        assert_eq!(w.as_str(), "http://tauri.localhost/index.html?s=notrunning&os=windows");
    }

    #[test]
    fn the_kit_hook_gets_json_values() {
        assert_eq!(saved_js(Some(Path::new("/home/u/Downloads/kit.txt")), None), r#"if (window.sparepactSaved) window.sparepactSaved("/home/u/Downloads/kit.txt", null);"#);
        assert_eq!(saved_js(Some(Path::new(r"C:\Users\Ann\Downloads\kit.txt")), None), r#"if (window.sparepactSaved) window.sparepactSaved("C:\\Users\\Ann\\Downloads\\kit.txt", null);"#);
        assert_eq!(saved_js(None, Some("no space")), r#"if (window.sparepactSaved) window.sparepactSaved(null, "no space");"#);
        let nasty = saved_js(Some(Path::new("/tmp/a\");alert(1);(\"\n.txt")), None);
        assert!(nasty.contains(r#""/tmp/a\");alert(1);(\"\n.txt""#), "{nasty}");
    }

    #[test]
    fn the_state_folder_argument() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(state_arg(&a(&["--state", "/x/y"])), Some(PathBuf::from("/x/y")));
        assert_eq!(state_arg(&a(&["/Users/u/bin/sparepact-agent", "--state", "/Volumes/D/sp", "run"])), Some(PathBuf::from("/Volumes/D/sp")));
        assert_eq!(state_arg(&a(&["/bin/sparepact-agent", "run"])), None);
        assert_eq!(state_arg(&a(&["--state"])), None);
        assert_eq!(state_arg(&a(&["--state", ""])), None);
    }

    #[test]
    fn the_log_never_gets_the_secret() {
        assert_eq!(bare(&url("http://127.0.0.1:7450/login?t=SECRET")), "http://127.0.0.1:7450/login");
        assert_eq!(bare(&url("http://127.0.0.1:7450/x?t=SECRET#f")), "http://127.0.0.1:7450/x");
    }
}

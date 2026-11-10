//! The app's decisions, apart from the window so they can be tested:
//! what may open in the window, what a download is called and where it
//! goes, and the addresses the app builds.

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

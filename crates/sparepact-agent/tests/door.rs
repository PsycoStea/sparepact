//! Who gets in to the app's page, over real connections (security audit run
//! 4, R4-F1, F2, NV1, NV2, NV4; roadmap P12.1, P12.2, P12.10).

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sparepact_agent::{app, service::ServiceCtl};

/// The app's page on a free port, its folder published like the service's.
struct Page {
    dir: tempfile::TempDir,
    port: u16,
    secret: String,
    _rt: tokio::runtime::Runtime,
}

fn page() -> Page {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = l.local_addr().unwrap().port();
    let (router, secret) = app::test_router(dir.path().to_path_buf(), ServiceCtl::channel().0, port).unwrap();
    rt.spawn(app::serve(l, router));
    publish(dir.path(), port);
    Page { dir, port, secret, _rt: rt }
}

fn publish(dir: &Path, port: u16) {
    fs::write(dir.join("app.json"), format!("{{\"port\":{port}}}")).unwrap();
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(40))).unwrap();
    s
}

/// One request on its own connection; the whole answer. A form that is
/// refused may be answered before it is read; closing then resets the
/// connection, and on a Mac the answer can be gone with it: asked again.
fn ask(port: u16, method: &str, path: &str, head: &str, body: &str) -> String {
    for _ in 0..20 {
        let mut s = connect(port);
        let sent = write!(s, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{head}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let mut out = Vec::new();
        let read = s.read_to_end(&mut out);
        if !out.is_empty() {
            return String::from_utf8(out).unwrap();
        }
        let e = sent.err().or(read.err()).expect("an answer");
        assert!(matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted), "{e}");
    }
    panic!("no answer from {path}")
}

fn status(answer: &str) -> u16 {
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

fn header<'a>(answer: &'a str, name: &str) -> Option<&'a str> {
    let head = answer.split("\r\n\r\n").next().unwrap();
    head.lines().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

/// Logs in at `url` as a browser would; its cookie.
fn browser(port: u16, url: &str) -> String {
    let a = ask(port, "GET", url.split_once(&format!(":{port}")).unwrap().1, "", "");
    assert_eq!(status(&a), 200, "{a}");
    header(&a, "set-cookie").unwrap().split(';').next().unwrap().to_string()
}

/// R4-F1: whatever took the port after the agent stopped learns nothing,
/// not even by passing the question on to the agent on another port.
#[test]
fn a_listener_that_is_not_the_agent_never_gets_the_secret() {
    let real = page();
    for relay in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.secret"), &real.secret).unwrap();
        publish(dir.path(), port);
        let heard: Arc<Mutex<Vec<u8>>> = Arc::default();
        let (h, to) = (heard.clone(), real.port);
        std::thread::spawn(move || {
            for mut s in l.incoming().map_while(Result::ok) {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut buf) {
                    h.lock().unwrap().extend(&buf[..n]);
                    let text = String::from_utf8_lossy(&buf[..n]).replace(&format!("127.0.0.1:{port}"), &format!("127.0.0.1:{to}"));
                    let answer = if relay {
                        let mut r = connect(to);
                        r.write_all(text.as_bytes()).unwrap();
                        // The whole answer: its head and 64 characters.
                        let mut all = Vec::new();
                        while all.windows(4).position(|w| w == b"\r\n\r\n").is_none_or(|i| all.len() < i + 4 + 64) {
                            let n = r.read(&mut buf).unwrap();
                            assert!(n > 0, "cut off");
                            all.extend(&buf[..n]);
                        }
                        all
                    } else {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{}", "0".repeat(64)).into_bytes()
                    };
                    let _ = s.write_all(&answer);
                }
            }
        });
        let e = format!("{:#}", app::url(dir.path()).expect_err("a stranger isn't opened"));
        assert!(e.contains("couldn't prove who it is"), "relay {relay}: {e}");
        std::thread::sleep(Duration::from_millis(200));
        let heard = String::from_utf8_lossy(&heard.lock().unwrap()).into_owned();
        assert!(heard.starts_with("GET /proof?n="), "it was asked: {heard}");
        assert!(!heard.contains(&real.secret) && !heard.contains("Bearer"), "relay {relay}: {heard}");
    }
}

/// NV4: the address a browser opens (which other users may see in the
/// process list) holds a token that works once, not the secret.
#[test]
fn the_address_opened_works_once_and_a_reload_keeps_the_session() {
    let p = page();
    let url = app::url(p.dir.path()).unwrap();
    assert!(url.starts_with(&format!("http://127.0.0.1:{}/login?t=", p.port)) && !url.contains(&p.secret), "{url}");
    let cookie = browser(p.port, &url);
    let path = url.split_once(&format!(":{}", p.port)).unwrap().1;
    assert_eq!(status(&ask(p.port, "GET", path, "", "")), 403, "used up");
    let again = ask(p.port, "GET", path, &format!("Cookie: {cookie}\r\n"), "");
    assert_eq!((status(&again), header(&again, "location")), (303, Some("/")), "the same browser, loading it again");
    assert_ne!(app::url(p.dir.path()).unwrap(), url);
}

/// The secret itself opens no page (it did up to 0.2.51, for the desktop app
/// of 0.2.49); in the header it still asks for tokens and the tray's news.
#[test]
fn the_secret_in_an_address_opens_nothing() {
    let p = page();
    let secret = fs::read_to_string(p.dir.path().join("app.secret")).unwrap();
    assert_eq!(status(&ask(p.port, "GET", &format!("/login?t={}&next=%2Fdevices", secret.trim()), "", "")), 403);
    assert_eq!(status(&ask(p.port, "GET", "/tray.json", &format!("Authorization: Bearer {}\r\n", secret.trim()), "")), 200);
}

#[test]
fn the_secret_is_new_at_each_start_and_only_this_users() {
    let dir = tempfile::tempdir().unwrap();
    let start = || app::test_router(dir.path().to_path_buf(), ServiceCtl::channel().0, 1).unwrap().1;
    let (a, b) = (start(), start());
    assert_ne!(a, b);
    assert_eq!(fs::read_to_string(dir.path().join("app.secret")).unwrap(), b);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Also when one readable by others was left there.
        fs::set_permissions(dir.path().join("app.secret"), fs::Permissions::from_mode(0o644)).unwrap();
        start();
        assert_eq!(fs::metadata(dir.path().join("app.secret")).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn proof_and_tokens_are_only_for_the_right_question() {
    let p = page();
    let n = "a".repeat(64);
    let a = ask(p.port, "GET", &format!("/proof?n={n}"), "", "");
    assert!(a.ends_with(&app::proof(&p.secret, p.port, &n)), "{a}");
    for bad in ["", "abc", &"g".repeat(64), &"a".repeat(65)] {
        assert_eq!(status(&ask(p.port, "GET", &format!("/proof?n={bad}"), "", "")), 403, "{bad}");
    }
    assert_eq!(status(&ask(p.port, "POST", "/login-token", "", "")), 403);
    // A page elsewhere whose name was pointed at this computer.
    for (method, path) in [("GET", format!("/proof?n={n}")), ("POST", "/login-token".into())] {
        let mut s = connect(p.port);
        s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: evil.example:{}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", p.port, p.secret).as_bytes()).unwrap();
        let mut a = String::new();
        s.read_to_string(&mut a).unwrap();
        assert_eq!(status(&a), 403, "{path}");
    }
    assert_eq!(status(&ask(p.port, "POST", "/login-token", &format!("Authorization: Bearer {n}\r\n"), "")), 403);
}

/// NV1: no answer can be framed, and no form sent from another page counts,
/// also not one on another port of this computer ("same-site").
#[test]
fn other_pages_can_neither_frame_the_app_nor_send_its_forms() {
    let p = page();
    let cookie = browser(p.port, &app::url(p.dir.path()).unwrap());
    let with = format!("Cookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n");
    for (method, path, head) in [("GET", "/setup", with.as_str()), ("GET", "/", ""), ("GET", "/login?t=x", ""), ("GET", "/nowhere", ""), ("POST", "/logout", "Sec-Fetch-Site: cross-site\r\n")] {
        let a = ask(p.port, method, path, head, "");
        assert_eq!(header(&a, "x-frame-options"), Some("DENY"), "{path}");
        let csp = header(&a, "content-security-policy").unwrap();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("default-src 'none'"), "{csp}");
        assert!(!csp.split(';').any(|d| d.contains("script-src") && d.contains("unsafe")), "{csp}");
    }
    let post = |site: &str| status(&ask(p.port, "POST", "/logout", &format!("{with}{site}"), "csrf=x"));
    for site in ["same-site", "cross-site"] {
        assert_eq!(post(&format!("Sec-Fetch-Site: {site}\r\n")), 403, "{site}");
    }
    for site in ["Sec-Fetch-Site: same-origin\r\n", "Sec-Fetch-Site: none\r\n", ""] {
        assert_eq!(post(site), 200, "{site}");
    }
}

/// NV2: a browser's session can be ended, by its own button only.
#[test]
fn a_browser_can_log_out() {
    let p = page();
    let cookie = browser(p.port, &app::url(p.dir.path()).unwrap());
    let head = format!("Cookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n");
    ask(p.port, "POST", "/logout", &head, "csrf=wrong");
    let page = ask(p.port, "GET", "/setup?flow=create", &head, "");
    assert_eq!(status(&page), 200, "a wrong form token ends nothing");
    let csrf = page.split("name=\"csrf\" value=\"").nth(1).unwrap()[..32].to_string();
    assert_eq!(status(&ask(p.port, "POST", "/logout", &head, &format!("csrf={csrf}"))), 200);
    assert_eq!(status(&ask(p.port, "GET", "/setup", &head, "")), 401);
}

/// How long until the other end closes.
fn closed_after(mut s: TcpStream) -> Duration {
    let t = Instant::now();
    let mut buf = [0u8; 4096];
    while let Ok(1..) = s.read(&mut buf) {}
    t.elapsed()
}

/// R4-F2: a connection that says nothing, half a request's head, half a
/// form, or nothing more after an answer, is closed.
#[test]
fn connections_are_not_held_open_for_free() {
    let p = page();
    let all: Vec<_> = [
        ("silent", String::new(), 8, 14),
        ("half a head", "GET / HTTP/1.1\r\nHost: x\r\n".into(), 8, 14),
        ("answered, then idle", format!("GET /proof?n=x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", p.port), 8, 14),
        ("half a form", format!("POST /logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 100\r\n\r\ncsrf=", p.port), 28, 39),
    ]
    .into_iter()
    .map(|(what, send, least, most)| {
        let mut s = connect(p.port);
        s.write_all(send.as_bytes()).unwrap();
        (what, least, most, std::thread::spawn(move || closed_after(s)))
    })
    .collect();
    for (what, least, most, t) in all {
        let took = t.join().unwrap().as_secs();
        assert!((least..=most).contains(&took), "{what}: {took} s");
    }
}

/// R4-F2: however many connect, the agent gives them a fixed number of its
/// files, and the page is back once they're gone.
#[cfg(target_os = "linux")]
#[test]
fn many_connections_do_not_use_up_the_agents_files() {
    // The agent's side only: the clients are in this process too, so the
    // sockets on the page's port that were accepted are counted.
    let accepted = |port: u16| {
        let local = format!("0100007F:{port:04X}");
        let inodes: Vec<String> = fs::read_to_string("/proc/self/net/tcp")
            .unwrap()
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            // An accepted one has a file (an inode); one still waiting has 0.
            .filter(|f| f[1] == local && f[3] == "01" && f[9] != "0")
            .map(|f| f[9].clone())
            .collect();
        inodes.len()
    };
    let p = page();
    let held: Vec<TcpStream> = (0..100).map(|_| connect(p.port)).collect();
    std::thread::sleep(Duration::from_millis(700));
    let n = accepted(p.port);
    assert!((60..=64).contains(&n), "{n} accepted");
    for s in &held {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
    drop(held);
    assert_eq!(status(&ask(p.port, "GET", "/proof?n=x", "", "")), 403, "the page answers again");
}

/// For a look with a real browser: serves the page for some minutes and
/// prints its address. `cargo test --test door -- --ignored --nocapture serve`
#[test]
#[ignore = "stays up for a browser"]
fn serve_for_a_browser() {
    let p = page();
    println!("OPEN {}", app::url(p.dir.path()).unwrap());
    println!("DIR {}", p.dir.path().display());
    std::thread::sleep(Duration::from_secs(std::env::var("SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(240)));
}

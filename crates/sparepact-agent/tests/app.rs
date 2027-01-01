//! The app's page (docs/research/app.md): access control and the screens
//! that don't need a coordinator. The ones that do are checked end to end
//! against a test coordinator.

use std::path::Path;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sparepact_agent::{
    service::{Request as SvcRequest, ServiceCtl},
    setup,
    state::State,
};
use sparepact_core::MasterKey;
use sparepact_protocol::{AccountCreated, auth::DeviceKey};
use tower::ServiceExt;

const PORT: u16 = 7999;
const HOST: &str = "127.0.0.1:7999";

struct Resp {
    status: StatusCode,
    location: Option<String>,
    cookie: Option<String>,
    body: String,
}

async fn req(app: &Router, method: &str, path: &str, host: &str, cookie: Option<&str>, form: &[(&str, &str)]) -> Resp {
    let body = form.iter().map(|(k, v)| format!("{k}={}", urlencode(v))).collect::<Vec<_>>().join("&");
    let mut r = Request::builder().method(method).uri(path).header("host", host).header("content-type", "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    let resp = app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap();
    let h = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (status, location, cookie) = (resp.status(), h("location"), h("set-cookie"));
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    Resp { status, location, cookie, body }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn csrf_of(body: &str) -> String {
    let i = body.find(r#"name="csrf" value=""#).expect("a form") + r#"name="csrf" value=""#.len();
    body[i..i + 32].to_string()
}

/// The app on `dir`; returns it, its secret and the service's receiving end.
fn app(dir: &Path) -> (Router, String, tokio::sync::mpsc::Receiver<SvcRequest>) {
    let (ctl, rx) = ServiceCtl::channel();
    let (router, secret) = sparepact_agent::app::test_router(dir.to_path_buf(), ctl, PORT).unwrap();
    (router, secret, rx)
}

/// A login token for the desktop app's window, as the app asks for it.
async fn token(app: &Router, secret: &str) -> String {
    let r = Request::builder().method("POST").uri("/login-token?for=window").header("host", HOST);
    let r = r.header("authorization", format!("Bearer {secret}")).body(Body::empty()).unwrap();
    let r = app.clone().oneshot(r).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn login(app: &Router, secret: &str) -> String {
    let r = req(app, "GET", &format!("/login?t={}", token(app, secret).await), HOST, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    r.cookie.unwrap().split(';').next().unwrap().to_string()
}

/// Where a login page sends the window: its refresh's address (unescaped),
/// as long as it is a 200 with no redirect of its own (macOS WebKit drops
/// the Strict session cookie on a redirect: see `login`).
fn login_goes_to(r: &Resp) -> Option<String> {
    if r.status != StatusCode::OK || r.location.is_some() {
        return None;
    }
    let i = r.body.find(r#"<meta http-equiv="refresh" content="0;url="#)? + r#"<meta http-equiv="refresh" content="0;url="#.len();
    let to = &r.body[i..i + r.body[i..].find('"')?];
    let link = format!(r#"<a href="{to}">"#);
    r.body.contains(&link).then(|| to.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">"))
}

/// A set-up device whose coordinator can't be reached.
fn set_up(dir: &Path, can_donate: bool) {
    let created = AccountCreated { account_id: "a".repeat(32), device_id: "d".repeat(64) };
    let dev = setup::NewDevice { name: "test-pc".into(), can_backup: true, donates: can_donate, donate_bytes: if can_donate { 1_000_000 } else { 0 } };
    let mut cfg = setup::config("http://127.0.0.1:9", &created, &dev.registration(), dev.donate_bytes);
    cfg.locations = Vec::new();
    State::create(dir, cfg, &DeviceKey::generate(), Some(&MasterKey::generate())).unwrap();
}

#[tokio::test]
async fn login_goes_back_to_the_page_the_desktop_app_was_on() {
    let tmp = tempfile::tempdir().unwrap();
    let (app, secret, _rx) = app(&tmp.path().join("state"));
    let cases = [
        // A page of this app (as the app sends it, query and all): back there.
        ("/devices", "/devices"),
        ("/restore?folder=Photos%20old&v=3", "/restore?folder=Photos%20old&v=3"),
        // Anything else: Home.
        ("", "/"),
        ("//evil.example/", "/"),
        ("/\\evil.example", "/"),
        ("/\\/evil.example", "/"),
        ("/\t/evil.example", "/"),
        ("/\n/evil.example", "/"),
        ("/ /evil.example", "/"),
        ("https://evil.example/", "/"),
        ("evil.example", "/"),
        ("javascript:alert(1)", "/"),
        ("/login?t=x", "/"),
        ("/caf\u{e9}", "/"),
    ];
    for (next, to) in cases {
        let r = req(&app, "GET", &format!("/login?t={}&next={}", token(&app, &secret).await, urlencode(next)), HOST, None, &[]).await;
        assert_eq!(login_goes_to(&r).as_deref(), Some(to), "{next:?}");
        assert!(r.cookie.as_deref().is_some_and(|c| c.starts_with("sp_app_7999=") && c.contains("SameSite=Strict") && c.contains("HttpOnly")), "{next:?}");
        assert_eq!(r.body.matches("evil").count(), 0, "{next:?}");
    }
    // Without `next`, as `sparepact-agent app` opens it: Home.
    assert_eq!(login_goes_to(&req(&app, "GET", &format!("/login?t={}", token(&app, &secret).await), HOST, None, &[]).await).as_deref(), Some("/"));
    // A wrong token goes nowhere, `next` or not.
    let r = req(&app, "GET", "/login?t=nope&next=%2Fdevices", HOST, None, &[]).await;
    assert_eq!((r.status, r.location, r.cookie), (StatusCode::FORBIDDEN, None, None));
    // The one page a button's answer leaves the address on (a new kit at
    // POST /kit): coming back to it goes to Devices, not "method not allowed".
    let cookie = login(&app, &secret).await;
    let r = req(&app, "GET", "/kit", HOST, Some(&cookie), &[]).await;
    assert_eq!((r.status, r.location.as_deref()), (StatusCode::SEE_OTHER, Some("/devices")));
}

#[tokio::test]
async fn only_this_users_browser_gets_in() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let (app, secret, _rx) = app(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("app.secret")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // A wrong token, the secret itself, a wrong host, no session: refused.
    assert_eq!(req(&app, "GET", "/login?t=nope", HOST, None, &[]).await.status, StatusCode::FORBIDDEN);
    let r = req(&app, "GET", &format!("/login?t={secret}"), HOST, None, &[]).await;
    assert_eq!((r.status, r.cookie), (StatusCode::FORBIDDEN, None));
    let t = token(&app, &secret).await;
    assert_eq!(req(&app, "GET", &format!("/login?t={t}"), "evil.example:7999", None, &[]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(req(&app, "GET", &format!("/login?t={t}"), HOST, None, &[]).await.status, StatusCode::OK, "the token was good");
    assert_eq!(req(&app, "GET", "/", HOST, None, &[]).await.status, StatusCode::UNAUTHORIZED);
    let cookie = login(&app, &secret).await;
    assert!(cookie.starts_with("sp_app_7999="));
    // DNS rebinding: the cookie doesn't help from another host name.
    assert_eq!(req(&app, "GET", "/", "attacker.example:7999", Some(&cookie), &[]).await.status, StatusCode::FORBIDDEN);
    // `localhost` is fine too.
    assert_ne!(req(&app, "GET", "/", "localhost:7999", Some(&cookie), &[]).await.status, StatusCode::FORBIDDEN);

    // Not set up yet: everything leads to setup.
    let r = req(&app, "GET", "/", HOST, Some(&cookie), &[]).await;
    assert_eq!(r.location.as_deref(), Some("/setup"));
    // Choose first, then only that form.
    let r = req(&app, "GET", "/setup", HOST, Some(&cookie), &[]).await;
    assert!(r.body.contains(r#"href="/setup?flow=create""#) && r.body.contains(r#"href="/setup?flow=join""#) && r.body.contains(r#"href="/setup?flow=recover""#));
    let r = req(&app, "GET", "/setup?flow=create", HOST, Some(&cookie), &[]).await;
    assert!(r.body.contains("Create account") && r.body.contains(r#"aria-current="step""#) && !r.body.contains(r#"action="/setup/join""#));
    // A form without the right token is refused.
    let r = req(&app, "POST", "/setup/create", HOST, Some(&cookie), &[("csrf", "x"), ("coordinator", "http://127.0.0.1:9"), ("name", "n"), ("email", "e@x.y")]).await;
    assert!(r.body.contains("out of date"));
    // A failed setup says why, and stays in setup.
    // A failed setup says why, keeps what was typed, and stays in setup.
    let csrf = csrf_of(&r_body(&app, &cookie, "/setup?flow=create").await);
    let r = req(&app, "POST", "/setup/create", HOST, Some(&cookie), &[("csrf", &csrf), ("coordinator", "http://127.0.0.1:9"), ("name", "n"), ("email", "e@x.y"), ("invite", "SPKT-1"), ("backup", "1")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Not set up") && r.body.contains(r#"value="e@x.y""#) && r.body.contains(r#"value="SPKT-1""#), "{}", r.body);
    assert!(!setup::is_set_up(&dir) && setup::pending_step(&dir).is_none());
}

async fn r_body(app: &Router, cookie: &str, path: &str) -> String {
    let r = req(app, "GET", path, HOST, Some(cookie), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
    r.body
}

#[tokio::test]
async fn folders_can_be_added_tuned_and_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, false);
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(docs.join("Sub")).unwrap();
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/folders").await;
    let csrf = csrf_of(&page);
    let d = docs.display().to_string();

    let r = req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &d), ("skip", "*.iso, Raw"), ("builtin", "1")]).await;
    assert_eq!(r.location.as_deref(), Some("/folders"));
    let page = r_body(&app, &cookie, "/folders").await;
    assert!(page.contains("Added") && page.contains("<code>*.iso</code>") && page.contains("<code>Raw</code>"));
    let st = State::load(&dir).unwrap();
    assert_eq!(st.config.folders.len(), 1);
    assert!(st.config.folders[0].builtin_skips);
    // Twice: refused with the reason.
    req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &d)]).await;
    assert!(r_body(&app, &cookie, "/folders").await.contains("already backed up"));
    // Skip patterns and the built-in list.
    req(&app, "POST", "/folders/skip", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &d), ("pattern", "Raw"), ("op", "remove")]).await;
    req(&app, "POST", "/folders/skip", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &d), ("pattern", ""), ("op", "builtin-off")]).await;
    let st = State::load(&dir).unwrap();
    assert_eq!(st.config.folders[0].skip, ["*.iso"]);
    assert!(!st.config.folders[0].builtin_skips);
    // Interval: checked.
    req(&app, "POST", "/folders/every", HOST, Some(&cookie), &[("csrf", &csrf), ("minutes", "5")]).await;
    assert!(r_body(&app, &cookie, "/folders").await.contains("15 to 1440"));
    req(&app, "POST", "/folders/every", HOST, Some(&cookie), &[("csrf", &csrf), ("minutes", "30")]).await;
    assert_eq!(State::load(&dir).unwrap().config.backup_interval_secs, Some(1800));
    // The folder browser lists subfolders and only returns to our own pages.
    let b = r_body(&app, &cookie, &format!("/browse?path={}&then=/folders", urlencode(&d))).await;
    assert!(b.contains(">Sub<") && b.contains(r#"href="/folders?pick="#));
    let b = r_body(&app, &cookie, &format!("/browse?path={}&then=//evil.example", urlencode(&d))).await;
    assert!(!b.contains("evil.example"));
    // Home works without the coordinator, and shows the folder.
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("Can&#39;t reach Sparepact&#39;s server") && home.contains("Documents") && home.contains("Back up now"), "{home}");
    // Remove.
    req(&app, "POST", "/folders/remove", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &d)]).await;
    assert!(State::load(&dir).unwrap().config.folders.is_empty());
}

#[tokio::test]
async fn donated_space_changes_go_through_the_service() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (app, secret, mut rx) = app(&dir);
    // Stand in for the service loop: apply changes to the saved state.
    let d2 = dir.clone();
    let svc = tokio::spawn(async move {
        let mut applied = 0;
        while let Some(r) = rx.recv().await {
            if let SvcRequest::Apply(f, reply) = r {
                let mut st = State::load(&d2).unwrap();
                let _ = reply.send(f(&mut st));
                applied += 1;
            }
        }
        applied
    });
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/donating").await;
    assert!(page.contains("Space you share") && page.contains("Repair duty"));
    let csrf = csrf_of(&page);
    // Repair duty off, then a second place to donate.
    req(&app, "POST", "/donating/repair-duty", HOST, Some(&cookie), &[("csrf", &csrf), ("on", "0")]).await;
    assert!(!State::load(&dir).unwrap().config.repair_duty);
    let extra = tmp.path().join("bigdisk");
    std::fs::create_dir_all(&extra).unwrap();
    req(&app, "POST", "/donating/location", HOST, Some(&cookie), &[("csrf", &csrf), ("op", "add"), ("path", &extra.display().to_string()), ("gb", "0.001")]).await;
    let page = r_body(&app, &cookie, "/donating").await;
    assert!(page.contains("added") && page.contains("bigdisk"), "{page}");
    assert_eq!(State::load(&dir).unwrap().config.locations.len(), 2);
    // Sharing less asks first, and changes nothing until it is confirmed.
    let extra = extra.display().to_string();
    let less = [("csrf", csrf.as_str()), ("op", "set"), ("path", extra.as_str()), ("gb", "0.0005")];
    let r = req(&app, "POST", "/donating/location", HOST, Some(&cookie), &less).await;
    assert!(r.body.contains("Share less anyway") && r.body.contains(r#"name="gb" value="0.0005""#), "{}", r.body);
    assert_eq!(State::load(&dir).unwrap().config.locations[1].bytes, 1_000_000);
    req(&app, "POST", "/donating/location", HOST, Some(&cookie), &[&less[..], &[("sure", "1")]].concat()).await;
    assert_eq!(State::load(&dir).unwrap().config.locations[1].bytes, 500_000);
    // Sharing more doesn't ask.
    let more = [("csrf", csrf.as_str()), ("op", "set"), ("path", extra.as_str()), ("gb", "0.002")];
    req(&app, "POST", "/donating/location", HOST, Some(&cookie), &more).await;
    assert_eq!(State::load(&dir).unwrap().config.locations[1].bytes, 2_000_000);
    drop(app);
    assert_eq!(svc.await.unwrap(), 4);
}

#[tokio::test]
async fn speed_limits_and_rules_with_the_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/speed").await;
    assert!(page.contains("Now: Unlimited") && page.contains("can't go below 1 Mbps, or 2 Mbps while it shares space"));
    let csrf = csrf_of(&page);
    // Below the floor while donating: refused with the reason.
    req(&app, "POST", "/speed/normal", HOST, Some(&cookie), &[("csrf", &csrf), ("up", "1"), ("down", "")]).await;
    assert!(r_body(&app, &cookie, "/speed").await.contains("Not saved: while this device shares space"));
    assert!(State::load(&dir).unwrap().config.limits.is_default());
    req(&app, "POST", "/speed/normal", HOST, Some(&cookie), &[("csrf", &csrf), ("up", "10"), ("down", "")]).await;
    let rule = [("csrf", csrf.as_str()), ("days", "weekdays"), ("from", "07:00"), ("to", "18:00"), ("up", "2.5"), ("down", "20")];
    req(&app, "POST", "/speed/rule/add", HOST, Some(&cookie), &rule).await;
    let page = r_body(&app, &cookie, "/speed").await;
    assert!(page.contains("Added: weekdays 07:00–18:00: 2.5 Mbps up, 20 Mbps down"), "{page}");
    assert!(page.contains(r#"name="up" value="10""#));
    let l = State::load(&dir).unwrap().config.limits;
    assert_eq!((l.normal.up_kbps, l.rules.len(), l.rules[0].rate.down_kbps), (Some(10_000), 1, Some(20_000)));
    // Home says what applies now (under Details).
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains(r#"<a href="/speed">Speed</a>"#) && home.contains("Limited to"), "{home}");
    // Same start and end: refused; remove the rule.
    req(&app, "POST", "/speed/rule/add", HOST, Some(&cookie), &[("csrf", &csrf), ("days", "everyday"), ("from", "09:00"), ("to", "09:00"), ("up", "5")]).await;
    assert!(r_body(&app, &cookie, "/speed").await.contains("different start and end"));
    req(&app, "POST", "/speed/rule/remove", HOST, Some(&cookie), &[("csrf", &csrf), ("n", "1")]).await;
    assert!(State::load(&dir).unwrap().config.limits.rules.is_empty());
}

#[tokio::test]
async fn the_log_page_shows_the_end_of_agent_log() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, false);
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    // An old tab (no session) is told how to open the app, not shown the page.
    let r = req(&app, "GET", "/log", HOST, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Open Sparepact") || r.body.contains("new link"), "{}", r.body);

    assert!(r_body(&app, &cookie, "/log").await.contains("keeps no"));
    let lines: Vec<String> = (0..300).map(|i| format!("line {i:03} <b>")).collect();
    std::fs::write(dir.join("agent.log"), lines.join("\n") + "\n").unwrap();
    let body = r_body(&app, &cookie, "/log").await;
    assert!(body.contains("line 299 &lt;b&gt;") && body.contains("line 100 "), "the last 200 lines");
    assert!(body.contains("(last written just now)"), "says how fresh it is");
    assert!(!body.contains("line 099 ") && !body.contains("line 299 <b>"), "older lines left out, text escaped");
    // The Devices page links to it, even with the coordinator unreachable.
    assert!(r_body(&app, &cookie, "/devices").await.contains(r#"href="/log""#));
}

/// A restore's conflicts on the task page (restore-every-os.md, decision 2):
/// the form, the answers it sends back, "for all", and cancelling.
#[tokio::test]
async fn restore_conflicts_are_asked_on_the_task_page() {
    use sparepact_agent::app::{Asking, Job, RestoreJob};
    use sparepact_backup::{Conflict, Keep};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, false);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    let c = |path: &str, in_backup: bool| Conflict {
        path: path.into(),
        size: 2_100_000,
        modified: 1_760_000_000,
        other: if in_backup { "docs/File.txt".into() } else { "/r/docs/a.txt".into() },
        other_size: 900,
        other_modified: Some(1_700_000_000),
        in_backup,
        both_name: "a (2).txt".into(),
    };
    let conflicts = vec![c("docs/a.txt", false), c("docs/file.txt", true), c("docs/b.txt", false)];
    let ask = |ctx: &sparepact_agent::app::Ctx| {
        let (tx, rx) = std::sync::mpsc::channel();
        let restore = RestoreJob { id: "s1".into(), target: "/r".into(), source: "/home/me/docs".into(), created: 1, ..Default::default() };
        *ctx.job.lock().unwrap() = Some(Job { title: "Restore docs".into(), started: 1, restore: Some(restore), ..Default::default() });
        *ctx.asking.lock().unwrap() = Some(Asking { dest: "/r".into(), conflicts: conflicts.clone(), reply: tx });
        rx
    };

    let rx = ask(&ctx);
    // The task page hands a restore to its own page.
    assert_eq!(req(&app, "GET", "/job", HOST, Some(&cookie), &[]).await.location.as_deref(), Some("/restore/task"));
    let page = r_body(&app, &cookie, "/restore/task").await;
    assert!(page.contains("3 files need a choice") && page.contains(r#"In <span class="donepath">/r</span>. Nothing has been written yet"#) && !page.contains("http-equiv=\"refresh\""), "{page}");
    assert!(page.contains("like “a (2).txt”"), "{page}");
    assert!(page.contains("<b>From the backup</b>2.1 MB, changed") && page.contains(r#"<span class="newer">newer</span>"#) && page.contains("<b>Already there</b>900 bytes, changed"), "{page}");
    assert!(page.contains("both in the backup, one name on this disk"), "{page}");
    assert_eq!(page.matches(r#"value="b" checked"#).count(), 3, "keep both is ticked: {page}");
    assert!(page.contains("The backup's for all"), "{page}");
    let csrf = csrf_of(&page);
    let r = req(&app, "POST", "/job/choose", HOST, Some(&cookie), &[("csrf", &csrf), ("k0", "t"), ("k1", "o")]).await;
    assert_eq!(r.location.as_deref(), Some("/restore/task"));
    assert_eq!(rx.recv().unwrap(), Some(vec![Keep::This, Keep::Other, Keep::Both]));
    assert!(ctx.asking.lock().unwrap().is_none());

    // "For all" answers the files already there; the backup's own pair keeps its choice.
    let rx = ask(&ctx);
    req(&app, "POST", "/job/choose", HOST, Some(&cookie), &[("csrf", &csrf), ("k0", "t"), ("k1", "t"), ("all", "o")]).await;
    assert_eq!(rx.recv().unwrap(), Some(vec![Keep::Other, Keep::This, Keep::Other]));

    // A stale form changes nothing; cancelling sends no answers.
    let rx = ask(&ctx);
    assert!(req(&app, "POST", "/job/choose", HOST, Some(&cookie), &[("csrf", "x"), ("cancel", "1")]).await.body.contains("out of date"));
    req(&app, "POST", "/job/choose", HOST, Some(&cookie), &[("csrf", &csrf), ("cancel", "1")]).await;
    assert_eq!(rx.recv().unwrap(), None);
}

/// The restore task's page in each state: running (refreshes), done, cancelled
/// at the choices, stopped at the download limit, failed, with problems.
#[tokio::test]
async fn the_restore_task_page_says_how_it_went() {
    use sparepact_agent::app::{Job, RestoreJob};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, false);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    // No restore yet: the list.
    assert_eq!(req(&app, "GET", "/restore/task", HOST, Some(&cookie), &[]).await.location.as_deref(), Some("/restore"));
    let base = RestoreJob { id: "s1".into(), item: "2025/Cape Point".into(), target: "/r".into(), source: "/home/me/Photos".into(), created: 1, ..Default::default() };
    let set = |finished: Option<i64>, ok: Option<bool>, r: RestoreJob, lines: Vec<String>| {
        *ctx.job.lock().unwrap() = Some(Job { title: "Restore Cape Point".into(), started: 1_000, finished, ok, lines, restore: Some(r) });
    };
    let page = || r_body(&app, &cookie, "/restore/task");

    set(None, None, base.clone(), vec![]);
    let p = page().await;
    assert!(p.contains("<h1>Restoring Cape Point</h1>") && p.contains("Photos/2025/Cape Point from"), "{p}");
    // Joined as the OS joins paths: "/r\2025\Cape Point" on Windows.
    let at = |parts: &[&str]| parts.iter().fold(std::path::PathBuf::from("/r"), |p, x| p.join(x)).display().to_string();
    assert!(p.contains(&format!(r#"<p class="meta donepath">{}</p>"#, at(&["2025", "Cape Point"]))), "where it lands: {p}");
    // Before any file is written: getting ready, polled rather than refreshed.
    assert!(p.contains(r#"data-phase="ready""#) && p.contains("Getting ready") && p.contains("fetch('/restore/live'") && !p.contains("http-equiv"), "{p}");
    let live = || async { serde_json::from_str::<serde_json::Value>(&r_body(&app, &cookie, "/restore/live").await).unwrap() };
    assert_eq!(live().await["phase"], "ready");
    // No connection: said on the page and by its script, in both phases.
    let waits = |on: bool| ctx.waiting.store(on, std::sync::atomic::Ordering::Relaxed);
    waits(true);
    assert!(page().await.contains("Waiting for a connection") && live().await["note"].as_str().unwrap().starts_with("Waiting for a connection"));
    waits(false);
    assert!(!page().await.contains("Waiting for a connection") && live().await["note"].as_str().unwrap().starts_with("Getting ready"));

    // Writing files: the walk is done, so a percentage of the planned bytes.
    let progress = std::sync::Arc::new(sparepact_backup::RestoreProgress::default());
    *ctx.restoring.lock().unwrap() = Some(sparepact_agent::app::RestoreLive { progress: progress.clone(), received_at: 0 });
    let set_n = |n: &std::sync::atomic::AtomicU64, v: u64| n.store(v, std::sync::atomic::Ordering::Relaxed);
    set_n(&progress.planned_files, 2_140);
    set_n(&progress.planned_bytes, 3_400_000_000);
    set_n(&progress.files, 812);
    set_n(&progress.bytes, 1_224_000_000);
    let p = page().await;
    assert!(p.contains(r#"data-phase="restoring" data-pct="0""#) && p.contains("restored so far") && p.contains("files so far"), "walk not done: {p}");
    progress.planned.store(true, std::sync::atomic::Ordering::Relaxed);
    let p = page().await;
    assert!(p.contains(r#"data-pct="1""#) && p.contains(">36%</b>") && p.contains("1.2\u{a0}GB of 3.4\u{a0}GB") && p.contains(">812</b><span data-live=\"fileslabel\">of 2,140 files"), "{p}");
    assert!(p.contains("Mbps down") && !p.contains("started "), "running: the note says how long, not a frozen 'started': {p}");
    let d = live().await;
    assert_eq!((d["phase"].as_str(), d["pct"].as_u64(), d["big"].as_str()), (Some("restoring"), Some(36), Some("36%")), "{d}");
    waits(true);
    assert!(page().await.contains("Waiting for a connection") && live().await["note"].as_str().unwrap().starts_with("Waiting for a connection"));
    waits(false);
    assert_eq!(live().await["note"], "");
    // A block in flight: downloads move the bar within it, never past what it writes.
    set_n(&progress.block_base, 1_224_000_000);
    set_n(&progress.block_mark, sparepact_agent::limits::own_received());
    progress.block_bytes.store(67_108_864, std::sync::atomic::Ordering::Release);
    sparepact_agent::limits::count_own_received(30_000_000);
    assert_eq!(live().await["biglabel"].as_str(), Some("1.3\u{a0}GB of 3.4\u{a0}GB"), "1,224 + 30 MB");
    sparepact_agent::limits::count_own_received(500_000_000);
    let d = live().await;
    assert_eq!((d["pct"].as_u64(), d["big"].as_str()), (Some(37), Some("37%")), "held at the block's end, 1,291 MB: {d}");
    progress.block_bytes.store(0, std::sync::atomic::Ordering::Release);
    assert_eq!(live().await["pct"].as_u64(), Some(36), "between blocks: written bytes only");
    // Nothing written yet: in the total's unit.
    set_n(&progress.bytes, 0);
    assert_eq!(live().await["biglabel"].as_str(), Some("0\u{a0}GB of 3.4\u{a0}GB"));
    set_n(&progress.planned_bytes, 60_000_000);
    assert_eq!(live().await["biglabel"].as_str(), Some("0\u{a0}MB of 60\u{a0}MB"));
    set_n(&progress.planned_bytes, 3_400_000_000);
    set_n(&progress.bytes, 1_224_000_000);
    // Everything written, files being read back: never 100% before the end.
    set_n(&progress.bytes, 3_400_000_000);
    set_n(&progress.checked, 900);
    progress.checking.store(true, std::sync::atomic::Ordering::Relaxed);
    let d = live().await;
    assert_eq!((d["pct"].as_u64(), d["files"].as_str(), d["fileslabel"].as_str()), (Some(99), Some("900"), Some("of 2,140 checked")), "{d}");
    assert!(d["note"].as_str().unwrap().starts_with("Checking the restored files"), "{d}");
    *ctx.restoring.lock().unwrap() = None;

    set(Some(1_192), Some(true), RestoreJob { files: 463, bytes: 1_200_000_000, unchanged: 3, ..base.clone() }, vec!["restored 463 files".into()]);
    let p = page().await;
    assert!(p.contains("<h1>Restored Cape Point</h1>") && p.contains(">460</b><span>files restored</span>") && p.contains(">3</b><span>already there</span>") && p.contains("3\u{a0}min 12\u{a0}s") && p.contains("Restore something else"), "{p}");
    assert!(p.contains(&format!(r#"In <span class="donepath">{}</span>"#, at(&["2025"]))), "the folder it's in: {p}");
    assert!(!p.contains("http-equiv=\"refresh\"") && p.contains(r#"<details class="more"><summary>Details"#), "{p}");

    set(Some(1_010), Some(true), RestoreJob { cancelled: true, ..base.clone() }, vec!["Cancelled before anything was written: nothing was restored.".into()]);
    assert!(page().await.contains("<h1>Restore cancelled</h1>"));

    set(Some(1_100), Some(false), RestoreJob { over_cap: true, files: 312, bytes: 840_000_000, ..base.clone() }, vec!["FAILED: download cap reached".into()]);
    let p = page().await;
    assert!(p.contains("<h1>Restore stopped</h1>") && p.contains("Stopped at the download limit") && p.contains("restored before it stopped") && p.contains(r#"action="/restore/task/again""#), "{p}");

    set(Some(1_100), Some(false), base.clone(), vec!["FAILED: no donor answered".into()]);
    let p = page().await;
    assert!(p.contains("<h1>Restore couldn&#39;t finish</h1>") && p.contains(r#"<details class="more" open>"#) && p.contains("FAILED: no donor answered"), "{p}");

    set(Some(1_100), Some(false), RestoreJob { files: 10, bytes: 5_000_000, ..base.clone() }, vec!["a.jpg: content doesn't match backup".into()]);
    assert!(page().await.contains("<h1>Restored Cape Point, with problems</h1>"));
}

/// A set-up donate-only device (no master key) whose coordinator can't be reached.
fn set_up_donor_only(dir: &Path) {
    let created = AccountCreated { account_id: "a".repeat(32), device_id: "d".repeat(64) };
    let dev = setup::NewDevice { name: "nas".into(), can_backup: false, donates: true, donate_bytes: 1_000_000 };
    let mut cfg = setup::config("http://127.0.0.1:9", &created, &dev.registration(), dev.donate_bytes);
    cfg.locations = Vec::new();
    State::create(dir, cfg, &DeviceKey::generate(), None).unwrap();
}

/// The Mac app's window answers `window.confirm()` with "no" without showing
/// anything, so the buttons that ask first use the page's own box.
#[tokio::test]
async fn buttons_that_ask_first_use_the_pages_own_box_not_window_confirm() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let csrf = csrf_of(&r_body(&app, &cookie, "/folders").await);
    req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &docs.display().to_string())]).await;

    let folders = r_body(&app, &cookie, "/folders").await;
    assert!(folders.contains(r#"action="/folders/remove" data-confirm="Stop backing up this folder?"#), "{folders}");
    let devices = r_body(&app, &cookie, "/devices").await;
    assert!(devices.contains(r#"action="/leave" data-confirm="Take this device off the network?"#), "{devices}");
    for path in ["/", "/folders", "/restore", "/donating", "/speed", "/devices", "/stars", "/log"] {
        let page = r_body(&app, &cookie, path).await;
        assert!(!page.contains("confirm('"), "{path} still asks with window.confirm()");
        // Every page with navigation carries the box, once.
        assert_eq!(page.matches("d.showModal()").count(), 1, "{path}");
    }
    // Without the box nothing is asked: the server alone decides, as before.
    req(&app, "POST", "/folders/remove", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &docs.display().to_string())]).await;
    assert!(State::load(&dir).unwrap().config.folders.is_empty());
}

#[tokio::test]
async fn leaving_and_deleting_sit_at_the_bottom_of_devices_and_deleting_needs_the_word() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/devices").await;
    assert!(page.contains("Leave properly") && page.contains("Delete my account"), "{page}");
    assert!(page.contains(r#"pattern="DELETE""#) && page.contains(r#"name="understood""#));
    // The device list is unknown (no coordinator): the page doesn't claim "your only device".
    assert!(!page.contains("only device that backs up"));
    let csrf = csrf_of(&page);

    // A stale or forged form is refused for every new route.
    for path in ["/leave", "/leave/cancel", "/delete-account", "/delete-account/cancel"] {
        let r = req(&app, "POST", path, HOST, Some(&cookie), &[("csrf", "x"), ("word", "DELETE"), ("understood", "1")]).await;
        assert!(r.body.contains("out of date"), "{path}");
    }

    // Without the exact word and the tick the server refuses, whatever the page did.
    for form in [
        vec![("csrf", csrf.as_str()), ("word", "delete"), ("understood", "1")],
        vec![("csrf", csrf.as_str()), ("word", "DELETE")],
        vec![("csrf", csrf.as_str()), ("word", ""), ("understood", "1")],
        vec![("csrf", csrf.as_str()), ("word", "DELETE ME"), ("understood", "1")],
    ] {
        let r = req(&app, "POST", "/delete-account", HOST, Some(&cookie), &form).await;
        assert_eq!(r.location.as_deref(), Some("/devices"));
        let page = r_body(&app, &cookie, "/devices").await;
        assert!(page.contains("Not deleted: type DELETE and tick the box."), "{form:?}");
    }
    // The right word gets as far as asking the coordinator (unreachable here): a different refusal.
    let r = req(&app, "POST", "/delete-account", HOST, Some(&cookie), &[("csrf", &csrf), ("word", "DELETE"), ("understood", "1")]).await;
    assert_eq!(r.location.as_deref(), Some("/devices"));
    let page = r_body(&app, &cookie, "/devices").await;
    assert!(page.contains("Not deleted:") && !page.contains("tick the box."), "{page}");

    // Leaving and cancelling a leave also go to the coordinator and say why they failed.
    // Leaving asks first what it means for the backup, and says it can't
    // tell; then it goes ahead.
    let r = req(&app, "POST", "/leave", HOST, Some(&cookie), &[("csrf", &csrf)]).await;
    assert!(r.body.contains("part of your backup may be deleted after warnings") && r.body.contains(r#"name="sure""#), "{}", r.body);
    req(&app, "POST", "/leave", HOST, Some(&cookie), &[("csrf", &csrf), ("sure", "1")]).await;
    assert!(r_body(&app, &cookie, "/devices").await.contains("Not started:"));
    req(&app, "POST", "/leave/cancel", HOST, Some(&cookie), &[("csrf", &csrf)]).await;
    assert!(r_body(&app, &cookie, "/devices").await.contains("Not cancelled:"));
    req(&app, "POST", "/delete-account/cancel", HOST, Some(&cookie), &[("csrf", &csrf)]).await;
    assert!(r_body(&app, &cookie, "/devices").await.contains("Not cancelled:"));
}

#[tokio::test]
async fn a_donate_only_device_cannot_delete_the_account() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up_donor_only(&dir);
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/devices").await;
    assert!(page.contains("Leave properly"));
    assert!(!page.contains("Delete my account") && page.contains("use a device that backs up"), "{page}");
    // Even a hand-made form is refused on the server.
    let csrf = csrf_of(&page);
    req(&app, "POST", "/delete-account", HOST, Some(&cookie), &[("csrf", &csrf), ("word", "DELETE"), ("understood", "1")]).await;
    assert!(r_body(&app, &cookie, "/devices").await.contains("delete your account from a device that backs up"));
}

#[tokio::test]
async fn a_device_that_has_left_says_so_instead_of_asking_the_coordinator() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    State::load(&dir).unwrap().mark_left(1_792_000_000).unwrap();
    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/devices").await;
    assert!(page.contains("left the network on 2026-10-1"), "{page}");
    assert!(!page.contains("Leave properly") && !page.contains("Can&#39;t reach") && !page.contains("Can't reach"));
    // Home doesn't ask the coordinator either (it would say "can't reach" next to "has left").
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("This device has left the network") && !home.contains("reach Sparepact"), "{home}");
}

#[tokio::test]
async fn the_level_badge_and_page_show_the_last_check_in() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    // No check-in yet: no badge, and the Level page says why.
    assert!(!r_body(&app, &cookie, "/devices").await.contains(r#"class="lvlbadge""#));
    assert!(r_body(&app, &cookie, "/stars").await.contains("first check-in"));
    *ctx.standing.lock().unwrap() = Some(sparepact_protocol::Standing {
        stars: 3,
        earned: 3,
        donating: true,
        uptime_pct: 99,
        backup_device_limit: 4,
        ratio: "2:1".into(),
        ..Default::default()
    });
    // Every page carries the badge; it opens the Level page.
    let page = r_body(&app, &cookie, "/devices").await;
    assert!(page.contains(r#"href="/stars" aria-label="Level 3, Established. Level details""#), "{page}");
    // A folder, so Home offers "Back up now".
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let csrf = csrf_of(&r_body(&app, &cookie, "/folders").await);
    req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &docs.display().to_string()), ("builtin", "1")]).await;
    assert!(r_body(&app, &cookie, "/").await.contains(r#"action="/backup-now""#));
    // New backups refused (a strike at one star): Home says so and offers no backup.
    ctx.standing.lock().unwrap().as_mut().unwrap().frozen = true;
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("New backups are paused") && !home.contains(r#"action="/backup-now""#), "{home}");
    ctx.standing.lock().unwrap().as_mut().unwrap().frozen = false;
    // A new account's allowance still building up: a plain card, no amber, no "over".
    {
        let mut g = ctx.standing.lock().unwrap();
        let st = g.as_mut().unwrap();
        (st.used_bytes, st.allowance_bytes, st.credit_enforced) = (4_000_000_000, 700_000_000, Some(false));
        (st.allowance_full_bytes, st.ramp_ends_at) = (Some(4_750_000_000), Some(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + 12 * 86_400 + 60));
    }
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains(r#"<p class="card-t">Allowance building up</p>"#) && home.contains("grows to up to 4.8\u{a0}GB in 12 days") && home.contains("Backups carry on."), "{home}");
    assert!(!home.contains("Over the backup allowance") && home.contains("allowance, building up"), "{home}");
    assert!(home.contains("Your allowance is 700\u{a0}MB now and grows"), "{home}");
    ctx.standing.lock().unwrap().as_mut().unwrap().allowance_bytes = 0;
    assert!(r_body(&app, &cookie, "/").await.contains("Using 4.0\u{a0}GB. Your allowance grows to up to"), "first day: nothing yet");
    // Over the full figure: the coordinator sets over_since, the amber card is back.
    ctx.standing.lock().unwrap().as_mut().unwrap().over_since = Some(1);
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("Over the backup allowance") && !home.contains("Allowance building up"), "{home}");
    {
        let mut g = ctx.standing.lock().unwrap();
        let st = g.as_mut().unwrap();
        (st.used_bytes, st.allowance_bytes, st.over_since, st.allowance_full_bytes, st.ramp_ends_at) = (0, 0, None, None, None);
    }
    // Over it past the grace: old versions are trimmed, but not while a case
    // is open. The user was told another date then.
    {
        let mut g = ctx.standing.lock().unwrap();
        let st = g.as_mut().unwrap();
        (st.credit_enforced, st.over_since, st.grace_ends) = (Some(true), Some(1), Some(5));
    }
    assert!(r_body(&app, &cookie, "/").await.contains("Old versions and deleted files are being trimmed"));
    let mut heard: sparepact_protocol::CheckinResponse =
        serde_json::from_str(r#"{"server_time":0,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#).unwrap();
    heard.shortfalls = vec![sparepact_protocol::Shortfall { id: "5a".repeat(8), state: "open".into(), cause: "choice".into(), not_before: 4_000_000_000, keep_bytes: 5, ..Default::default() }];
    sparepact_agent::shortfall::after_checkin(&dir, &heard, 1_900_000_000);
    for grace_ends in [5, 4_000_000_000] {
        ctx.standing.lock().unwrap().as_mut().unwrap().grace_ends = Some(grace_ends);
        let home = r_body(&app, &cookie, "/").await;
        assert!(home.contains("Over the backup allowance") && home.contains("New backups are paused"), "{home}");
        assert!(!home.contains("trimmed"), "{home}");
    }
    heard.shortfalls.clear();
    sparepact_agent::shortfall::after_checkin(&dir, &heard, 1_900_000_000);
    {
        let mut g = ctx.standing.lock().unwrap();
        let st = g.as_mut().unwrap();
        (st.credit_enforced, st.over_since, st.grace_ends) = (Some(false), None, None);
    }
    let stars = r_body(&app, &cookie, "/stars").await;
    assert!(stars.contains("Up to 4 backup devices") && stars.contains("Deleted files kept 30 days") && stars.contains("for every 2"), "{stars}");
    // With the coordinator's star table: the next star, how far it is, all levels and its periods.
    let level = |stars: u8, days: i64, up: u8, dev: u8, ratio: &str| sparepact_protocol::StarLevel { stars, days, uptime_pct: up, backup_devices: dev, ratio: ratio.into() };
    let table = sparepact_protocol::StarTable {
        levels: vec![level(1, 0, 0, 3, "2:1"), level(2, 30, 90, 4, "2:1"), level(3, 60, 93, 4, "2:1"), level(4, 120, 95, 5, "1.75:1"), level(5, 180, 97, 5, "1.5:1")],
        day_secs: 86_400,
        warning_days: 6,
        strike_days: 40,
        donating_gap_days: 30,
    };
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 - 73 * 86_400 - 60;
    {
        let mut g = ctx.standing.lock().unwrap();
        let st = g.as_mut().unwrap();
        st.levels = Some(table);
        st.donating_since = Some(since);
    }
    let stars = r_body(&app, &cookie, "/stars").await;
    assert!(stars.contains(r#"Next level: <span class="lvl">Trusted</span> in <span class="num">47</span>"#), "{stars}");
    assert!(stars.contains("73 of 120 days sharing space") && stars.contains("5 backup devices") && stars.contains("More backup per GB shared"), "{stars}");
    assert!(stars.contains(r#"<b class="num">73</b>of 120 days"#) && !stars.contains(r#"class="bar""#), "the days ring, not a bar: {stars}");
    assert!(stars.contains("All levels") && stars.contains("you have 6 days to bring it back up") && stars.contains("after 40 days without another strike"), "{stars}");
    // Uptime under what the next star needs: the days alone won't bring it.
    ctx.standing.lock().unwrap().as_mut().unwrap().uptime_pct = 91;
    let stars = r_body(&app, &cookie, "/stars").await;
    assert!(stars.contains("once uptime is back at") && stars.contains("Uptime is 91%; Trusted needs 95% or more"), "{stars}");
    // The live feed: only this user's browser, only our host; nothing runs here.
    assert_eq!(r_body(&app, &cookie, "/live").await, r#"{"running":false}"#);
    assert_eq!(req(&app, "GET", "/live", HOST, None, &[]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(req(&app, "GET", "/live", "evil.example:7999", Some(&cookie), &[]).await.status, StatusCode::FORBIDDEN);
    // The fonts come from the agent itself, without a session (the setup page uses them), but only on our host.
    let font = |path: &str, host: &str| {
        let r = Request::builder().uri(path).header("host", host).body(Body::empty()).unwrap();
        let app = app.clone();
        async move { app.oneshot(r).await.unwrap() }
    };
    let ok = font("/fonts/archivo-400.woff2", HOST).await;
    assert_eq!((ok.status(), ok.headers()["content-type"].to_str().unwrap()), (StatusCode::OK, "font/woff2"));
    assert_eq!(font("/fonts/archivo-400.woff2", "evil.example:7999").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(font("/fonts/other.woff2", HOST).await.status(), StatusCode::NOT_FOUND);
}

/// Setup's steps after the device exists are remembered: every page leads
/// back to the step, the kit is gated on the tick, and the last step hands
/// the device over.
#[tokio::test]
async fn setup_resumes_at_its_step() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    setup::set_step(&dir, Some((setup::Flow::Create, setup::Step::Kit))).unwrap();
    let (ctl, mut rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let d2 = dir.clone();
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            if let SvcRequest::Apply(f, reply) = r {
                let mut st = State::load(&d2).unwrap();
                let _ = reply.send(f(&mut st));
            }
        }
    });
    let cookie = login(&app, &secret).await;
    // Home and the other pages lead to the step.
    assert_eq!(req(&app, "GET", "/", HOST, Some(&cookie), &[]).await.location.as_deref(), Some("/setup"));
    assert_eq!(req(&app, "GET", "/setup", HOST, Some(&cookie), &[]).await.location.as_deref(), Some("/setup/kit"));
    assert_eq!(req(&app, "GET", "/setup/donate", HOST, Some(&cookie), &[]).await.location.as_deref(), Some("/setup/kit"));
    // After a restart the kit isn't anywhere: offer a new one.
    let page = r_body(&app, &cookie, "/setup/kit").await;
    assert!(page.contains("Make a new kit") && page.contains("I saved the kit shown before"), "{page}");
    *ctx.kit.lock().unwrap() = Some(("SPR1-TEST-CODE".into(), true));
    let page = r_body(&app, &cookie, "/setup/kit").await;
    // Shown with a break point after each dash; the file gets it as is.
    assert!(page.contains(r#"id="kit">SPR1-<wbr>TEST-<wbr>CODE</div>"#) && page.contains("\r\n\r\nSPR1-TEST-CODE\r\n") && page.contains(r#"data-kit="download""#) && page.contains(r#"data-kit="print""#) && page.contains("required data-gate"));
    // Where the desktop app says it saved the kit: hidden until it does.
    assert!(page.contains(r#"<p class="hint noprint" id="kitsaved" role="status" hidden></p>"#) && page.contains("window.sparepactSaved = (path, error)"), "{page}");
    // The rail: Account done, the kit now, then folders and donate.
    assert!(page.contains(r#"<li class="done"><i>"#) && page.contains(r#"aria-current="step"><i>2</i><span>Recovery kit"#) && page.contains("<span>Share space</span>"));
    let csrf = csrf_of(&page);
    let r = req(&app, "POST", "/setup/kit", HOST, Some(&cookie), &[("csrf", &csrf)]).await;
    assert_eq!(r.location.as_deref(), Some("/setup/kit"), "no tick, no step");
    let r = req(&app, "POST", "/setup/kit", HOST, Some(&cookie), &[("csrf", &csrf), ("saved", "1")]).await;
    assert_eq!(r.location.as_deref(), Some("/setup/folders"));
    assert!(ctx.kit.lock().unwrap().is_none(), "the kit is forgotten once saved");
    // Folders: a picked one is added with the junk skipped.
    let docs = tmp.path().join("Docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.txt"), vec![0u8; 5000]).unwrap();
    let page = r_body(&app, &cookie, &format!("/setup/folders?pick={}", docs.display())).await;
    assert!(page.contains("Docs") && page.contains("Another folder"), "{page}");
    // Browse and back keeps the ticks: the page sends them along (`on`), and
    // a folder unticked before browsing stays unticked; the new pick is ticked.
    let shown_docs = docs.canonicalize().unwrap().display().to_string();
    assert!(page.contains(&format!(r#"value="{shown_docs}" checked"#)), "{page}");
    assert!(page.contains("%26on%3D"), "the Browse link carries the ticks: {page}");
    let other = tmp.path().join("Other");
    std::fs::create_dir_all(&other).unwrap();
    let shown_other = other.canonicalize().unwrap().display().to_string();
    let back = format!("/setup/folders?extra={}&on=&pick={}", urlencode(&shown_docs), urlencode(&other.display().to_string()));
    let page = r_body(&app, &cookie, &back).await;
    assert!(page.contains(&format!(r#"value="{shown_docs}">"#)), "Docs stays unticked: {page}");
    assert!(page.contains(&format!(r#"value="{shown_other}" checked"#)), "the pick is ticked: {page}");
    // Without `on` (an older link), the usual ticks as before.
    let page = r_body(&app, &cookie, &format!("/setup/folders?extra={}", urlencode(&shown_docs))).await;
    assert!(page.contains(&format!(r#"value="{shown_docs}" checked"#)), "{page}");
    // A folder inside another listed one sits under it, whichever was picked
    // first: ticked and greyed while the outer one is ticked, on its own when not.
    let outer = tmp.path().join("Outer");
    std::fs::create_dir_all(outer.join("Inner")).unwrap();
    let (o, i) = (outer.canonicalize().unwrap().display().to_string(), outer.join("Inner").canonicalize().unwrap().display().to_string());
    let row = |page: &str, v: &str| page.split(r#"<label class="pickrow""#).find(|r| r.contains(&format!(r#"value="{v}""#))).unwrap().split("</label>").next().unwrap().to_string();
    let page = r_body(&app, &cookie, &format!("/setup/folders?extra={}&pick={}", urlencode(&i), urlencode(&o))).await;
    assert!(page.find(&format!(r#"value="{o}""#)).unwrap() < page.find(&format!(r#"value="{i}""#)).unwrap(), "the outer one first: {page}");
    let inner_row = row(&page, &i);
    assert!(inner_row.contains("checked disabled") && inner_row.contains("data-parent=") && inner_row.contains("<span class=\"item-sub\" data-inside>Included in Outer</span>"), "{inner_row}");
    let page = r_body(&app, &cookie, &format!("/setup/folders?extra={}&on={}", urlencode(&format!("{i}\n{o}")), urlencode(&i))).await;
    let inner_row = row(&page, &i);
    assert!(inner_row.contains(r#"" checked>"#) && !inner_row.contains("disabled") && inner_row.contains("data-inside hidden"), "{inner_row}");
    assert!(!row(&page, &o).contains("checked"), "{page}");
    // Two picked side by side in a folder that isn't listed: offer that folder;
    // taking the offer puts both under it, included.
    let side = tmp.path().join("Side");
    for n in ["a", "b"] {
        std::fs::create_dir_all(side.join(n)).unwrap();
    }
    let (sa, sb, sp) = (
        side.join("a").canonicalize().unwrap().display().to_string(),
        side.join("b").canonicalize().unwrap().display().to_string(),
        side.canonicalize().unwrap().display().to_string(),
    );
    let page = r_body(&app, &cookie, &format!("/setup/folders?extra={}&on={}", urlencode(&format!("{sa}\n{sb}")), urlencode(&format!("{sa}\n{sb}")))).await;
    assert!(page.contains("a and b are both in Side. <a href=") && page.contains("Back up all of Side instead</a>"), "{page}");
    // This computer's own folders may be offered too (Desktop and Documents
    // inside OneDrive).
    let offers: Vec<String> = page.split("data-offer").map(|p| p.rsplit("href=\"").next().unwrap().trim_end_matches("\" ").replace("&amp;", "&")).collect();
    let offer = offers.iter().find(|o| o.contains(&format!("pick={}", urlencode(&sp)))).unwrap_or(&offers[0]).clone();
    assert!(offer.starts_with("/setup/folders?") && offer.contains(&format!("pick={}", urlencode(&sp))), "{offer}");
    let page = r_body(&app, &cookie, &offer).await;
    assert!(row(&page, &sp).contains(r#"" checked>"#), "the folder offered is ticked: {page}");
    assert!(row(&page, &sa).contains("checked disabled") && row(&page, &sb).contains("checked disabled") && row(&page, &sa).contains("Included in Side"), "{page}");
    assert!(!page.contains("are both in Side"), "no offer once it's taken: {page}");
    // Not side by side: a and deep/c are still both in Side.
    std::fs::create_dir_all(side.join("deep").join("c")).unwrap();
    let sc = side.join("deep").join("c").canonicalize().unwrap().display().to_string();
    let page = r_body(&app, &cookie, &format!("/setup/folders?extra={}&on=", urlencode(&format!("{sa}\n{sc}")))).await;
    assert!(page.contains("a and c are both in Side.") && page.contains(&format!("pick={}", urlencode(&sp))), "{page}");
    // A folder this computer won't let Sparepact read says so and isn't ticked
    // (macOS keeps Documents, Desktop and Pictures from agents without permission).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = tmp.path().join("Locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let shown = locked.canonicalize().unwrap().display().to_string();
        r_body(&app, &cookie, &format!("/setup/folders?pick={}", locked.display())).await;
        let mut sizes = serde_json::Value::Null;
        for _ in 0..50 {
            sizes = serde_json::from_str(&r_body(&app, &cookie, "/setup/sizes").await).unwrap();
            if sizes[&shown]["done"] == true {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(sizes[&shown]["error"], true, "{sizes}");
        assert!(sizes[&shown]["text"].as_str().unwrap().starts_with("can't read it"));
        let page = r_body(&app, &cookie, &format!("/setup/folders?pick={}", locked.display())).await;
        assert!(page.contains(&format!(r#"value="{shown}">"#)) && !page.contains(&format!(r#"value="{shown}" checked"#)), "{page}");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Sent with one inside another (no script): only the outer one is added.
    let r = req(&app, "POST", "/setup/folders", HOST, Some(&cookie), &[("csrf", &csrf), ("f0", &docs.display().to_string()), ("f1", &o), ("f2", &i), ("junk", "1")]).await;
    assert_eq!(r.location.as_deref(), Some("/setup/donate"));
    let st = State::load(&dir).unwrap();
    assert!(st.config.folders.iter().any(|f| f.path == docs.canonicalize().unwrap() && f.builtin_skips));
    assert!(st.config.folders.iter().any(|f| f.path.display().to_string() == o));
    assert!(!st.config.folders.iter().any(|f| f.path.display().to_string() == i), "{:?}", st.config.folders);
    assert!(!r_body(&app, &cookie, "/setup/donate").await.contains("Not added"));
    // Donate: the slider and the number, and where, then out of setup.
    let page = r_body(&app, &cookie, "/setup/donate").await;
    assert!(page.contains(r#"type="range""#) && page.contains("Start backing up"), "{page}");
    // Where: the default folder at first, with Browse coming back here.
    let default = dir.join("pieces").display().to_string();
    assert!(page.contains(&format!(r#"name="path" value="{default}""#)) && page.contains(r#"href="/browse?then=%2Fsetup%2Fdonate&amp;path="#), "{page}");
    // A folder picked with Browse (on another drive) is shown instead.
    let big = tmp.path().join("BigDisk");
    std::fs::create_dir_all(&big).unwrap();
    let place = big.join("Sparepact space");
    let page = r_body(&app, &cookie, &format!("/setup/donate?pick={}", urlencode(&place.display().to_string()))).await;
    assert!(page.contains(&format!(r#"name="path" value="{}""#, place.display())), "{page}");
    // Saved there: the one place, holding all the space; the empty default
    // folder isn't a place any more (nothing to move off it later).
    let r = req(&app, "POST", "/setup/donate", HOST, Some(&cookie), &[("csrf", &csrf), ("gb", "0.002"), ("path", &place.display().to_string())]).await;
    assert_eq!(r.location.as_deref(), Some("/"));
    assert_eq!(setup::pending_step(&dir), None);
    let cfg = State::load(&dir).unwrap().config;
    assert_eq!(cfg.offered_bytes, 2_000_000);
    assert_eq!(cfg.locations.iter().map(|l| (l.path.clone(), l.bytes)).collect::<Vec<_>>(), vec![(place.clone(), 2_000_000)], "{:?}", cfg.locations);
    assert_eq!(req(&app, "GET", "/", HOST, Some(&cookie), &[]).await.status, StatusCode::OK);
}

/// What an admin set from the coordinator (account-control-p2b.md, agent
/// 0.2.43): a speed cap and a move (from `controls.json`), pinned stars, a
/// backup pause and a warning from Sparepact (from the standing), each
/// shown where the user looks.
#[tokio::test]
async fn sparepacts_own_controls_show_on_home_stars_and_speed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let day = 86_400;
    let controls = serde_json::json!({
        "speed_cap": { "up_kbps": 2000, "down_kbps": null, "until": now + day, "reason": "AR-1" },
        "moved": { "at": now, "from_account": "a".repeat(32), "to_account": "b".repeat(32), "had_backups": true }
    });
    std::fs::write(dir.join("controls.json"), serde_json::to_vec(&controls).unwrap()).unwrap();
    let standing: sparepact_protocol::Standing = serde_json::from_value(serde_json::json!({
        "stars": 4, "earned": 4, "donating": true, "donating_since": now - 40 * day, "uptime_pct": 99, "strikes": [],
        "strikes_clear_at": null, "frozen": false, "paused": [], "backup_device_limit": 5, "ratio": "1.75:1",
        "warning": { "drops_to": 3, "at": now + 5 * day, "reason": "Warning from Sparepact (AR-3)", "source": "sparepact" },
        "pinned": { "until": now + 3 * day },
        "backups_paused": [{ "device_id": "d".repeat(64), "until": now + 2 * day, "reason": "AR-2" }],
        "levels": { "levels": [
            { "stars": 1, "days": 0, "uptime_pct": 0, "backup_devices": 3, "ratio": "2:1" },
            { "stars": 2, "days": 30, "uptime_pct": 90, "backup_devices": 4, "ratio": "2:1" },
            { "stars": 3, "days": 60, "uptime_pct": 93, "backup_devices": 4, "ratio": "2:1" },
            { "stars": 4, "days": 120, "uptime_pct": 95, "backup_devices": 5, "ratio": "1.75:1" },
            { "stars": 5, "days": 180, "uptime_pct": 97, "backup_devices": 5, "ratio": "1.7:1" }
        ], "day_secs": 86400, "warning_days": 7, "strike_days": 30, "donating_gap_days": 30 }
    }))
    .unwrap();
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    *ctx.standing.lock().unwrap() = Some(standing);
    let cookie = login(&app, &secret).await;

    let speed = r_body(&app, &cookie, "/speed").await;
    assert!(speed.contains("Limited by Sparepact to upload 2 Mbps") && speed.contains("AR-1"), "{speed}");
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("Moved to another account") && home.contains("Backups are off"), "the move: {home}");
    assert!(home.contains("Backups paused by Sparepact") && home.contains("AR-2"), "the backup pause: {home}");
    assert!(home.contains("unless Sparepact clears it first") && !home.contains("Keep your devices that share space on"), "a warning from Sparepact: {home}");
    let stars = r_body(&app, &cookie, "/stars").await;
    assert!(stars.contains("Set by Sparepact until") && !stars.contains("Next level"), "pinned: {stars}");
}

/// A request from the desktop app's tray: `Authorization: Bearer <secret>`.
async fn tray_req(app: &Router, method: &str, path: &str, host: &str, bearer: Option<&str>) -> Resp {
    let mut r = Request::builder().method(method).uri(path).header("host", host);
    if let Some(b) = bearer {
        r = r.header("authorization", format!("Bearer {b}"));
    }
    let resp = app.clone().oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    Resp { status, location: None, cookie: None, body }
}

/// Home's headline, unescaped the way the page escapes it.
fn headline(home: &str) -> String {
    let i = home.find("<h1>").expect("a headline") + 4;
    home[i..i + home[i..].find("</h1>").unwrap()].replace("&#39;", "'").replace("&amp;", "&")
}

#[tokio::test]
async fn the_tray_reads_homes_verdict_with_the_apps_secret_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    // Only the secret, in the header, on this computer's own address.
    assert_eq!(tray_req(&app, "GET", "/tray.json", HOST, None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(tray_req(&app, "GET", "/tray.json", HOST, Some("wrong")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(tray_req(&app, "GET", "/tray.json", HOST, Some(&secret[..secret.len() - 1])).await.status, StatusCode::FORBIDDEN);
    assert_eq!(tray_req(&app, "GET", "/tray.json", "evil.example:7999", Some(&secret)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(tray_req(&app, "POST", "/tray/backup-now", HOST, Some("wrong")).await.status, StatusCode::FORBIDDEN);
    // A page session isn't enough either.
    let cookie = login(&app, &secret).await;
    assert_eq!(req(&app, "GET", "/tray.json", HOST, Some(&cookie), &[]).await.status, StatusCode::FORBIDDEN);
    let tray = |b: String| serde_json::from_str::<serde_json::Value>(&b).unwrap();

    // No folders yet: the same words as Home, nothing to back up.
    let r = tray_req(&app, "GET", "/tray.json", HOST, Some(&secret)).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = tray(r.body);
    let home = r_body(&app, &cookie, "/").await;
    assert_eq!(j["line"], headline(&home), "{home}");
    assert_eq!((j["kind"].as_str(), j["backup_now"].as_bool()), (Some("none"), Some(false)));
    assert_eq!(tray_req(&app, "POST", "/tray/backup-now", HOST, Some(&secret)).await.status, StatusCode::CONFLICT);

    // A folder never backed up: still Home's words; Back up now offered.
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let csrf = csrf_of(&r_body(&app, &cookie, "/folders").await);
    req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &docs.display().to_string()), ("builtin", "1")]).await;
    let j = tray(tray_req(&app, "GET", "/tray.json", HOST, Some(&secret)).await.body);
    assert_eq!(j["line"], headline(&r_body(&app, &cookie, "/").await));
    assert_eq!(j["backup_now"], true);

    // New backups refused (a strike at one star): a problem, the same headline, no Back up now.
    *ctx.standing.lock().unwrap() = Some(sparepact_protocol::Standing { stars: 1, frozen: true, ..Default::default() });
    let j = tray(tray_req(&app, "GET", "/tray.json", HOST, Some(&secret)).await.body);
    let home = r_body(&app, &cookie, "/").await;
    assert_eq!(j["line"], headline(&home), "{home}");
    assert_eq!((j["kind"].as_str(), j["backup_now"].as_bool()), (Some("bad"), Some(false)));
    assert_eq!(tray_req(&app, "POST", "/tray/backup-now", HOST, Some(&secret)).await.status, StatusCode::CONFLICT);
    *ctx.standing.lock().unwrap() = None;

    // The account's deletion, known from the last check-in: it outranks
    // everything (the tray never says "all fine" while it's due).
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    sparepact_agent::standing::remember_pending(&[sparepact_protocol::PendingChange {
        id: "p1".into(),
        kind: sparepact_protocol::change::DELETE_ACCOUNT.into(),
        device_id: None,
        requested_by: "d".repeat(64),
        requested_at: now,
        effective_at: now + 7 * 86_400,
    }]);
    let j = tray(tray_req(&app, "GET", "/tray.json", HOST, Some(&secret)).await.body);
    sparepact_agent::standing::remember_pending(&[]);
    assert_eq!(j["kind"], "bad");
    assert!(j["line"].as_str().unwrap().starts_with("Account to be deleted on "), "{j}");

    // Back up now from the tray starts the app's own task, as the page's button does.
    assert_eq!(tray_req(&app, "POST", "/tray/backup-now", HOST, Some(&secret)).await.status, StatusCode::ACCEPTED);
    assert_eq!(ctx.job.lock().unwrap().as_ref().map(|j| j.title.clone()).as_deref(), Some("Back up now"));
}

/// Round 4 (design/DESIGN.md): Home says the files are safe and keeps the
/// fact under it; the screens speak of space you share and levels, not
/// donating, pieces or stars; Recent activity and the Log show what happened.
#[tokio::test]
async fn home_says_the_files_are_safe_and_the_screens_use_the_new_words() {
    use sparepact_agent::autobackup::{FolderConfig, FolderStatus, Statuses, folder_key};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let docs = tmp.path().join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let mut state = State::load(&dir).unwrap();
    // As the app stores it: a Mac's temporary folder is reached through a link.
    let docs = docs.canonicalize().unwrap();
    state.config.folders.push(FolderConfig::new(docs.clone()));
    state.save_config().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let mut st = Statuses::default();
    st.folders.insert(folder_key(&docs), FolderStatus { last_ok: Some(now - 600), last_try: Some(now - 600), next_run: Some(now + 3000), files: 9, bytes: 5_000_000, ..Default::default() });
    st.save(&state).unwrap();
    sparepact_agent::activity::note(&dir, "backup", "Backed up 3 changed files in <Documents>");

    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    // No standing yet (the coordinator can't be reached): the ring says what it knows, no verdict.
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("<h2>Fair share</h2>") && home.contains("class=\"ringw\"") && !home.contains("You're all square"), "no verdict without standing: {home}");
    *ctx.standing.lock().unwrap() = Some(sparepact_protocol::Standing { stars: 2, earned: 2, donating: true, backup_device_limit: 4, ratio: "2:1".into(), ..Default::default() });
    let home = r_body(&app, &cookie, "/").await;
    // All well: the reassurance first, the fact under it, the numbers beside it.
    assert!(home.contains("<h1>Your files are safe</h1>") && home.contains("Documents backed up"), "{home}");
    assert!(home.contains("Last backup") && home.contains(">Protected<") && home.contains(">Next backup<"), "{home}");
    assert!(home.contains(">Recent activity<") && home.contains("Backed up 3 changed files in &lt;Documents&gt;"), "activity is escaped: {home}");
    assert!(home.contains(r#"class="lvlbadge""#) && home.contains("Level <b>2</b> · "), "{home}");
    assert!(home.contains("You're all square"), "with standing in hand the verdict shows: {home}");
    // The backup doesn't fit the space shared: that comes before "safe", in
    // the tray's line too. A case that is only tried out shows nothing.
    let case = |practice: bool| -> sparepact_protocol::CheckinResponse {
        serde_json::from_value(serde_json::json!({
            "server_time": now, "observed_ip": "x", "delete_pieces": [], "next_checkin_secs": 300,
            "shortfalls": [{"id": "5a".repeat(8), "cause": "choice", "state": "open", "since": now, "not_before": now + 259_200,
                "used_bytes": 500, "keep_bytes": 300, "practice": practice, "can_dispute": true}]
        }))
        .unwrap()
    };
    sparepact_agent::shortfall::after_checkin(&dir, &case(true), now);
    let home = r_body(&app, &cookie, "/").await;
    assert!(home.contains("<h1>Your files are safe</h1>") && !home.contains("no longer fits"), "only tried out: {home}");
    sparepact_agent::shortfall::after_checkin(&dir, &case(false), now);
    let home = r_body(&app, &cookie, "/").await;
    assert_eq!(headline(&home), "Your backup no longer fits");
    assert!(!home.contains("Your files are safe") && home.contains("but not before"), "{home}");
    for button in ["Share more space", "Choose what to keep", "It wasn't me"] {
        assert!(home.contains(button), "{button}: {home}");
    }
    // A folder whose backup was deleted: not "backed up", and one button back.
    let mut state = State::load(&dir).unwrap();
    state.config.folders[0].paused_by_rule = Some(now);
    state.save_config().unwrap();
    let page = r_body(&app, &cookie, "/folders").await;
    assert!(page.contains("Backup deleted because it no longer fit") && page.contains("Back up again"), "{page}");
    let csrf = csrf_of(&page);
    req(&app, "POST", "/folders/resume", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &docs.canonicalize().unwrap().display().to_string())]).await;
    assert_eq!(State::load(&dir).unwrap().config.folders[0].paused_by_rule, None);
    // Two folders, one of them paused and the case long closed: not "all
    // backed up", on Home or in the tray; adding it again backs it up again.
    let pics = tmp.path().join("Pictures");
    std::fs::create_dir_all(&pics).unwrap();
    let mut state = State::load(&dir).unwrap();
    state.config.folders.push(FolderConfig { paused_by_rule: Some(now), ..FolderConfig::new(pics.canonicalize().unwrap()) });
    state.save_config().unwrap();
    let mut closed = case(false);
    closed.shortfalls.clear();
    sparepact_agent::shortfall::after_checkin(&dir, &closed, now);
    let home = r_body(&app, &cookie, "/").await;
    assert_eq!(headline(&home), "1 of 2 folders backed up");
    let tray = tray_req(&app, "GET", "/tray.json", HOST, Some(&secret)).await.body;
    assert!(tray.contains("1 of 2 folders backed up") && !tray.contains(r#""kind":"ok""#), "{tray}");
    let page = r_body(&app, &cookie, "/folders").await;
    let csrf = csrf_of(&page);
    req(&app, "POST", "/folders/add", HOST, Some(&cookie), &[("csrf", &csrf), ("path", &pics.display().to_string()), ("skip", "")]).await;
    let mut state = State::load(&dir).unwrap();
    assert_eq!(state.config.folders.iter().filter(|f| f.paused_by_rule.is_some()).count(), 0, "added again: resumed");
    state.config.folders.pop();
    state.save_config().unwrap();
    let mut closed = case(false);
    closed.shortfalls.clear();
    sparepact_agent::shortfall::after_checkin(&dir, &closed, now);
    // Negative control: a failing folder is not "safe".
    let mut bad = Statuses::default();
    bad.folders.insert(folder_key(&docs), FolderStatus { last_try: Some(now), last_error: Some("no access".into()), failures: 1, ..Default::default() });
    bad.save(&State::load(&dir).unwrap()).unwrap();
    let home = r_body(&app, &cookie, "/").await;
    assert!(!home.contains("Your files are safe") && home.contains("Documents couldn&#39;t back up") && home.contains("Check the folder"), "{home}");

    // No page uses the old words (text and attributes alike).
    for path in ["/", "/folders", "/restore", "/donating", "/speed", "/devices", "/stars", "/log"] {
        let page = r_body(&app, &cookie, path).await;
        // The words people read, in text and attributes; the addresses (/donating, /stars) stay.
        let text = (page.split("<style>").next().unwrap_or("").to_string() + page.split("</style>").nth(1).unwrap_or("")).replace("/donating", "/space-address").replace("/stars", "/level-address").replace("/pieces", "/data-folder").replace("\\pieces", "/data-folder");
        for old in ["Donating", "donating", "Donate", "donate ", "pieces", "piece ", "star badge", "Stars", " stars", "starbadge"] {
            assert!(!text.contains(old), "{path} still says {old:?}");
        }
    }
    // The Level page: the ladder in levels, the days ring (not a bar).
    let level = r_body(&app, &cookie, "/stars").await;
    assert!(level.contains("<h1>Level</h1>") && level.contains(r#"Level 2 · <span class="lvl">Reliable</span>"#), "{level}");
    // The Log: activity first, the raw file one level down.
    let log = r_body(&app, &cookie, "/log").await;
    assert!(log.contains("<h2>Activity</h2>") && log.contains("Technical log") && log.contains("Backed up 3 changed files"), "{log}");
}

/// The ring is the same on Home and Space you share; nothing offered is an
/// empty ring, and more than offered fills it but never past 100%.
#[tokio::test]
async fn space_you_share_has_the_same_ring_as_home() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, true);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, _ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    let page = r_body(&app, &cookie, "/donating").await;
    assert!(page.contains(r#"class="ringw""#) && page.contains(r#"stroke-dasharray="264""#) && page.contains(" offered</div>"), "{page}");
    assert!(page.contains("<h1>Space you share</h1>") && page.contains("Share space on another drive"), "{page}");
    // Nothing is held yet: an empty ring (the whole 264 left undrawn), not a full one.
    assert!(page.contains(r#"stroke-dashoffset="264""#) && page.contains("<b class=\"num\">0%</b>"), "{page}");
}

/// Pages only look at the donated space (security roadmap P12.12). They used
/// to open it as the service does, which empties `.tmp`: an upload being
/// received there was lost, every 5 seconds with the desktop app's tray open.
/// Opening also resized the reservation under the service, and made the
/// folder of an unplugged drive anew, so the drive looked back.
#[tokio::test]
async fn pages_never_touch_the_donated_space() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("state");
    set_up(&dir, true);
    let (place, away) = (t.path().join("place"), t.path().join("away"));
    let mut state = State::load(&dir).unwrap();
    state.config.locations = [&place, &away]
        .map(|p| sparepact_agent::locations::LocationConfig::new(p.clone(), 1_000_000))
        .to_vec();
    state.save_config().unwrap();
    // The service has it open, with an upload half received.
    drop(sparepact_agent::locations::Locations::open(&state.config.locations[..1]));
    let upload = place.join(".tmp/00aa");
    std::fs::write(&upload, b"half a piece").unwrap();
    let reserved = place.join(sparepact_agent::locations::RESERVATION_FILE);
    std::fs::OpenOptions::new().write(true).open(&reserved).unwrap().set_len(600_000).unwrap();

    let (app, secret, _rx) = app(&dir);
    let cookie = login(&app, &secret).await;
    for page in ["/", "/donating", "/tray.json"] {
        let r = match page {
            "/tray.json" => tray_req(&app, "GET", page, HOST, Some(&secret)).await,
            _ => req(&app, "GET", page, HOST, Some(&cookie), &[]).await,
        };
        assert_eq!(r.status, StatusCode::OK, "{page}");
        assert!(upload.exists(), "{page} deleted an upload in progress");
        assert_eq!(std::fs::metadata(&reserved).unwrap().len(), 600_000, "{page} resized the reservation");
        assert!(!away.exists(), "{page} made the folder of a drive that is away");
    }
    let body = req(&app, "GET", "/donating", HOST, Some(&cookie), &[]).await.body;
    assert!(body.contains("space set aside") && body.contains("Offline"), "both places are still described");
}

/// The email forms need the page's token, and without the coordinator each
/// says why nothing happened.
#[tokio::test]
async fn the_email_forms_refuse_a_stale_token_and_say_what_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    set_up(&dir, false);
    let (ctl, _rx) = ServiceCtl::channel();
    let (app, secret, _ctx) = sparepact_agent::app::test_router_ctx(dir.clone(), ctl, PORT).unwrap();
    let cookie = login(&app, &secret).await;
    let csrf = csrf_of(&r_body(&app, &cookie, "/folders").await);
    for (path, field, value, says) in [
        ("/email/code", "x", "", "No code sent"),
        ("/email/confirm", "code", "12", "the code is six digits"),
        ("/email/change", "email", "me@example.test", "Not changed, or no code sent"),
    ] {
        let r = req(&app, "POST", path, HOST, Some(&cookie), &[("csrf", "stale"), (field, value)]).await;
        assert!(r.body.contains("out of date"), "{path}");
        let r = req(&app, "POST", path, HOST, Some(&cookie), &[("csrf", &csrf), (field, value)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}: {}", r.body);
        let home = r_body(&app, &cookie, "/").await;
        assert!(home.contains(says), "{path}: {home}");
    }
}

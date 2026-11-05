//! The app: a web page served by the background service on this computer
//! only (docs/research/app.md). Users never need a terminal.
//!
//! **Access** (decisions 1, 2): it listens on `127.0.0.1` (port 7450, or the
//! next free one, saved in `app.json`). A random secret in `app.secret`
//! (readable only by this user) is what `sparepact-agent app` puts in the
//! address it opens; `/login` swaps it for a session cookie (HttpOnly,
//! SameSite=Strict). Every request must name `127.0.0.1` or `localhost` as
//! its host (against DNS rebinding) and carry the session; every button
//! carries the session's anti-forgery token.

mod pages;

use std::{
    collections::HashMap,
    fmt::Write as _,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    extract::{FromRequestParts, Query, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sparepact_core::keys::random_bytes;
use tracing::info;

use crate::service::ServiceCtl;

pub const DEFAULT_PORT: u16 = 7450;

#[derive(Serialize, Deserialize)]
struct AppFile {
    port: u16,
}

pub struct Session {
    pub csrf: String,
    /// A message for the next page (already escaped HTML).
    pub flash: Option<String>,
}

/// A long task the page started (backup now, restore): one at a time.
#[derive(Clone, Default)]
pub struct Job {
    pub title: String,
    pub started: i64,
    pub finished: Option<i64>,
    pub ok: Option<bool>,
    /// Plain-words result lines.
    pub lines: Vec<String>,
}

/// A restore waiting for the user's answers to its conflicts (found before
/// anything was written), shown on the task page.
pub struct Asking {
    pub dest: PathBuf,
    pub conflicts: Vec<sparepact_backup::Conflict>,
    /// The answers, one per conflict; `None` cancels the restore.
    pub reply: std::sync::mpsc::Sender<Option<Vec<sparepact_backup::Keep>>>,
}

pub struct AppCtx {
    pub dir: PathBuf,
    pub ctl: ServiceCtl,
    secret: String,
    port: u16,
    sessions: Mutex<HashMap<String, Session>>,
    pub job: Mutex<Option<Job>>,
    /// One network endpoint for the app's restores, made on first use:
    /// coming online takes seconds, too slow for every page.
    pub endpoint: tokio::sync::OnceCell<iroh::Endpoint>,
    pub asking: Mutex<Option<Asking>>,
}

pub type Ctx = Arc<AppCtx>;

fn secret_path(dir: &Path) -> PathBuf {
    dir.join("app.secret")
}

/// Creates the state folder (owner-only) if needed, and the secret.
fn load_or_create_secret(dir: &Path) -> Result<String> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    let p = secret_path(dir);
    if let Ok(s) = fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if s.len() == 64 {
            return Ok(s);
        }
    }
    let s = hex::encode(random_bytes::<32>());
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    std::io::Write::write_all(&mut opts.open(&p)?, s.as_bytes())?;
    Ok(s)
}

/// Starts the page (in the background): on last time's port if it's free,
/// so a bookmark keeps working, else the first free one from 7450.
pub async fn start(dir: PathBuf, ctl: ServiceCtl) -> Result<()> {
    let secret = load_or_create_secret(&dir)?;
    let last = fs::read(dir.join("app.json")).ok().and_then(|b| serde_json::from_slice::<AppFile>(&b).ok()).map(|f| f.port);
    let mut bound = None;
    for port in last.into_iter().chain(DEFAULT_PORT..DEFAULT_PORT + 20) {
        if let Ok(l) = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            bound = Some((l, port));
            break;
        }
    }
    let (listener, port) = bound.context("no free port from 7450")?;
    fs::write(dir.join("app.json"), serde_json::to_vec(&AppFile { port })?)?;
    let ctx = Arc::new(AppCtx {
        dir,
        ctl,
        secret,
        port,
        sessions: Mutex::new(HashMap::new()),
        job: Mutex::new(None),
        endpoint: tokio::sync::OnceCell::new(),
        asking: Mutex::new(None),
    });
    let app = router(ctx);
    info!(%port, "the app's page is at http://127.0.0.1:{port}/ (open it with `sparepact-agent app`)");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::warn!("the app's page stopped: {e:#}");
        }
    });
    Ok(())
}

/// For tests: the router on a context, without binding.
pub fn test_router(dir: PathBuf, ctl: ServiceCtl, port: u16) -> Result<(Router, String)> {
    test_router_ctx(dir, ctl, port).map(|(r, s, _)| (r, s))
}

/// [`test_router`], and its context.
pub fn test_router_ctx(dir: PathBuf, ctl: ServiceCtl, port: u16) -> Result<(Router, String, Ctx)> {
    let secret = load_or_create_secret(&dir)?;
    let ctx = Arc::new(AppCtx {
        dir,
        ctl,
        secret: secret.clone(),
        port,
        sessions: Mutex::new(HashMap::new()),
        job: Mutex::new(None),
        endpoint: tokio::sync::OnceCell::new(),
        asking: Mutex::new(None),
    });
    Ok((router(ctx.clone()), secret, ctx))
}

fn router(ctx: Ctx) -> Router {
    Router::new()
        .route("/login", get(login))
        .route("/", get(pages::home))
        .route("/backup-now", post(pages::backup_now))
        .route("/job", get(pages::job))
        .route("/job/choose", post(pages::job_choose))
        .route("/folders", get(pages::folders))
        .route("/folders/add", post(pages::folder_add))
        .route("/folders/remove", post(pages::folder_remove))
        .route("/folders/skip", post(pages::folder_skip))
        .route("/folders/every", post(pages::folder_every))
        .route("/browse", get(pages::browse))
        .route("/restore", get(pages::restore_list))
        .route("/restore/{id}", get(pages::restore_browse).post(pages::restore_start))
        .route("/donating", get(pages::donating))
        .route("/donating/location", post(pages::donating_location))
        .route("/donating/repair-duty", post(pages::donating_repair_duty))
        .route("/speed", get(pages::speed))
        .route("/speed/normal", post(pages::speed_normal))
        .route("/speed/rule/add", post(pages::speed_rule_add))
        .route("/speed/rule/remove", post(pages::speed_rule_remove))
        .route("/devices", get(pages::devices))
        .route("/devices/link-code", post(pages::link_code))
        .route("/devices/remove", post(pages::device_remove))
        .route("/leave", post(pages::leave_start))
        .route("/leave/cancel", post(pages::leave_cancel))
        .route("/delete-account", post(pages::delete_account))
        .route("/delete-account/cancel", post(pages::delete_account_cancel))
        .route("/log", get(pages::log))
        .route("/pending/cancel", post(pages::pending_cancel))
        .route("/kit", post(pages::new_kit))
        .route("/updates", post(pages::updates))
        .route("/setup", get(pages::setup))
        .route("/setup/create", post(pages::setup_create))
        .route("/setup/join", post(pages::setup_join))
        .route("/setup/recover", post(pages::setup_recover))
        .route("/setup/done", post(pages::setup_done))
        .with_state(ctx)
}

/// The address `sparepact-agent app` opens (with the secret), if the
/// service's page is running.
pub fn url(dir: &Path) -> Result<String> {
    let f: AppFile = serde_json::from_slice(&fs::read(dir.join("app.json")).context("the Sparepact service hasn't started its page (is it running? Installed versions start it when you sign in; otherwise start it with `sparepact-agent run`)")?)?;
    // app.json stays after the service stops: check the page answers.
    let addr = SocketAddr::from(([127, 0, 0, 1], f.port));
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)).is_err() {
        anyhow::bail!(
            "the Sparepact service isn't running (nothing answers on port {}); installed versions start it when you sign in, otherwise start it with `sparepact-agent run`",
            f.port
        );
    }
    let secret = fs::read_to_string(secret_path(dir))?.trim().to_string();
    Ok(format!("http://127.0.0.1:{}/login?t={secret}", f.port))
}

fn cookie_name(port: u16) -> String {
    // Cookies are per host, not per port: several agents on one computer
    // (tests) need their own.
    format!("sp_app_{port}")
}

fn eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(true, |ok, (x, y)| ok & (x == y))
}

/// Only requests naming this computer as the host (DNS rebinding).
fn host_ok(headers: &HeaderMap, port: u16) -> bool {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

/// How this computer's user opens the app (HTML): the shortcut the
/// installer made, else the command. Shown when a link is wrong or an old
/// tab's session is gone (sessions don't survive a restart or an update).
pub fn how_to_open() -> String {
    open_hint(std::env::consts::OS, crate::update::package().as_deref())
}

fn open_hint(os: &str, package: Option<&str>) -> String {
    match (os, package) {
        (_, Some("docker")) => "Get a new link with <code>docker exec &lt;container&gt; sparepact-agent app --print</code>.".into(),
        ("macos", _) => "Open Sparepact from your Applications folder.".into(),
        ("windows", _) => "Open Sparepact from the Start menu.".into(),
        (_, Some("deb")) => "Open Sparepact from your applications menu, or run <code>sparepact-agent app</code>.".into(),
        _ => "Open Sparepact with <code>sparepact-agent app</code>.".into(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    t: String,
}

/// `GET /login?t=SECRET`: swaps the secret for a session cookie.
async fn login(State(ctx): State<Ctx>, headers: HeaderMap, Query(q): Query<LoginQuery>) -> Response {
    if !host_ok(&headers, ctx.port) {
        return (StatusCode::FORBIDDEN, "wrong host").into_response();
    }
    if !eq(&q.t, &ctx.secret) {
        return (StatusCode::FORBIDDEN, html(shell_bare("Sparepact", &format!("<p>This link isn't valid. {}</p>", how_to_open())))).into_response();
    }
    let token = hex::encode(random_bytes::<32>());
    ctx.sessions.lock().unwrap().insert(token.clone(), Session { csrf: hex::encode(random_bytes::<16>()), flash: None });
    let mut r = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
    let cookie = format!("{}={token}; Path=/; HttpOnly; SameSite=Strict", cookie_name(ctx.port));
    r.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    r
}

/// A request from this computer's user: right host, a live session.
pub struct Me {
    pub token: String,
    pub csrf: String,
    pub flash: Option<String>,
}

impl FromRequestParts<Ctx> for Me {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, ctx: &Ctx) -> std::result::Result<Self, Response> {
        if !host_ok(&parts.headers, ctx.port) {
            return Err((StatusCode::FORBIDDEN, "wrong host").into_response());
        }
        let name = cookie_name(ctx.port);
        let token = parts
            .headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .find_map(|c| c.trim().split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v.to_string()));
        let mut sessions = ctx.sessions.lock().unwrap();
        match token.and_then(|t| sessions.get_mut(&t).map(|s| (t, s))) {
            Some((token, s)) => Ok(Me { token, csrf: s.csrf.clone(), flash: s.flash.take() }),
            None => Err((
                StatusCode::UNAUTHORIZED,
                html(shell_bare("Sparepact", &format!("<p>{} For your safety this page only opens that way.</p>", how_to_open()))),
            )
                .into_response()),
        }
    }
}

impl AppCtx {
    /// A form's anti-forgery token must match the session's.
    pub fn csrf_ok(&self, me: &Me, sent: &str) -> bool {
        eq(&me.csrf, sent)
    }

    /// A message for the session's next page (already escaped HTML).
    pub fn flash(&self, me: &Me, msg: String) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(&me.token) {
            s.flash = Some(msg);
        }
    }
}

pub fn html(body: String) -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], body).into_response()
}

pub fn see_other(path: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, path.to_string())]).into_response()
}

/// Escapes text for HTML content and attribute values.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Design tokens (design/DESIGN.md "Tokens") and the base rules that use them.
/// Light by default, dark from the system or `data-theme="dark"` on <html>.
pub const CSS: &str = r#"
:root{
--bg:#f3f4f6;--surface:#fff;--text:#15171c;--muted:#5a606b;--line:#dcdfe4;--accent:#ff9b3d;--on-accent:#111318;--ok:#18794e;--warn:#9a5b00;--bad:#b42318;
--side-bg:#15171c;--side-item:#262930;--side-text:#eceef1;--side-muted:#a3a9b3;
--f-ui:Archivo,system-ui,-apple-system,"Segoe UI",sans-serif;--f-display:"Archivo Narrow",Archivo,system-ui,-apple-system,"Segoe UI",sans-serif;--f-mono:ui-monospace,"Cascadia Mono",Menlo,monospace;
--fs-xs:12px;--fs-sm:13px;--fs-md:15px;--fs-lg:18px;--fs-xl:24px;--fs-2xl:34px;
--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:48px;--row-y:10px;--row-x:14px;--r:12px;
--ease-out:cubic-bezier(0.23,1,0.32,1);--ease-in-out:cubic-bezier(0.77,0,0.175,1);--ease-drawer:cubic-bezier(0.32,0.72,0,1);
--dur-press:120ms;--dur-small:160ms;--dur-menu:200ms;--dur-panel:300ms;
color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#101216;--surface:#191c22;--text:#e7e9ed;--muted:#9ba1ac;--line:#2b3038;--accent:#ffaa5a;--ok:#48c78e;--warn:#e5a53a;--bad:#f2735f;--side-bg:#0a0c0f;--side-item:#191c22;--side-text:#e7e9ed;--side-muted:#9ba1ac;color-scheme:dark}}
:root[data-theme=dark]{--bg:#101216;--surface:#191c22;--text:#e7e9ed;--muted:#9ba1ac;--line:#2b3038;--accent:#ffaa5a;--ok:#48c78e;--warn:#e5a53a;--bad:#f2735f;--side-bg:#0a0c0f;--side-item:#191c22;--side-text:#e7e9ed;--side-muted:#9ba1ac;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:var(--fs-md)/1.45 var(--f-ui);-webkit-font-smoothing:antialiased}
main{max-width:880px;margin:0 auto;padding:var(--s4)}a{color:var(--text)}
:focus-visible{outline:2px solid var(--text);outline-offset:2px;border-radius:2px}
header{display:flex;flex-wrap:wrap;gap:var(--s2) var(--s4);align-items:baseline;padding:var(--s3) var(--s4);background:var(--surface)}
header b{font:600 18px var(--f-display)}nav a{margin-right:var(--s3);text-decoration:none;color:var(--muted);font-size:var(--fs-sm);font-weight:500}nav a:hover{color:var(--text)}nav a.on{color:var(--text);font-weight:600;box-shadow:inset 0 -2px 0 var(--accent)}
h1{font:600 var(--fs-xl)/1.2 var(--f-display);margin:var(--s2) 0 var(--s3)}h2{font-size:var(--fs-sm);font-weight:600;color:var(--muted);margin:var(--s5) 0 var(--s2)}
.card{background:var(--surface);border-radius:var(--r);padding:var(--s5);margin:var(--s3) 0}
.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.flash{background:var(--surface);border-radius:var(--r);padding:var(--s3) var(--s4);margin:var(--s3) 0}
.code{font-family:var(--f-mono);font-size:17px;user-select:all;word-break:break-all}
code{font-family:var(--f-mono)}
pre.log{margin:0;font:12px/1.4 var(--f-mono);white-space:pre-wrap;word-break:break-all;max-height:70vh;overflow:auto}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:var(--s2);border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:var(--fs-xs);color:var(--muted);font-weight:600}.num{text-align:right;font-variant-numeric:tabular-nums}
input,select,button,a.button{font:inherit;padding:6px 10px;margin:2px 0;border:1px solid var(--muted);border-radius:var(--r);background:var(--bg);color:var(--text)}
button,a.button{cursor:pointer;font-weight:500;background:var(--accent);color:var(--on-accent);border-color:var(--accent);transition:transform var(--dur-press) var(--ease-out)}button:active,a.button:active{transform:scale(0.97)}
a.button{display:inline-block;text-decoration:none}button.plain{background:var(--surface);color:var(--text);border-color:var(--line)}
form.inline{display:inline}label{margin-right:10px}input[type=text],input[type=search]{max-width:100%}
.row{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center}
@media (max-width:600px){td,th{padding:5px 4px}main{padding:10px}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"#;

/// A page without navigation (login problems, setup).
pub fn shell_bare(title: &str, inner: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t}</title><link rel="icon" href="data:,"><style>{CSS}</style></head><body><header><b>Sparepact</b></header><main>{inner}</main></body></html>"#,
        t = esc(title)
    )
}

/// A page with navigation, the flash message first.
/// A donate-only device (no master key) gets no Folders or Restore.
pub fn shell(title: &str, active: &str, me: &Me, device: &str, backs_up: bool, inner: &str) -> String {
    let mut nav = String::new();
    for (path, label) in [("/", "Home"), ("/folders", "Folders"), ("/restore", "Restore"), ("/donating", "Donating"), ("/speed", "Speed"), ("/devices", "Devices")] {
        if !backs_up && matches!(path, "/folders" | "/restore") {
            continue;
        }
        write!(nav, r#"<a href="{path}"{}>{label}</a>"#, if path == active { r#" class="on""# } else { "" }).unwrap();
    }
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t} · Sparepact</title><link rel="icon" href="data:,"><style>{CSS}</style></head><body><header><b>Sparepact</b><span class="muted">{d}</span><nav>{nav}</nav></header><main>{flash}{inner}</main></body></html>"#,
        t = esc(title),
        d = esc(device)
    )
}

#[cfg(test)]
mod tests {
    use super::open_hint;

    #[test]
    fn refusals_name_the_shortcut_each_install_made() {
        assert!(open_hint("macos", None).contains("Applications folder"));
        assert!(open_hint("windows", None).contains("Start menu"));
        assert!(open_hint("linux", Some("deb")).contains("applications menu"));
        assert!(open_hint("linux", Some("docker")).contains("docker exec"));
        assert!(open_hint("linux", None).contains("<code>sparepact-agent app</code>"));
    }
}

//! The app: a web page served by the background service on this computer
//! only (docs/research/app.md). Users never need a terminal.
//!
//! **Access** (decisions 1, 2): it listens on `127.0.0.1` (port 7450, or the
//! next free one, saved in `app.json`). A random secret in `app.secret`, new
//! at each start and readable only by this user, gets `sparepact-agent app`
//! a login token that works once, for the address it opens; `/login` swaps
//! it for a session cookie (HttpOnly, SameSite=Strict). Clients let the page
//! prove itself before they send the secret (`door.rs`). Every request must name `127.0.0.1` or `localhost` as
//! its host (against DNS rebinding) and carry the session; every button
//! carries the session's anti-forgery token.

mod door;
mod pages;

pub use door::{Session, proof, serve, url};
use door::{Sessions, Tokens, eq};
pub(crate) use pages::size_text;
#[cfg(test)]
pub(crate) use pages::local_when as pages_when;

use std::{
    collections::HashMap,
    fmt::Write as _,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result};
use axum::{
    Router,
    extract::{FromRequestParts, Path as UrlPath, Query, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use sparepact_protocol::Standing;
use tracing::info;

use crate::{autobackup::SharedStanding, service::ServiceCtl};

pub const DEFAULT_PORT: u16 = 7450;

/// A long task the page started (backup now, restore): one at a time.
#[derive(Clone, Default)]
pub struct Job {
    pub title: String,
    pub started: i64,
    pub finished: Option<i64>,
    pub ok: Option<bool>,
    /// Plain-words result lines.
    pub lines: Vec<String>,
    /// Set for a restore: it has its own page.
    pub restore: Option<RestoreJob>,
}

/// A restore the page started: what, from which backup, and into where.
#[derive(Clone, Default)]
pub struct RestoreJob {
    /// The snapshot, and the item in it (`/`-separated; "" for everything).
    pub id: String,
    pub item: String,
    /// The folder handed to the restore: the item lands at its relative
    /// path inside it.
    pub target: PathBuf,
    /// The folder that was backed up, and when.
    pub source: String,
    pub created: i64,
    /// It has no proof, and the user restores it anyway.
    pub unproven: bool,
    /// Once finished: what was restored, and of those files how many were
    /// already there with the backup's content (left as they were).
    pub files: u64,
    pub bytes: u64,
    pub unchanged: u64,
    /// Stopped by the download cap.
    pub over_cap: bool,
    /// Cancelled at the clash choices: nothing written.
    pub cancelled: bool,
}

/// A restore waiting for the user's answers to its conflicts (found before
/// anything was written), shown on the task page.
pub struct Asking {
    pub dest: PathBuf,
    pub conflicts: Vec<sparepact_backup::Conflict>,
    /// The answers, one per conflict; `None` cancels the restore.
    pub reply: std::sync::mpsc::Sender<Option<Vec<sparepact_backup::Keep>>>,
}

/// The restore writing files now: the engine's counters, and the bytes
/// downloaded for this device before it started (its speed is the change).
pub struct RestoreLive {
    pub progress: Arc<sparepact_backup::RestoreProgress>,
    pub received_at: u64,
}

pub struct AppCtx {
    pub dir: PathBuf,
    pub ctl: ServiceCtl,
    secret: String,
    port: u16,
    sessions: Mutex<Sessions>,
    tokens: Mutex<Tokens>,
    pub job: Mutex<Option<Job>>,
    /// One network endpoint for the app's restores, made on first use:
    /// coming online takes seconds, too slow for every page.
    pub endpoint: tokio::sync::OnceCell<iroh::Endpoint>,
    pub asking: Mutex<Option<Asking>>,
    /// Set while a restore writes files (after its choices), for its live card.
    pub restoring: Mutex<Option<RestoreLive>>,
    /// The running restore waits for a connection.
    pub waiting: Arc<std::sync::atomic::AtomicBool>,
    /// The account's standing from the service's last check-in (the stars
    /// badge on every page); `None` until the first one.
    pub standing: SharedStanding,
    /// The recovery kit setup just made (encoded, and whether it holds the
    /// master key), until the user ticks that it's saved. Memory only: after
    /// a restart the kit step makes a new one.
    pub kit: Mutex<Option<(String, bool)>>,
    /// Folder sizes counted for setup's folder and donate steps.
    pub sizes: Arc<Mutex<HashMap<PathBuf, FolderCount>>>,
    /// The account's device names by ID and when they were fetched: the
    /// restore pages name the computer a backup came from.
    pub device_names: Mutex<Option<(i64, HashMap<String, String>)>>,
}

/// A folder being counted: so far, and whether it's finished (or stopped at
/// the time limit, so the numbers are a floor). `error`: the folder itself
/// can't be read (on macOS, Documents, Desktop and Pictures need permission).
#[derive(Clone, Default)]
pub struct FolderCount {
    pub bytes: u64,
    pub files: u64,
    pub done: bool,
    pub cut: bool,
    pub error: Option<String>,
}

pub type Ctx = Arc<AppCtx>;

/// Starts the page (in the background): on last time's port if it's free,
/// so a bookmark keeps working, else the first free one from 7450.
pub async fn start(dir: PathBuf, ctl: ServiceCtl, standing: SharedStanding) -> Result<()> {
    let last = door::last_port(&dir);
    // Finished, but this program ended before it could tidy up.
    if crate::setup::is_set_up(&dir) {
        crate::setup::forget_attempt(&dir);
    }
    let mut bound = None;
    for port in last.into_iter().chain(DEFAULT_PORT..DEFAULT_PORT + 20) {
        if let Ok(l) = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            bound = Some((l, port));
            break;
        }
    }
    let (listener, port) = bound.context("no free port from 7450")?;
    // The page answers once both are written (the port is ours already).
    let secret = door::new_secret(&dir)?;
    door::publish(&dir, port)?;
    let ctx = Arc::new(AppCtx {
        dir,
        ctl,
        secret,
        port,
        sessions: Mutex::default(),
        tokens: Mutex::default(),
        job: Mutex::new(None),
        endpoint: tokio::sync::OnceCell::new(),
        asking: Mutex::new(None),
        restoring: Mutex::new(None),
        waiting: Arc::default(),
        standing,
        kit: Mutex::new(None),
        sizes: Arc::default(),
        device_names: Mutex::new(None),
    });
    let app = router(ctx);
    info!(%port, "the app's page is at http://127.0.0.1:{port}/ (open it with `sparepact-agent app`)");
    tokio::spawn(door::serve(listener, app));
    Ok(())
}

/// For tests: the router on a context, without binding.
pub fn test_router(dir: PathBuf, ctl: ServiceCtl, port: u16) -> Result<(Router, String)> {
    test_router_ctx(dir, ctl, port).map(|(r, s, _)| (r, s))
}

/// [`test_router`], and its context.
pub fn test_router_ctx(dir: PathBuf, ctl: ServiceCtl, port: u16) -> Result<(Router, String, Ctx)> {
    let secret = door::new_secret(&dir)?;
    let ctx = Arc::new(AppCtx {
        dir,
        ctl,
        secret: secret.clone(),
        port,
        sessions: Mutex::default(),
        tokens: Mutex::default(),
        job: Mutex::new(None),
        endpoint: tokio::sync::OnceCell::new(),
        asking: Mutex::new(None),
        restoring: Mutex::new(None),
        waiting: Arc::default(),
        standing: SharedStanding::default(),
        kit: Mutex::new(None),
        sizes: Arc::default(),
        device_names: Mutex::new(None),
    });
    Ok((router(ctx.clone()), secret, ctx))
}

fn router(ctx: Ctx) -> Router {
    Router::new()
        .route("/login", get(login))
        .route("/logout", post(logout))
        .route("/proof", get(prove))
        .route("/login-token", post(login_token))
        .route("/fonts/{name}", get(font))
        .route("/stars", get(pages::stars))
        .route("/live", get(pages::live))
        .route("/tray.json", get(pages::tray))
        .route("/tray/backup-now", post(pages::tray_backup_now))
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
        .route("/restore/task", get(pages::restore_task))
        .route("/restore/live", get(pages::restore_live))
        .route("/restore/task/again", post(pages::restore_again))
        .route("/restore/{id}", get(pages::restore_browse).post(pages::restore_start))
        .route("/restore/{id}/delete", get(pages::restore_delete_page).post(pages::restore_delete))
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
        .route("/keep", get(pages::keep_page).post(pages::keep_save))
        .route("/not-me", post(pages::not_me))
        .route("/folders/resume", post(pages::folder_resume))
        .route("/email/code", post(pages::email_code))
        .route("/email/confirm", post(pages::email_confirm))
        .route("/email/change", post(pages::email_change))
        .route("/kit", get(pages::kit_page).post(pages::new_kit))
        .route("/updates", post(pages::updates))
        .route("/setup", get(pages::setup))
        .route("/setup/create", post(pages::setup_create))
        .route("/setup/join", post(pages::setup_join))
        .route("/setup/recover", post(pages::setup_recover))
        .route("/setup/kit", get(pages::setup_kit).post(pages::setup_kit_saved))
        .route("/setup/kit/new", post(pages::setup_kit_new))
        .route("/setup/folders", get(pages::setup_folders).post(pages::setup_folders_save))
        .route("/setup/sizes", get(pages::setup_sizes))
        .route("/setup/donate", get(pages::setup_donate).post(pages::setup_donate_save))
        .with_state(ctx)
        .layer(axum::middleware::from_fn_with_state((), door::guard))
}

fn cookie_name(port: u16) -> String {
    // Cookies are per host, not per port: several agents on one computer
    // (tests) need their own.
    format!("sp_app_{port}")
}

/// The desktop app's own calls (its tray): `Authorization: Bearer
/// <app.secret>`, the secret it logs in with, so they give nothing that
/// reading `app.secret` wouldn't. A browser can't send this header to
/// another origin without a CORS answer, which the agent never gives.
pub(crate) fn app_bearer_ok(ctx: &AppCtx, headers: &HeaderMap) -> bool {
    let sent = headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("");
    host_ok(headers, ctx.port) && !ctx.secret.is_empty() && eq(sent, &ctx.secret)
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
    open_hint(std::env::consts::OS, crate::update::package().as_deref(), Path::new(crate::update::DESKTOP_DEB_BIN).exists())
}

/// `desktop_app`: the `sparepact` deb's app is installed (it brings the menu
/// entry; the agent's own deb has none from the desktop app on).
fn open_hint(os: &str, package: Option<&str>, desktop_app: bool) -> String {
    match (os, package) {
        (_, Some("docker")) => "Get a new link with <code>docker exec &lt;container&gt; sparepact-agent app --print</code>.".into(),
        ("macos", _) => "Open Sparepact from your Applications folder.".into(),
        ("windows", _) => "Open Sparepact from the Start menu.".into(),
        (_, Some("deb")) if desktop_app => "Open Sparepact from your applications menu, or run <code>sparepact-agent app</code>.".into(),
        _ => "Open Sparepact with <code>sparepact-agent app</code>.".into(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    t: String,
    /// The page to go to after logging in: the desktop app sends the page it
    /// was on when the agent restarted (docs/research/desktop-app.md).
    #[serde(default)]
    next: String,
}

/// `next` if it's a page of this app, else Home: a path that starts with one
/// `/`, in printable ASCII without `\`. Browsers read `\` as `/` and drop
/// tabs and line breaks, so `/\host` or `/<tab>/host` would become `//host`,
/// another site. `/login` itself goes Home.
pub fn next_page(next: &str) -> &str {
    let ok = next.len() <= 2048
        && next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/login")
        && next.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'\\');
    if ok { next } else { "/" }
}

/// `GET /login?t=TOKEN[&next=/page]`: swaps the token for a session
/// cookie, then goes to `next` (`next_page`) or Home.
///
/// It goes there with a page of its own (a refresh), not a redirect: the
/// desktop app's window on macOS 27 (WebKit) keeps a SameSite=Strict cookie
/// set by a redirect but leaves it off that redirect's next request, so
/// every login landed on "this page only opens that way". A navigation the
/// page starts itself is same-site and carries it (tested on a Mac).
async fn login(State(ctx): State<Ctx>, headers: HeaderMap, Query(q): Query<LoginQuery>) -> Response {
    if !host_ok(&headers, ctx.port) {
        return (StatusCode::FORBIDDEN, "wrong host").into_response();
    }
    let now = pages::now();
    // The secret itself still opens it, for the desktop app of 0.2.49 and
    // before; it can't be told from a newer one's window.
    let window = if eq(&q.t, &ctx.secret) { Some(true) } else { ctx.tokens.lock().unwrap().take(&q.t, now) };
    let Some(window) = window else {
        // The page was loaded again: its token is used up, its session isn't.
        if session_token(&headers, ctx.port).is_some_and(|t| ctx.sessions.lock().unwrap().get(&t, now).is_some()) {
            return see_other(next_page(&q.next));
        }
        return (StatusCode::FORBIDDEN, html(shell_bare("Sparepact", &format!("<p>This link isn't valid. {}</p>", how_to_open())))).into_response();
    };
    let token = ctx.sessions.lock().unwrap().start(window, now);
    let to = esc(next_page(&q.next));
    let mut r = html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"light dark\">\
         <meta http-equiv=\"refresh\" content=\"0;url={to}\"><title>Sparepact</title></head>\
         <body><p><a href=\"{to}\">Open Sparepact</a></p></body></html>"
    ));
    let cookie = format!("{}={token}; Path=/; HttpOnly; SameSite=Strict", cookie_name(ctx.port));
    r.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    r
}

#[derive(Deserialize)]
struct ProofQuery {
    #[serde(default)]
    n: String,
}

/// `GET /proof?n=NONCE`: this is the page of whoever can read `app.secret`.
async fn prove(State(ctx): State<Ctx>, headers: HeaderMap, Query(q): Query<ProofQuery>) -> Response {
    if !host_ok(&headers, ctx.port) || !door::nonce_ok(&q.n) {
        return StatusCode::FORBIDDEN.into_response();
    }
    ([(header::CACHE_CONTROL, "no-store")], door::proof(&ctx.secret, ctx.port, &q.n)).into_response()
}

#[derive(Deserialize)]
struct TokenQuery {
    /// `window`: the desktop app's own window, which has its own cookies.
    #[serde(default, rename = "for")]
    whom: String,
}

/// `POST /login-token[?for=window]`, with the secret: a login token that
/// works once.
async fn login_token(State(ctx): State<Ctx>, headers: HeaderMap, Query(q): Query<TokenQuery>) -> Response {
    if !app_bearer_ok(&ctx, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let t = ctx.tokens.lock().unwrap().give(q.whom == "window", pages::now());
    ([(header::CACHE_CONTROL, "no-store")], t).into_response()
}

#[derive(Deserialize)]
struct LogoutForm {
    #[serde(default)]
    csrf: String,
}

/// `POST /logout`: ends this browser's session.
async fn logout(State(ctx): State<Ctx>, me: Me, axum::Form(f): axum::Form<LogoutForm>) -> Response {
    if ctx.csrf_ok(&me, &f.csrf) {
        ctx.sessions.lock().unwrap().end(&me.token);
    }
    html(shell_bare("Sparepact", &format!("<p>You're logged out. {}</p>", how_to_open())))
}

/// The session cookie a request carries.
fn session_token(headers: &HeaderMap, port: u16) -> Option<String> {
    let name = cookie_name(port);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v.to_string()))
}

/// The fonts, bundled (OFL, assets/fonts): the page loads nothing from the
/// internet. No session needed: the setup and bad-link pages use them too.
async fn font(State(ctx): State<Ctx>, headers: HeaderMap, UrlPath(name): UrlPath<String>) -> Response {
    if !host_ok(&headers, ctx.port) {
        return (StatusCode::FORBIDDEN, "wrong host").into_response();
    }
    let bytes: &'static [u8] = match name.as_str() {
        "archivo-400.woff2" => include_bytes!("../../assets/fonts/archivo-latin-400-normal.woff2"),
        "archivo-500.woff2" => include_bytes!("../../assets/fonts/archivo-latin-500-normal.woff2"),
        "archivo-600.woff2" => include_bytes!("../../assets/fonts/archivo-latin-600-normal.woff2"),
        "archivo-narrow-600.woff2" => include_bytes!("../../assets/fonts/archivo-narrow-latin-600-normal.woff2"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, "font/woff2"), (header::CACHE_CONTROL, "max-age=604800")], bytes).into_response()
}

/// A request from this computer's user: right host, a live session.
pub struct Me {
    pub token: String,
    /// In the desktop app's window, not a browser.
    pub window: bool,
    pub csrf: String,
    pub flash: Option<String>,
    /// The standing at this request, for the stars badge.
    pub standing: Option<Standing>,
}

impl FromRequestParts<Ctx> for Me {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, ctx: &Ctx) -> std::result::Result<Self, Response> {
        if !host_ok(&parts.headers, ctx.port) {
            return Err((StatusCode::FORBIDDEN, "wrong host").into_response());
        }
        let token = session_token(&parts.headers, ctx.port);
        let mut sessions = ctx.sessions.lock().unwrap();
        match token.and_then(|t| sessions.get(&t, pages::now()).map(|s| (t, s))) {
            Some((token, s)) => Ok(Me { token, window: s.window, csrf: s.csrf.clone(), flash: s.flash.take(), standing: ctx.standing.lock().unwrap().clone() }),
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
        if let Some(s) = self.sessions.lock().unwrap().get(&me.token, pages::now()) {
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
@font-face{font-family:Archivo;src:url(/fonts/archivo-400.woff2) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:Archivo;src:url(/fonts/archivo-500.woff2) format("woff2");font-weight:500;font-display:swap}
@font-face{font-family:Archivo;src:url(/fonts/archivo-600.woff2) format("woff2");font-weight:600;font-display:swap}
@font-face{font-family:"Archivo Narrow";src:url(/fonts/archivo-narrow-600.woff2) format("woff2");font-weight:500 700;font-display:swap}
:root{
--bg:#f3f4f6;--surface:#fff;--text:#15171c;--muted:#5a606b;--line:#dcdfe4;--accent:#ff9b3d;--on-accent:#111318;--ok:#18794e;--warn:#9a5b00;--bad:#b42318;
--side-bg:#15171c;--side-item:#262930;--side-text:#eceef1;--side-muted:#a3a9b3;
--f-ui:Archivo,system-ui,-apple-system,"Segoe UI",sans-serif;--f-display:"Archivo Narrow",Archivo,system-ui,-apple-system,"Segoe UI",sans-serif;--f-mono:ui-monospace,"Cascadia Mono",Menlo,monospace;
--fs-xs:12px;--fs-sm:13px;--fs-md:15px;--fs-lg:18px;--fs-xl:24px;--fs-2xl:34px;
--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:48px;--row-y:10px;--row-x:14px;--r:12px;
--ease-out:cubic-bezier(0.23,1,0.32,1);--ease-in-out:cubic-bezier(0.77,0,0.175,1);--ease-drawer:cubic-bezier(0.32,0.72,0,1);
--dur-press:120ms;--dur-small:160ms;--dur-menu:200ms;--dur-panel:300ms;
--card-r:8px;--card-bw:.5px;--card-pad:22px;--gap:13px;--gap2:28px;--h1:34px;--ring-size:116px;--ring-w:16;--ring-dur:600ms;--ring-ease:cubic-bezier(.215,.61,.355,1);--link:#ec7f18;--ring-c:#ff9b3d;
color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#101216;--surface:#191c22;--text:#e7e9ed;--muted:#9ba1ac;--line:#2b3038;--accent:#ffaa5a;--ok:#48c78e;--warn:#e5a53a;--bad:#f2735f;--side-bg:#0a0c0f;--side-item:#191c22;--side-text:#e7e9ed;--side-muted:#9ba1ac;--link:#ffaa5a;--ring-c:#ffaa5a;color-scheme:dark}}
:root[data-theme=dark]{--bg:#101216;--surface:#191c22;--text:#e7e9ed;--muted:#9ba1ac;--line:#2b3038;--accent:#ffaa5a;--ok:#48c78e;--warn:#e5a53a;--bad:#f2735f;--side-bg:#0a0c0f;--side-item:#191c22;--side-text:#e7e9ed;--side-muted:#9ba1ac;--link:#ffaa5a;--ring-c:#ffaa5a;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:var(--fs-md)/1.45 var(--f-ui);-webkit-font-smoothing:antialiased}
.skip{position:absolute;left:var(--s3);top:-48px;z-index:10;padding:var(--s2) var(--s3);background:var(--surface);color:var(--text);border-radius:var(--r)}.skip:focus{top:var(--s3)}
a{color:var(--text)}:focus-visible{outline:2px solid var(--text);outline-offset:2px;border-radius:2px}
h1{font:600 var(--fs-xl)/1.2 var(--f-display);margin:0 0 var(--s4)}h2{font-size:var(--fs-sm);font-weight:600;color:var(--muted);margin:var(--s5) 0 var(--s2)}
.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.num{font-variant-numeric:tabular-nums}

/* shell: a dark sidebar in both themes, the stars badge top right */
.app{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}
.side{display:flex;flex-direction:column;gap:2px;padding:var(--s5) var(--s3);background:var(--side-bg);color:var(--side-text);position:sticky;top:0;height:100vh;overflow-y:auto}
.side :focus-visible{outline-color:var(--side-text)}
.word{font:600 18px var(--f-display);color:inherit;text-decoration:none}
.side .word{padding:0 var(--s2) 2px}
.side .dev{padding:0 var(--s2) var(--s4);color:var(--side-muted);font-size:var(--fs-sm);overflow-wrap:anywhere}
.side .nav{position:relative;display:flex;align-items:center;gap:10px;text-decoration:none;color:var(--side-muted);font-size:var(--fs-sm);font-weight:500;padding:7px var(--s2);border-radius:var(--r)}
.side .nav svg{width:16px;height:16px;flex:none}
.side .nav:hover{color:var(--side-text)}
.side .nav[aria-current=page]{color:var(--side-text);background:var(--side-item);font-weight:600}
.side .nav[aria-current=page]::before{content:"";position:absolute;left:calc(-1 * var(--s3));top:7px;bottom:7px;width:3px;border-radius:0 2px 2px 0;background:var(--accent)}
.side .foot{margin-top:auto}
.side form{margin:0}.side .out{width:100%;background:none;border:0;font-family:inherit;text-align:left;cursor:pointer}
.main{padding:var(--s7) var(--s6);min-width:0}.main:focus{outline:none}
.mainbar{display:flex;justify-content:flex-end;margin:calc(-1 * var(--s5)) 0 var(--s4);min-height:32px}
.lvlbadge{display:inline-flex;align-items:center;gap:var(--s2);font-size:var(--fs-sm);color:var(--muted);text-decoration:none;padding:6px 10px;border-radius:var(--r);white-space:nowrap}.lvlbadge b{color:var(--text);font-weight:600}.lvlbadge:hover,.lvlbadge[aria-current=page]{background:var(--surface)}
.wrap{max-width:1120px}.wrap h1{font-size:var(--h1);overflow-wrap:anywhere}
.lvl{font-family:var(--f-display);font-weight:600}
.bare{max-width:880px;margin:0 auto;padding:var(--s5) var(--s4)}.bare > .word{display:block;margin-bottom:var(--s5)}

/* verdict: the headline stays in the text colour, the icon carries ok or bad */
.hero{display:flex;gap:var(--s4);align-items:flex-start}
.hero .mark{flex:none;width:28px;height:28px;margin-top:1px}
.hero > div{min-width:0}.hero h1{margin:0;line-height:1.15;overflow-wrap:anywhere}
.hero .sub{color:var(--muted);margin:var(--s1) 0 0}
.hero.arrived,.tmhero.arrived{animation:sp-arrive var(--dur-panel) var(--ease-out)}@keyframes sp-arrive{from{opacity:0;transform:translateY(6px)}}
.acts{display:flex;gap:var(--s2);flex-wrap:wrap;margin-top:var(--s4)}.acts form{margin:0}
.mark-live{color:var(--text)}.mark-none{color:var(--muted)}

/* panels: borderless tones on the background */
.cols{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr);gap:var(--s4) var(--s5);margin-top:var(--s6);align-items:start}
.stack > * + *{margin-top:var(--s4)}
.card{background:var(--surface);border:var(--card-bw) solid var(--line);border-radius:var(--card-r);padding:var(--card-pad);margin:var(--s3) 0}
.stack > .card,.cols .card{margin:0}.stack > * + .card{margin-top:var(--s4)}
.card-h{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:var(--s3)}
.card-t{font-weight:600;font-size:var(--fs-lg);margin:0;min-width:0;overflow-wrap:anywhere}
.card-t:has(> .mark){display:flex;gap:var(--s2);align-items:flex-start}.card-t > .mark{flex:none;width:18px;height:18px;margin-top:4px}
.card.attn:has(> .card-act){display:grid;grid-template-columns:minmax(0,1fr) auto;column-gap:var(--s3)}.card.attn > .card-t,.card.attn > .meta{grid-column:1}.card.attn > .card-act{grid-column:2;grid-row:1;align-self:center}.card-act form{margin:0}
.meta{color:var(--muted);margin:var(--s1) 0 0}.sec > .meta{margin-top:var(--s2)}
.card-label{font-weight:600;margin-bottom:var(--s3)}
.bar{height:4px;background:var(--line);border-radius:2px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--text);transform-origin:left}
.bar.live i{background:var(--accent)}
.bar i{transition:transform 2s linear}.st.live{color:var(--text)}
.nums{display:flex;gap:var(--s5);margin-top:var(--s3);flex-wrap:wrap}.nums b{display:block;font:600 var(--fs-xl)/1.2 var(--f-display)}.nums span{font-size:var(--fs-sm);color:var(--muted)}
#live .bar{margin-top:var(--s4);height:6px;border-radius:3px}
.bal + .bal{margin-top:var(--s4)}.bal .bar{margin-top:var(--s2)}
.sec{background:var(--surface);border:var(--card-bw) solid var(--line);border-radius:var(--card-r);padding:var(--card-pad)}.sec h2,.card > h2,.hd h2{font-size:var(--fs-lg);font-weight:600;color:var(--text);margin:0 0 var(--s3)}.sec .group,.card .group{background:none;border:0;border-radius:0;padding:0}.sec > .card:not(.attn){background:none;border:0;border-radius:0;padding:0;margin:var(--s3) 0 0}.sec > .card.attn{margin:var(--s3) 0 0}.sec > .card .card-t{font-size:var(--fs-md)}.sec > .meta{margin-top:var(--s3)}
.hd{display:flex;justify-content:space-between;align-items:center;gap:var(--s3);margin:0 0 var(--s3)}
.group{background:var(--surface);border:var(--card-bw) solid var(--line);border-radius:var(--card-r);padding:var(--s2) var(--card-pad)}
.item{display:flex;align-items:center;gap:var(--s4);padding:var(--s3) 0}.item + .item{border-top:var(--card-bw) solid var(--line)}
.item-main{flex:1;min-width:0}.item-title{font-weight:500;overflow-wrap:anywhere}
.item-sub{font-size:var(--fs-sm);color:var(--muted);overflow-wrap:anywhere}
.item-val{text-align:right;white-space:nowrap}
.item-size{color:var(--muted);font-size:var(--fs-sm);min-width:56px;text-align:right}
.item-st{width:270px;display:flex;gap:6px;align-items:baseline;white-space:nowrap}
.group.folders{container-type:inline-size}@container (max-width:560px){.item.folder{flex-wrap:wrap;row-gap:var(--s1)}.item.folder .item-main{flex-basis:100%}.item.folder .item-size{text-align:left;min-width:0}.item.folder .item-st{width:auto}}.item-st .muted{font-size:var(--fs-sm)}
.st{display:inline-flex;align-items:center;gap:6px;font-size:var(--fs-sm);font-weight:500;white-space:nowrap}
.st .dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex:none}
details.more summary{cursor:pointer;font-size:var(--fs-sm);font-weight:500;list-style:none;padding:var(--s2) 0}
details.more summary::-webkit-details-marker{display:none}
details.more summary::before{content:"";display:inline-block;width:6px;height:6px;border-right:1.5px solid currentColor;border-bottom:1.5px solid currentColor;transform:rotate(-45deg);margin:0 9px 1px 1px;transition:transform var(--dur-small) var(--ease-out)}
details.more[open] summary::before{transform:rotate(45deg);margin-bottom:3px}
details.more[open] > :not(summary){animation:sp-open var(--dur-menu) var(--ease-out)}@keyframes sp-open{from{opacity:0;transform:translateY(-4px)}}
details.more .group{padding:0;background:transparent}details.more .item{padding-left:0;padding-right:0}
ul.plain{margin:var(--s1) 0 0;padding:0;list-style:none}ul.plain li{padding:3px 0}
.card h2{margin:var(--s4) 0 var(--s2)}
.pagehead{display:flex;justify-content:space-between;align-items:center;gap:var(--s4);flex-wrap:wrap;margin-bottom:var(--gap2)}.pagehead h1{margin:0}.pagehead .acts{margin-top:0}
.sec + .sec,.sec + .card,.card + .sec{margin-top:var(--gap)}
.field{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center;margin:var(--s2) 0}.field form{margin:0}
input.wide{width:28em}input.short{width:6em}
.item details.more{margin-top:var(--s1)}.item.folder-full,.item:has(> .item-main > details.more){align-items:flex-start}.settings{padding:var(--s1) 0 var(--s2)}.settings p{margin:var(--s1) 0}
.item-val .item-sub{text-align:right;white-space:normal;max-width:260px}details.more .item-val{white-space:normal;max-width:65%}
.where{font-weight:500;overflow-wrap:anywhere;margin:0 0 var(--s3)}
.crumbs{margin:0 0 var(--s4);overflow-wrap:anywhere}
.stackv{display:flex;flex-direction:column;align-items:flex-end;gap:var(--s2)}.stackv form{margin:0}
label.stack{display:flex;flex-direction:column;gap:var(--s1);margin:0;max-width:100%}
.tablewrap{overflow-x:auto}.lines li{overflow-wrap:anywhere}
.card .code{margin-bottom:var(--s1)}
a.dirlink{display:inline-flex;gap:var(--s3);align-items:center;text-decoration:none}a.dirlink svg{width:16px;height:16px;color:var(--muted);flex:none}
a.item{text-decoration:none;gap:var(--s3)}a.item svg{width:16px;height:16px;flex:none;color:var(--muted)}a.item:hover{background:var(--bg)}
.card.next .big{color:var(--text);font-size:var(--fs-lg);font-weight:600}
.lost .item{padding-left:0;padding-right:0;align-items:flex-start}.next .bar{margin:var(--s3) 0 var(--s2);height:6px;border-radius:3px}.next p.item-sub{margin:0}
.ladder .item{position:relative;padding-left:0;padding-right:0}.ladder .item[aria-current=true]::before{content:"";position:absolute;left:calc(-1 * var(--s5));top:8px;bottom:8px;width:3px;border-radius:0 2px 2px 0;background:var(--accent)}
.lvl-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.ladder .item-val{white-space:normal;max-width:50%}
.lost-text{margin:2px 0 0;color:var(--muted);line-height:1.5}

/* forms and the pages not yet redrawn */
.flash{background:var(--surface);border-radius:var(--r);padding:var(--s3) var(--s4);margin:0 0 var(--s4)}
.code{font-family:var(--f-mono);font-size:17px;user-select:all;word-break:break-all}
code{font-family:var(--f-mono);overflow-wrap:anywhere}
pre.log{margin:0;font:12px/1.4 var(--f-mono);white-space:pre-wrap;word-break:break-all;max-height:70vh;overflow:auto}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:var(--s2);border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:var(--fs-xs);color:var(--muted);font-weight:600}td.num,th.num{text-align:right}
input,select,button,a.button{font:inherit;padding:6px 10px;margin:2px 0;border:1px solid var(--muted);border-radius:var(--r);background:var(--bg);color:var(--text);max-width:100%}
button,a.button{cursor:pointer;font-weight:500;font-size:var(--fs-sm);padding:7px 12px;background:var(--accent);color:var(--on-accent);border-color:var(--accent);white-space:nowrap;transition:transform var(--dur-press) var(--ease-out)}button:active,a.button:active{transform:scale(0.97)}
a.button{display:inline-block;text-decoration:none}button.plain,a.button.plain{background:var(--surface);color:var(--text);border-color:var(--line)}
form.inline{display:inline}label{margin-right:10px}
.row{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center}
input[type=checkbox],input[type=radio]{accent-color:var(--text)}button[disabled]{opacity:.45;cursor:not-allowed}button[disabled]:active{transform:none}
.lead{color:var(--muted);margin:var(--s2) 0 var(--s5);max-width:60ch}
.choices{display:grid;gap:var(--s3)}
a.choice{display:flex;gap:var(--s4);align-items:flex-start;background:var(--surface);color:var(--text);border:var(--card-bw) solid var(--line);border-radius:var(--card-r);padding:var(--s4) var(--s5);text-decoration:none}
a.choice:hover{box-shadow:inset 0 0 0 1px var(--line)}
.choice svg{width:22px;height:22px;flex:none;margin-top:2px;color:var(--muted)}
.choice b{display:block;font-weight:600;font-size:var(--fs-lg)}.choice span{color:var(--muted);font-size:var(--fs-sm)}
.formcard{background:var(--surface);border:var(--card-bw) solid var(--line);border-radius:var(--card-r);padding:var(--s5)}.formcard .field + .field{margin-top:var(--s3)}
.formcard label.stack{font-weight:500;font-size:var(--fs-sm)}.formcard label.stack input{font-size:var(--fs-md);font-weight:400}
.formcard.list{padding:var(--s2) 0}
.hint{font-size:var(--fs-sm);color:var(--muted);margin:2px 0 0}
.formacts{display:flex;gap:var(--s2);flex-wrap:wrap;align-items:center;margin-top:var(--s5)}
.kitbox{background:var(--bg);border-radius:var(--r);padding:var(--s4);margin:0 0 var(--s3)}.kitbox .code{word-break:normal;overflow-wrap:normal}
label.check{display:flex;gap:var(--s3);align-items:flex-start;margin:0}.check input{margin-top:4px}
.pickrow{display:flex;gap:var(--s3);align-items:center;padding:var(--row-y) var(--row-x);margin:0;cursor:pointer}
.pickrow input{margin:0}.pickrow .item-main{display:flex;flex-direction:column}
.counting{color:var(--muted);font-size:var(--fs-sm)}.counting::after{content:"\2026"}
.total{display:flex;justify-content:space-between;gap:var(--s3);padding:var(--s3) var(--row-x) var(--s1);border-top:1px solid var(--line);margin-top:var(--s2);font-weight:500}
.split2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--s3)}
.range{-webkit-appearance:none;appearance:none;width:100%;height:24px;margin:var(--s3) 0 0;padding:0;border:0;border-radius:0;background:transparent;cursor:pointer;--p:50%}
.range::-webkit-slider-runnable-track{height:8px;border-radius:4px;background:linear-gradient(to right,var(--accent) var(--p),var(--line) var(--p))}
.range::-moz-range-track{height:8px;border-radius:4px;background:linear-gradient(to right,var(--accent) var(--p),var(--line) var(--p))}
.range::-webkit-slider-thumb{-webkit-appearance:none;width:22px;height:22px;margin-top:-7px;border-radius:50%;background:var(--surface);border:2px solid var(--text);transition:transform var(--dur-press) var(--ease-out)}
.range::-moz-range-thumb{width:18px;height:18px;border-radius:50%;background:var(--surface);border:2px solid var(--text)}
.range:active::-webkit-slider-thumb{transform:scale(1.1)}.range:focus-visible{outline:2px solid var(--text);outline-offset:4px}
.ends{display:flex;justify-content:space-between;gap:var(--s3);font-size:var(--fs-xs);color:var(--muted)}
.covers{margin:var(--s3) 0 0}
.railwrap{display:grid;grid-template-columns:200px minmax(0,1fr);gap:var(--s6);align-items:start}
.rail{list-style:none;margin:var(--s2) 0 0;padding:0;position:sticky;top:var(--s5)}
.rail li{display:flex;gap:var(--s3);align-items:center;padding:7px 0;font-size:var(--fs-sm);color:var(--muted)}
.rail li i{width:22px;height:22px;border-radius:50%;display:grid;place-items:center;font-style:normal;font-size:var(--fs-xs);font-weight:600;background:var(--surface);flex:none}
.rail li[aria-current=step]{color:var(--text);font-weight:600}.rail li[aria-current=step] i{background:var(--accent);color:var(--on-accent)}
.rail li.done i{background:var(--text);color:var(--surface)}
/* restore: the list beside a panel with the choice, then where it goes */
.withpanel{display:grid;grid-template-columns:minmax(0,1fr) 320px;gap:var(--s5);align-items:start}
.panel{position:sticky;top:var(--s5)}.panel .card{margin:0}.panel .card + .card{margin-top:var(--s3)}
.withpanel .sec + .sec{margin-top:var(--s5)}
.item-sub.path,.dest .path,.donepath{font-family:var(--f-mono);font-size:var(--fs-xs);overflow-wrap:anywhere}
.toolbar{display:flex;gap:var(--s3);align-items:center;flex-wrap:wrap;margin:0 0 var(--s3)}
.toolbar label{margin:0;font-size:var(--fs-sm);color:var(--muted)}.toolbar select{font-size:var(--fs-sm)}
.toolbar input[type=search]{flex:1;min-width:10em}
.rows .item{position:relative;border-radius:0;padding-left:var(--s3);padding-right:var(--s3);margin:0 calc(-1 * var(--s3))}.rows .item:hover{background:var(--bg)}
.rows .item:has(> a.pick[aria-current=true]){background:var(--bg);box-shadow:inset 3px 0 var(--accent)}
.rows a.pick{flex:1;min-width:0;display:flex;gap:var(--s3);align-items:center;text-decoration:none}
.rows a.pick::after{content:"";position:absolute;inset:0}
.rows a.pick svg,.rows a.item svg{width:16px;height:16px;flex:none;color:var(--muted)}
.rows .open{position:relative;z-index:1;font-size:var(--fs-sm);min-width:3em;text-align:right}
.capnote{font-size:var(--fs-sm);color:var(--muted);padding:var(--s2) var(--row-x)}
.dest{display:grid;gap:var(--s2);margin:var(--s3) 0}
.dest label{display:flex;gap:var(--s3);align-items:flex-start;margin:0;padding:var(--s3) var(--s4);border-radius:var(--r);background:var(--bg);cursor:pointer}
.dest label:has(input[type=radio]:checked){box-shadow:inset 0 0 0 1.5px var(--text)}
.dest input[type=radio]{margin-top:4px}.dest label > div{min-width:0;flex:1}.dest b{display:block;font-weight:600}
.dest .path{display:block;color:var(--muted)}.dest .item-sub{margin-top:2px}
.dest input[type=text]{width:100%;margin:var(--s1) 0}
.seg{display:inline-flex;background:var(--bg);border-radius:var(--r);padding:3px;gap:2px;flex-wrap:wrap}
.seg label{position:relative;margin:0;padding:5px 10px;border-radius:9px;font-size:var(--fs-sm);cursor:pointer;overflow-wrap:anywhere}
.seg input{position:absolute;opacity:0;pointer-events:none}
.seg label:has(input:checked){background:var(--surface);font-weight:600;box-shadow:0 0 0 1px var(--line)}
.seg label:has(input:focus-visible){outline:2px solid var(--text)}
.clashes{padding:var(--s2) 0}.clash{padding:var(--s4) var(--row-x);border-top:1px solid var(--line)}.clash:first-child{border-top:0}
.clash .vs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--s3);margin:var(--s2) 0 var(--s3);font-size:var(--fs-sm);color:var(--muted)}
.clash .vs b{display:block;color:var(--text);font-weight:500;overflow-wrap:anywhere}.newer{color:var(--text);font-weight:600}
.state-card .card-h .st{font-size:var(--fs-sm)}.mark-down{color:var(--text)}
.bare.one{max-width:680px}.bare.two{max-width:960px}
dialog.ask{border:1px solid var(--line);border-radius:var(--r);background:var(--surface);color:var(--text);padding:var(--s5);width:min(440px,calc(100vw - 2 * var(--s4)));box-shadow:0 12px 40px rgba(0,0,0,.25)}
dialog.ask::backdrop{background:rgba(0,0,0,.35)}dialog.ask p{margin:0 0 var(--s4);overflow-wrap:anywhere}dialog.ask .acts{justify-content:flex-end;margin-top:0}
/* round 4 (design/DESIGN.md): two columns, the Home hero, the ring, orange links */
.grid2{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:var(--gap2);align-items:start}.col{display:grid;grid-template-columns:minmax(0,1fr);gap:var(--gap);min-width:0}.col > *{margin:0!important}
.lnk{color:var(--link);font-weight:500;text-decoration:none;display:inline-flex;align-items:center;gap:6px;background:none;border:0;padding:0;margin:0;font-size:var(--fs-sm);cursor:pointer;white-space:nowrap}.lnk:hover{text-decoration:underline}
button.dng,.dng{color:var(--bad);background:none;border:0;padding:0;margin:0;font-weight:500}button.dng:hover{text-decoration:underline}.lnk:focus-visible,.dng:focus-visible{outline:2px solid var(--text);outline-offset:2px}
.card.kit{border-left:3px solid var(--accent);display:flex;gap:var(--s4);align-items:center}.card.kit .tx{flex:1;min-width:0}.card.kit b{display:block}.card.kit span{color:var(--muted);font-size:var(--fs-sm)}
.tmhero{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:var(--s5);align-items:center}
.tmhero .badge{width:72px;height:72px;border-radius:50%;display:grid;place-items:center;border:2px solid currentColor}.tmhero .badge svg{width:32px;height:32px}.tmhero .badge.ok{color:var(--ok)}.tmhero .badge.bad{color:var(--bad)}.tmhero .badge.live,.tmhero .badge.none{color:var(--muted)}
.tmhero h1{margin:0 0 var(--s1)}.tmhero .sub{margin:0;color:var(--muted)}.tmhero .acts a.button,.tmhero .acts button{padding:12px 18px;font-size:var(--fs-md);font-weight:600;border-radius:12px}
.tmhero .stats{border-left:var(--card-bw) solid var(--line);padding-left:var(--s5);display:grid;gap:var(--s4)}.tmhero .stats div{font-size:var(--fs-sm);color:var(--muted)}.tmhero .stats b{display:block;color:var(--text);font-size:var(--fs-lg);font-weight:600}
.fairc{display:flex;gap:var(--s4);align-items:center;margin-top:var(--s3)}.fairc .lines{flex:1;min-width:0}.fairc .lines div{font-size:var(--fs-sm);color:var(--muted);margin:2px 0;overflow-wrap:anywhere}.fairc .lines b{color:var(--text);font-weight:600}
.ringw{position:relative;width:var(--ring-size);height:var(--ring-size);flex:none}.ringw svg{width:100%;height:100%}.ringw circle{fill:none;stroke-width:var(--ring-w)}.ringw .t{stroke:var(--line)}.ringw .v{stroke:var(--ring-c);stroke-linecap:round;animation:sp-ring var(--ring-dur) var(--ring-ease) both}
@keyframes sp-ring{from{stroke-dashoffset:264}}
.ringw .mid{position:absolute;inset:0;display:grid;place-content:center;text-align:center;font-size:var(--fs-xs);color:var(--muted)}.ringw .mid b{font-size:var(--fs-xl);color:var(--text);font-weight:600;line-height:1}
.stv{display:flex;gap:6px;align-items:baseline;white-space:nowrap}.stv .st{font-weight:500}.stv .muted{font-size:var(--fs-sm)}
.qrow{display:flex;align-items:center;gap:var(--s3);padding:var(--s3) 0;text-decoration:none;color:var(--text)}.qrow + .qrow{border-top:var(--card-bw) solid var(--line)}.qrow span{flex:1}.qrow svg{width:18px;height:18px;color:var(--muted)}
.row2{display:flex;align-items:center;gap:var(--s4);padding:var(--s3) 0}.row2 + .row2{border-top:var(--card-bw) solid var(--line)}.row2 .nm{flex:1;min-width:0;overflow-wrap:anywhere}.row2 .nm b{display:block;font-weight:600}.row2 .nm span{color:var(--muted);font-size:var(--fs-sm)}.row2 .when{color:var(--muted);font-size:var(--fs-sm);text-align:right}.row2 > svg{width:20px;height:20px;color:var(--muted);flex:none}
.lvn{width:28px;height:28px;border-radius:50%;border:var(--card-bw) solid var(--muted);display:grid;place-items:center;font-size:var(--fs-sm);color:var(--muted);flex:none}.ladder .item[aria-current=true] .lvn{background:var(--accent);border-color:transparent;color:var(--on-accent);font-weight:600}
.grid2 > .col:last-child .card.attn:has(> .card-act){display:block}.grid2 > .col:last-child .card.attn > .card-act{margin-top:var(--s3)}
.card.attn{border-left:3px solid var(--accent)}.card.attn.bad{border-left-color:var(--bad)}
@media (max-width:1100px){.grid2{grid-template-columns:minmax(0,1fr)}}
@media (max-width:700px){.tmhero{grid-template-columns:auto minmax(0,1fr)}.tmhero .stats{grid-column:1/-1;display:flex;gap:var(--s6);border-left:0;padding-left:0}}
.col .field input.wide{flex:1 1 12em;width:auto;min-width:0}
@media (max-width:480px){.wrap h1{font-size:26px}.row2 .stv{flex:1 0 100%;padding-left:36px}.tmhero{gap:var(--s4)}.tmhero .badge{width:52px;height:52px}.tmhero .badge svg{width:24px;height:24px}.row2{flex-wrap:wrap}}
@media print{.noprint,.rail,.bare > .word,.side,.mainbar{display:none}.railwrap,.app{display:block}}

@media (max-width:900px){.cols,.withpanel{grid-template-columns:minmax(0,1fr)}.panel{position:static;order:-1}}
@media (max-width:760px){
.app{grid-template-columns:minmax(0,1fr);grid-template-rows:auto 1fr}
.side{flex-direction:row;flex-wrap:wrap;row-gap:2px;align-items:center;position:static;height:auto;padding:var(--s2) var(--s3)}
.side .dev,.side .nav svg{display:none}.side .word{padding-right:var(--s3)}.side .nav{white-space:nowrap}.side .foot{margin-top:0}
.side .nav[aria-current=page]::before{left:var(--s2);right:var(--s2);top:auto;bottom:1px;width:auto;height:2px;border-radius:1px}
.main{padding:var(--s5) var(--s4) var(--s7)}.mainbar{margin:calc(-1 * var(--s3)) 0 var(--s2)}
.item-st{width:auto}td,th{padding:5px 4px}
.clash .vs{grid-template-columns:minmax(0,1fr)}
.railwrap{grid-template-columns:minmax(0,1fr);gap:var(--s3)}.rail{position:static;display:flex;gap:var(--s3);overflow-x:auto}.rail li span{display:none}.rail li[aria-current=step] span{display:inline}.split2{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:480px){.card.attn:has(> .card-act){display:block}.card.attn > .card-act{margin-top:var(--s3)}.ladder .item{flex-wrap:wrap}.ladder .item-main{flex:1 1 calc(100% - 44px)}.ladder .item-val{max-width:none;text-align:left;flex-basis:100%;padding-left:44px}.item:has(> .item-val form,> .item-val a.button){flex-wrap:wrap}.item:has(> .item-val form,> .item-val a.button) > .item-main{flex-basis:100%}.item:has(> .item-val form,> .item-val a.button) > .item-val{text-align:left}.stackv{flex-direction:row;align-items:center;gap:var(--s3)}.item.folder{flex-wrap:wrap}.item.folder .item-main{flex-basis:100%}.item.folder .item-size{text-align:left;min-width:0}.item-val{white-space:normal}}
@media (prefers-reduced-motion:reduce){.ringw .v{animation:none}*:not(.bar > i),*::before,*::after{transition:none!important}details.more[open] > :not(summary){animation:sp-fade 150ms ease-out}.hero.arrived,.tmhero.arrived{animation:sp-fade 150ms ease-out}@keyframes sp-fade{from{opacity:0}}}
"#;

/// Line icons, drawn in the text colour.
fn icon(name: &str) -> &'static str {
    match name {
        "/" => r#"<path d="M3 10.5 12 4l9 6.5V20h-6v-6H9v6H3z"/>"#,
        "/folders" => r#"<path d="M3 6.5h6l2 2h10V19H3z"/>"#,
        "/restore" => r#"<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4v4h4"/><path d="M12 8v4l3 2"/>"#,
        "/donating" => r#"<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 14h.01M11 14h6"/>"#,
        "/speed" => r#"<path d="M5 18a8 8 0 1 1 14 0"/><path d="m12 14 4-5"/>"#,
        "/devices" => r#"<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>"#,
        _ => "",
    }
}

pub fn svg(paths: &str) -> String {
    format!(r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{paths}</svg>"#)
}

/// The star levels' names (docs/DESIGN.md §6).
pub const LEVELS: [&str; 5] = ["Newcomer", "Reliable", "Established", "Trusted", "Pillar"];

pub fn level_name(stars: u8) -> &'static str {
    LEVELS[usize::from(stars.clamp(1, 5)) - 1]
}

pub const WARN_ICON: &str = r#"<svg class="warn" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4 2.5 20h19z"/><path d="M12 10v4.5M12 17.5v.01"/></svg>"#;

/// The level badge (top right of every page): the level and its name, and a
/// mark when a level is at risk. Opens the Level page (`/stars` is its address).
fn star_badge(st: &Standing, active: &str) -> String {
    let n = st.stars.clamp(1, 5);
    let at_risk = st.warning.is_some();
    let label = format!("Level {n}, {}{}. Level details", level_name(n), if at_risk { ". A level is at risk" } else { "" });
    format!(
        r#"<a class="lvlbadge" href="/stars"{cur} aria-label="{label}">Level <b>{n}</b> · <span class="lvl">{name}</span>{warn}</a>"#,
        cur = if active == "/stars" { r#" aria-current="page""# } else { "" },
        name = level_name(n),
        warn = if at_risk { WARN_ICON } else { "" },
    )
}

/// Asks before a form with `data-confirm="<question>"` is sent, in the page's
/// own box (`data-confirm-yes`/`-no` name its buttons; else the form's button
/// and "Cancel"). Not `window.confirm()`: the Mac app's window (WKWebView
/// under wry) has no handler for it, so it answers "no" without showing
/// anything and the button does nothing. Without `showModal` (old browsers),
/// `window.confirm()` as before.
pub const CONFIRM_JS: &str = r#"<script>document.addEventListener('submit',function(e){
var f=e.target,m=f.getAttribute&&f.getAttribute('data-confirm');if(!m)return;e.preventDefault();
var d=document.createElement('dialog');if(typeof d.showModal!=='function'){if(confirm(m))f.submit();return}
var p=document.createElement('p'),a=document.createElement('div'),no=document.createElement('button'),yes=document.createElement('button'),b=f.querySelector('button');
d.className='ask';p.id='ask-q';d.setAttribute('aria-labelledby','ask-q');p.textContent=m;a.className='acts';
no.type=yes.type='button';no.className='plain';no.textContent=f.getAttribute('data-confirm-no')||'Cancel';yes.textContent=f.getAttribute('data-confirm-yes')||(b?b.textContent:'OK');
no.onclick=function(){d.close()};yes.onclick=function(){yes.disabled=true;d.close();f.submit()};
d.addEventListener('close',function(){d.remove()});a.append(no,yes);d.append(p,a);document.body.append(d);d.showModal();no.focus()},true)</script>"#;

/// Every script a page can hold; no other runs (`door::guard`).
fn scripts() -> Vec<&'static str> {
    let mut v = vec![CONFIRM_JS];
    v.extend(pages::SCRIPTS);
    v
}

const HEAD: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,">"#;

/// A page without navigation (login problems, setup).
pub fn shell_bare(title: &str, inner: &str) -> String {
    shell_bare_as("bare", title, inner)
}

/// [`shell_bare`] with the page's classes (setup's widths: `bare one`, `bare two`).
pub fn shell_bare_as(class: &str, title: &str, inner: &str) -> String {
    format!(r#"{HEAD}<title>{t}</title><style>{CSS}</style></head><body><main class="{class}"><span class="word">Sparepact</span>{inner}</main></body></html>"#, t = esc(title))
}

/// A page with navigation, the flash message first. A donate-only device
/// (no master key) gets no Folders or Restore. `standing` puts the stars
/// badge top right.
pub fn shell(title: &str, active: &str, me: &Me, device: &str, backs_up: bool, standing: Option<&Standing>, inner: &str) -> String {
    let mut nav = String::new();
    for (path, label) in [("/", "Home"), ("/folders", "Folders"), ("/restore", "Restore"), ("/donating", "Space you share"), ("/speed", "Speed"), ("/devices", "Devices")] {
        if !backs_up && matches!(path, "/folders" | "/restore") {
            continue;
        }
        let cur = if path == active { r#" aria-current="page""# } else { "" };
        write!(nav, r#"<a class="nav" href="{path}"{cur}>{}{label}</a>"#, svg(icon(path))).unwrap();
    }
    let log_cur = if active == "/log" { r#" aria-current="page""# } else { "" };
    // A browser's session can be ended; the window's goes with the agent.
    let out = if me.window {
        String::new()
    } else {
        format!(r#"<form method="post" action="/logout"><input type="hidden" name="csrf" value="{}"><button class="nav out">Log out</button></form>"#, esc(&me.csrf))
    };
    let badge = standing.map_or(String::new(), |st| star_badge(st, active));
    let flash = me.flash.as_deref().map_or(String::new(), |f| format!(r#"<div class="flash">{f}</div>"#));
    format!(
        r##"{HEAD}<title>{t} · Sparepact</title><style>{CSS}</style></head><body><a class="skip" href="#main">Skip to content</a><div class="app"><nav class="side" aria-label="Sparepact"><a class="word" href="/">Sparepact</a><span class="dev">{d}</span>{nav}<a class="nav foot" href="/log"{log_cur}>Log</a>{out}</nav><main class="main" id="main" tabindex="-1"><div class="mainbar">{badge}</div><div class="wrap">{flash}{inner}</div></main></div>{CONFIRM_JS}</body></html>"##,
        t = esc(title),
        d = esc(device)
    )
}

#[cfg(test)]
mod tests {
    use super::open_hint;

    /// `door::guard` lets only these run: one that's missing there would
    /// silently do nothing.
    #[test]
    fn every_script_in_the_pages_is_allowed_to_run() {
        let src = [include_str!("mod.rs"), include_str!("pages.rs")].concat();
        // Before the tests: a script is only ever a constant of its own.
        let pages: String = src.split("#[cfg(test)]").step_by(1).filter(|p| p.contains("_JS: &str")).collect();
        let lines: Vec<&str> = pages.lines().filter(|l| l.contains(concat!("<scr", "ipt")) && !l.trim_start().starts_with("//")).collect();
        for l in &lines {
            assert!(l.contains(concat!("_JS: &str = r#\"<scr", "ipt>")), "not a constant: {l}");
        }
        assert_eq!(lines.len(), super::scripts().len());
        assert!(!pages.contains(concat!(" on", "click=\"")), "an inline handler never runs");
    }

    #[test]
    fn refusals_name_the_shortcut_each_install_made() {
        assert!(open_hint("macos", None, false).contains("Applications folder"));
        assert!(open_hint("windows", None, false).contains("Start menu"));
        assert!(open_hint("linux", Some("deb"), true).contains("applications menu"));
        // The agent's deb alone has no menu entry: the command.
        assert_eq!(open_hint("linux", Some("deb"), false), "Open Sparepact with <code>sparepact-agent app</code>.");
        assert!(open_hint("linux", Some("docker"), false).contains("docker exec"));
        assert!(open_hint("linux", None, false).contains("<code>sparepact-agent app</code>"));
    }
}

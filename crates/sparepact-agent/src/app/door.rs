//! Who gets in to the app's page, and how a client knows it's talking to it
//! (security audit run 4, R4-F1, F2, NV1, NV2, NV4; roadmap P12.1, P12.2,
//! P12.10).
//!
//! Another user of this computer can listen on any free port, also on the
//! one in `app.json` once the agent has stopped. So a client asks for proof
//! first ([`proof`]) and only then sends the secret, on the same connection;
//! what a browser is given is a token that works once ([`Tokens`]).
//!
//! The desktop app has the same client in its own crate (`page.rs` there).

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sparepact_core::keys::random_bytes;

/// Connections at once: a browser uses about six.
const CONNECTIONS: usize = 64;
/// To send a request's head, also the wait for the next request on a kept
/// connection.
const HEAD_WAIT: Duration = Duration::from_secs(10);
/// To send a form.
const BODY_WAIT: Duration = Duration::from_secs(30);
/// The largest form (the folder choices of a big restore).
const BODY_MAX: usize = 2 << 20;
/// A connection is closed after this, also when its other end stopped
/// reading.
const LIFE: Duration = Duration::from_secs(15 * 60);

/// A browser session ends when it hasn't been used for this long. The
/// browser may show its cookie to any other local page (cookies don't know
/// ports), so it mustn't work for ever.
const BROWSER_IDLE_SECS: i64 = 24 * 3600;
/// Sessions kept; past this the longest unused goes.
const SESSIONS: usize = 64;
/// A login token works once, within this time.
const TOKEN_SECS: i64 = 10 * 60;
const TOKENS: usize = 32;

#[derive(Serialize, Deserialize)]
struct AppFile {
    port: u16,
}

fn secret_path(dir: &Path) -> PathBuf {
    dir.join("app.secret")
}

/// Writes `name` in `dir`, whole or not at all, readable only by this user.
fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.new"));
    // One left by a crash.
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&tmp)?.write_all(bytes)?;
    fs::rename(&tmp, dir.join(name)).with_context(|| format!("writing {name}"))
}

/// A new secret for this start of the agent, in `app.secret`: one that
/// leaked from an earlier run opens nothing. Creates the state folder
/// (owner-only) if needed.
pub(super) fn new_secret(dir: &Path) -> Result<String> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    let s = hex::encode(random_bytes::<32>());
    write_private(dir, "app.secret", s.as_bytes())?;
    Ok(s)
}

/// The port of the last start.
pub(super) fn last_port(dir: &Path) -> Option<u16> {
    serde_json::from_slice::<AppFile>(&fs::read(dir.join("app.json")).ok()?).ok().map(|f| f.port)
}

/// Tells clients the page is up. After the secret: the desktop app logs in
/// again when `app.json` changes, and reads `app.secret` then.
pub(super) fn publish(dir: &Path, port: u16) -> Result<()> {
    write_private(dir, "app.json", &serde_json::to_vec(&AppFile { port })?)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new().chain_update(k.map(|b| b ^ 0x36)).chain_update(msg).finalize();
    Sha256::new().chain_update(k.map(|b| b ^ 0x5c)).chain_update(inner).finalize().into()
}

/// What only the holder of the secret can answer to `nonce`. It names the
/// port the answer came from, so a listener elsewhere can't pass the
/// question on to the agent and use its answer.
pub fn proof(secret: &str, port: u16, nonce: &str) -> String {
    hex::encode(hmac_sha256(secret.as_bytes(), format!("sparepact app page 1\n{port}\n{nonce}").as_bytes()))
}

pub(super) fn eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

pub(super) fn nonce_ok(n: &str) -> bool {
    n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------- client

/// The address that logs a browser in, if this user's agent is there.
pub fn url(dir: &Path) -> Result<String> {
    let port = last_port(dir).context("the Sparepact service hasn't started its page (is it running? Installed versions start it when you sign in; otherwise start it with `sparepact-agent run`)")?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    // app.json stays after the service stops.
    let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        bail!(
            "the Sparepact service isn't running (nothing answers on port {port}); installed versions start it when you sign in, otherwise start it with `sparepact-agent run`"
        );
    };
    let secret = fs::read_to_string(secret_path(dir))?.trim().to_string();
    let token = ask_token(s, port, &secret)
        .with_context(|| format!("what answers on port {port} isn't this user's Sparepact service, so it wasn't given anything; restart the service, then try again"))?;
    Ok(format!("http://127.0.0.1:{port}/login?t={token}"))
}

fn ask_token(s: TcpStream, port: u16, secret: &str) -> Result<String> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut s = BufReader::new(s);
    let nonce = hex::encode(random_bytes::<32>());
    let (status, body) = call(&mut s, port, "GET", &format!("/proof?n={nonce}"), "")?;
    if status != 200 || !eq(body.trim(), &proof(secret, port, &nonce)) {
        bail!("it couldn't prove who it is");
    }
    // The same connection: nobody else can have taken its place.
    let (status, body) = call(&mut s, port, "POST", "/login-token", &format!("Authorization: Bearer {secret}\r\n"))?;
    if status != 200 || !nonce_ok(body.trim()) {
        bail!("it gave no login token (status {status})");
    }
    Ok(body.trim().to_string())
}

/// One request on an open connection, which stays open.
fn call(s: &mut BufReader<TcpStream>, port: u16, method: &str, path: &str, head: &str) -> Result<(u16, String)> {
    write!(s.get_mut(), "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{head}Content-Length: 0\r\n\r\n")?;
    let mut lines = s.by_ref().take(16 * 1024);
    let mut line = String::new();
    lines.read_line(&mut line)?;
    let status = line.split(' ').nth(1).and_then(|c| c.parse().ok()).context("no HTTP answer")?;
    let mut len = 0;
    loop {
        line.clear();
        if lines.read_line(&mut line)? == 0 {
            bail!("the answer was cut off");
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().context("a bad length")?;
        }
    }
    if len > 4096 {
        bail!("the answer is too long");
    }
    let mut body = vec![0; len];
    s.read_exact(&mut body)?;
    Ok((status, String::from_utf8(body)?))
}

// ---------------------------------------------------- tokens and sessions

/// Login tokens given out and not used yet, by token: until when.
#[derive(Default)]
pub(super) struct Tokens(HashMap<String, (i64, bool)>);

impl Tokens {
    /// `window`: for the desktop app's own window.
    pub fn give(&mut self, window: bool, now: i64) -> String {
        self.0.retain(|_, (until, _)| *until > now);
        if self.0.len() >= TOKENS
            && let Some(first) = self.0.iter().min_by_key(|(_, (until, _))| *until).map(|(t, _)| t.clone())
        {
            self.0.remove(&first);
        }
        let t = hex::encode(random_bytes::<32>());
        self.0.insert(t.clone(), (now + TOKEN_SECS, window));
        t
    }

    /// Uses the token up: whether it's for the window, if it was good.
    pub fn take(&mut self, t: &str, now: i64) -> Option<bool> {
        self.0.remove(t).filter(|(until, _)| *until > now).map(|(_, w)| w)
    }
}

pub struct Session {
    pub csrf: String,
    /// A message for the next page (already escaped HTML).
    pub flash: Option<String>,
    /// The desktop app's window: its cookies are its own, so the session
    /// lasts as long as the agent runs.
    pub window: bool,
    used: i64,
}

#[derive(Default)]
pub(super) struct Sessions(HashMap<String, Session>);

impl Sessions {
    /// Starts one; returns its token.
    pub fn start(&mut self, window: bool, now: i64) -> String {
        self.0.retain(|_, s| live(s, now));
        if self.0.len() >= SESSIONS
            && let Some(old) = self.0.iter().min_by_key(|(_, s)| (s.window, s.used)).map(|(t, _)| t.clone())
        {
            self.0.remove(&old);
        }
        let t = hex::encode(random_bytes::<32>());
        self.0.insert(t.clone(), Session { csrf: hex::encode(random_bytes::<16>()), flash: None, window, used: now });
        t
    }

    /// The live session `t`, now used.
    pub fn get(&mut self, t: &str, now: i64) -> Option<&mut Session> {
        let s = self.0.get_mut(t)?;
        if !live(s, now) {
            self.0.remove(t);
            return None;
        }
        s.used = now;
        self.0.get_mut(t)
    }

    pub fn end(&mut self, t: &str) {
        self.0.remove(t);
    }
}

fn live(s: &Session, now: i64) -> bool {
    s.window || now - s.used < BROWSER_IDLE_SECS
}

// --------------------------------------------------------------- serving

/// Only the page's own scripts run: their hashes.
static CSP: LazyLock<HeaderValue> = LazyLock::new(|| {
    let hashes: Vec<String> = super::scripts().iter().map(|s| format!("'sha256-{}'", script_hash(s))).collect();
    // connect-src: the live parts; and `ipc:`, the Mac window's way to its
    // own print dialog.
    format!(
        "default-src 'none'; script-src {}; style-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
         connect-src 'self' ipc: http://ipc.localhost; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        hashes.join(" ")
    )
    .parse()
    .expect("a plain header")
});

/// `script`: with its tags, as the pages have it.
fn script_hash(script: &str) -> String {
    use base64::Engine;
    let inner = script.trim().strip_prefix("<script>").and_then(|s| s.strip_suffix("</script>")).expect("one script");
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(inner.as_bytes()))
}

/// Around every request: a form sent by another page is refused, one that
/// never ends is dropped, and no answer can be shown inside another page.
pub(super) async fn guard(State(()): State<()>, req: Request, next: Next) -> Response {
    let mut r = match admit(req).await {
        Ok(req) => next.run(req).await,
        Err(r) => r,
    };
    let h = r.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, CSP.clone());
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // The login address is never passed on.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    r
}

async fn admit(req: Request) -> std::result::Result<Request, Response> {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok(req);
    }
    // Another local port is the "same site" to a browser, cookies and all;
    // this header tells them apart. Old browsers and the tray send none.
    if let Some(site) = req.headers().get("sec-fetch-site")
        && site != "same-origin"
        && site != "none"
    {
        return Err((StatusCode::FORBIDDEN, "sent from another page").into_response());
    }
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(BODY_WAIT, axum::body::to_bytes(body, BODY_MAX)).await {
        Ok(Ok(b)) => Ok(Request::from_parts(parts, b.into())),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE.into_response()),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT.into_response()),
    }
}

/// Serves the page for ever. Any user of this computer can connect, so
/// connections are few and none can be held open for free: the donor's
/// files and connections come from the same limit (R4-F2).
pub async fn serve(listener: tokio::net::TcpListener, app: Router) {
    let room = Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
    loop {
        let permit = room.clone().acquire_owned().await.expect("never closed");
        let (stream, _) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of files, or the other end gave up already.
                tracing::debug!("the app's page: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let service = hyper_util::service::TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEAD_WAIT)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            let _ = tokio::time::timeout(LIFE, conn).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_the_published_answers() {
        // RFC 4231, cases 1, 2 and 6 (a key longer than a block).
        for (key, msg, want) in [
            (vec![0x0b; 20], "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe".to_vec(), "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (vec![0xaa; 131], "Test Using Larger Than Block-Size Key - Hash Key First", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        ] {
            assert_eq!(hex::encode(hmac_sha256(&key, msg.as_bytes())), want);
        }
    }

    /// The desktop app's own copy has the same test.
    #[test]
    fn the_proof_is_the_one_the_desktop_app_expects() {
        assert_eq!(proof(&"5".repeat(64), 7450, &"a".repeat(64)), PROOF);
        for (s, p, n) in [("6", 7450, "a"), ("5", 7451, "a"), ("5", 7450, "b")] {
            assert_ne!(proof(&s.repeat(64), p, &n.repeat(64)), PROOF);
        }
    }
    const PROOF: &str = "c22592d28a2f3bc7b2cabb14c49b76e93d857f535285cfa56804d6accbb377d5";

    #[test]
    fn a_login_token_works_once_and_not_for_long() {
        let mut t = Tokens::default();
        let (a, b, w) = (t.give(false, 100), t.give(false, 100), t.give(true, 100));
        assert_eq!((t.take(&a, 101), t.take(&a, 101)), (Some(false), None));
        assert_eq!(t.take(&b, 100 + TOKEN_SECS), None);
        assert_eq!(t.take(&w, 101), Some(true));
        let first = t.give(false, 100);
        for i in 0..TOKENS {
            t.give(false, 101 + i as i64);
        }
        assert!(t.0.len() <= TOKENS && t.take(&first, 102).is_none());
    }

    #[test]
    fn browser_sessions_end_when_unused_and_the_windows_do_not() {
        let mut s = Sessions::default();
        let (b, w) = (s.start(false, 0), s.start(true, 0));
        assert!(s.get(&b, BROWSER_IDLE_SECS - 1).is_some());
        assert!(s.get(&b, 2 * BROWSER_IDLE_SECS - 2).is_some(), "used since");
        assert!(s.get(&b, 3 * BROWSER_IDLE_SECS).is_none());
        assert!(s.get(&b, 0).is_none(), "gone, not only refused");
        assert!(s.get(&w, 100 * BROWSER_IDLE_SECS).is_some());
        s.end(&w);
        assert!(s.get(&w, 0).is_none());
        let w = s.start(true, 0);
        for i in 0..2 * SESSIONS {
            s.start(false, i as i64);
        }
        assert!(s.0.len() <= SESSIONS && s.get(&w, 500).is_some(), "the window isn't pushed out by browsers");
    }
}

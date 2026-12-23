//! Signed HTTP calls to the coordinator (docs/PROTOCOL.md).
//!
//! Every reply must carry the coordinator's signature over this request's
//! nonce and the reply itself (docs/research/account-control.md, P2 design
//! 1-2), checked against the pinned coordinator key. A reply that doesn't
//! verify is an [`Unverified`] error: neither a success nor a refusal. A
//! device whose key isn't pinned yet (setup) learns it from `/v0/health`
//! first, the one reply taken on trust.

use std::{
    sync::RwLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use sparepact_protocol::{
    ErrorBody, RepairFailedRequest,
    auth::{DeviceKey, HDR_NONCE, HDR_RESPONSE_SIGNATURE, HDR_VERSION, verify_response},
};

const MAX_RATE_LIMIT_RETRIES: u32 = 5;
/// Longer waits are reported as errors instead (the caller retries later).
const MAX_RATE_LIMIT_WAIT_SECS: u64 = 300;
const HEALTH: &str = "/v0/health";

/// The longest a reply may be: whatever answers at the coordinator's address
/// is read before its signature can be checked (R3-F1).
const MAX_REPLY: usize = 16 << 20;
/// The two listings of everything an account has: about 160 bytes for each
/// 64 MiB block, so this is some 100 TB of backups.
const MAX_LISTING: usize = 256 << 20;
/// Nothing at all arrived for this long. Longer than `/v0/wait` is held (50
/// s; 80 at most) and a big request takes on a slow line.
const SILENCE: Duration = Duration::from_secs(180);
/// The whole call, however slowly it trickles in.
const WHOLE_CALL: Duration = Duration::from_secs(30 * 60);

pub struct Coordinator {
    base: String,
    http: reqwest::Client,
    key: DeviceKey,
    /// The coordinator key replies are checked against (hex).
    pinned: RwLock<Option<String>>,
}

impl Coordinator {
    /// Without a pinned key: the first call learns it from `/v0/health`.
    /// Devices that are set up use [`Self::for_state`].
    pub fn new(base: &str, key: DeviceKey) -> Self {
        Self::install_tls();
        Self {
            base: base.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(20))
                .read_timeout(SILENCE)
                .timeout(WHOLE_CALL)
                .build()
                .unwrap_or_default(),
            key,
            pinned: RwLock::new(None),
        }
    }

    /// For a set-up device: its coordinator, its key, and the coordinator key
    /// it pinned.
    pub fn for_state(state: &crate::state::State) -> Result<Self> {
        Ok(Self::new(&state.config.coordinator, state.device_key()?).with_pinned(state.config.coordinator_key.clone()))
    }

    pub fn with_pinned(self, key: Option<String>) -> Self {
        *self.pinned.write().unwrap() = key;
        self
    }

    /// The coordinator key replies are checked against, once known.
    pub fn pinned(&self) -> Option<String> {
        self.pinned.read().unwrap().clone()
    }

    /// reqwest needs a process-wide rustls provider; use ring, which iroh
    /// already links. Once per process.
    pub fn install_tls() {
        static TLS: std::sync::Once = std::sync::Once::new();
        TLS.call_once(|| {
            // Fails only if one is already installed.
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    pub fn device_id(&self) -> String {
        self.key.device_id()
    }

    /// Status, `Retry-After` seconds (if any) and body, of a reply whose
    /// signature checked out.
    async fn raw(&self, method: &str, path: &str, body: Vec<u8>) -> Result<(u16, Option<u64>, Vec<u8>)> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let mut req = self
            .http
            .request(reqwest::Method::from_bytes(method.as_bytes())?, format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header(HDR_VERSION, crate::update::VERSION);
        let mut nonce = String::new();
        for (k, v) in self.key.sign_request(method, path, &body, now) {
            if k == HDR_NONCE {
                nonce = v.clone();
            }
            req = req.header(k, v);
        }
        let resp = req.body(body).send().await.with_context(|| format!("contacting coordinator {}", self.base))?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let sig = resp.headers().get(HDR_RESPONSE_SIGNATURE).and_then(|v| v.to_str().ok()).map(str::to_string);
        let most = if matches!(path, "/v0/blocks" | "/v0/snapshots") { MAX_LISTING } else { MAX_REPLY };
        let bytes = read_capped(resp, most).await.with_context(|| format!("coordinator: {method} {path}"))?;
        self.verify(method, path, &nonce, status, &bytes, sig.as_deref()).await?;
        Ok((status, retry_after, bytes))
    }

    async fn verify(&self, method: &str, path: &str, nonce: &str, status: u16, body: &[u8], sig: Option<&str>) -> Result<()> {
        let key = match self.pinned() {
            Some(k) => k,
            // Learning the key: the one reply taken on trust.
            None if path == HEALTH => return Ok(()),
            // Boxed: health() comes back through raw().
            None => Box::pin(self.learn_key()).await?,
        };
        verify_response(&key, &self.key.device_id(), nonce, method, path, status, body, sig).map_err(|e| {
            anyhow::Error::new(Unverified { method: method.into(), path: path.into(), status, why: e.to_string() })
        })
    }

    async fn checked<B: Serialize>(&self, method: &str, path: &str, body: Option<&B>) -> Result<Vec<u8>> {
        let bytes = match body {
            Some(b) => serde_json::to_vec(b)?,
            None => Vec::new(),
        };
        // Over a rate limit (429): wait as told and try again, a few times.
        // Each try is signed afresh (new timestamp and nonce).
        let mut tries = 0;
        let (status, resp) = loop {
            let (status, retry_after, resp) = self.raw(method, path, bytes.clone()).await?;
            match retry_after {
                Some(secs) if status == 429 && tries < MAX_RATE_LIMIT_RETRIES && secs <= MAX_RATE_LIMIT_WAIT_SECS => {
                    tries += 1;
                    tracing::warn!(%method, %path, secs, "coordinator rate limit: waiting");
                    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                }
                _ => break (status, resp),
            }
        };
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<ErrorBody>(&resp)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&resp).into_owned());
            return Err(Refused { method: method.into(), path: path.into(), status, msg, body: resp }.into());
        }
        Ok(resp)
    }

    pub async fn send<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<R> {
        let resp = self.checked(method, path, body).await?;
        serde_json::from_slice(&resp).with_context(|| format!("coordinator: unexpected response to {method} {path}"))
    }

    /// Like [`Self::send`], but an empty reply (204) is `None`.
    pub async fn send_maybe<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<Option<R>> {
        let resp = self.checked(method, path, body).await?;
        if resp.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&resp)
            .map(Some)
            .with_context(|| format!("coordinator: unexpected response to {method} {path}"))
    }

    pub async fn send_empty<B: Serialize>(&self, method: &str, path: &str, body: Option<&B>) -> Result<()> {
        self.checked(method, path, body).await.map(|_| ())
    }

    /// The coordinator's key: the pinned one, else the one it publishes,
    /// which replies are checked against from now on.
    pub async fn learn_key(&self) -> Result<String> {
        if let Some(k) = self.pinned() {
            return Ok(k);
        }
        let h = self.health().await.context("learning the coordinator's key")?;
        let k = h.coordinator_key.context("the coordinator publishes no key")?;
        *self.pinned.write().unwrap() = Some(k.clone());
        Ok(k)
    }

    /// `GET /v0/health`: liveness and the coordinator's public key.
    pub async fn health(&self) -> Result<sparepact_protocol::Health> {
        self.get("/v0/health").await
    }

    pub async fn get<R: DeserializeOwned>(&self, path: &str) -> Result<R> {
        self.send::<(), R>("GET", path, None).await
    }

    /// `POST /v0/repairs/{job_id}/failed` (coordinators from deploy 8;
    /// decision D18): gives a repair job back before its lease runs out, and
    /// says why, so another device can take it at once. Tried once: if it
    /// isn't taken, the lease runs out as it always did.
    pub async fn give_back_repair(&self, job_id: &str, req: &RepairFailedRequest) -> GaveBack {
        match self.send_empty("POST", &format!("/v0/repairs/{job_id}/failed"), Some(req)).await {
            Ok(()) => GaveBack::Taken,
            Err(e) if refused(&e, 404).is_some() => GaveBack::NotHere,
            Err(e) => GaveBack::Failed(e),
        }
    }
}

/// The body of `resp`, at most `most` bytes of it: a longer one is an error
/// and isn't read to its end.
pub async fn read_capped(mut resp: reqwest::Response, most: usize) -> Result<Vec<u8>> {
    let too_long = || anyhow::anyhow!("the reply is longer than {most} bytes: ignored");
    if resp.content_length().is_some_and(|n| n > most as u64) {
        return Err(too_long());
    }
    let mut out = Vec::new();
    while let Some(b) = resp.chunk().await? {
        if out.len() + b.len() > most {
            return Err(too_long());
        }
        out.extend_from_slice(&b);
    }
    Ok(out)
}

/// What came of giving a repair job back ([`Coordinator::give_back_repair`]).
#[derive(Debug)]
pub enum GaveBack {
    /// The coordinator closed the job.
    Taken,
    /// 404: a coordinator from before the route (deploy 7), or the job isn't
    /// this device's any more.
    NotHere,
    /// Anything else (unreachable, refused, unverified).
    Failed(anyhow::Error),
}

/// The coordinator answered with an error. Callers can tell a refusal
/// meant for the user (such as the download cap) from a fault by `status`.
#[derive(Debug)]
pub struct Refused {
    pub method: String,
    pub path: String,
    pub status: u16,
    /// The coordinator's reason, in plain words.
    pub msg: String,
    /// The whole reply (a 410 carries the removal instruction).
    pub body: Vec<u8>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "coordinator: {} {} -> {}: {}", self.method, self.path, self.status, self.msg)
    }
}

impl std::error::Error for Refused {}

/// A reply without a valid coordinator signature: someone between this
/// device and the coordinator may have changed it, so nothing in it is used.
/// Its text is deliberately not shown, so it can never pass for a refusal.
#[derive(Debug)]
pub struct Unverified {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub why: String,
}

impl std::fmt::Display for Unverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "coordinator: {} {} -> {}: the reply failed its signature check ({}), so it was ignored",
            self.method, self.path, self.status, self.why
        )
    }
}

impl std::error::Error for Unverified {}

/// The coordinator refused with this status (a verified reply).
pub fn refused(e: &anyhow::Error, status: u16) -> Option<&Refused> {
    e.chain().find_map(|c| c.downcast_ref::<Refused>()).filter(|r| r.status == status)
}

/// The coordinator itself refused (a verified 4xx): what was asked didn't
/// happen. After any other error of a call that changes something, it may
/// have.
pub fn said_no(e: &anyhow::Error) -> bool {
    e.chain().find_map(|c| c.downcast_ref::<Refused>()).is_some_and(|r| (400..500).contains(&r.status))
}

/// A failure that says nothing about this version of the agent: nothing
/// answered, something else did, or the coordinator was busy or broken.
pub fn passing(e: &anyhow::Error) -> bool {
    unreachable(e)
        || e.chain().any(|c| c.is::<Unverified>() || c.is::<reqwest::Error>())
        || e.chain().find_map(|c| c.downcast_ref::<Refused>()).is_some_and(|r| r.status == 429 || r.status >= 500)
}

/// An error in plain words, for the app and the CLI: a refusal (4xx) is the
/// coordinator's own reason, without the method and path; an unreachable
/// coordinator is one sentence; anything else is the whole chain.
pub fn plain(e: &anyhow::Error) -> String {
    if let Some(r) = e.chain().find_map(|c| c.downcast_ref::<Refused>())
        && (400..500).contains(&r.status)
    {
        return r.msg.clone();
    }
    if unreachable(e) {
        return "can't reach Sparepact's server right now".into();
    }
    format!("{e:#}")
}

/// The coordinator couldn't be reached, or didn't answer in time.
pub fn unreachable(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<reqwest::Error>().is_some_and(|r| r.is_connect() || r.is_timeout() || r.is_request())
            || c.is::<tokio::time::error::Elapsed>()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
    };
    use sparepact_protocol::auth::HDR_DEVICE;

    use super::*;

    /// How the fake coordinator signs its replies.
    #[derive(Clone, Copy, PartialEq)]
    enum Sign {
        Good,
        Missing,
        OtherKey,
        /// A genuine signature, but for the previous request (a replay).
        Previous,
    }

    struct Fake {
        coord: DeviceKey,
        mode: Mutex<Sign>,
        status: Mutex<u16>,
        body: Mutex<Vec<u8>>,
        last: Mutex<Option<String>>,
    }

    async fn serve(fake: Arc<Fake>) -> String {
        let handler = move |method: axum::http::Method, uri: axum::http::Uri, h: HeaderMap| {
            let fake = fake.clone();
            async move {
                let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                let (dev, nonce) = (get(HDR_DEVICE), get(HDR_NONCE));
                let status = *fake.status.lock().unwrap();
                let body = fake.body.lock().unwrap().clone();
                let path = uri.path_and_query().unwrap().as_str().to_string();
                let sig_for = |k: &DeviceKey, n: &str| k.sign_response(&dev, n, method.as_str(), &path, status, &body);
                let prev = fake.last.lock().unwrap().replace(nonce.clone());
                let sig = match *fake.mode.lock().unwrap() {
                    Sign::Good => Some(sig_for(&fake.coord, &nonce)),
                    Sign::Missing => None,
                    Sign::OtherKey => Some(sig_for(&DeviceKey::generate(), &nonce)),
                    Sign::Previous => Some(sig_for(&fake.coord, &prev.unwrap_or_default())),
                };
                let mut r = (StatusCode::from_u16(status).unwrap(), body).into_response();
                if let Some(s) = sig {
                    r.headers_mut().insert(HDR_RESPONSE_SIGNATURE, s.parse().unwrap());
                }
                r
            }
        };
        let app = axum::Router::new().fallback(handler);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    fn set(f: &Fake, mode: Sign, status: u16, body: &str) {
        *f.mode.lock().unwrap() = mode;
        *f.status.lock().unwrap() = status;
        *f.body.lock().unwrap() = body.as_bytes().to_vec();
    }

    fn unverified(e: &anyhow::Error) -> bool {
        e.chain().any(|c| c.is::<Unverified>())
    }

    /// Giving a repair job back (decision D18): taken on a 2xx; a deploy-7
    /// coordinator's signed 404 (it signs unknown routes too) is "not here",
    /// and anything else a failure; the caller then lets the lease run out.
    #[tokio::test]
    async fn a_repair_job_given_back_is_taken_or_left_to_its_lease() {
        use sparepact_protocol::{RepairFailedRequest, RepairFailure};
        let fake = Arc::new(Fake {
            coord: DeviceKey::generate(),
            mode: Mutex::new(Sign::Good),
            status: Mutex::new(204),
            body: Mutex::new(Vec::new()),
            last: Mutex::new(None),
        });
        let base = serve(fake.clone()).await;
        let c = Coordinator::new(&base, DeviceKey::generate()).with_pinned(Some(fake.coord.device_id()));
        let req = RepairFailedRequest { cause: RepairFailure::Block, devices: vec!["ab".repeat(32)] };
        let job = "cd".repeat(16);
        set(&fake, Sign::Good, 204, "");
        assert!(matches!(c.give_back_repair(&job, &req).await, GaveBack::Taken));
        set(&fake, Sign::Good, 404, r#"{"error":"not found"}"#);
        assert!(matches!(c.give_back_repair(&job, &req).await, GaveBack::NotHere));
        set(&fake, Sign::Missing, 404, "");
        assert!(matches!(c.give_back_repair(&job, &req).await, GaveBack::Failed(e) if unverified(&e)), "an unsigned 404 isn't one");
        for status in [409, 500] {
            set(&fake, Sign::Good, status, r#"{"error":"no"}"#);
            assert!(matches!(c.give_back_repair(&job, &req).await, GaveBack::Failed(e) if refused(&e, status).is_some()), "{status}");
        }
    }

    #[tokio::test]
    async fn only_replies_signed_for_this_request_are_used() {
        let fake = Arc::new(Fake {
            coord: DeviceKey::generate(),
            mode: Mutex::new(Sign::Good),
            status: Mutex::new(200),
            body: Mutex::new(Vec::new()),
            last: Mutex::new(None),
        });
        let base = serve(fake.clone()).await;
        let c = Coordinator::new(&base, DeviceKey::generate()).with_pinned(Some(fake.coord.device_id()));
        let deletes = r#"{"delete":[{"block_id":"aa","index":1}],"missing":0,"kept":0}"#;

        // Positive control: a genuine reply is used.
        set(&fake, Sign::Good, 200, deletes);
        let r: sparepact_protocol::ReconcileResponse = c.send("POST", "/v0/reconcile", Some(&())).await.unwrap();
        assert_eq!(r.delete.len(), 1);

        // Missing, another key, a genuine reply to an earlier request: nothing
        // in them is used.
        for mode in [Sign::Missing, Sign::OtherKey, Sign::Previous] {
            set(&fake, mode, 200, deletes);
            let e = c.send::<_, sparepact_protocol::ReconcileResponse>("POST", "/v0/reconcile", Some(&())).await.unwrap_err();
            assert!(unverified(&e), "{e:#}");
        }

        // A forged "removed" refusal is not a refusal, so it can't count
        // towards giving up; a genuine one is.
        let gone = r#"{"error":"unknown or removed device"}"#;
        set(&fake, Sign::OtherKey, 401, gone);
        let e = c.send_empty::<()>("POST", "/v0/checkin", None).await.unwrap_err();
        assert!(unverified(&e) && refused(&e, 401).is_none());
        assert!(!format!("{e:#}").contains("unknown or removed device"));
        set(&fake, Sign::Good, 401, gone);
        let e = c.send_empty::<()>("POST", "/v0/checkin", None).await.unwrap_err();
        assert!(refused(&e, 401).is_some_and(|r| r.msg == "unknown or removed device"));
    }

    #[tokio::test]
    async fn an_unpinned_device_learns_the_key_from_health_then_requires_it() {
        let fake = Arc::new(Fake {
            coord: DeviceKey::generate(),
            mode: Mutex::new(Sign::Good),
            status: Mutex::new(200),
            body: Mutex::new(Vec::new()),
            last: Mutex::new(None),
        });
        let base = serve(fake.clone()).await;
        let health = format!(r#"{{"status":"ok","coordinator_key":"{}"}}"#, fake.coord.device_id());
        set(&fake, Sign::Missing, 200, &health);
        let c = Coordinator::new(&base, DeviceKey::generate());
        // Health is taken on trust only while no key is known.
        assert_eq!(c.health().await.unwrap().coordinator_key, Some(fake.coord.device_id()));
        assert_eq!(c.pinned(), None);
        // Any other call learns the key first (here the reply is signed with
        // another key, so it fails), and from then on health must verify too.
        set(&fake, Sign::OtherKey, 200, &health);
        let e = c.get::<sparepact_protocol::Health>("/v0/account").await.unwrap_err();
        assert!(unverified(&e), "{e:#}");
        assert_eq!(c.pinned(), Some(fake.coord.device_id()));
        assert!(unverified(&c.health().await.unwrap_err()));
    }
}

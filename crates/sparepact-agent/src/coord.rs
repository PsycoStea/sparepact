//! Signed HTTP calls to the coordinator (docs/PROTOCOL.md).

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use sparepact_protocol::{ErrorBody, auth::DeviceKey};

const MAX_RATE_LIMIT_RETRIES: u32 = 5;
/// Longer waits are reported as errors instead (the caller retries later).
const MAX_RATE_LIMIT_WAIT_SECS: u64 = 300;

pub struct Coordinator {
    base: String,
    http: reqwest::Client,
    key: DeviceKey,
}

impl Coordinator {
    pub fn new(base: &str, key: DeviceKey) -> Self {
        Self::install_tls();
        Self { base: base.trim_end_matches('/').to_string(), http: reqwest::Client::new(), key }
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

    /// Status, `Retry-After` seconds (if any) and body.
    async fn raw(&self, method: &str, path: &str, body: Vec<u8>) -> Result<(u16, Option<u64>, Vec<u8>)> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let mut req = self
            .http
            .request(reqwest::Method::from_bytes(method.as_bytes())?, format!("{}{path}", self.base))
            .header("content-type", "application/json");
        for (k, v) in self.key.sign_request(method, path, &body, now) {
            req = req.header(k, v);
        }
        let resp = req.body(body).send().await.with_context(|| format!("contacting coordinator {}", self.base))?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        Ok((status, retry_after, resp.bytes().await?.to_vec()))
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
            return Err(Refused { method: method.into(), path: path.into(), status, msg }.into());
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

    /// `GET /v0/health`: liveness and the coordinator's public key.
    pub async fn health(&self) -> Result<sparepact_protocol::Health> {
        self.get("/v0/health").await
    }

    pub async fn get<R: DeserializeOwned>(&self, path: &str) -> Result<R> {
        self.send::<(), R>("GET", path, None).await
    }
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
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "coordinator: {} {} -> {}: {}", self.method, self.path, self.status, self.msg)
    }
}

impl std::error::Error for Refused {}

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

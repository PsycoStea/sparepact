//! Signed HTTP calls to the coordinator (docs/PROTOCOL.md).

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use sparepact_protocol::{ErrorBody, auth::DeviceKey};

pub struct Coordinator {
    base: String,
    http: reqwest::Client,
    key: DeviceKey,
}

impl Coordinator {
    pub fn new(base: &str, key: DeviceKey) -> Self {
        static TLS: std::sync::Once = std::sync::Once::new();
        TLS.call_once(|| {
            // reqwest needs a process-wide rustls provider; use ring, which
            // iroh already links. Fails only if one is already installed.
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        Self { base: base.trim_end_matches('/').to_string(), http: reqwest::Client::new(), key }
    }

    pub fn device_id(&self) -> String {
        self.key.device_id()
    }

    async fn raw(&self, method: &str, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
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
        Ok((status, resp.bytes().await?.to_vec()))
    }

    async fn checked<B: Serialize>(&self, method: &str, path: &str, body: Option<&B>) -> Result<Vec<u8>> {
        let bytes = match body {
            Some(b) => serde_json::to_vec(b)?,
            None => Vec::new(),
        };
        let (status, resp) = self.raw(method, path, bytes).await?;
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<ErrorBody>(&resp)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&resp).into_owned());
            bail!("coordinator: {method} {path} -> {status}: {msg}");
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

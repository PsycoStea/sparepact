//! The Sparepact agent: the background service from DESIGN.md §1.
//!
//! - As a **donor**, it holds other people's pieces ([`pieces`]) and checks in
//!   with the coordinator ([`daemon`]).
//! - As a **backup** device, it turns folders into snapshots stored across
//!   donors ([`netstore`]), and restores them.

pub mod cache;
pub mod coord;
pub mod daemon;
pub mod locations;
pub mod moves;
pub mod netstore;
pub mod pieces;
pub mod state;

use anyhow::{Result, anyhow, bail};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey, TransportAddr, endpoint::presets};
use sparepact_protocol::{DialInfo, auth::DeviceKey};

/// The iroh endpoint for a device: its iroh identity *is* its device key, so
/// the device ID the coordinator knows is also how other devices dial it.
pub async fn device_endpoint(key: &DeviceKey, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    let ep = Endpoint::builder(presets::N0)
        .secret_key(SecretKey::from_bytes(&key.to_bytes()))
        .alpns(alpns)
        .bind()
        .await
        .map_err(|e| anyhow!("starting iroh endpoint: {e:#}"))?;
    if hex::encode(ep.id().as_bytes()) != key.device_id() {
        bail!("iroh identity doesn't match the device key");
    }
    ep.online().await;
    Ok(ep)
}

/// An endpoint with a throwaway identity, for one-off commands (backup,
/// restore) that only dial out. Avoids running two endpoints with the
/// device's key at once while the daemon is up.
pub async fn ephemeral_endpoint() -> Result<Endpoint> {
    let ep = Endpoint::builder(presets::N0).bind().await.map_err(|e| anyhow!("starting iroh endpoint: {e:#}"))?;
    ep.online().await;
    Ok(ep)
}

pub fn dial_info(ep: &Endpoint) -> DialInfo {
    let addr = ep.addr();
    DialInfo {
        relay_url: addr.relay_urls().next().map(|u| u.to_string()),
        direct_addrs: addr.ip_addrs().map(|a| a.to_string()).collect(),
    }
}

pub fn endpoint_addr(device_id: &str, dial: &DialInfo) -> Result<EndpointAddr> {
    let bytes: [u8; 32] = hex::decode(device_id)?.try_into().map_err(|_| anyhow!("bad device id"))?;
    let id = PublicKey::from_bytes(&bytes).map_err(|e| anyhow!("bad device id: {e}"))?;
    let mut addrs: Vec<TransportAddr> =
        dial.direct_addrs.iter().filter_map(|a| a.parse().ok()).map(TransportAddr::Ip).collect();
    if let Some(r) = dial.relay_url.as_deref().and_then(|r| r.parse::<RelayUrl>().ok()) {
        addrs.push(TransportAddr::Relay(r));
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

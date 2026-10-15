//! The Sparepact agent: the background service from DESIGN.md §1.
//!
//! - As a **donor**, it holds other people's pieces ([`pieces`]) and checks in
//!   with the coordinator ([`daemon`]).
//! - As a **backup** device, it turns folders into snapshots stored across
//!   donors ([`netstore`]), and restores them.

pub mod app;
pub mod autobackup;
pub mod cache;
pub mod coord;
pub mod daemon;
pub mod donate;
pub mod limits;
pub mod locations;
pub mod logfile;
pub mod moves;
pub mod netstore;
pub mod pieces;
pub mod recovery;
pub mod service;
pub mod setup;
pub mod standing;
pub mod state;
pub mod transfers;
pub mod uninstall;
pub mod update;

use anyhow::{Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey, TransportAddr,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use sparepact_protocol::{DialInfo, auth::DeviceKey};

/// Resolves once the service should stop: Ctrl-C, or SIGTERM on Unix
/// (`docker stop`, systemd, launchd). As a container's PID 1 the agent gets
/// no default action for SIGTERM, so without this `docker stop` waits 10 s
/// and kills it. Listened for once, from the first call, so a signal that
/// arrives while the caller is busy (a check-in) isn't missed.
pub async fn shutdown_signal() {
    static STOP: std::sync::OnceLock<tokio::sync::watch::Receiver<bool>> = std::sync::OnceLock::new();
    let mut rx = STOP
        .get_or_init(|| {
            let (tx, rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                #[cfg(unix)]
                if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                    }
                    let _ = tx.send(true);
                    return;
                }
                let _ = tokio::signal::ctrl_c().await;
                let _ = tx.send(true);
            });
            rx
        })
        .clone();
    let _ = rx.wait_for(|stop| *stop).await;
}

/// QUIC flow-control windows (star-numbers.md, Campaign 5b). iroh's default
/// lets 1.25 MB per stream be in flight, which caps one piece transfer at
/// about 60 Mbps over a 165 ms round trip; 8 MiB lets a whole piece (up to
/// ~6.7 MB) travel without waiting. The receiving side sets a stream's
/// window, so donors need this for backups and owners for restores. A
/// donor's download limit still holds on average (it reads slower, and
/// QUIC only grants more window as it reads), with bigger bursts.
/// Lab knob `SPAREPACT_LAB_WINDOW_MB` (0 = iroh's default).
pub fn transport_config() -> Option<QuicTransportConfig> {
    let mb: u64 = std::env::var("SPAREPACT_LAB_WINDOW_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    if mb == 0 {
        return None;
    }
    let stream = mb.min(64) * 1024 * 1024;
    Some(
        QuicTransportConfig::builder()
            .stream_receive_window(VarInt::from_u64(stream).ok()?)
            .receive_window(VarInt::from_u64(8 * stream).ok()?)
            .send_window(8 * stream)
            .build(),
    )
}

fn builder() -> iroh::endpoint::Builder {
    let b = Endpoint::builder(presets::N0);
    match transport_config() {
        Some(c) => b.transport_config(c),
        None => b,
    }
}

/// The iroh endpoint for a device: its iroh identity *is* its device key, so
/// the device ID the coordinator knows is also how other devices dial it.
pub async fn device_endpoint(key: &DeviceKey, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    let ep = builder()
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
    let ep = builder().bind().await.map_err(|e| anyhow!("starting iroh endpoint: {e:#}"))?;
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

/// The coordinator's public key for checking tickets: the pinned one, or (the
/// first time) the one it publishes, which is then pinned. A coordinator that
/// later shows a different key is reported, and the pinned key stays.
pub async fn pinned_coordinator_key(state: &state::State, coord: &coord::Coordinator) -> Option<String> {
    let published = match coord.health().await {
        Ok(h) => h.coordinator_key,
        Err(e) => {
            tracing::warn!("couldn't reach the coordinator for its key: {e:#}");
            None
        }
    };
    match (&state.config.coordinator_key, published) {
        (Some(pinned), Some(p)) if *pinned != p => {
            tracing::error!(
                pinned = %pinned,
                published = %p,
                "the coordinator presents a different key than the one pinned: tickets it signs now will be refused"
            );
            Some(pinned.clone())
        }
        (Some(pinned), _) => Some(pinned.clone()),
        (None, Some(p)) => match state.save_coordinator_key(&p) {
            Ok(()) => {
                tracing::info!(key = %p, "pinned the coordinator's key");
                Some(p)
            }
            Err(e) => {
                tracing::warn!("couldn't save the coordinator's key: {e:#}");
                Some(p)
            }
        },
        (None, None) => None,
    }
}

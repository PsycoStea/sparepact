//! The Sparepact agent: the background service from DESIGN.md §1.
//!
//! - As a **donor**, it holds other people's pieces ([`pieces`]) and checks in
//!   with the coordinator ([`daemon`]).
//! - As a **backup** device, it turns folders into snapshots stored across
//!   donors ([`netstore`]), and restores them.

pub mod account_actions;
pub mod app;
pub mod autobackup;
pub mod cache;
pub mod coord;
pub mod daemon;
#[cfg(unix)]
pub mod helper;
pub mod donate;
pub mod claim;
pub mod controls;
pub mod activity;
pub mod journal;
pub mod limits;
pub mod locations;
pub mod logfile;
pub mod moves;
pub mod netstore;
pub mod patience;
pub mod pieces;
pub mod pins;
pub mod push;
pub mod recovery;
pub mod relays;
pub mod removal;
pub mod service;
pub mod setup;
pub mod shortfall;
pub mod standing;
pub mod state;
pub mod state_file;
pub mod transfers;
pub mod trim;
pub mod uninstall;
pub mod update;
#[cfg(windows)]
mod winacl;

use anyhow::{Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey, TransportAddr,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use sparepact_protocol::{DialInfo, NetInfo, auth::DeviceKey};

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
    let b = Endpoint::builder(presets::N0).relay_mode(relays::mode());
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
    // Unit tests reach no relay.
    if !cfg!(test) {
        ep.online().await;
    }
    Ok(ep)
}

/// The start of an ID, for a message. IDs from the coordinator or another
/// device can be any text: cutting one must never panic (roadmap P16.6).
pub fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// An endpoint with a throwaway identity, for one-off commands (backup,
/// restore) that only dial out. Avoids running two endpoints with the
/// device's key at once while the daemon is up.
pub async fn ephemeral_endpoint() -> Result<Endpoint> {
    let ep = builder().bind().await.map_err(|e| anyhow!("starting iroh endpoint: {e:#}"))?;
    // Cut off while coming online (the service pausing aborts the backup
    // scheduler mid-pass), nothing else holds it yet: close it, rather than
    // have iroh log an error for an endpoint dropped unclosed.
    let guard = CloseOnDrop(Some(ep.clone()));
    // Unit tests reach no relay.
    if !cfg!(test) {
        ep.online().await;
    }
    guard.disarm();
    Ok(ep)
}

/// Closes the endpoint (in the background) if dropped before `disarm`.
struct CloseOnDrop(Option<Endpoint>);

impl CloseOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let (Some(ep), Ok(rt)) = (self.0.take(), tokio::runtime::Handle::try_current()) {
            rt.spawn(async move { ep.close().await });
        }
    }
}

pub fn dial_info(ep: &Endpoint) -> DialInfo {
    let addr = ep.addr();
    DialInfo {
        relay_url: addr.relay_urls().next().map(|u| u.to_string()),
        direct_addrs: addr.ip_addrs().map(|a| a.to_string()).collect(),
    }
}

/// What iroh knows about this device's connection to the internet
/// (docs/research/router-types.md). `None` until iroh's first net report.
pub fn net_info(ep: &Endpoint) -> Option<NetInfo> {
    use iroh::Watcher as _;
    let report = ep.net_report().get()?;
    let addrs: Vec<std::net::SocketAddr> = ep.addr().ip_addrs().copied().collect();
    Some(net_info_from(
        report.udp_v4 || report.udp_v6,
        report.mapping_varies_by_dest(),
        report.global_v4.map(std::net::SocketAddr::V4),
        report.global_v6.map(std::net::SocketAddr::V6),
        report.captive_portal,
        &addrs,
        &ep.bound_sockets(),
    ))
}

/// Public as in reachable from the internet: not private, loopback,
/// link-local, carrier-grade NAT (100.64/10) or unique-local (fc00::/7).
fn is_public(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback() || v.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn net_info_from(
    udp: bool,
    mapping_varies: Option<bool>,
    global_v4: Option<std::net::SocketAddr>,
    global_v6: Option<std::net::SocketAddr>,
    captive_portal: Option<bool>,
    addrs: &[std::net::SocketAddr],
    bound: &[std::net::SocketAddr],
) -> NetInfo {
    let globals: Vec<std::net::SocketAddr> = global_v4.into_iter().chain(global_v6).collect();
    let bound_ports: Vec<u16> = bound.iter().map(|a| a.port()).filter(|p| *p != 0).collect();
    // A public address no relay saw: the router mapped a port for us. iroh
    // also guesses "public IP + our own port" behind a hard NAT; that's not
    // a mapping.
    let portmapped = addrs.iter().any(|a| {
        is_public(a.ip())
            && !globals.contains(a)
            && !(globals.iter().any(|g| g.ip() == a.ip()) && bound_ports.contains(&a.port()))
            && !bound.iter().any(|b| b.ip() == a.ip())
    });
    // Only known when the socket is bound to a specific address; iroh
    // usually binds 0.0.0.0 / [::], and then a public interface address
    // looks the same as a NAT that keeps the port.
    let public_ip = (!bound.iter().all(|b| b.ip().is_unspecified()))
        .then(|| bound.iter().any(|b| is_public(b.ip()) && globals.iter().any(|g| g.ip() == b.ip())));
    NetInfo {
        udp: Some(udp),
        mapping_varies,
        global_v4: global_v4.map(|a| a.to_string()),
        portmapped: Some(portmapped),
        public_ip,
        captive_portal,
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

#[cfg(test)]
mod net_tests {
    use super::*;

    #[tokio::test]
    async fn an_endpoint_cut_off_coming_online_is_closed() {
        let ep = builder().bind().await.unwrap();
        drop(CloseOnDrop(Some(ep.clone())));
        let closed = async {
            while !ep.is_closed() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), closed).await.expect("dropped guard closes it");

        let ep = builder().bind().await.unwrap();
        CloseOnDrop(Some(ep.clone())).disarm();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!ep.is_closed(), "a disarmed guard leaves it open");
        ep.close().await;
    }

    fn a(s: &str) -> std::net::SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_home_router_without_a_mapping() {
        let n = net_info_from(
            true,
            Some(false),
            Some(a("1.1.1.1:41000")),
            None,
            Some(false),
            &[a("10.0.0.2:52000"), a("1.1.1.1:41000")],
            &[a("0.0.0.0:52000")],
        );
        assert_eq!((n.udp, n.mapping_varies, n.portmapped, n.public_ip), (Some(true), Some(false), Some(false), None));
        assert_eq!(n.global_v4.as_deref(), Some("1.1.1.1:41000"));
    }

    #[test]
    fn a_port_the_router_opened_counts_as_mapped() {
        let n = net_info_from(
            true,
            Some(true),
            Some(a("8.8.8.8:30000")),
            None,
            None,
            &[a("192.168.1.5:52000"), a("8.8.8.8:30000"), a("8.8.8.8:61234")],
            &[a("0.0.0.0:52000")],
        );
        assert_eq!(n.portmapped, Some(true));
    }

    #[test]
    fn irohs_hard_nat_guess_is_not_a_mapping() {
        // Public IP + our own fixed port, added by iroh behind a hard NAT.
        let n = net_info_from(
            true,
            Some(true),
            Some(a("8.8.8.8:30000")),
            None,
            None,
            &[a("192.168.1.5:7000"), a("8.8.8.8:30000"), a("8.8.8.8:7000")],
            &[a("0.0.0.0:7000")],
        );
        assert_eq!(n.portmapped, Some(false));
    }

    #[test]
    fn a_server_with_its_own_public_address() {
        let n = net_info_from(
            true,
            Some(false),
            Some(a("34.35.98.110:52000")),
            None,
            None,
            &[a("34.35.98.110:52000")],
            &[a("34.35.98.110:52000")],
        );
        assert_eq!((n.portmapped, n.public_ip), (Some(false), Some(true)));
    }

    #[test]
    fn cgnat_and_private_addresses_are_not_public() {
        for ip in ["100.64.1.1", "100.127.255.1", "10.0.0.1", "192.168.0.1", "172.16.0.1", "169.254.1.1", "fd00::1", "fe80::1", "::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["100.128.0.1", "8.8.8.8", "2001:4860::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}

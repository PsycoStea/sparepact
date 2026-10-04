//! `sparepact-agent run`: the always-on part. Holds pieces for others
//! (donors), checks in with the coordinator every few minutes, and deletes
//! pieces whose owners deleted them.

use std::{sync::Arc, time::Duration};

use anyhow::Result;
use sparepact_protocol::{CheckinRequest, CheckinResponse, PieceAddr};
use tracing::{debug, info, warn};

use crate::{
    coord::Coordinator,
    device_endpoint, dial_info,
    pieces::{PIECE_ALPN, PieceStore},
    state::State,
};

pub struct RunOptions {
    /// Check in this often instead of what the coordinator asks (testing).
    pub checkin_secs: Option<u64>,
}

pub async fn run(state: &State, opts: RunOptions) -> Result<()> {
    let cfg = &state.config;
    let key = state.device_key()?;
    let offered = if cfg.can_donate { cfg.offered_bytes } else { 0 };
    let alpns = if cfg.can_donate { vec![PIECE_ALPN.to_vec()] } else { vec![] };
    let ep = device_endpoint(&key, alpns).await?;
    let store = Arc::new(PieceStore::open(state.pieces_dir(), offered, state.device_key()?)?);
    let coord = Coordinator::new(&cfg.coordinator, key);
    info!(device = &cfg.device_id[..8], name = %cfg.name, offered, used = store.used(), "agent running");

    let accept_ep = ep.clone();
    let accept_store = store.clone();
    let accept = tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let s = accept_store.clone();
            tokio::spawn(async move {
                match incoming.accept() {
                    Ok(accepting) => match accepting.await {
                        Ok(conn) => s.serve(conn).await,
                        Err(e) => debug!("incoming connection failed: {e:#}"),
                    },
                    Err(e) => debug!("incoming connection refused: {e:#}"),
                }
            });
        }
    });

    let mut acks: Vec<PieceAddr> = Vec::new();
    loop {
        let req = CheckinRequest {
            offered_bytes: offered,
            free_bytes: store.free(),
            dial: dial_info(&ep),
            deleted: acks.clone(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let wait = match coord.send::<_, CheckinResponse>("POST", "/v0/checkin", Some(&req)).await {
            Ok(r) => {
                acks.clear();
                for p in r.delete_pieces {
                    match store.delete(&p.block_id, p.index) {
                        Ok(()) => acks.push(p),
                        Err(e) => warn!("deleting piece {}/{}: {e:#}", &p.block_id[..8], p.index),
                    }
                }
                info!(used = store.used(), free = store.free(), deleted = acks.len(), ip = %r.observed_ip, "checked in");
                opts.checkin_secs.unwrap_or(u64::from(r.next_checkin_secs))
            }
            Err(e) => {
                warn!("check-in failed: {e:#}");
                opts.checkin_secs.unwrap_or(60).min(60)
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                break;
            }
        }
    }
    accept.abort();
    ep.close().await;
    Ok(())
}

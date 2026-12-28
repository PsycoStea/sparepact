//! Moving pieces: for leaving properly (docs/research/leave-and-peer-repair.md)
//! or spreading a block out (spread-across-homes.md), a device copies each
//! piece the coordinator hands it, as it is, to the piece's new holder, and
//! commits the move with the holder's receipt. The coordinator then has this
//! device delete its copy at a later check-in.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use futures::{StreamExt, stream};
use iroh::Endpoint;
use sparepact_protocol::{MoveCommitRequest, MoveJob};
use tracing::{info, warn};

use crate::{
    limits::Lane,
    coord::Coordinator,
    endpoint_addr,
    pieces::{PIECE_ALPN, PieceStore, StoreHeader, store_piece},
};

/// Moves in flight at once.
const PARALLEL: usize = 4;

/// Starts the batch's jobs that aren't already running, in the background,
/// and wakes the daemon when the batch is done so it checks in for the next
/// one straight away: batches then follow each other as fast as the link
/// allows, instead of one per check-in interval (lab test 1, 2026-10-06).
/// Logs each move and a batch summary (pieces, bytes, time) for tuning the
/// batch size (decision 3).
pub fn start(
    ep: Endpoint,
    coord: Arc<Coordinator>,
    store: Arc<PieceStore>,
    moving: Arc<Mutex<HashSet<String>>>,
    jobs: Vec<MoveJob>,
    done: Arc<tokio::sync::Notify>,
) {
    let jobs: Vec<MoveJob> = {
        let mut m = moving.lock().unwrap();
        jobs.into_iter().filter(|j| m.insert(j.id.clone())).collect()
    };
    if jobs.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let started = Instant::now();
        let n = jobs.len();
        let results: Vec<Result<u64>> = stream::iter(jobs)
            .map(|job| {
                let (ep, coord, store, moving) = (ep.clone(), coord.clone(), store.clone(), moving.clone());
                async move {
                    let t = Instant::now();
                    let r = move_one(&ep, &coord, &store, &job).await;
                    match &r {
                        Ok(bytes) => info!(
                            piece = format!("{}/{}", crate::short(&job.block_id), job.index),
                            to = crate::short(&job.target.device_id),
                            bytes,
                            ms = t.elapsed().as_millis() as u64,
                            "piece moved"
                        ),
                        Err(e) => warn!("moving piece {}/{}: {e:#}", crate::short(&job.block_id), job.index),
                    }
                    moving.lock().unwrap().remove(&job.id);
                    r
                }
            })
            .buffer_unordered(PARALLEL)
            .collect()
            .await;
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let bytes: u64 = results.iter().filter_map(|r| r.as_ref().ok()).sum();
        let secs = started.elapsed().as_secs_f64();
        info!(
            pieces = n,
            ok,
            failed = n - ok,
            mb = format!("{:.1}", bytes as f64 / 1e6),
            secs = format!("{secs:.1}"),
            mb_per_s = format!("{:.2}", bytes as f64 / 1e6 / secs.max(0.001)),
            "move batch done"
        );
        if ok > 0 {
            done.notify_one();
        }
    });
}

async fn move_one(ep: &Endpoint, coord: &Coordinator, store: &PieceStore, job: &MoveJob) -> Result<u64> {
    let (path, len) = store.piece_file(&job.block_id, job.index)?.ok_or_else(|| anyhow!("not held here any more"))?;
    if len != job.piece_len {
        bail!("held piece is {len} bytes, the coordinator expects {}", job.piece_len);
    }
    let addr = endpoint_addr(&job.target.device_id, &job.target.dial)?;
    let conn = match ep.connect(addr.clone(), PIECE_ALPN).await {
        Ok(c) => c,
        Err(_) => {
            tokio::time::sleep(Duration::from_secs(2)).await;
            ep.connect(addr, PIECE_ALPN)
                .await
                .map_err(|e| anyhow!("can't reach {}: {e:#}", crate::short(&job.target.device_id)))?
        }
    };
    crate::transfers::watch(&conn);
    let header = StoreHeader {
        block_id: job.block_id.clone(),
        index: job.index,
        piece_hash: job.piece_hash.clone(),
        piece_len: job.piece_len,
        ticket: job.target.ticket.clone(),
    };
    // Background work for the bandwidth limits.
    let (receipt, _) = match store_piece(&conn, &header, &path, Lane::Own).await {
        Ok(r) => r,
        Err(_) => store_piece(&conn, &header, &path, Lane::Own).await?,
    };
    coord
        .send_empty("POST", &format!("/v0/moves/{}", job.id), Some(&MoveCommitRequest { receipt }))
        .await
        .context("committing the move")?;
    Ok(len)
}

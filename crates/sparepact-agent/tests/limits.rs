//! Bandwidth limits on real piece transfers (docs/research/bandwidth-limits.md).
//! Its own test binary: the limiter is per process.

use std::{path::Path, sync::Arc, time::Instant};

use iroh::Endpoint;
use sparepact_agent::{
    device_endpoint,
    limits::{self, Lane, Limits, Rate},
    locations::LocationConfig,
    pieces::{PIECE_ALPN, PieceStore, StoreHeader, fetch_piece, store_piece},
};
use sparepact_core::{EncodeOptions, MasterKey, encode_block, suite::TOTAL_SHARDS};
use sparepact_protocol::auth::DeviceKey;

/// One piece of an incompressible 16 MB block (~1.6 MB), written to `dir`.
fn piece(dir: &Path) -> (String, StoreHeader, std::path::PathBuf) {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let data: Vec<u8> = (0..16_000_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let (info, sinks) =
        encode_block(&MasterKey::generate(), &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], &EncodeOptions::default())
            .unwrap();
    let block = hex::encode(info.block_id);
    let path = dir.join("p00.piece");
    std::fs::write(&path, &sinks[0]).unwrap();
    let h = StoreHeader {
        block_id: block.clone(),
        index: 0,
        piece_hash: info.piece_hashes[0].to_hex().to_string(),
        piece_len: info.piece_len,
        ticket: None,
    };
    (block, h, path)
}

fn set(up: Option<u32>, down: Option<u32>) {
    limits::apply(&Limits { normal: Rate { up_kbps: up, down_kbps: down }, rules: Vec::new() }, false);
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_keep_to_the_limits_and_own_restores_dont() {
    let t = tempfile::tempdir().unwrap();
    // A donor without a coordinator key: no tickets needed.
    let key = DeviceKey::generate();
    let donor_ep = device_endpoint(&key, vec![PIECE_ALPN.to_vec()]).await.unwrap();
    let loc = LocationConfig { path: t.path().join("pieces"), bytes: 100_000_000 };
    let store = Arc::new(PieceStore::open(vec![loc], key).unwrap());
    let (accept_ep, s) = (donor_ep.clone(), store.clone());
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let s = s.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.accept().unwrap().await {
                    s.serve(conn).await;
                }
            });
        }
    });
    let ep = Endpoint::builder(iroh::endpoint::presets::N0).bind().await.unwrap();
    let conn = ep.connect(donor_ep.addr(), PIECE_ALPN).await.unwrap();
    let (block, h, path) = piece(t.path());
    let back = t.path().join("back.piece");
    // 2 Mbps = 250 kB/s.
    let expected = h.piece_len as f64 / 250_000.0;
    let within = |secs: f64, what: &str| {
        let ratio = secs / expected;
        assert!((0.85..1.15).contains(&ratio), "{what}: {secs:.2} s for {:.2} s expected ({ratio:.2}×)", expected);
    };
    assert!(expected > 5.0, "a long enough transfer: {expected:.1} s");

    // Uploading this device's own backup: its upload limit.
    set(Some(2_000), None);
    let t0 = Instant::now();
    let (_, tr) = store_piece(&conn, &h, &path, Lane::Own).await.unwrap();
    within(t0.elapsed().as_secs_f64(), "own upload at 2 Mbps");
    assert!(tr.limited && tr.dir == limits::Dir::Up);

    // Serving a piece to someone else: the donor's upload limit (same
    // process here), even for an unlimited fetcher.
    let t0 = Instant::now();
    let tr = fetch_piece(&conn, &block, 0, h.piece_len, None, &back, Lane::Free).await.unwrap();
    within(t0.elapsed().as_secs_f64(), "serving at 2 Mbps");
    assert!(!tr.limited, "the fetcher itself wasn't limited");

    // This device's own background download (repair): its download limit.
    set(None, Some(2_000));
    let t0 = Instant::now();
    fetch_piece(&conn, &block, 0, h.piece_len, None, &back, Lane::Own).await.unwrap();
    within(t0.elapsed().as_secs_f64(), "own download at 2 Mbps");

    // A restore the user started ignores the limit.
    let t0 = Instant::now();
    fetch_piece(&conn, &block, 0, h.piece_len, None, &back, Lane::Free).await.unwrap();
    let secs = t0.elapsed().as_secs_f64();
    assert!(secs < expected * 0.3, "an own restore took {secs:.2} s");
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&path).unwrap());

    // Unlimited again.
    set(None, None);
    let t0 = Instant::now();
    store_piece(&conn, &h, &path, Lane::Own).await.unwrap();
    assert!(t0.elapsed().as_secs_f64() < expected * 0.3);
}

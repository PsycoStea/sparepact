//! The piece protocol between two real iroh endpoints in one process.

use std::{path::Path, sync::Arc};

use iroh::{Endpoint, endpoint::Connection};
use sparepact_agent::{
    device_endpoint,
    pieces::{PIECE_ALPN, PieceStore, StoreHeader, fetch_piece, store_piece},
};
use sparepact_core::{EncodeOptions, MasterKey, encode_block, suite::TOTAL_SHARDS};
use sparepact_protocol::auth::{DeviceKey, verify_receipt};

struct Donor {
    id: String,
    store: Arc<PieceStore>,
    ep: Endpoint,
}

async fn donor(dir: &Path, quota: u64) -> Donor {
    let key = DeviceKey::generate();
    let id = key.device_id();
    let ep = device_endpoint(&key, vec![PIECE_ALPN.to_vec()]).await.unwrap();
    let store = Arc::new(PieceStore::open(dir.join("pieces"), quota, key).unwrap());
    let (accept_ep, s) = (ep.clone(), store.clone());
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
    Donor { id, store, ep }
}

async fn owner_conn(d: &Donor) -> (Endpoint, Connection) {
    let ep = Endpoint::builder(iroh::endpoint::presets::N0).bind().await.unwrap();
    let conn = ep.connect(d.ep.addr(), PIECE_ALPN).await.unwrap();
    (ep, conn)
}

/// Encodes a block and writes its 16 pieces to `dir`; returns (block id, headers).
fn pieces(dir: &Path) -> (String, Vec<StoreHeader>) {
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let (info, sinks) =
        encode_block(&MasterKey::generate(), &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], &EncodeOptions::default())
            .unwrap();
    let block = hex::encode(info.block_id);
    let headers = sinks
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            std::fs::write(dir.join(format!("p{i:02}.piece")), bytes).unwrap();
            StoreHeader {
                block_id: block.clone(),
                index: i as u8,
                piece_hash: info.piece_hashes[i].to_hex().to_string(),
                piece_len: info.piece_len,
            }
        })
        .collect();
    (block, headers)
}

#[tokio::test(flavor = "multi_thread")]
async fn store_receipt_fetch_and_delete() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;

    let receipt = store_piece(&conn, &hs[3], &t.path().join("p03.piece")).await.unwrap();
    verify_receipt(&d.id, &block, 3, &hs[3].piece_hash, hs[3].piece_len, &receipt).expect("receipt verifies");
    assert_eq!(d.store.used(), hs[3].piece_len);

    // Storing the same piece again is harmless and doesn't use more space.
    store_piece(&conn, &hs[3], &t.path().join("p03.piece")).await.unwrap();
    assert_eq!(d.store.used(), hs[3].piece_len);

    let back = t.path().join("fetched");
    let len = fetch_piece(&conn, &block, 3, &back).await.unwrap();
    assert_eq!(len, hs[3].piece_len);
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(t.path().join("p03.piece")).unwrap());

    d.store.delete(&block, 3).unwrap();
    assert_eq!(d.store.used(), 0);
    assert!(fetch_piece(&conn, &block, 3, &back).await.unwrap_err().to_string().contains("not held"));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_pieces_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (_block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;

    // Corrupted on the way.
    let mut bytes = std::fs::read(t.path().join("p05.piece")).unwrap();
    bytes[100] ^= 1;
    std::fs::write(t.path().join("bad.piece"), &bytes).unwrap();
    let err = store_piece(&conn, &hs[5], &t.path().join("bad.piece")).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");

    // A genuine piece claimed to be a different index.
    let mut wrong = hs[6].clone();
    wrong.index = 7;
    let err = store_piece(&conn, &wrong, &t.path().join("p06.piece")).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");

    // Announced length doesn't match.
    let mut short = hs[2].clone();
    short.piece_len += 1;
    assert!(store_piece(&conn, &short, &t.path().join("p02.piece")).await.is_err());

    assert_eq!(d.store.used(), 0, "nothing refused may count against the quota");
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_is_enforced() {
    let t = tempfile::tempdir().unwrap();
    let (_block, hs) = pieces(t.path());
    let d = donor(t.path(), hs[0].piece_len * 2).await; // room for two pieces
    let (_ep, conn) = owner_conn(&d).await;
    for (i, h) in hs.iter().enumerate().take(2) {
        store_piece(&conn, h, &t.path().join(format!("p{i:02}.piece"))).await.unwrap();
    }
    let err = store_piece(&conn, &hs[2], &t.path().join("p02.piece")).await.unwrap_err();
    assert!(err.to_string().contains("no space"), "{err}");
    assert_eq!(d.store.free(), 0);
}

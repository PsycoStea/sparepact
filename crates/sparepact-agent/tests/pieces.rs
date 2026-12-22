//! The piece protocol between two real iroh endpoints in one process.

use std::{path::Path, sync::Arc};

use iroh::{Endpoint, endpoint::Connection};
use sparepact_agent::{
    device_endpoint,
    locations::LocationConfig,
    pieces::{PIECE_ALPN, PieceStore, StoreHeader, fetch_piece, fetch_piece_range, store_piece},
    limits::Lane,
};
use sparepact_core::{
    EncodeOptions, MasterKey, encode_block,
    piece::{FOOTER_LEN, Footer, expected_payload_len},
    suite::TOTAL_SHARDS,
};
use sparepact_protocol::{
    Ticket,
    auth::{DeviceKey, verify_receipt},
};

struct Donor {
    id: String,
    store: Arc<PieceStore>,
    ep: Endpoint,
    /// Stands in for the coordinator, whose tickets this donor requires.
    coord: DeviceKey,
}

impl Donor {
    /// The header with the coordinator's store ticket for this donor.
    fn ticketed(&self, h: &StoreHeader) -> StoreHeader {
        let t = self.coord.sign_store_ticket(&h.block_id, h.index, &self.id, &h.piece_hash, h.piece_len, now() + 600);
        StoreHeader { ticket: Some(t), ..h.clone() }
    }

    /// The coordinator's ticket for `fetcher` to fetch a piece from this donor.
    fn fetch_ticket(&self, block: &str, index: u8, fetcher: &Endpoint) -> Ticket {
        self.coord.sign_fetch_ticket(block, index, &self.id, &hex::encode(fetcher.id().as_bytes()), now() + 600)
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

async fn donor(dir: &Path, quota: u64) -> Donor {
    donor_pinned(dir, quota, true).await
}

/// A donor as the service runs it (tickets required), with the coordinator's
/// key pinned or not yet.
async fn donor_pinned(dir: &Path, quota: u64, pinned: bool) -> Donor {
    let key = DeviceKey::generate();
    let id = key.device_id();
    let ep = device_endpoint(&key, vec![PIECE_ALPN.to_vec()]).await.unwrap();
    let loc = LocationConfig { path: dir.join("pieces"), bytes: quota };
    let coord = DeviceKey::generate();
    let store = Arc::new(
        PieceStore::open(vec![loc], key)
            .unwrap()
            .with_coordinator_key(pinned.then(|| coord.device_id()))
            .requiring_tickets(),
    );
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
    Donor { id, store, ep, coord }
}

async fn owner_conn(d: &Donor) -> (Endpoint, Connection) {
    let ep = Endpoint::builder(iroh::endpoint::presets::N0).bind().await.unwrap();
    let conn = ep.connect(d.ep.addr(), PIECE_ALPN).await.unwrap();
    (ep, conn)
}

/// Encodes a block and writes its 16 pieces to `dir`; returns (block id, headers).
fn pieces(dir: &Path) -> (String, Vec<StoreHeader>) {
    // Incompressible, so each piece is ~30 KB (several 1 KB check chunks).
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let data: Vec<u8> = (0..300_000)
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
                ticket: None,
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
    let (ep, conn) = owner_conn(&d).await;

    let (receipt, transfer) = store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    assert_eq!((transfer.device.as_str(), transfer.bytes), (d.id.as_str(), hs[3].piece_len));
    verify_receipt(&d.id, &block, 3, &hs[3].piece_hash, hs[3].piece_len, &receipt).expect("receipt verifies");
    assert_eq!(d.store.used(), hs[3].piece_len);

    // Storing the same piece again is harmless and doesn't use more space.
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    assert_eq!(d.store.used(), hs[3].piece_len);

    let back = t.path().join("fetched");
    let len = fetch_piece(&conn, &block, 3, hs[3].piece_len, Some(&d.fetch_ticket(&block, 3, &ep)), &back, Lane::Free).await.unwrap().bytes;
    assert_eq!(len, hs[3].piece_len);
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(t.path().join("p03.piece")).unwrap());

    d.store.delete(&block, 3).unwrap();
    assert_eq!(d.store.used(), 0);
    assert!(
        fetch_piece(&conn, &block, 3, hs[3].piece_len, Some(&d.fetch_ticket(&block, 3, &ep)), &back, Lane::Free)
            .await
            .unwrap_err()
            .to_string()
            .contains("not held")
    );
}

/// Ranged fetch (ranged-fetch.md): the footer plus exactly the bytes the
/// range ticket names, appended round after round; nothing outside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_range_ticket_fetches_that_range_only() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (ep, conn) = owner_conn(&d).await;
    store_piece(&conn, &d.ticketed(&hs[5]), &t.path().join("p05.piece"), Lane::Free).await.unwrap();
    let whole = std::fs::read(t.path().join("p05.piece")).unwrap();
    let payload = whole.len() as u64 - FOOTER_LEN as u64;
    let fetcher = hex::encode(ep.id().as_bytes());
    let ticket = |s, e| d.coord.sign_fetch_range_ticket(&block, 5, &d.id, &fetcher, s, e, now() + 600);

    let back = t.path().join("part");
    for (s, e) in [(0, 1000), (1000, 4096), (4096, payload)] {
        let (footer, transfer) =
            fetch_piece_range(&conn, &block, 5, s, e, Some(&ticket(s, e)), &back, Lane::Free).await.unwrap();
        assert_eq!(footer[..], whole[payload as usize..]);
        assert_eq!(transfer.bytes, FOOTER_LEN as u64 + e - s);
        assert_eq!(std::fs::read(&back).unwrap(), whole[..e as usize]);
    }

    let refused = |e: anyhow::Error| e.to_string();
    // The ticket's range and no other.
    let r = fetch_piece_range(&conn, &block, 5, 0, 2000, Some(&ticket(0, 1000)), &back, Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("range ticket refused"));
    // A whole-piece fetch ticket isn't a range ticket, and a range ticket
    // can't fetch the whole piece.
    let f = d.fetch_ticket(&block, 5, &ep);
    let r = fetch_piece_range(&conn, &block, 5, 0, 1000, Some(&f), &back, Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("range ticket refused"));
    let r = fetch_piece(&conn, &block, 5, hs[5].piece_len, Some(&ticket(0, payload)), &t.path().join("whole"), Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("fetch ticket refused"));
    // Nothing past the payload (the footer isn't payload), and a ticket is needed.
    let r = fetch_piece_range(&conn, &block, 5, 0, payload + 1, Some(&ticket(0, payload + 1)), &back, Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("outside the piece"));
    let r = fetch_piece_range(&conn, &block, 5, 0, 1000, None, &back, Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("no range ticket"));
    // A piece not held here.
    let r = fetch_piece_range(&conn, &block, 6, 0, 10, Some(&d.coord.sign_fetch_range_ticket(&block, 6, &d.id, &fetcher, 0, 10, now() + 600)), &back, Lane::Free).await;
    assert!(refused(r.unwrap_err()).contains("not held"));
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
    let err = store_piece(&conn, &d.ticketed(&hs[5]), &t.path().join("bad.piece"), Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");

    // A genuine piece claimed to be a different index.
    let mut wrong = hs[6].clone();
    wrong.index = 7;
    let err = store_piece(&conn, &d.ticketed(&wrong), &t.path().join("p06.piece"), Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");

    // Announced length doesn't match.
    let mut short = hs[2].clone();
    short.piece_len += 1;
    assert!(store_piece(&conn, &d.ticketed(&short), &t.path().join("p02.piece"), Lane::Free).await.is_err());

    assert_eq!(d.store.used(), 0, "nothing refused may count against the quota");
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_is_enforced() {
    let t = tempfile::tempdir().unwrap();
    let (_block, hs) = pieces(t.path());
    let d = donor(t.path(), hs[0].piece_len * 2).await; // room for two pieces
    let (_ep, conn) = owner_conn(&d).await;
    for (i, h) in hs.iter().enumerate().take(2) {
        store_piece(&conn, &d.ticketed(h), &t.path().join(format!("p{i:02}.piece")), Lane::Free).await.unwrap();
    }
    let err = store_piece(&conn, &d.ticketed(&hs[2]), &t.path().join("p02.piece"), Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("no space"), "{err}");
    assert_eq!(d.store.free(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_check_proofs_verify_against_the_piece_hash() {
    use std::io::Read;
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;
    store_piece(&conn, &d.ticketed(&hs[4]), &t.path().join("p04.piece"), Lane::Free).await.unwrap();

    let root = blake3::Hash::from_hex(&hs[4].piece_hash).unwrap();
    let payload_len = hs[4].piece_len - sparepact_core::piece::FOOTER_LEN as u64;
    for offset in [0, 1024, (payload_len / 1024 - 1) * 1024] {
        let proof = d.store.prove(&block, 4, offset, 1024).unwrap();
        let mut out = Vec::new();
        bao::decode::SliceDecoder::new(&proof[..], &root, offset, 1024).read_to_end(&mut out).expect("proof verifies");
        assert_eq!(out.len(), 1024);
    }
    // A piece the donor doesn't hold, or a range outside it, can't be proven.
    assert!(d.store.prove(&block, 5, 0, 1024).unwrap_err().to_string().contains("not held"));
    assert!(d.store.prove(&block, 4, payload_len, 1024).is_err());
}

/// Reconcile's view of the donor: pieces still on disk are listed with their
/// file time; one deleted by hand is left out and forgotten, so its space
/// goes back to the reservation (no restart needed).
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_inventory_lists_held_pieces_and_forgets_deleted_ones() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;
    for i in [1usize, 4, 7] {
        store_piece(&conn, &d.ticketed(&hs[i]), &t.path().join(format!("p{i:02}.piece")), Lane::Free).await.unwrap();
    }
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;

    let (mut held, forgotten, offline) = d.store.reconcile_inventory();
    held.sort_by_key(|p| p.index);
    assert_eq!(held.iter().map(|p| p.index).collect::<Vec<_>>(), [1, 4, 7]);
    assert!(held.iter().all(|p| p.block_id == block && (start - p.stored_at).abs() < 60));
    assert_eq!((forgotten, offline), (0, None));

    // Someone deletes piece 4 by hand while the agent runs.
    let piece4 = t.path().join("pieces").join(&block).join("04.piece");
    std::fs::remove_file(&piece4).unwrap();
    let used_before = d.store.used();
    let (held, forgotten, _) = d.store.reconcile_inventory();
    assert_eq!(forgotten, 1);
    assert_eq!(held.iter().map(|p| p.index).filter(|&i| i == 4).count(), 0);
    assert_eq!(d.store.used(), used_before - hs[4].piece_len, "its space goes back to the reservation");
    assert_eq!(d.store.reconcile_inventory().1, 0, "forgotten once");
}

/// Exposing the coordinator (exposing-the-coordinator.md C, D): a donor stores
/// and serves only with the coordinator's tickets, for itself, for this piece,
/// for the endpoint actually connected.
#[tokio::test(flavor = "multi_thread")]
async fn tickets_are_required_to_store_and_fetch() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (ep, conn) = owner_conn(&d).await;
    let file = t.path().join("p01.piece");

    let err = store_piece(&conn, &hs[1], &file, Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("no store ticket"), "{err}");
    // A ticket for another donor, or from a fake coordinator, or expired.
    let other = StoreHeader {
        ticket: Some(d.coord.sign_store_ticket(
            &block,
            1,
            "someone-else",
            &hs[1].piece_hash,
            hs[1].piece_len,
            now() + 600,
        )),
        ..hs[1].clone()
    };
    assert!(store_piece(&conn, &other, &file, Lane::Free).await.unwrap_err().to_string().contains("ticket refused"));
    let fake = StoreHeader {
        ticket: Some(DeviceKey::generate().sign_store_ticket(
            &block,
            1,
            &d.id,
            &hs[1].piece_hash,
            hs[1].piece_len,
            now() + 600,
        )),
        ..hs[1].clone()
    };
    assert!(store_piece(&conn, &fake, &file, Lane::Free).await.unwrap_err().to_string().contains("ticket refused"));
    let expired = StoreHeader {
        ticket: Some(d.coord.sign_store_ticket(&block, 1, &d.id, &hs[1].piece_hash, hs[1].piece_len, now() - 1)),
        ..hs[1].clone()
    };
    assert!(store_piece(&conn, &expired, &file, Lane::Free).await.unwrap_err().to_string().contains("expired"));
    assert_eq!(d.store.used(), 0);

    store_piece(&conn, &d.ticketed(&hs[1]), &file, Lane::Free).await.unwrap();
    let back = t.path().join("back");
    let err = fetch_piece(&conn, &block, 1, hs[1].piece_len, None, &back, Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("no fetch ticket"), "{err}");
    // A ticket issued to another endpoint doesn't work for this one.
    let stranger = Endpoint::builder(iroh::endpoint::presets::N0).bind().await.unwrap();
    let theirs = d.fetch_ticket(&block, 1, &stranger);
    assert!(
        fetch_piece(&conn, &block, 1, hs[1].piece_len, Some(&theirs), &back, Lane::Free).await.unwrap_err().to_string().contains("ticket refused")
    );
    assert_eq!(
        fetch_piece(&conn, &block, 1, hs[1].piece_len, Some(&d.fetch_ticket(&block, 1, &ep)), &back, Lane::Free).await.unwrap().bytes,
        hs[1].piece_len
    );
}

/// A donor that doesn't know the coordinator's key yet refuses everything
/// rather than serve unchecked (download-caps.md: the cap relies on fetch
/// tickets), and accepts tickets once the key is pinned.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_coordinators_key_nothing_is_served() {
    let t = tempfile::tempdir().unwrap();
    let d = donor_pinned(t.path(), 10_000_000, false).await;
    let (block, hs) = pieces(t.path());
    let (ep, conn) = owner_conn(&d).await;
    let file = t.path().join("p02.piece");
    for h in [hs[2].clone(), d.ticketed(&hs[2])] {
        let err = store_piece(&conn, &h, &file, Lane::Free).await.unwrap_err();
        assert!(err.to_string().contains("doesn't know the coordinator's key"), "{err}");
    }
    let back = t.path().join("back");
    let err = fetch_piece(&conn, &block, 2, hs[2].piece_len, None, &back, Lane::Free).await.unwrap_err();
    assert!(err.to_string().contains("doesn't know the coordinator's key"), "{err}");

    d.store.set_coordinator_key(d.coord.device_id());
    store_piece(&conn, &d.ticketed(&hs[2]), &file, Lane::Free).await.unwrap();
    assert!(fetch_piece(&conn, &block, 2, hs[2].piece_len, None, &back, Lane::Free).await.unwrap_err().to_string().contains("no fetch ticket"));
    assert_eq!(
        fetch_piece(&conn, &block, 2, hs[2].piece_len, Some(&d.fetch_ticket(&block, 2, &ep)), &back, Lane::Free).await.unwrap().bytes,
        hs[2].piece_len
    );
}

/// A connection the owner opened is counted once when it closes, as direct
/// (two endpoints in one process reach each other directly), under the kind
/// of its first transfer (docs/research/router-types.md).
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_counted_once_as_direct_when_it_closes() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (_, hs) = pieces(t.path());
    let (ep, conn) = owner_conn(&d).await;
    sparepact_agent::transfers::watch(&conn);
    store_piece(&conn, &d.ticketed(&hs[0]), &t.path().join("p00.piece"), Lane::Own).await.unwrap();
    store_piece(&conn, &d.ticketed(&hs[1]), &t.path().join("p01.piece"), Lane::Own).await.unwrap();
    conn.close(0u32.into(), b"done");
    ep.close().await;
    // The watcher sees the connection close and reports it.
    let state = tempfile::tempdir().unwrap();
    let mut conns = Vec::new();
    for _ in 0..50 {
        conns = sparepact_agent::transfers::take(state.path()).into_iter().filter(|r| r.conns > 0).collect();
        if !conns.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(conns.len(), 1, "{conns:?}");
    let r = &conns[0];
    assert_eq!((r.kind.as_str(), r.conns, r.conns_direct), ("store", 1, 1), "{r:?}");
    assert_eq!(r.device_id, d.id);
}

// ------------------------------- a donor's announced length (audit run 2, R2-F4)

/// The recorded piece length in `a_whole_fetch_takes_only_the_recorded_length`:
/// a 64 KiB payload and its footer.
const RECORDED_PAYLOAD: u64 = 64 * 1024;
const RECORDED_PIECE_LEN: u64 = RECORDED_PAYLOAD + FOOTER_LEN as u64;

/// A self-consistent piece (valid footer and payload hash) of `payload` bytes.
fn self_consistent(payload: u64, fill: u8) -> Vec<u8> {
    let stripe: u32 = 64 * 1024;
    let mut body = vec![fill; payload as usize];
    let f = Footer {
        suite: 1,
        index: 0,
        data_shards: 10,
        parity_shards: 6,
        stripe_len: stripe,
        block_id: [0xcd; 16],
        nonce_prefix: [7; 19],
        sealed_len: 10 * payload,
        payload_len: payload,
        payload_hash: blake3::hash(&body),
    };
    assert_eq!(expected_payload_len(f.sealed_len, stripe), payload);
    body.extend_from_slice(&f.to_bytes());
    body
}

/// A hostile donor (it skips every check: it is the attacker) that answers
/// one FETCH or FETCH_RANGE with `{"len": announce}` and then streams
/// `data`. Endpoints on loopback without relays, so this runs offline.
/// Returns what the owner's call said and how many bytes reached `dest`
/// (None: no file).
async fn hostile_fetch(announce: u64, data: Vec<u8>, range: Option<(u64, u64)>) -> (anyhow::Result<u64>, Option<u64>) {
    use iroh::{EndpointAddr, TransportAddr, endpoint::RelayMode};
    let bind = |alpn: bool| async move {
        let mut b = Endpoint::builder(iroh::endpoint::presets::N0).relay_mode(RelayMode::Disabled);
        if alpn {
            b = b.alpns(vec![PIECE_ALPN.to_vec()]);
        }
        b.bind().await.unwrap()
    };
    let (donor, owner) = (bind(true).await, bind(false).await);
    let d = donor.clone();
    tokio::spawn(async move {
        let conn = d.accept().await.unwrap().accept().unwrap().await.unwrap();
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        let mut op = [0u8; 1];
        rx.read_exact(&mut op).await.unwrap();
        let mut l = [0u8; 4];
        rx.read_exact(&mut l).await.unwrap();
        let mut h = vec![0u8; u32::from_le_bytes(l) as usize];
        rx.read_exact(&mut h).await.unwrap();
        let reply = format!("{{\"len\":{announce}}}");
        tx.write_all(&(reply.len() as u32).to_le_bytes()).await.unwrap();
        tx.write_all(reply.as_bytes()).await.unwrap();
        for c in data.chunks(64 * 1024) {
            if tx.write_all(c).await.is_err() {
                break;
            }
        }
        let _ = tx.finish();
        conn.closed().await;
    });
    let addrs: Vec<TransportAddr> = donor
        .bound_sockets()
        .iter()
        .filter(|s| s.is_ipv4())
        .map(|s| TransportAddr::Ip(format!("127.0.0.1:{}", s.port()).parse().unwrap()))
        .collect();
    let connect = owner.connect(EndpointAddr::from_parts(donor.id(), addrs), PIECE_ALPN);
    let conn = tokio::time::timeout(std::time::Duration::from_secs(60), connect).await.expect("connect in time").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("p00.piece");
    let block = "cd".repeat(16);
    let wait = |secs| std::time::Duration::from_secs(secs);
    let r = match range {
        None => {
            let f = fetch_piece(&conn, &block, 0, RECORDED_PIECE_LEN, None, &dest, Lane::Free);
            tokio::time::timeout(wait(120), f).await.expect("in time").map(|t| t.bytes)
        }
        Some((s, e)) => {
            let f = fetch_piece_range(&conn, &block, 0, s, e, None, &dest, Lane::Free);
            tokio::time::timeout(wait(120), f).await.expect("in time").map(|(_, t)| t.bytes)
        }
    };
    let written = std::fs::metadata(&dest).ok().map(|m| m.len());
    owner.close().await;
    donor.close().await;
    (r, written)
}

/// R2-F4, inverted: a whole-piece fetch takes the coordinator's recorded
/// length and refuses any other announcement before writing a byte (it
/// used to write up to 1 GiB, 128x here, before the hash check). The
/// honest fetch still works, sending more than announced still fails, and
/// ranged fetches were already bound to the range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_fetch_takes_only_the_recorded_length() {
    let real = self_consistent(RECORDED_PAYLOAD, 0x11);
    assert_eq!(real.len() as u64, RECORDED_PIECE_LEN);
    let (r, written) = hostile_fetch(RECORDED_PIECE_LEN, real.clone(), None).await;
    assert_eq!(r.unwrap(), RECORDED_PIECE_LEN, "the honest fetch");
    assert_eq!(written, Some(RECORDED_PIECE_LEN));

    let big = self_consistent(128 * RECORDED_PAYLOAD, 0xAB);
    for (what, announce, data) in [
        ("128x", big.len() as u64, big.clone()),
        ("one byte more", RECORDED_PIECE_LEN + 1, [real.clone(), vec![0]].concat()),
        ("one byte less", RECORDED_PIECE_LEN - 1, real[..real.len() - 1].to_vec()),
    ] {
        let (r, written) = hostile_fetch(announce, data, None).await;
        let e = r.expect_err(what);
        assert!(e.to_string().contains(&format!("donor announced {announce} bytes")), "{what}: {e:#}");
        assert!(sparepact_agent::pieces::is_bad_piece(&e), "{what}: a piece the donor got wrong");
        assert_eq!(written, None, "{what}: nothing written");
    }

    // The guard that was already there: no more than announced.
    let (r, written) = hostile_fetch(RECORDED_PIECE_LEN, vec![0xEE; 8 * RECORDED_PIECE_LEN as usize], None).await;
    assert!(r.unwrap_err().to_string().contains("more data than announced"));
    assert!(written.unwrap() <= RECORDED_PIECE_LEN);
    // Ranged fetches: the announcement must be the range and its footer.
    let (r, written) = hostile_fetch(big.len() as u64, big, Some((0, 4096))).await;
    assert!(r.unwrap_err().to_string().contains("donor announced"));
    assert_eq!(written, None);
}

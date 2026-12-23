//! The piece protocol between two real iroh endpoints in one process.

use std::{path::Path, sync::Arc, time::Duration};

use iroh::{
    Endpoint,
    endpoint::{Connection, RecvStream, SendStream},
};
use sparepact_agent::{
    device_endpoint,
    locations::LocationConfig,
    pieces::{PIECE_ALPN, PieceStore, ServeRules, StoreHeader, fetch_piece, fetch_piece_range, store_piece},
    limits::Lane,
};
use sparepact_core::{
    EncodeOptions, MasterKey, encode_block,
    piece::{FOOTER_LEN, Footer, expected_payload_len},
    suite::TOTAL_SHARDS,
};
use sparepact_protocol::{
    Ticket,
    auth::{DeviceKey, verify_bound_receipt, verify_receipt},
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
    donor_with(dir, quota, pinned, ServeRules::default()).await
}

async fn donor_with(dir: &Path, quota: u64, pinned: bool, rules: ServeRules) -> Donor {
    let key = DeviceKey::generate();
    let id = key.device_id();
    let ep = device_endpoint(&key, vec![PIECE_ALPN.to_vec()]).await.unwrap();
    let loc = LocationConfig { path: dir.join("pieces"), bytes: quota };
    let coord = DeviceKey::generate();
    let store = Arc::new(
        PieceStore::open(vec![loc], key)
            .unwrap()
            .with_coordinator_key(pinned.then(|| coord.device_id()))
            .requiring_tickets()
            .with_rules(rules),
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
    pieces_with(dir, &EncodeOptions::default())
}

fn pieces_with(dir: &Path, opts: &EncodeOptions) -> (String, Vec<StoreHeader>) {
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
        encode_block(&MasterKey::generate(), &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], opts).unwrap();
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

/// Roadmap P11.1: a ticket with a nonce gets a receipt over that nonce, for a
/// piece already here too; one without (an older coordinator) gets the form
/// that coordinator checks. A nonce the coordinator didn't sign is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_is_bound_to_the_tickets_nonce() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;
    let h = &hs[3];
    let file = t.path().join("p03.piece");
    let bound = |nonce: &str| {
        let t = d.coord.sign_bound_store_ticket(&h.block_id, h.index, &d.id, &h.piece_hash, h.piece_len, now() + 600, nonce);
        StoreHeader { ticket: Some(t), ..h.clone() }
    };
    let (n1, n2) = ("a1".repeat(16), "b2".repeat(16));
    for (nonce, other) in [(&n1, &n2), (&n2, &n1)] {
        let (r, _) = store_piece(&conn, &bound(nonce), &file, Lane::Free).await.unwrap();
        verify_bound_receipt(&d.id, &block, 3, &h.piece_hash, h.piece_len, nonce, &r).expect("bound to its own nonce");
        assert!(verify_bound_receipt(&d.id, &block, 3, &h.piece_hash, h.piece_len, other, &r).is_err());
        assert!(verify_receipt(&d.id, &block, 3, &h.piece_hash, h.piece_len, &r).is_err());
    }
    let mut swapped = bound(&n1);
    swapped.ticket.as_mut().unwrap().nonce = Some(n2.clone());
    assert!(store_piece(&conn, &swapped, &file, Lane::Free).await.is_err());
    let (r, _) = store_piece(&conn, &d.ticketed(h), &file, Lane::Free).await.unwrap();
    verify_receipt(&d.id, &block, 3, &h.piece_hash, h.piece_len, &r).expect("the older form");
}

/// A delete a reconcile answers applies to the piece as it was listed: one
/// stored (or signed for) again since then stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_listed_delete_spares_a_piece_signed_for_again_since() {
    let t = tempfile::tempdir().unwrap();
    let d = donor(t.path(), 10_000_000).await;
    let (block, hs) = pieces(t.path());
    let (_ep, conn) = owner_conn(&d).await;
    let file = t.path().join("p03.piece");
    store_piece(&conn, &d.ticketed(&hs[3]), &file, Lane::Free).await.unwrap();
    let held = t.path().join("pieces").join(&block).join("03.piece");
    let old = std::time::SystemTime::now() - Duration::from_secs(3600);
    std::fs::OpenOptions::new().write(true).open(&held).unwrap().set_modified(old).unwrap();
    let listed = d.store.reconcile_inventory().0[0].stored_at;
    assert!(listed < now() - 3000);

    store_piece(&conn, &d.ticketed(&hs[3]), &file, Lane::Free).await.unwrap();
    assert!(d.store.reconcile_inventory().0[0].stored_at > now() - 60, "its file time is renewed");
    assert!(!d.store.delete_listed(&block, 3, listed).unwrap());
    assert!(held.exists());
    let listed = d.store.reconcile_inventory().0[0].stored_at;
    assert!(d.store.delete_listed(&block, 3, listed).unwrap());
    assert!(!held.exists());
    assert_eq!(d.store.used(), 0);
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

/// A STORE as a hostile peer sends it: op, header, then `body`, and the
/// stream left open. Returns the stream.
async fn raw_store(conn: &Connection, h: &StoreHeader, body: &[u8]) -> (SendStream, RecvStream) {
    let (mut send, recv) = conn.open_bi().await.unwrap();
    let hb = serde_json::to_vec(h).unwrap();
    send.write_all(&[1]).await.unwrap();
    send.write_all(&(hb.len() as u32).to_le_bytes()).await.unwrap();
    send.write_all(&hb).await.unwrap();
    send.write_all(body).await.unwrap();
    (send, recv)
}

/// The donor's reply on a raw stream, if one comes within `secs`.
async fn raw_reply(recv: &mut RecvStream, secs: u64) -> Option<serde_json::Value> {
    let read = async {
        let mut len = [0u8; 4];
        recv.read_exact(&mut len).await.ok()?;
        let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
        recv.read_exact(&mut buf).await.ok()?;
        serde_json::from_slice(&buf).ok()
    };
    tokio::time::timeout(Duration::from_secs(secs), read).await.ok().flatten()
}

fn refusal(reply: &Option<serde_json::Value>) -> String {
    reply.as_ref().and_then(|r| r["error"].as_str()).unwrap_or("(no reply)").to_string()
}

/// Uploads in progress on the donor (its temp files).
fn tmp_files(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("pieces").join(".tmp")).map_or(0, |d| d.count())
}

/// Waits up to `secs` for `f`; returns whether it held.
async fn wait_for(secs: u64, f: impl Fn() -> bool) -> bool {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < until {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

/// R2-F3, inverted: one store ticket used to reserve the piece's space once
/// per stream (three header-only streams filled a donor offered 3x the
/// piece). Now it reserves once: the same device's newer stream replaces
/// its older one, and another device is refused while one runs.
#[tokio::test(flavor = "multi_thread")]
async fn one_ticket_reserves_its_piece_once() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let n = hs[3].piece_len;
    let d = donor(t.path(), 3 * n).await;
    let (_a, conn_a) = owner_conn(&d).await;
    let h = d.ticketed(&hs[3]);
    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(raw_store(&conn_a, &h, &[]).await);
    }
    // Whichever the donor took last is the upload; the other two end.
    let replies = futures::future::join_all(streams.iter_mut().map(|(_, r)| raw_reply(r, 5))).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.store.used(), n, "three streams with one ticket reserve the piece once");
    assert_eq!(tmp_files(t.path()), 1);
    let replaced = replies.iter().filter(|r| refusal(r).contains("replaced by a newer upload")).count();
    assert_eq!(replaced, 2, "{:?}", replies.iter().map(refusal).collect::<Vec<_>>());

    // Another device with the same ticket is refused while the upload runs.
    let (_b, conn_b) = owner_conn(&d).await;
    let (_s, mut r) = raw_store(&conn_b, &h, &[]).await;
    let other = raw_reply(&mut r, 5).await;
    assert!(refusal(&other).contains("already being stored here"), "{}", refusal(&other));
    assert_eq!(d.store.used(), n);
    // The rest of the space still takes other pieces.
    store_piece(&conn_b, &d.ticketed(&hs[4]), &t.path().join("p04.piece"), Lane::Free).await.unwrap();

    // The upload left hanging ends with its connection: one piece held.
    conn_a.close(0u32.into(), b"done");
    drop(streams);
    assert!(wait_for(10, || d.store.used() == n && tmp_files(t.path()) == 0).await, "used {}", d.store.used());
    assert!(d.store.piece_file(&block, 3).unwrap().is_none());
    assert!(d.store.piece_file(&block, 4).unwrap().is_some());
}

/// R2-F3, inverted: a STORE that stops sending used to keep its space,
/// temp file and handle for as long as the connection lived. Now it is
/// dropped once nothing comes for `stall`, the connection staying open.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_store_gives_its_space_back() {
    let t = tempfile::tempdir().unwrap();
    let (_, hs) = pieces(t.path());
    let n = hs[3].piece_len;
    let rules = ServeRules { stall: Duration::from_secs(1), ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let (_ep, conn) = owner_conn(&d).await;
    let bytes = std::fs::read(t.path().join("p03.piece")).unwrap();
    let (_send, mut recv) = raw_store(&conn, &d.ticketed(&hs[3]), &bytes[..1000]).await;
    assert!(wait_for(5, || tmp_files(t.path()) == 1).await, "the store began");
    assert!(wait_for(10, || d.store.used() == 0 && tmp_files(t.path()) == 0).await, "the stalled store gave its space back");
    let reply = raw_reply(&mut recv, 5).await;
    assert!(refusal(&reply).contains("stalled"), "{}", refusal(&reply));
    assert!(conn.close_reason().is_none(), "only the stream ended");

    // An honest store under the same rules.
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    assert_eq!(d.store.used(), n);
}

/// R2-F3, inverted: a STORE that trickles in just often enough to dodge
/// the stall limit is dropped once it falls under the minimum rate.
#[tokio::test(flavor = "multi_thread")]
async fn a_trickled_store_is_dropped() {
    let t = tempfile::tempdir().unwrap();
    let (_, hs) = pieces(t.path());
    let rules =
        ServeRules { stall: Duration::from_secs(2), grace: Duration::from_secs(2), min_rate: 10_000, ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let (_ep, conn) = owner_conn(&d).await;
    let bytes = std::fs::read(t.path().join("p03.piece")).unwrap();
    let (mut send, mut recv) = raw_store(&conn, &d.ticketed(&hs[3]), &[]).await;
    // About 330 B/s, a write every 300 ms, for up to 15 s.
    let trickle = tokio::spawn(async move {
        for c in bytes.chunks(100).take(50) {
            if send.write_all(c).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        send
    });
    assert!(wait_for(5, || tmp_files(t.path()) == 1).await, "the store began");
    assert!(wait_for(12, || d.store.used() == 0 && tmp_files(t.path()) == 0).await, "a trickle doesn't keep the space");
    let reply = raw_reply(&mut recv, 5).await;
    assert!(refusal(&reply).contains("too slowly"), "{}", refusal(&reply));
    trickle.abort();
}

/// R2-F5, inverted: a peer without a ticket that opens a stream and sends
/// 5 bytes (the op and a header length) used to hold the donor's task and
/// buffer for as long as it kept the stream. Now the request must arrive
/// within `header`; the donor answers and ends the stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_must_arrive_in_time() {
    let t = tempfile::tempdir().unwrap();
    let (_, hs) = pieces(t.path());
    let rules = ServeRules { header: Duration::from_secs(1), ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let (_ep, conn) = owner_conn(&d).await;
    for op in [1u8, 2, 3] {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&[op]).await.unwrap();
        send.write_all(&65536u32.to_le_bytes()).await.unwrap();
        let reply = raw_reply(&mut recv, 10).await;
        assert!(refusal(&reply).contains("no request within 1 s"), "op {op}: {}", refusal(&reply));
    }
    // Honest requests under the same rules.
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
}

/// Owner endpoints for the connection-cap tests: loopback only, no relay.
/// They make several each, and endpoints with relays on open sockets by the
/// hundred in the offline lab when tests run in parallel.
async fn quiet_endpoint() -> Endpoint {
    Endpoint::builder(iroh::endpoint::presets::N0).relay_mode(iroh::endpoint::RelayMode::Disabled).bind().await.unwrap()
}

fn loopback(d: &Donor) -> iroh::EndpointAddr {
    let addrs = d
        .ep
        .bound_sockets()
        .iter()
        .filter(|s| s.is_ipv4())
        .map(|s| iroh::TransportAddr::Ip(format!("127.0.0.1:{}", s.port()).parse().unwrap()))
        .collect::<Vec<_>>();
    iroh::EndpointAddr::from_parts(d.ep.id(), addrs)
}

async fn quiet_conn(d: &Donor) -> (Endpoint, Connection) {
    let ep = quiet_endpoint().await;
    let conn = ep.connect(loopback(d), PIECE_ALPN).await.unwrap();
    (ep, conn)
}

/// A complete request the donor answers ("unknown op"): whether it serves
/// this connection.
async fn served(conn: &Connection) -> bool {
    let Ok((mut send, mut recv)) = conn.open_bi().await else { return false };
    if send.write_all(&[99]).await.is_err() {
        return false;
    }
    let _ = send.finish();
    refusal(&raw_reply(&mut recv, 5).await).contains("unknown op 99")
}

/// R2-F5, inverted: the donor served any number of connections. Now it
/// serves `conns_per_peer` from one device and `conns` in all. Past the
/// total, the oldest connection that never made a ticketed request makes
/// way for the new one (decision D17); a ticketed one keeps its seat.
#[tokio::test(flavor = "multi_thread")]
async fn connections_are_capped() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let rules = ServeRules { conns: 3, conns_per_peer: 2, ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let a = quiet_endpoint().await;
    let mut a_conns = Vec::new();
    for _ in 0..2 {
        let c = a.connect(loopback(&d), PIECE_ALPN).await.unwrap();
        assert!(served(&c).await, "the first two from one device are served");
        a_conns.push(c);
    }
    let a3 = a.connect(loopback(&d), PIECE_ALPN).await.unwrap();
    assert!(a_conns.iter().all(|c| c.stable_id() != a3.stable_id()), "a new connection each time");
    assert!(!served(&a3).await, "a third connection from one device is refused");
    let why = tokio::time::timeout(Duration::from_secs(5), a3.closed()).await.expect("closed");
    assert!(why.to_string().contains("too many connections"), "{why}");
    // The older of a's two makes a ticketed request.
    store_piece(&a_conns[0], &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();

    let (b, b1) = quiet_conn(&d).await;
    assert!(served(&b1).await, "another device's first connection fills the last seat");
    let b2 = b.connect(loopback(&d), PIECE_ALPN).await.unwrap();
    assert!(served(&b2).await, "past the total, an unticketed connection makes way");
    let why = tokio::time::timeout(Duration::from_secs(5), a_conns[1].closed()).await.expect("closed");
    assert!(why.to_string().contains("evicted"), "the oldest unticketed one went: {why}");
    assert!(a_conns[0].close_reason().is_none(), "the ticketed one stays");
    let back = t.path().join("back");
    fetch_piece(&a_conns[0], &block, 3, hs[3].piece_len, Some(&d.fetch_ticket(&block, 3, &a)), &back, Lane::Free)
        .await
        .unwrap();
}

/// Decision D17, inverted against a refusing cap: peers with free device
/// IDs that fill every seat with connections that never make a ticketed
/// request used to lock honest owners out ("too many connections"). Now an
/// honest owner's connection takes the oldest such seat, and it stores and
/// fetches with its tickets.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_is_served_when_unticketed_peers_fill_the_seats() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let rules = ServeRules { conns: 4, ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let mut squatters = Vec::new();
    for _ in 0..4 {
        let (ep, c) = quiet_conn(&d).await;
        assert!(served(&c).await, "a squatter takes a seat");
        squatters.push((ep, c));
    }
    let (ep, conn) = quiet_conn(&d).await;
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free)
        .await
        .expect("an honest owner is served at the cap");
    let back = t.path().join("back");
    fetch_piece(&conn, &block, 3, hs[3].piece_len, Some(&d.fetch_ticket(&block, 3, &ep)), &back, Lane::Free)
        .await
        .unwrap();
    let why = tokio::time::timeout(Duration::from_secs(5), squatters[0].1.closed()).await.expect("closed");
    assert!(why.to_string().contains("evicted"), "the oldest squatter made way: {why}");
    assert!(squatters[1..].iter().all(|(_, c)| c.close_reason().is_none()), "only one made way");
}

/// Decision D17: when every seat has made a ticketed request, a new
/// connection is refused and those served keep working; a seat that ends
/// is taken again.
#[tokio::test(flavor = "multi_thread")]
async fn when_every_seat_is_ticketed_a_new_connection_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let rules = ServeRules { conns: 2, ..ServeRules::default() };
    let d = donor_with(t.path(), 10_000_000, true, rules).await;
    let mut owners = Vec::new();
    for i in [3usize, 4] {
        let (ep, c) = quiet_conn(&d).await;
        store_piece(&c, &d.ticketed(&hs[i]), &t.path().join(format!("p{i:02}.piece")), Lane::Free).await.unwrap();
        owners.push((ep, c));
    }
    let (late, c3) = quiet_conn(&d).await;
    assert!(!served(&c3).await, "every seat is ticketed: refused");
    let why = tokio::time::timeout(Duration::from_secs(5), c3.closed()).await.expect("closed");
    assert!(why.to_string().contains("too many connections"), "{why}");
    for (i, (ep, c)) in [3u8, 4].into_iter().zip(&owners) {
        let back = t.path().join(format!("back{i}"));
        let piece_len = hs[i as usize].piece_len;
        fetch_piece(c, &block, i, piece_len, Some(&d.fetch_ticket(&block, i, ep)), &back, Lane::Free).await.unwrap();
    }

    // A connection that ends gives its seat back.
    let (ep, c) = owners.remove(0);
    c.close(0u32.into(), b"done");
    ep.close().await;
    let mut again = false;
    for _ in 0..50 {
        let c = late.connect(loopback(&d), PIECE_ALPN).await.unwrap();
        if served(&c).await {
            again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(again, "a freed seat is taken again");
}

/// R2-F6, inverted: a STORE for a piece the donor already holds used to be
/// drained to its end, with no length bound and no download pacing (32 MB
/// behind a 30 KB piece went through in about a second). Now the donor
/// stops the stream at once and still answers with its receipt, which
/// owners read after a stopped send.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_piece_is_not_read_again() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let n = hs[3].piece_len;
    let d = donor(t.path(), 10_000_000).await;
    let (_ep, conn) = owner_conn(&d).await;
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();

    let (mut send, mut recv) = raw_store(&conn, &d.ticketed(&hs[3]), &[]).await;
    let junk = vec![0x5A; 64 * 1024];
    let (mut written, mut stopped) = (0u64, false);
    while written < 32_000_000 {
        if send.write_all(&junk).await.is_err() {
            stopped = true;
            break;
        }
        written += junk.len() as u64;
    }
    let reply = raw_reply(&mut recv, 10).await;
    assert!(stopped, "the donor stopped the stream (it took {written} bytes)");
    assert!(written < n + 9 * 1024 * 1024, "no more than a stream window went: {written}");
    let receipt = reply.as_ref().and_then(|r| r["receipt"].as_str()).expect("a receipt");
    verify_receipt(&d.id, &block, 3, &hs[3].piece_hash, n, receipt).expect("receipt verifies");
    assert_eq!(d.store.used(), n);

    // The owner's own re-store of the held piece still gets its receipt.
    let (r, _) = store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    verify_receipt(&d.id, &block, 3, &hs[3].piece_hash, n, &r).expect("receipt verifies");
}

/// R2-F6, what owners see (0.2.48 ones too: store_piece reads the reply
/// after a stopped send, unchanged): re-storing a held piece bigger than
/// the 8 MiB stream window, the owner's send is stopped part way, and it
/// still gets the receipt and counts the piece as stored.
#[tokio::test(flavor = "multi_thread")]
async fn re_storing_a_large_held_piece_still_gets_its_receipt() {
    let t = tempfile::tempdir().unwrap();
    let bytes = self_consistent(10 << 20, 0x42);
    let path = t.path().join("big.piece");
    std::fs::write(&path, &bytes).unwrap();
    let f = Footer::from_bytes(&bytes[bytes.len() - FOOTER_LEN..].try_into().unwrap()).unwrap();
    let h = StoreHeader {
        block_id: "cd".repeat(16),
        index: 0,
        piece_hash: f.payload_hash.to_hex().to_string(),
        piece_len: bytes.len() as u64,
        ticket: None,
    };
    let d = donor(t.path(), 100_000_000).await;
    let (_ep, conn) = owner_conn(&d).await;
    store_piece(&conn, &d.ticketed(&h), &path, Lane::Free).await.unwrap();
    let (r, _) = store_piece(&conn, &d.ticketed(&h), &path, Lane::Free).await.expect("the re-store succeeds");
    verify_receipt(&d.id, &h.block_id, 0, &h.piece_hash, h.piece_len, &r).expect("receipt verifies");
    assert_eq!(d.store.used(), h.piece_len);
}

/// R2-F7, inverted: a ticket for a held piece's address with another
/// fingerprint (another account can get one in recovery mode) used to
/// replace the intact piece, and leave its space charged. Now it is
/// refused and the held piece kept; a damaged copy is still replaced,
/// charged once.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_piece_is_not_replaced_by_a_different_one() {
    let t = tempfile::tempdir().unwrap();
    let (block, hs) = pieces(t.path());
    let n = hs[3].piece_len;
    // Forged from what another of the block's donors knows: piece 5's
    // footer, relabelled 3, over a payload of its own.
    let p5 = std::fs::read(t.path().join("p05.piece")).unwrap();
    let mut f = Footer::from_bytes(&p5[p5.len() - FOOTER_LEN..].try_into().unwrap()).unwrap();
    let mut forged: Vec<u8> = (0..f.payload_len).map(|i| (i as u8) ^ 0x5a).collect();
    f.index = 3;
    f.payload_hash = blake3::hash(&forged);
    forged.extend_from_slice(&f.to_bytes());
    assert_eq!(forged.len() as u64, n);
    std::fs::write(t.path().join("forged.piece"), &forged).unwrap();
    let other = StoreHeader { piece_hash: f.payload_hash.to_hex().to_string(), ..hs[3].clone() };

    let d = donor(t.path(), 10_000_000).await;
    let (_ep, conn) = owner_conn(&d).await;
    let original = std::fs::read(t.path().join("p03.piece")).unwrap();
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    let (held, _) = d.store.piece_file(&block, 3).unwrap().unwrap();
    let r = store_piece(&conn, &d.ticketed(&other), &t.path().join("forged.piece"), Lane::Free).await;
    assert_eq!(std::fs::read(&held).unwrap(), original, "the held piece is kept");
    let e = r.expect_err("the different piece is refused");
    assert!(e.to_string().contains("a different piece is already held here"), "{e:#}");
    assert_eq!(d.store.used(), n);

    // A damaged copy is replaced by the real piece, charged once.
    let mut bad = original.clone();
    bad[10] ^= 0xFF;
    std::fs::write(&held, &bad).unwrap();
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
    assert_eq!(std::fs::read(&held).unwrap(), original);
    assert_eq!(d.store.used(), n);
}

/// P9.2, donor half: a STORE of a piece written with a stripe length other
/// than the one every agent writes is refused before it is indexed, as
/// fetchers refuse it (stage 1, R5-F4), so no donor holds one.
#[tokio::test(flavor = "multi_thread")]
async fn a_piece_with_another_stripe_length_is_not_stored() {
    let t = tempfile::tempdir().unwrap();
    let odd = t.path().join("odd");
    std::fs::create_dir(&odd).unwrap();
    let (block, hs) = pieces_with(&odd, &EncodeOptions { stripe_len: 4096, ..Default::default() });
    let d = donor(t.path(), 10_000_000).await;
    let (_ep, conn) = owner_conn(&d).await;
    let r = store_piece(&conn, &d.ticketed(&hs[3]), &odd.join("p03.piece"), Lane::Free).await;
    assert!(d.store.piece_file(&block, 3).unwrap().is_none(), "not indexed");
    let e = r.expect_err("refused");
    assert!(e.to_string().contains("stripes of 4096 bytes, not 65536"), "{e:#}");
    assert_eq!((d.store.used(), tmp_files(t.path())), (0, 0));
    // The default stripe length is stored.
    let (_, hs) = pieces(t.path());
    store_piece(&conn, &d.ticketed(&hs[3]), &t.path().join("p03.piece"), Lane::Free).await.unwrap();
}

/// R2-F8, inverted: a donor that sends its signed receipt as soon as the
/// header is in, and stops the stream, used to make the owner record a
/// full-size store in a few milliseconds (raising that donor's placement
/// speed weight). Now a store is timed to the donor's acknowledgement of
/// every byte; this one isn't measured, and its receipt is still taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_is_timed_to_delivery_not_to_the_receipt() {
    use iroh::{EndpointAddr, SecretKey, TransportAddr, endpoint::RelayMode};
    let key = DeviceKey::generate();
    let id = key.device_id();
    let donor = Endpoint::builder(iroh::endpoint::presets::N0)
        .relay_mode(RelayMode::Disabled)
        .secret_key(SecretKey::from_bytes(&key.to_bytes()))
        .alpns(vec![PIECE_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let owner = Endpoint::builder(iroh::endpoint::presets::N0).relay_mode(RelayMode::Disabled).bind().await.unwrap();
    let d = donor.clone();
    tokio::spawn(async move {
        let conn = d.accept().await.unwrap().accept().unwrap().await.unwrap();
        while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
            let mut op = [0u8; 1];
            rx.read_exact(&mut op).await.unwrap();
            let mut l = [0u8; 4];
            rx.read_exact(&mut l).await.unwrap();
            let mut hb = vec![0u8; u32::from_le_bytes(l) as usize];
            rx.read_exact(&mut hb).await.unwrap();
            let h: StoreHeader = serde_json::from_slice(&hb).unwrap();
            let reply = serde_json::json!({ "receipt": key.sign_receipt(&h.block_id, h.index, &h.piece_hash, h.piece_len) });
            let reply = reply.to_string();
            tx.write_all(&(reply.len() as u32).to_le_bytes()).await.unwrap();
            tx.write_all(reply.as_bytes()).await.unwrap();
            let _ = tx.finish();
            let _ = rx.stop(0u32.into());
        }
    });
    let addrs: Vec<TransportAddr> = donor
        .bound_sockets()
        .iter()
        .filter(|s| s.is_ipv4())
        .map(|s| TransportAddr::Ip(format!("127.0.0.1:{}", s.port()).parse().unwrap()))
        .collect();
    let connect = owner.connect(EndpointAddr::from_parts(donor.id(), addrs), PIECE_ALPN);
    let conn = tokio::time::timeout(Duration::from_secs(60), connect).await.expect("connect in time").unwrap();
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("p03.piece");
    std::fs::write(&path, vec![7u8; 8 << 20]).unwrap();
    let h = StoreHeader { block_id: "ab".repeat(16), index: 3, piece_hash: "cd".repeat(32), piece_len: 8 << 20, ticket: None };
    let stored = tokio::time::timeout(Duration::from_secs(60), store_piece(&conn, &h, &path, Lane::Free));
    let (receipt, tr) = stored.await.expect("in time").unwrap();
    verify_receipt(&id, &h.block_id, 3, &h.piece_hash, h.piece_len, &receipt).expect("receipt verifies");
    assert_eq!((tr.bytes, tr.ms), (0, 0), "a store the donor didn't take isn't measured: {tr:?}");
    owner.close().await;
    donor.close().await;
}

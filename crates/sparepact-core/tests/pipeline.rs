use std::io::Cursor;

use sparepact_core::{
    EncodeOptions, Error, MasterKey, decode_block, encode_block,
    piece::{FOOTER_LEN, verify_piece},
    suite::{DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS},
};

fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

fn text(n: usize) -> Vec<u8> {
    b"Sparepact keeps your files safe on other people's spare space. ".iter().cycle().take(n).copied().collect()
}

fn small_stripes() -> EncodeOptions {
    EncodeOptions { stripe_len: 64, ..Default::default() }
}

fn encode(key: &MasterKey, data: &[u8], opts: &EncodeOptions) -> Vec<Vec<u8>> {
    let sinks = vec![Vec::new(); TOTAL_SHARDS];
    let (info, pieces) = encode_block(key, &mut &data[..], sinks, opts).unwrap();
    assert_eq!(info.plain_len, data.len() as u64);
    assert!(pieces.iter().all(|p| p.len() as u64 == info.piece_len));
    pieces
}

fn decode(key: &MasterKey, pieces: Vec<Vec<u8>>) -> Result<(Vec<u8>, sparepact_core::DecodeReport), Error> {
    let mut out = Vec::new();
    let report = decode_block(key, pieces.into_iter().map(Cursor::new).collect(), &mut out)?;
    Ok((out, report))
}

#[test]
fn roundtrip_many_sizes_and_kinds() {
    let key = MasterKey::generate();
    for opts in [EncodeOptions::default(), small_stripes()] {
        for n in [0, 1, 2, 999, 65_536, 65_537, 655_360, 655_361, 3_000_000] {
            for data in [random(n, n as u64 + 1), text(n)] {
                let pieces = encode(&key, &data, &opts);
                let (back, report) = decode(&key, pieces).unwrap();
                assert_eq!(back, data, "n={n} stripe={}", opts.stripe_len);
                assert!(report.missing.is_empty() && report.rejected.is_empty());
            }
        }
    }
}

/// Every one of the C(16,6) = 8008 ways to lose six pieces must rebuild.
#[test]
fn any_ten_of_sixteen_rebuild_the_block() {
    let key = MasterKey::generate();
    let data = random(5_000, 42); // several 64-byte stripes plus a partial one
    let pieces = encode(&key, &data, &small_stripes());
    let mut combos = 0;
    for lost in 0u32..(1 << TOTAL_SHARDS) {
        if lost.count_ones() as usize != PARITY_SHARDS {
            continue;
        }
        let kept = (0..TOTAL_SHARDS).filter(|i| lost & (1 << i) == 0).map(|i| pieces[i].clone()).collect();
        let (back, report) = decode(&key, kept).unwrap();
        assert_eq!(back, data, "lost {lost:016b}");
        assert_eq!(report.missing.len(), PARITY_SHARDS);
        combos += 1;
    }
    assert_eq!(combos, 8008);
}

#[test]
fn seven_missing_is_not_enough() {
    let key = MasterKey::generate();
    let pieces = encode(&key, &random(10_000, 1), &small_stripes());
    match decode(&key, pieces[7..].to_vec()) {
        Err(Error::NotEnoughPieces { have: 9, need }) => assert_eq!(need, DATA_SHARDS),
        other => panic!("expected NotEnoughPieces, got {other:?}"),
    }
}

#[test]
fn corrupted_payload_is_rejected_and_the_rest_rebuild() {
    let key = MasterKey::generate();
    let data = random(200_000, 2);
    let mut pieces = encode(&key, &data, &EncodeOptions::default());
    pieces[0][100] ^= 1; // a data piece
    pieces[12][5] ^= 1; // a parity piece
    let (back, report) = decode(&key, pieces).unwrap();
    assert_eq!(back, data);
    assert_eq!(report.rejected.len(), 2);
    assert!(report.rejected[0].1.contains("corrupted"));
    assert!(!report.used.contains(&0));
}

#[test]
fn corrupted_or_truncated_footer_is_rejected() {
    let key = MasterKey::generate();
    let pieces = encode(&key, &random(50_000, 3), &EncodeOptions::default());

    let mut bad_footer = pieces[1].clone();
    let at = bad_footer.len() - FOOTER_LEN + 60; // inside payload_len
    bad_footer[at] ^= 0xff;
    assert!(verify_piece(&mut Cursor::new(bad_footer)).unwrap_err().to_string().contains("footer is corrupted"));

    let mut truncated = pieces[2].clone();
    truncated.drain(..10);
    assert!(verify_piece(&mut Cursor::new(truncated)).is_err());
}

#[test]
fn wrong_key_fails_to_decrypt() {
    let pieces = encode(&MasterKey::generate(), &text(100_000), &EncodeOptions::default());
    assert!(matches!(decode(&MasterKey::generate(), pieces), Err(Error::Decrypt)));
}

#[test]
fn pieces_from_another_block_are_set_aside() {
    let key = MasterKey::generate();
    let a = random(30_000, 4);
    let pa = encode(&key, &a, &small_stripes());
    let pb = encode(&key, &random(30_000, 5), &small_stripes());
    // 11 pieces of A mixed with 5 of B: decode A, reject B's.
    let mixed: Vec<Vec<u8>> = pa[..11].iter().chain(&pb[..5]).cloned().collect();
    let (back, report) = decode(&key, mixed).unwrap();
    assert_eq!(back, a);
    assert_eq!(report.rejected.len(), 5);
    assert!(report.rejected.iter().all(|(_, why)| why.contains("different block")));
}

#[test]
fn duplicate_pieces_are_ignored() {
    let key = MasterKey::generate();
    let data = random(20_000, 6);
    let pieces = encode(&key, &data, &small_stripes());
    let mut supplied = pieces[..10].to_vec();
    supplied.push(pieces[3].clone());
    let (back, report) = decode(&key, supplied).unwrap();
    assert_eq!(back, data);
    assert!(report.rejected[0].1.contains("duplicate"));
}

#[test]
fn every_block_gets_fresh_ids_so_identical_data_looks_different() {
    let key = MasterKey::generate();
    let data = text(10_000);
    let a = encode(&key, &data, &EncodeOptions::default());
    let b = encode(&key, &data, &EncodeOptions::default());
    assert_ne!(a[0], b[0], "same plaintext must not produce the same pieces");
}

#[test]
fn compressible_data_shrinks() {
    let key = MasterKey::generate();
    let data = text(5_000_000);
    let pieces = encode(&key, &data, &EncodeOptions::default());
    let stored: usize = pieces.iter().map(Vec::len).sum();
    assert!(stored < data.len() / 10, "stored {stored} for {} bytes of text", data.len());
}

#[test]
fn bad_options_are_refused() {
    let key = MasterKey::generate();
    let odd = EncodeOptions { stripe_len: 63, ..Default::default() };
    assert!(matches!(encode_block(&key, &mut &b"x"[..], vec![Vec::new(); TOTAL_SHARDS], &odd), Err(Error::Options(_))));
    assert!(matches!(
        encode_block(&key, &mut &b"x"[..], vec![Vec::new(); 3], &EncodeOptions::default()),
        Err(Error::Options(_))
    ));
}

/// Roadmap P11.2: the digest the owner commits is the same from all 16
/// footers, and changes with any field they share.
#[test]
fn the_footer_digest_covers_every_shared_field() {
    let data = random(5_000, 11);
    let (info, pieces) = encode_block(
        &MasterKey::generate(),
        &mut &data[..],
        vec![Vec::new(); TOTAL_SHARDS],
        &small_stripes(),
    )
    .unwrap();
    let footers: Vec<_> = pieces.iter().map(|p| verify_piece(&mut Cursor::new(p)).unwrap()).collect();
    assert!(footers.iter().all(|f| f.shared().digest() == info.footer_digest));
    let edits: [fn(&mut sparepact_core::piece::Footer); 5] = [
        |f| f.stripe_len += 64,
        |f| f.block_id[15] ^= 1,
        |f| f.nonce_prefix[0] ^= 1,
        |f| f.sealed_len += 1,
        |f| f.payload_len += 1,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut f = verify_piece(&mut Cursor::new(&pieces[0])).unwrap();
        edit(&mut f);
        assert_ne!(f.shared().digest(), info.footer_digest, "edit {i}");
    }
}

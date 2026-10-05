//! Repair: regenerated pieces must be byte-identical to the originals, so the
//! hashes recorded at commit (storage checks, fingerprints) stay valid.

use std::io::Cursor;

use sparepact_core::{
    EncodeOptions, Error, MasterKey, decode_block, encode_block, regenerate_pieces,
    suite::{DATA_SHARDS, TOTAL_SHARDS},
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

fn encode(data: &[u8], opts: &EncodeOptions) -> (Vec<Vec<u8>>, Vec<blake3::Hash>) {
    let key = MasterKey::generate();
    let (info, pieces) = encode_block(&key, &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], opts).unwrap();
    (pieces, info.piece_hashes)
}

/// Rebuilds `want` from the pieces at `from`.
fn regen(
    pieces: &[Vec<u8>],
    from: &[usize],
    want: &[u8],
) -> Result<(sparepact_core::RegenReport, Vec<Vec<u8>>), Error> {
    let inputs = from.iter().map(|&i| Cursor::new(pieces[i].clone())).collect();
    let sinks = want.iter().map(|&i| (i, Vec::new())).collect();
    let (report, out) = regenerate_pieces(inputs, sinks)?;
    Ok((report, out.into_iter().map(|(_, w)| w).collect()))
}

/// Every piece, rebuilt from the 10 that follow it (wrapping round), for
/// sizes that hit full stripes, a short padded last stripe, and one stripe.
#[test]
fn every_piece_regenerates_byte_for_byte() {
    for opts in [EncodeOptions::default(), EncodeOptions { stripe_len: 64, ..Default::default() }] {
        for n in [0, 1, 999, 65_536, 655_360, 655_361, 1_234_567] {
            let (pieces, hashes) = encode(&random(n, n as u64 + 7), &opts);
            for i in 0..TOTAL_SHARDS {
                let from: Vec<usize> = (1..=DATA_SHARDS).map(|k| (i + k) % TOTAL_SHARDS).collect();
                let (report, out) = regen(&pieces, &from, &[i as u8]).unwrap();
                assert_eq!(out[0], pieces[i], "n={n} stripe={} piece {i}", opts.stripe_len);
                assert_eq!(report.rebuilt, vec![(i as u8, hashes[i])]);
                assert_eq!(report.piece_len, pieces[i].len() as u64);
            }
        }
    }
}

/// The repair case: a block down to 10 pieces gets all 6 lost ones back in
/// one pass, whichever 6 were lost.
#[test]
fn six_lost_pieces_come_back_in_one_pass() {
    let opts = EncodeOptions { stripe_len: 64, ..Default::default() };
    let (pieces, hashes) = encode(&random(50_001, 3), &opts);
    for lost in [[0, 1, 2, 3, 4, 5], [10, 11, 12, 13, 14, 15], [0, 3, 9, 10, 12, 15], [4, 5, 6, 7, 8, 9]] {
        let from: Vec<usize> = (0..TOTAL_SHARDS).filter(|i| !lost.contains(i)).collect();
        let want: Vec<u8> = lost.iter().map(|&i| i as u8).collect();
        let (report, out) = regen(&pieces, &from, &want).unwrap();
        for (k, &i) in lost.iter().enumerate() {
            assert_eq!(out[k], pieces[i], "lost {lost:?}, piece {i}");
            assert_eq!(report.rebuilt[k], (i as u8, hashes[i]));
        }
    }
}

/// Regenerated pieces are ordinary pieces: the owner can restore from them.
#[test]
fn regenerated_pieces_restore_the_block() {
    let key = MasterKey::generate();
    let data = random(300_000, 11);
    let opts = EncodeOptions { stripe_len: 128, ..Default::default() };
    let (_, pieces) = encode_block(&key, &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], &opts).unwrap();
    let (_, rebuilt) = regen(&pieces, &(6..TOTAL_SHARDS).collect::<Vec<_>>(), &[0, 1, 2, 3, 4, 5]).unwrap();
    // Restore from the 6 rebuilt data pieces plus 4 original ones.
    let mut set: Vec<Vec<u8>> = rebuilt;
    set.extend(pieces[6..10].iter().cloned());
    let mut out = Vec::new();
    decode_block(&key, set.into_iter().map(Cursor::new).collect(), &mut out).unwrap();
    assert_eq!(out, data);
}

#[test]
fn nine_pieces_are_not_enough() {
    let (pieces, _) = encode(&random(10_000, 5), &EncodeOptions::default());
    let err = regen(&pieces, &(0..9).collect::<Vec<_>>(), &[15]).unwrap_err();
    assert!(matches!(err, Error::NotEnoughPieces { have: 9, need: 10 }), "{err}");
}

/// A corrupted input is set aside; with 10 good ones left, repair still works.
#[test]
fn a_corrupted_input_is_set_aside() {
    let (mut pieces, _) = encode(&random(10_000, 9), &EncodeOptions { stripe_len: 64, ..Default::default() });
    let original = pieces[15].clone();
    pieces[0][3] ^= 0xff;
    let (report, out) = regen(&pieces, &(0..11).collect::<Vec<_>>(), &[15]).unwrap();
    assert_eq!(out[0], original);
    assert_eq!(report.rejected.len(), 1);
    assert_eq!(report.rejected[0].0, 0);
    assert!(!report.used.contains(&0));
}

#[test]
fn bad_requests_are_refused() {
    let (pieces, _) = encode(&random(1_000, 2), &EncodeOptions::default());
    let from: Vec<usize> = (0..10).collect();
    assert!(matches!(regen(&pieces, &from, &[16]), Err(Error::Options(_))));
    assert!(matches!(regen(&pieces, &from, &[12, 12]), Err(Error::Options(_))));
}

/// Speed at the real block size: `cargo test --release -p sparepact-core --test regen -- --ignored --nocapture`.
#[test]
#[ignore]
fn regen_speed_at_64_mb() {
    let (pieces, _) = encode(&random(64 << 20, 1), &EncodeOptions::default());
    for (label, from, want) in [
        ("6 parity from 10 data", (0..10).collect::<Vec<_>>(), vec![10u8, 11, 12, 13, 14, 15]),
        ("6 data from 4 data + 6 parity", (6..16).collect(), vec![0, 1, 2, 3, 4, 5]),
    ] {
        let t = std::time::Instant::now();
        let (report, _) = regen(&pieces, &from, &want).unwrap();
        let secs = t.elapsed().as_secs_f64();
        let read = 10 * report.piece_len;
        println!(
            "{label}: {secs:.2}s, read {:.0} MB ({:.0} MB/s incl. verifying inputs)",
            read as f64 / 1e6,
            read as f64 / 1e6 / secs
        );
    }
}

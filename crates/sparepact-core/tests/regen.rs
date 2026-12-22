//! Repair: regenerated pieces must be byte-identical to the originals, so the
//! hashes recorded at commit (storage checks, fingerprints) stay valid.

use std::io::Cursor;

use sparepact_core::{
    EncodeOptions, Error, MasterKey, decode_block, decode_prefix, encode_block,
    piece::{FOOTER_LEN, Footer},
    regenerate_pieces,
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

// ------------------------------------------- footers (security audit run 2, R2-F1)

/// One holder rewrites a field every piece shares (the nonce prefix) in
/// the piece it holds, and recomputes the footer's unkeyed check.
fn poisoned(piece: &[u8]) -> Vec<u8> {
    let n = piece.len() - FOOTER_LEN;
    let mut f = Footer::from_bytes(piece[n..].try_into().unwrap()).unwrap();
    f.nonce_prefix[0] ^= 0xff;
    let mut out = piece[..n].to_vec();
    out.extend_from_slice(&f.to_bytes());
    out
}

/// R2-F1, inverted: with 11 pieces, one of them with a changed footer, the
/// other 10 rebuild and restore the block wherever the changed one comes
/// (it used to win when it came first); with exactly 10, it fails as 9
/// good pieces, not 1.
#[test]
fn a_changed_footer_is_outvoted_wherever_it_comes() {
    let key = MasterKey::generate();
    let data = random(200_000, 13);
    let opts = EncodeOptions::default();
    let (info, pieces) = encode_block(&key, &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], &opts).unwrap();
    let bad = poisoned(&pieces[9]);
    assert_ne!(bad, pieces[9]);
    let honest: Vec<Vec<u8>> = (5..TOTAL_SHARDS).filter(|&i| i != 9).map(|i| pieces[i].clone()).collect();
    for pos in [0, 5, 10] {
        let mut set = honest.clone();
        set.insert(pos, bad.clone());
        let inputs = || set.iter().map(|p| Cursor::new(p.clone())).collect::<Vec<_>>();
        let (report, out) = regenerate_pieces(inputs(), vec![(0u8, Vec::new()), (9u8, Vec::new())])
            .unwrap_or_else(|e| panic!("regen with the changed piece at {pos}: {e}"));
        assert_eq!(out[0].1, pieces[0], "at {pos}");
        assert_eq!(out[1].1, pieces[9], "at {pos}: the honest piece 9 comes back");
        assert_eq!(report.rebuilt[1], (9, info.piece_hashes[9]));
        assert_eq!(report.rejected.len(), 1);
        assert_eq!(report.rejected[0].0, pos);
        assert!(report.rejected[0].1.contains("footer disagrees"), "{:?}", report.rejected);
        let mut back = Vec::new();
        let r = decode_block(&key, inputs(), &mut back)
            .unwrap_or_else(|e| panic!("restore with the changed piece at {pos}: {e}"));
        assert_eq!(back, data);
        assert_eq!(r.rejected.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![pos]);
    }
    let ten: Vec<Vec<u8>> = (6..TOTAL_SHARDS).filter(|&i| i != 9).map(|i| pieces[i].clone()).collect();
    for pos in [0, 5, 9] {
        let mut set = ten.clone();
        set.insert(pos, bad.clone());
        let inputs = || set.iter().map(|p| Cursor::new(p.clone())).collect::<Vec<_>>();
        let e = regenerate_pieces(inputs(), vec![(0u8, Vec::new())]).unwrap_err();
        assert!(matches!(e, Error::NotEnoughPieces { have: 9, need: 10 }), "at {pos}: {e}");
        let e = decode_block(&key, inputs(), &mut Vec::new()).unwrap_err();
        assert!(matches!(e, Error::NotEnoughPieces { have: 9, need: 10 }), "at {pos}: {e}");
    }
}

// ------------------------------------------- memory (security audit run 5, R5-F4)

/// Footers rewritten as a block's owner can: a 4 GiB stripe on a small
/// piece, the footer's own check recomputed. Every piece still passes
/// `verify_piece`, with its hash, block and index unchanged.
fn huge_stripe(pieces: &[Vec<u8>]) -> Vec<Vec<u8>> {
    pieces
        .iter()
        .map(|p| {
            let n = p.len() - FOOTER_LEN;
            let mut f = Footer::from_bytes(p[n..].try_into().unwrap()).unwrap();
            f.stripe_len = 0xFFFF_FFFE;
            f.sealed_len = 10 * f.payload_len;
            let mut q = p[..n].to_vec();
            q.extend_from_slice(&f.to_bytes());
            q
        })
        .collect()
}

const RLIMIT_TEST: &str = "rebuilds_fit_in_512_mib_of_address_space";
const RLIMIT_ENV: &str = "SPAREPACT_TEST_UNDER_RLIMIT";

/// What the child runs under the limit, saying how far it got.
fn under_the_limit() {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let line = limits.lines().find(|l| l.starts_with("Max address space")).unwrap();
    assert!(line.split_whitespace().nth(3) == Some("536870912"), "{line}");
    println!("MARK limit");

    // An honest block as agents write it (several stripes): repair duty
    // rebuilds a data and a parity piece, the owner restores through parity.
    let key = MasterKey::from_bytes([3; 32]);
    let data = random(1_500_000, 21);
    let opts = EncodeOptions::default();
    let (info, pieces) = encode_block(&key, &mut &data[..], vec![Vec::new(); TOTAL_SHARDS], &opts).unwrap();
    let (report, out) = regen(&pieces, &(1..=DATA_SHARDS).collect::<Vec<_>>(), &[0, 15]).unwrap();
    assert_eq!((&out[0], &out[1]), (&pieces[0], &pieces[15]));
    assert_eq!(report.rebuilt, vec![(0, info.piece_hashes[0]), (15, info.piece_hashes[15])]);
    println!("MARK honest-regen");
    let mut back = Vec::new();
    decode_block(&key, (6..TOTAL_SHARDS).map(|i| Cursor::new(pieces[i].clone())).collect(), &mut back).unwrap();
    assert_eq!(back, data);
    println!("MARK honest-restore");

    // A 4 GiB stripe in every footer: each place that sizes a read buffer
    // from the footer comes back (whatever it returns) instead of aborting.
    let (small, _) = encode(&random(999, 4), &EncodeOptions::default());
    let forged = huge_stripe(&small);
    let r = regen(&forged, &(1..=DATA_SHARDS).collect::<Vec<_>>(), &[0, 15]);
    println!("MARK forged-regen {:?}", r.map(|(rep, _)| rep.rebuilt.len()));
    let ten = forged.iter().take(DATA_SHARDS).map(|p| Cursor::new(p.clone())).collect();
    let r = decode_block(&key, ten, &mut Vec::new());
    println!("MARK forged-decode {:?}", r.map(|rep| rep.plain_len));
    let n = forged[0].len() - FOOTER_LEN;
    let f = Footer::from_bytes(forged[0][n..].try_into().unwrap()).unwrap();
    let readers = (0..DATA_SHARDS).map(|i| (i as u8, &forged[i][..n])).collect();
    let r = decode_prefix(&key, &f, readers, f.payload_len, 0, u64::MAX, &mut Vec::new());
    println!("MARK forged-prefix {r:?}");
}

/// R5-F4: rebuilding and restoring fit in a 512 MiB address space, and a
/// footer's 4 GiB stripe no longer reserves 10 x 4 GiB of read buffers
/// (the process aborted where memory was limited, even under
/// catch_unwind). The limit is set in a child process (this test run
/// again under `ulimit -v`), so only the child is limited.
#[cfg(target_os = "linux")]
#[test]
fn rebuilds_fit_in_512_mib_of_address_space() {
    if std::env::var_os(RLIMIT_ENV).is_some() {
        under_the_limit();
        return;
    }
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -v 524288 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", RLIMIT_TEST, "--test-threads=1", "--nocapture"])
        .env(RLIMIT_ENV, "1")
        .env("MALLOC_ARENA_MAX", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    println!("child {:?}\n{stdout}\n{stderr}", out.status);
    for mark in ["limit", "honest-regen", "honest-restore", "forged-regen", "forged-decode", "forged-prefix"] {
        assert!(stdout.contains(&format!("MARK {mark}")), "the child didn't get past {mark}: {:?}", out.status);
    }
    assert!(out.status.success(), "{:?}", out.status);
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

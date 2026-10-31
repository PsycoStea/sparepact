//! Suite 1 reads and writes the same bytes on every build: x86, ARM with or
//! without NEON (docs/research/algorithm-suite.md). A build's own round trip
//! can't show that, since a different keystream would still round-trip, so
//! these compare against a fingerprint and pieces made on x86.

use std::{fs, io::Cursor, path::PathBuf};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Payload, generic_array::GenericArray, stream::EncryptorBE32},
};
use sparepact_core::{EncodeOptions, MasterKey, decode_block, encode_block, suite};

/// BLAKE3 of [`stream`] as computed by an x86 build (SSE2/AVX2 backends).
const STREAM_FINGERPRINT: &str = "2ee2386d946e6468ba0553bd5fedf630bd263b7e23723dd3f36541e92f66bfe1";

/// Text, then bytes from xorshift: the same on every machine.
fn input(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len / 2 {
        out.extend_from_slice(format!("line {} of a fairly ordinary text file\n", out.len()).as_bytes());
    }
    out.truncate(len / 2);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A fixed key, nonce prefix and 1 MB through the STREAM construction the
/// pipeline uses, 64 KB segments.
fn stream() -> blake3::Hash {
    let plain = input(1 << 20);
    let mut enc = EncryptorBE32::from_aead(XChaCha20Poly1305::new(&[5u8; 32].into()), GenericArray::from_slice(&[9u8; 19]));
    let aad = [1u8; 17];
    let mut h = blake3::Hasher::new();
    let segs: Vec<&[u8]> = plain.chunks(suite::SEGMENT_LEN).collect();
    let (tail, body) = segs.split_last().unwrap();
    for s in body {
        h.update(&enc.encrypt_next(Payload { msg: s, aad: &aad }).unwrap());
    }
    h.update(&enc.encrypt_last(Payload { msg: tail, aad: &aad }).unwrap());
    h.finalize()
}

#[test]
fn the_cipher_stream_matches_the_x86_fingerprint() {
    assert_eq!(stream().to_hex().as_str(), STREAM_FINGERPRINT);
}

const FIXTURE_LEN: usize = 200 * 1024;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/suite1")
}

/// The fixtures, built in, so a test binary copied to another machine (the
/// Mac, a Pi, the Windows lab VM) carries them.
const PIECES: [&[u8]; suite::TOTAL_SHARDS] = [
    include_bytes!("fixtures/suite1/piece-00"),
    include_bytes!("fixtures/suite1/piece-01"),
    include_bytes!("fixtures/suite1/piece-02"),
    include_bytes!("fixtures/suite1/piece-03"),
    include_bytes!("fixtures/suite1/piece-04"),
    include_bytes!("fixtures/suite1/piece-05"),
    include_bytes!("fixtures/suite1/piece-06"),
    include_bytes!("fixtures/suite1/piece-07"),
    include_bytes!("fixtures/suite1/piece-08"),
    include_bytes!("fixtures/suite1/piece-09"),
    include_bytes!("fixtures/suite1/piece-10"),
    include_bytes!("fixtures/suite1/piece-11"),
    include_bytes!("fixtures/suite1/piece-12"),
    include_bytes!("fixtures/suite1/piece-13"),
    include_bytes!("fixtures/suite1/piece-14"),
    include_bytes!("fixtures/suite1/piece-15"),
];

fn key() -> MasterKey {
    MasterKey::from_bytes([3u8; 32])
}

#[test]
fn pieces_written_on_x86_decode_here() {
    let want = blake3::hash(&input(FIXTURE_LEN));
    // All data pieces, then 4 missing so Reed-Solomon has to rebuild them.
    for pick in [(0..10).collect::<Vec<usize>>(), (4..14).collect()] {
        let pieces = pick.iter().map(|&i| Cursor::new(PIECES[i])).collect();
        let mut out = Vec::new();
        let r = decode_block(&key(), pieces, &mut out).unwrap();
        assert!(r.rejected.is_empty(), "{:?}", r.rejected);
        assert_eq!(blake3::hash(&out), want, "pieces {pick:?}");
    }
}

/// Slow processors write at level 1 (the agent's `zstd_level`); readers
/// don't know or care which level a block used.
#[test]
fn blocks_at_other_zstd_levels_decode_the_same() {
    let plain = input(FIXTURE_LEN * 4);
    for level in [1, 6] {
        let opts = EncodeOptions { zstd_level: level, ..EncodeOptions::default() };
        let sinks = (0..suite::TOTAL_SHARDS).map(|_| Vec::new()).collect();
        let (_, pieces) = encode_block(&key(), &mut Cursor::new(&plain), sinks, &opts).unwrap();
        for pick in [(0..10).collect::<Vec<usize>>(), (4..14).collect()] {
            let mut out = Vec::new();
            decode_block(&key(), pick.iter().map(|&i| Cursor::new(&pieces[i])).collect(), &mut out).unwrap();
            assert!(out == plain, "level {level}, pieces {pick:?}");
        }
    }
}

/// Writes the fixtures. Run once, on x86, with the shipped build:
/// `cargo test --release -p sparepact-core --test suite1 -- --ignored`
#[test]
#[ignore]
fn write_fixtures() {
    let sinks = (0..suite::TOTAL_SHARDS).map(|_| Vec::new()).collect();
    let (_, pieces) = encode_block(&key(), &mut Cursor::new(input(FIXTURE_LEN)), sinks, &EncodeOptions::default()).unwrap();
    fs::create_dir_all(fixtures()).unwrap();
    for (i, p) in pieces.iter().enumerate() {
        fs::write(fixtures().join(format!("piece-{i:02}")), p).unwrap();
    }
    println!("stream fingerprint {}", stream());
}

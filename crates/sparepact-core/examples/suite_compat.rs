//! Proves two builds (e.g. ARM with and without `--cfg chacha20_force_neon`)
//! write and read the same bytes (docs/research/algorithm-suite.md).
//!
//!   suite_compat golden          BLAKE3 of a fixed XChaCha20-Poly1305 STREAM;
//!                                must print the same on every build
//!   suite_compat encode <dir>    a fixed 8 MB input into 16 piece files
//!   suite_compat decode <dir>    rebuilds it from pieces 0..10 and 4..14
//!                                (the second needs Reed-Solomon) and checks it

use std::{fs, io::Cursor, path::Path};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Payload, generic_array::GenericArray, stream::EncryptorBE32},
};
use sparepact_core::{EncodeOptions, MasterKey, decode_block, encode_block, suite};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = || Path::new(args.get(2).expect("needs a folder"));
    match args.get(1).map(String::as_str) {
        Some("golden") => println!("golden {}", golden()),
        Some("encode") => encode(dir()),
        Some("decode") => decode(dir()),
        _ => panic!("usage: suite_compat golden | encode <dir> | decode <dir>"),
    }
}

/// Text and incompressible bytes, the same on every machine.
fn input() -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(8 << 20);
    for i in 0..8 {
        if i % 2 == 0 {
            while out.len() < (i + 1) << 20 {
                out.extend_from_slice(format!("line {} of a fairly ordinary text file\n", out.len()).as_bytes());
            }
            out.truncate((i + 1) << 20);
        } else {
            for _ in 0..(1 << 17) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
    }
    out
}

fn golden() -> blake3::Hash {
    let plain = input();
    let cipher = XChaCha20Poly1305::new(&[5u8; 32].into());
    let mut enc = EncryptorBE32::from_aead(cipher, GenericArray::from_slice(&[9u8; 19]));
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

fn key() -> MasterKey {
    MasterKey::from_bytes([3u8; 32])
}

fn encode(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let sinks = (0..suite::TOTAL_SHARDS).map(|_| Vec::new()).collect();
    let (info, pieces) = encode_block(&key(), &mut Cursor::new(input()), sinks, &EncodeOptions::default()).unwrap();
    for (i, p) in pieces.iter().enumerate() {
        fs::write(dir.join(format!("piece-{i:02}")), p).unwrap();
    }
    println!("encoded block {} ({} bytes sealed) into {}", hex(&info.block_id), info.sealed_len, dir.display());
}

fn decode(dir: &Path) {
    let want = blake3::hash(&input());
    for pick in [(0..10).collect::<Vec<_>>(), (4..14).collect()] {
        let readers = pick.iter().map(|i| Cursor::new(fs::read(dir.join(format!("piece-{i:02}"))).unwrap())).collect();
        let mut out = Vec::new();
        let r = decode_block(&key(), readers, &mut out).unwrap();
        let ok = blake3::hash(&out) == want;
        println!("decoded block {} from pieces {:?}: {}", hex(&r.block_id), r.used, if ok { "SAME" } else { "DIFFERENT" });
        assert!(ok);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

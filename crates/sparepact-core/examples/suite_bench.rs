//! Single-core speed of each pipeline stage, and of the whole pipeline, on
//! this machine (docs/research/algorithm-suite.md).
//!
//!   cargo run --release -p sparepact-core --example suite_bench -- <corpus> [MB] [secs]
//!
//! `corpus` is any file; its first `MB` (default 32) are the input. Each
//! stage runs for about `secs` (default 1.0). Compression ratios are printed
//! too, but only the speeds depend on the machine.

use std::{
    io::Cursor,
    time::{Duration, Instant},
};

use aes_gcm::Aes256Gcm;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, XChaCha20Poly1305,
    aead::{AeadInPlace, generic_array::GenericArray},
};
use sha2::Digest;
use sparepact_core::{EncodeOptions, MasterKey, decode_block, encode_block, suite};

const FRAME: usize = 1 << 20;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: suite_bench <corpus> [MB] [secs]");
    let mb: usize = args.get(2).map_or(32, |s| s.parse().unwrap());
    let secs: f64 = args.get(3).map_or(1.0, |s| s.parse().unwrap());
    let budget = Duration::from_secs_f64(secs);
    let mut input = std::fs::read(path).unwrap();
    input.truncate(mb << 20);
    // Shard and segment loops need whole frames.
    input.truncate(input.len() / FRAME * FRAME);
    assert!(!input.is_empty(), "corpus must be at least 1 MB");

    println!("{}", cpu());
    println!("input: {:.1} MB of {path}", input.len() as f64 / 1e6);
    println!();

    for level in [1, 3, 6] {
        let mut out = Vec::new();
        let c = rate(budget, input.len(), || {
            out = input.chunks(FRAME).map(|f| zstd::bulk::compress(f, level).unwrap()).collect::<Vec<_>>();
        });
        let packed: usize = out.iter().map(Vec::len).sum();
        let d = rate(budget, input.len(), || {
            for f in &out {
                std::hint::black_box(zstd::bulk::decompress(f, FRAME).unwrap());
            }
        });
        println!(
            "zstd {level:<2}            compress {c:>7.1} MB/s  decompress {d:>7.1} MB/s  ratio {:.3}",
            packed as f64 / input.len() as f64
        );
    }

    // The ciphers see 64 KB segments, each with its own nonce (STREAM).
    let seg = suite::SEGMENT_LEN;
    let aad = [0u8; 17];
    let mut buf = input.clone();
    let mut tags = Vec::new();
    macro_rules! aead {
        ($name:expr, $cipher:expr, $nonce_len:expr) => {{
            let cipher = $cipher;
            let nonce = GenericArray::clone_from_slice(&[7u8; $nonce_len]);
            let e = rate(budget, buf.len(), || {
                tags = buf.chunks_mut(seg).map(|s| cipher.encrypt_in_place_detached(&nonce, &aad, s).unwrap()).collect();
            });
            let d = rate(budget, buf.len(), || {
                // Decrypting ciphertext twice would fail the tag, so time
                // decrypt then encrypt and subtract encrypt.
                for (s, t) in buf.chunks_mut(seg).zip(&tags) {
                    cipher.decrypt_in_place_detached(&nonce, &aad, s, t).unwrap();
                    cipher.encrypt_in_place_detached(&nonce, &aad, s).unwrap();
                }
            });
            let d = 1.0 / (1.0 / d - 1.0 / e);
            println!("{:<20}encrypt {e:>7.1} MB/s     decrypt {d:>7.1} MB/s", $name);
        }};
    }
    aead!("XChaCha20-Poly1305", XChaCha20Poly1305::new(&[1u8; 32].into()), 24);
    aead!("ChaCha20-Poly1305", ChaCha20Poly1305::new(&[1u8; 32].into()), 12);
    aead!("AES-256-GCM", Aes256Gcm::new(&[1u8; 32].into()), 12);

    // Reed-Solomon 10+6 over 64 KB stripes, as the Striper does.
    let stripe = suite::DEFAULT_STRIPE_LEN as usize;
    let rows: Vec<&[u8]> = input.chunks_exact(stripe * suite::DATA_SHARDS).collect();
    let rs_len = rows.len() * stripe * suite::DATA_SHARDS;
    let mut parity = Vec::new();
    let e = rate(budget, rs_len, || {
        parity = rows
            .iter()
            .map(|r| reed_solomon_simd::encode(suite::DATA_SHARDS, suite::PARITY_SHARDS, r.chunks(stripe)).unwrap())
            .collect();
    });
    let d = rate(budget, rs_len, || {
        for (r, p) in rows.iter().zip(&parity) {
            let data = r.chunks(stripe).enumerate().skip(4);
            let rec = p.iter().enumerate().take(4);
            std::hint::black_box(reed_solomon_simd::decode(suite::DATA_SHARDS, suite::PARITY_SHARDS, data, rec).unwrap());
        }
    });
    println!("Reed-Solomon 10+6   encode  {e:>7.1} MB/s     decode  {d:>7.1} MB/s (4 data pieces missing)");

    let b = rate(budget, input.len(), || {
        std::hint::black_box(blake3::hash(&input));
    });
    let s = rate(budget, input.len(), || {
        std::hint::black_box(sha2::Sha256::digest(&input));
    });
    println!("BLAKE3              {b:>7.1} MB/s     SHA-256 {s:>7.1} MB/s");
    println!();

    // The real pipeline at today's settings: zstd 3, XChaCha20-Poly1305,
    // RS 10+6, BLAKE3 per piece.
    let key = MasterKey::from_bytes([3u8; 32]);
    let opts = EncodeOptions::default();
    let mut pieces = Vec::new();
    let e = rate(budget, input.len(), || {
        let sinks = (0..suite::TOTAL_SHARDS).map(|_| Vec::new()).collect();
        pieces = encode_block(&key, &mut Cursor::new(&input), sinks, &opts).unwrap().1;
    });
    let decode = |pick: &[usize]| {
        rate(budget, input.len(), || {
            let readers = pick.iter().map(|&i| Cursor::new(pieces[i].as_slice())).collect();
            let mut out = Vec::with_capacity(input.len());
            decode_block(&key, readers, &mut out).unwrap();
            assert_eq!(out.len(), input.len());
        })
    };
    let fast = EncodeOptions { zstd_level: 1, ..EncodeOptions::default() };
    let e1 = rate(budget, input.len(), || {
        let sinks = (0..suite::TOTAL_SHARDS).map(|_| Vec::new()).collect();
        std::hint::black_box(encode_block(&key, &mut Cursor::new(&input), sinks, &fast).unwrap());
    });
    let all_data: Vec<usize> = (0..10).collect();
    let mixed: Vec<usize> = (4..14).collect();
    println!("pipeline (suite 1)  encode  {e:>7.1} MB/s (zstd 3, today)   {e1:>7.1} MB/s (zstd 1)");
    println!("                    decode  {:>7.1} MB/s (10 data pieces)", decode(&all_data));
    println!("                    decode  {:>7.1} MB/s (6 data + 4 parity)", decode(&mixed));
}

/// Runs `f` until `budget` has passed (at least twice) and returns MB/s of
/// `bytes` per run.
fn rate(budget: Duration, bytes: usize, mut f: impl FnMut()) -> f64 {
    f(); // warm up
    let start = Instant::now();
    let mut runs = 0;
    while runs < 2 || start.elapsed() < budget {
        f();
        runs += 1;
    }
    bytes as f64 * runs as f64 / start.elapsed().as_secs_f64() / 1e6
}

#[allow(unexpected_cfgs)]
fn cpu() -> String {
    let mut s = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    #[cfg(target_arch = "x86_64")]
    {
        for (name, on) in [
            ("aes", is_x86_feature_detected!("aes")),
            ("pclmulqdq", is_x86_feature_detected!("pclmulqdq")),
            ("avx2", is_x86_feature_detected!("avx2")),
            ("sha", is_x86_feature_detected!("sha")),
        ] {
            s += &format!(" {name}={}", if on { "yes" } else { "no" });
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        for (name, on) in [
            ("aes", std::arch::is_aarch64_feature_detected!("aes")),
            ("pmull", std::arch::is_aarch64_feature_detected!("pmull")),
            ("sha2", std::arch::is_aarch64_feature_detected!("sha2")),
        ] {
            s += &format!(" {name}={}", if on { "yes" } else { "no" });
        }
    }
    s += &format!(
        " | built with aes_armv8={} polyval_armv8={} chacha20_force_neon={}",
        cfg!(aes_armv8),
        cfg!(polyval_armv8),
        cfg!(chacha20_force_neon)
    );
    s
}

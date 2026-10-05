//! Rebuilding lost pieces for repair (docs/research/repair.md).
//!
//! Encryption happens before Reed-Solomon, so a piece is just RS shards of the
//! ciphertext plus a footer whose fields are shared by the whole block (or, for
//! the payload hash, recomputed). Any 10 pieces therefore regenerate any other
//! piece **byte for byte, without the key**: missing data shards come from RS
//! decoding, missing parity shards from re-encoding the 10 data shards. The
//! last stripe's zero padding is part of the data shards, so it comes back too.
//!
//! A regenerated piece's hash equals the one recorded when the block was
//! committed; callers check that before handing the piece to a new donor.

use std::io::{BufReader, Read, Seek, Write};

use crate::{
    Error, Result,
    decode::{Gathered, gather},
    error::from_io,
    piece::{FOOTER_LEN, Footer, full_stripes, last_shard_len},
    suite::{DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS},
};

#[derive(Clone, Debug)]
pub struct RegenReport {
    pub block_id: [u8; 16],
    /// Piece indices read to rebuild the wanted ones.
    pub used: Vec<u8>,
    /// Each rebuilt piece's index and payload hash, in the order asked for.
    pub rebuilt: Vec<(u8, blake3::Hash)>,
    /// Size of each piece including its footer.
    pub piece_len: u64,
    /// Supplied pieces that were set aside: (position in input, reason).
    pub rejected: Vec<(usize, String)>,
}

/// Rebuilds the pieces at the indices in `want` from any 10 or more of the
/// block's other pieces, streaming one stripe at a time. No key is needed:
/// nothing is decrypted.
///
/// Every supplied piece is verified against its own hash first; bad ones are
/// set aside, as in [`decode_block`](crate::decode_block). Returns the report
/// and the sinks, each now holding a complete piece.
pub fn regenerate_pieces<R: Read + Seek, W: Write>(
    pieces: Vec<R>,
    want: Vec<(u8, W)>,
) -> Result<(RegenReport, Vec<(u8, W)>)> {
    let mut seen = [false; TOTAL_SHARDS];
    for (i, _) in &want {
        let i = *i as usize;
        if i >= TOTAL_SHARDS {
            return Err(Error::Options(format!("piece index {i} out of range")));
        }
        if std::mem::replace(&mut seen[i], true) {
            return Err(Error::Options(format!("piece {i} asked for twice")));
        }
    }

    let Gathered { block_id, reference, mut slots, rejected } = gather(pieces)?;
    let have = slots.iter().filter(|s| s.is_some()).count();
    if have < DATA_SHARDS {
        return Err(Error::NotEnoughPieces { have, need: DATA_SHARDS });
    }
    // Data pieces first: when all 10 are present no RS decoding is needed.
    let used: Vec<usize> = (0..TOTAL_SHARDS).filter(|&i| slots[i].is_some()).take(DATA_SHARDS).collect();
    let buf_len = (reference.stripe_len as usize).max(8 * 1024);
    let mut readers: Vec<(usize, BufReader<R>)> =
        used.iter().map(|&i| (i, BufReader::with_capacity(buf_len, slots[i].take().unwrap()))).collect();

    let need_parity = want.iter().any(|(i, _)| *i as usize >= DATA_SHARDS);
    let mut sinks = want;
    let mut hashers: Vec<blake3::Hasher> = sinks.iter().map(|_| blake3::Hasher::new()).collect();

    let full = full_stripes(reference.sealed_len, reference.stripe_len);
    let last = last_shard_len(reference.sealed_len, reference.stripe_len) as usize;
    let stripes = (0..full).map(|_| reference.stripe_len as usize).chain((last > 0).then_some(last));

    let mut read: Vec<Vec<u8>> = vec![Vec::new(); DATA_SHARDS];
    let mut data: Vec<Vec<u8>> = vec![Vec::new(); DATA_SHARDS];
    for shard_len in stripes {
        for ((_, r), buf) in readers.iter_mut().zip(&mut read) {
            buf.resize(shard_len, 0);
            r.read_exact(buf).map_err(from_io)?;
        }

        // The 10 data shards of this stripe, rebuilding any that weren't read.
        let mut missing_data = false;
        for (i, d) in data.iter_mut().enumerate() {
            match readers.iter().position(|(j, _)| *j == i) {
                Some(k) => {
                    d.clear();
                    d.extend_from_slice(&read[k]);
                }
                None => missing_data = true,
            }
        }
        if missing_data {
            let shards = readers.iter().map(|(i, _)| *i).zip(&read);
            let present = shards.clone().filter(|(i, _)| *i < DATA_SHARDS);
            let recovery = shards.filter(|(i, _)| *i >= DATA_SHARDS).map(|(i, s)| (i - DATA_SHARDS, s));
            let restored = reed_solomon_simd::decode(DATA_SHARDS, PARITY_SHARDS, present, recovery)?;
            for (i, s) in restored {
                data[i].clear();
                data[i].extend_from_slice(&s);
            }
        }
        let parity =
            if need_parity { reed_solomon_simd::encode(DATA_SHARDS, PARITY_SHARDS, &data)? } else { Vec::new() };

        for ((i, sink), hasher) in sinks.iter_mut().zip(&mut hashers) {
            let i = *i as usize;
            let shard = if i < DATA_SHARDS { &data[i] } else { &parity[i - DATA_SHARDS] };
            sink.write_all(shard)?;
            hasher.update(shard);
        }
    }

    let mut rebuilt = Vec::with_capacity(sinks.len());
    for ((i, sink), hasher) in sinks.iter_mut().zip(hashers) {
        let payload_hash = hasher.finalize();
        let footer = Footer { index: *i, payload_hash, ..reference.clone() };
        sink.write_all(&footer.to_bytes())?;
        sink.flush()?;
        rebuilt.push((*i, payload_hash));
    }

    let report = RegenReport {
        block_id,
        used: used.iter().map(|&i| i as u8).collect(),
        rebuilt,
        piece_len: reference.payload_len + FOOTER_LEN as u64,
        rejected,
    };
    Ok((report, sinks))
}

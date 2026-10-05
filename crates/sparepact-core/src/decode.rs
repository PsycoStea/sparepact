use std::{
    collections::HashMap,
    io::{self, BufReader, Read, Seek, Write},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Payload, generic_array::GenericArray, stream::DecryptorBE32},
};

use crate::{
    Error, Result,
    encode::aad,
    error::{DecryptFailed, from_io},
    keys::MasterKey,
    piece::{Footer, NONCE_PREFIX_LEN, full_stripes, last_shard_len, verify_piece},
    suite::{DATA_SHARDS, PARITY_SHARDS, SEGMENT_LEN, TAG_LEN, TOTAL_SHARDS},
};

#[derive(Clone, Debug)]
pub struct DecodeReport {
    pub block_id: [u8; 16],
    pub plain_len: u64,
    /// Piece indices read to rebuild the block.
    pub used: Vec<u8>,
    /// Piece indices with no valid piece supplied.
    pub missing: Vec<u8>,
    /// Supplied pieces that were set aside: (position in input, reason).
    pub rejected: Vec<(usize, String)>,
}

/// Rebuilds a block from any 10 or more of its pieces and streams the
/// plaintext to `out`.
///
/// Every piece is verified against its own hash first; corrupted, truncated
/// or foreign pieces are set aside and treated as missing.
pub fn decode_block<R: Read + Seek, W: Write>(master: &MasterKey, pieces: Vec<R>, out: &mut W) -> Result<DecodeReport> {
    let Gathered { block_id, reference, mut slots, rejected } = gather(pieces)?;
    let have = slots.iter().filter(|s| s.is_some()).count();
    if have < DATA_SHARDS {
        return Err(Error::NotEnoughPieces { have, need: DATA_SHARDS });
    }
    let missing: Vec<u8> = (0..TOTAL_SHARDS).filter(|&i| slots[i].is_none()).map(|i| i as u8).collect();

    // Read data pieces where possible: if all 10 are present no decoding is needed.
    let used: Vec<usize> = (0..TOTAL_SHARDS).filter(|&i| slots[i].is_some()).take(DATA_SHARDS).collect();
    let buf_len = (reference.stripe_len as usize).max(8 * 1024);
    let readers = used.iter().map(|&i| (i, BufReader::with_capacity(buf_len, slots[i].take().unwrap()))).collect();

    let cipher = XChaCha20Poly1305::new(&master.block_key(&block_id));
    let unstriper = Unstriper::new(readers, &reference);
    let opener = Opener::new(cipher, &reference.nonce_prefix, aad(&block_id), unstriper, reference.sealed_len);
    let mut zstd = zstd::stream::read::Decoder::new(opener)?;
    let plain_len = io::copy(&mut zstd, out).map_err(from_io)?;
    out.flush()?;

    Ok(DecodeReport { block_id, plain_len, used: used.iter().map(|&i| i as u8).collect(), missing, rejected })
}

/// A block's verified pieces, by index.
pub(crate) struct Gathered<R> {
    pub block_id: [u8; 16],
    /// Footer of one of the block's pieces (the shared fields are the same in all).
    pub reference: Footer,
    pub slots: Vec<Option<R>>,
    /// Supplied pieces that were set aside: (position in input, reason).
    pub rejected: Vec<(usize, String)>,
}

/// Verifies every piece against its own hash and sorts the good ones by index.
/// Corrupted, truncated, foreign and duplicate pieces are set aside. If pieces
/// from several blocks were mixed in, the best-represented block wins.
pub(crate) fn gather<R: Read + Seek>(pieces: Vec<R>) -> Result<Gathered<R>> {
    let mut rejected = Vec::new();
    let mut valid = Vec::new();
    for (pos, mut r) in pieces.into_iter().enumerate() {
        match verify_piece(&mut r) {
            Ok(f) => valid.push((pos, f, r)),
            Err(e) => rejected.push((pos, e.to_string())),
        }
    }

    let mut counts: HashMap<[u8; 16], usize> = HashMap::new();
    for (_, f, _) in &valid {
        *counts.entry(f.block_id).or_default() += 1;
    }
    let Some((&block_id, _)) = counts.iter().max_by_key(|(_, n)| **n) else {
        return Err(Error::NotEnoughPieces { have: 0, need: DATA_SHARDS });
    };
    let reference = valid.iter().find(|(_, f, _)| f.block_id == block_id).map(|(_, f, _)| f.clone()).unwrap();

    let mut slots: Vec<Option<R>> = (0..TOTAL_SHARDS).map(|_| None).collect();
    for (pos, f, r) in valid {
        if !f.same_block(&reference) {
            rejected.push((pos, "belongs to a different block".into()));
        } else if slots[f.index as usize].is_some() {
            rejected.push((pos, format!("duplicate of piece {}", f.index)));
        } else {
            slots[f.index as usize] = Some(r);
        }
    }
    Ok(Gathered { block_id, reference, slots, rejected })
}

/// Reads one stripe at a time from exactly 10 pieces and yields the original
/// ciphertext, rebuilding missing data shards with Reed-Solomon when needed.
pub(crate) struct Unstriper<R: Read> {
    readers: Vec<(usize, R)>,
    stripe_len: usize,
    full_left: u64,
    last_shard: usize,
    sealed_left: u64,
    shards: Vec<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}

impl<R: Read> Unstriper<R> {
    pub(crate) fn new(readers: Vec<(usize, R)>, f: &Footer) -> Self {
        let n = readers.len();
        Self {
            readers,
            stripe_len: f.stripe_len as usize,
            full_left: full_stripes(f.sealed_len, f.stripe_len),
            last_shard: last_shard_len(f.sealed_len, f.stripe_len) as usize,
            sealed_left: f.sealed_len,
            shards: vec![Vec::new(); n],
            cur: Vec::new(),
            pos: 0,
        }
    }

    fn next_stripe(&mut self) -> io::Result<bool> {
        if self.sealed_left == 0 {
            return Ok(false);
        }
        let shard_len = if self.full_left > 0 {
            self.full_left -= 1;
            self.stripe_len
        } else {
            self.last_shard
        };
        for ((_, r), shard) in self.readers.iter_mut().zip(&mut self.shards) {
            shard.resize(shard_len, 0);
            r.read_exact(shard)?;
        }

        self.cur.clear();
        let mut originals: Vec<Option<&[u8]>> = vec![None; DATA_SHARDS];
        for ((i, _), shard) in self.readers.iter().zip(&self.shards) {
            if *i < DATA_SHARDS {
                originals[*i] = Some(shard);
            }
        }
        if originals.iter().all(Option::is_some) {
            for s in originals.into_iter().flatten() {
                self.cur.extend_from_slice(s);
            }
        } else {
            let present =
                self.readers.iter().zip(&self.shards).filter(|((i, _), _)| *i < DATA_SHARDS).map(|((i, _), s)| (*i, s));
            let recovery = self
                .readers
                .iter()
                .zip(&self.shards)
                .filter(|((i, _), _)| *i >= DATA_SHARDS)
                .map(|((i, _), s)| (*i - DATA_SHARDS, s));
            let restored =
                reed_solomon_simd::decode(DATA_SHARDS, PARITY_SHARDS, present, recovery).map_err(io::Error::other)?;
            for (i, original) in originals.iter().enumerate() {
                match original {
                    Some(s) => self.cur.extend_from_slice(s),
                    None => self.cur.extend_from_slice(&restored[&i]),
                }
            }
        }

        let keep = (self.cur.len() as u64).min(self.sealed_left);
        self.cur.truncate(keep as usize);
        self.sealed_left -= keep;
        self.pos = 0;
        Ok(true)
    }
}

impl<R: Read> Read for Unstriper<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.cur.len() {
            if !self.next_stripe()? {
                return Ok(0);
            }
        }
        let n = out.len().min(self.cur.len() - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Decrypts the STREAM segments written by `Sealer`. The final segment is the
/// one that ends exactly at `sealed_len`.
pub(crate) struct Opener<R: Read> {
    dec: Option<DecryptorBE32<XChaCha20Poly1305>>,
    inner: R,
    aad: [u8; 17],
    remaining: u64,
    seg: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
}

impl<R: Read> Opener<R> {
    pub(crate) fn new(
        cipher: XChaCha20Poly1305,
        nonce_prefix: &[u8; NONCE_PREFIX_LEN],
        aad: [u8; 17],
        inner: R,
        sealed_len: u64,
    ) -> Self {
        Self {
            dec: Some(DecryptorBE32::from_aead(cipher, GenericArray::from_slice(nonce_prefix))),
            inner,
            aad,
            remaining: sealed_len,
            seg: Vec::with_capacity(SEGMENT_LEN + TAG_LEN),
            plain: Vec::new(),
            pos: 0,
        }
    }

    fn next_segment(&mut self) -> io::Result<bool> {
        if self.dec.is_none() {
            return Ok(false);
        }
        let full = (SEGMENT_LEN + TAG_LEN) as u64;
        let last = self.remaining <= full;
        let n = if last { self.remaining } else { full } as usize;
        if n < TAG_LEN {
            return Err(io::Error::other(DecryptFailed));
        }
        self.seg.resize(n, 0);
        self.inner.read_exact(&mut self.seg)?;
        self.remaining -= n as u64;

        let payload = Payload { msg: &self.seg, aad: &self.aad };
        let result = if last {
            self.dec.take().unwrap().decrypt_last(payload)
        } else {
            self.dec.as_mut().unwrap().decrypt_next(payload)
        };
        self.plain = result.map_err(|_| io::Error::other(DecryptFailed))?;
        self.pos = 0;
        Ok(true)
    }
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            if !self.next_segment()? {
                return Ok(0);
            }
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{Sealer, Striper};

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i.wrapping_mul(2654435761) >> 7) as u8).collect()
    }

    /// Segment boundaries are where STREAM bugs hide: test every edge.
    #[test]
    fn seal_and_open_at_segment_boundaries() {
        let key = MasterKey::generate();
        let id = [7u8; 16];
        let prefix = [9u8; NONCE_PREFIX_LEN];
        for n in [
            0,
            1,
            SEGMENT_LEN - 1,
            SEGMENT_LEN,
            SEGMENT_LEN + 1,
            2 * SEGMENT_LEN,
            2 * SEGMENT_LEN + 1,
            3 * SEGMENT_LEN - 1,
        ] {
            let data = bytes(n);
            let mut sealer = Sealer::new(XChaCha20Poly1305::new(&key.block_key(&id)), &prefix, aad(&id), Vec::new());
            // Uneven writes, like zstd produces.
            for chunk in data.chunks(1000) {
                sealer.write_all(chunk).unwrap();
            }
            let (sealed, sealed_len) = sealer.finish().unwrap();
            assert_eq!(sealed.len() as u64, sealed_len);

            let mut opener =
                Opener::new(XChaCha20Poly1305::new(&key.block_key(&id)), &prefix, aad(&id), &sealed[..], sealed_len);
            let mut back = Vec::new();
            opener.read_to_end(&mut back).unwrap();
            assert_eq!(back, data, "length {n}");
        }
    }

    /// Stripe boundaries: every sealed length from 0 to several stripes,
    /// with tiny stripes, losing the first 6 pieces each time.
    #[test]
    fn stripe_and_unstripe_every_length() {
        let stripe_len = 4u32;
        for n in 0..=200usize {
            let data = bytes(n);
            let mut striper = Striper::new(vec![Vec::new(); TOTAL_SHARDS], stripe_len as usize);
            for chunk in data.chunks(7) {
                striper.write_all(chunk).unwrap();
            }
            let (pieces, _, payload_len) = striper.finish().unwrap();
            let footer = Footer {
                suite: crate::suite::SUITE_V1,
                index: 0,
                data_shards: DATA_SHARDS as u8,
                parity_shards: PARITY_SHARDS as u8,
                stripe_len,
                block_id: [0; 16],
                nonce_prefix: [0; NONCE_PREFIX_LEN],
                sealed_len: n as u64,
                payload_len,
                payload_hash: blake3::hash(b""),
            };
            assert_eq!(payload_len, crate::piece::expected_payload_len(n as u64, stripe_len), "length {n}");
            let readers = (6..TOTAL_SHARDS).map(|i| (i, &pieces[i][..])).collect();
            let mut back = Vec::new();
            Unstriper::new(readers, &footer).read_to_end(&mut back).unwrap();
            assert_eq!(back, data, "length {n}");
        }
    }
}

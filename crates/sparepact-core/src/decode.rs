use std::{
    collections::HashMap,
    io::{self, BufReader, Read, Seek, Write},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{
        Payload,
        generic_array::GenericArray,
        stream::{NewStream, StreamBE32, StreamPrimitive},
    },
};

use crate::{
    Error, Result,
    encode::aad,
    error::{DecryptFailed, from_io},
    keys::MasterKey,
    piece::{Footer, NONCE_PREFIX_LEN, SharedFields, full_stripes, last_shard_len, read_buf_len, verify_piece},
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
    let buf_len = read_buf_len(&reference);
    let readers = used.iter().map(|&i| (i, BufReader::with_capacity(buf_len, slots[i].take().unwrap()))).collect();

    let cipher = XChaCha20Poly1305::new(&master.block_key(&block_id));
    let unstriper = Unstriper::new(readers, &reference);
    let opener = Opener::new(cipher, &reference.nonce_prefix, aad(&block_id), unstriper, reference.sealed_len);
    let mut zstd = zstd::stream::read::Decoder::new(opener)?;
    let plain_len = io::copy(&mut zstd, out).map_err(from_io)?;
    out.flush()?;

    Ok(DecodeReport { block_id, plain_len, used: used.iter().map(|&i| i as u8).collect(), missing, rejected })
}

/// Rebuilds the start of a block from the first `have` payload bytes of 10
/// of its pieces (a ranged fetch, docs/research/ranged-fetch.md) and writes
/// plaintext bytes `skip..plain_end` to `out`, so a caller fetching in rounds
/// passes what it already wrote as `skip` and `out` sees each byte once.
///
/// `have` is a whole number of stripes, or the whole payload. A prefix can't
/// be checked against the payload hash: the caller checks `footer` against
/// the coordinator's record, and a wrong byte in the pieces surfaces as
/// [`Error::Decrypt`] (every segment carries its own tag).
///
/// Returns how far the plaintext got, at most `plain_end`. Less means the
/// prefix ran out (fetch more), or, with the whole payload, that the block
/// is shorter.
#[allow(clippy::too_many_arguments)]
pub fn decode_prefix<R: Read, W: Write + ?Sized>(
    master: &MasterKey,
    footer: &Footer,
    readers: Vec<(u8, R)>,
    have: u64,
    skip: u64,
    plain_end: u64,
    out: &mut W,
) -> Result<u64> {
    check_ten(&readers)?;
    let stripe = footer.stripe_len as u64;
    if have > footer.payload_len || (have < footer.payload_len && have % stripe != 0) {
        return Err(Error::Options("a prefix must be whole stripes or the whole payload".into()));
    }
    // What the prefix holds: whole stripe rows of ciphertext.
    let mut avail = footer.clone();
    if have < footer.payload_len {
        avail.sealed_len = have / stripe * DATA_SHARDS as u64 * stripe;
    }

    let cipher = XChaCha20Poly1305::new(&master.block_key(&footer.block_id));
    let unstriper = Unstriper::new(buffered(readers, footer), &avail);
    let mut opener =
        Opener::new(cipher, &footer.nonce_prefix, aad(&footer.block_id), unstriper, footer.sealed_len);
    opener.avail_left = avail.sealed_len;
    let zstd = zstd::stream::read::Decoder::new(opener)?;
    copy_out(zstd, 0, skip, plain_end, out)
}

/// Payload bytes `start..end` of each piece that hold compressed bytes
/// `z_start..z_end` of a block's zstd stream: the whole 64 KiB segments
/// that hold them, in whole stripe rows. `end` can run past the payload
/// for a range at the block's end; cut it to the payload's length.
pub fn range_for(stripe_len: u32, z_start: u64, z_end: u64) -> (u64, u64) {
    let (seg, sealed_seg) = (SEGMENT_LEN as u64, (SEGMENT_LEN + TAG_LEN) as u64);
    let row = DATA_SHARDS as u64 * stripe_len as u64;
    let s0 = z_start / seg * sealed_seg;
    let s1 = z_end.max(z_start + 1).div_ceil(seg) * sealed_seg;
    (s0 / row * stripe_len as u64, s1.div_ceil(row) * stripe_len as u64)
}

/// Seekable blocks (docs/research/seekable-blocks.md): rebuilds plaintext
/// from the zstd frame starting at compressed byte `z` (plaintext `p`),
/// given payload bytes `rows` of 10 pieces (from [`range_for`], cut to the
/// payload), and writes plaintext bytes `skip.max(p)..plain_end` to `out`.
///
/// As with [`decode_prefix`], the caller checks `footer` against the
/// coordinator's record, and a wrong byte surfaces as [`Error::Decrypt`].
/// Returns how far the plaintext got, at most `plain_end`; less means the
/// range ran out first.
#[allow(clippy::too_many_arguments)]
pub fn decode_range<R: Read, W: Write + ?Sized>(
    master: &MasterKey,
    footer: &Footer,
    readers: Vec<(u8, R)>,
    rows: (u64, u64),
    (z, p): (u64, u64),
    skip: u64,
    plain_end: u64,
    out: &mut W,
) -> Result<u64> {
    check_ten(&readers)?;
    let stripe = footer.stripe_len as u64;
    let row = DATA_SHARDS as u64 * stripe;
    let (start, end) = rows;
    if start >= end || start % stripe != 0 || end > footer.payload_len || (end < footer.payload_len && end % stripe != 0) {
        return Err(Error::Options("a range must be whole stripes within the payload".into()));
    }
    // The sealed bytes the rows hold, and where the frame's segment starts.
    let seg = z / SEGMENT_LEN as u64;
    let s0 = seg * (SEGMENT_LEN + TAG_LEN) as u64;
    let first_row = start / stripe;
    let avail_end = if end == footer.payload_len { footer.sealed_len } else { (end / stripe * row).min(footer.sealed_len) };
    if s0 < first_row * row || s0 >= avail_end {
        return Err(Error::Options("the range doesn't hold the frame's start".into()));
    }

    let cipher = XChaCha20Poly1305::new(&master.block_key(&footer.block_id));
    let mut unstriper = Unstriper::new(buffered(readers, footer), footer);
    unstriper.start_at_row(first_row, footer);
    discard(&mut unstriper, s0 - first_row * row)?;
    let mut opener =
        Opener::new(cipher, &footer.nonce_prefix, aad(&footer.block_id), unstriper, footer.sealed_len - s0);
    opener.position = u32::try_from(seg).map_err(|_| Error::Options("segment out of range".into()))?;
    opener.avail_left = avail_end - s0;
    // The end of the frame before this one.
    discard(&mut opener, z - seg * SEGMENT_LEN as u64)?;
    let zstd = zstd::stream::read::Decoder::new(opener)?;
    copy_out(zstd, p, skip, plain_end, out)
}

fn check_ten<R>(readers: &[(u8, R)]) -> Result<()> {
    let mut indices: Vec<u8> = readers.iter().map(|(i, _)| *i).collect();
    indices.sort_unstable();
    indices.dedup();
    if readers.len() != DATA_SHARDS || indices.len() != DATA_SHARDS || indices.iter().any(|&i| i as usize >= TOTAL_SHARDS) {
        return Err(Error::Options(format!("need {DATA_SHARDS} distinct pieces")));
    }
    Ok(())
}

fn buffered<R: Read>(readers: Vec<(u8, R)>, footer: &Footer) -> Vec<(usize, BufReader<R>)> {
    let buf_len = read_buf_len(footer);
    let mut readers: Vec<(usize, BufReader<R>)> =
        readers.into_iter().map(|(i, r)| (i as usize, BufReader::with_capacity(buf_len, r))).collect();
    readers.sort_by_key(|(i, _)| *i);
    readers
}

/// Reads and drops `n` bytes; a range that ends first is a caller's mistake.
fn discard<R: Read>(r: &mut R, n: u64) -> Result<()> {
    let got = io::copy(&mut r.take(n), &mut io::sink()).map_err(from_io)?;
    if got < n {
        return Err(Error::Options("the range ended before the frame's start".into()));
    }
    Ok(())
}

/// Writes plaintext `skip..plain_end` from a decoder positioned at
/// plaintext `pos`, stopping early where the fetched bytes run out.
fn copy_out<R: Read, W: Write + ?Sized>(mut zstd: R, mut pos: u64, skip: u64, plain_end: u64, out: &mut W) -> Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    while pos < plain_end {
        let want = (plain_end - pos).min(buf.len() as u64) as usize;
        let n = match zstd.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.get_ref().is_some_and(|inner| inner.is::<PrefixEnd>()) => break,
            Err(e) => return Err(from_io(e)),
        };
        let end = pos + n as u64;
        if end > skip {
            let from = skip.saturating_sub(pos) as usize;
            out.write_all(&buf[from..n])?;
        }
        pos = end;
    }
    out.flush()?;
    Ok(pos)
}

/// Carried through zstd's reader when a prefix runs out (see [`decode_prefix`]).
#[derive(Debug)]
struct PrefixEnd;

impl std::fmt::Display for PrefixEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("end of the fetched prefix")
    }
}

impl std::error::Error for PrefixEnd {}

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
/// from several blocks were mixed in, or a piece's footer was changed (its
/// shared fields, security audit run 2, R2-F1), the most common block and
/// footer win, whatever order the pieces came in; on a tie, the first.
pub(crate) fn gather<R: Read + Seek>(pieces: Vec<R>) -> Result<Gathered<R>> {
    let mut rejected = Vec::new();
    let mut valid = Vec::new();
    for (pos, mut r) in pieces.into_iter().enumerate() {
        match verify_piece(&mut r) {
            Ok(f) => valid.push((pos, f, r)),
            Err(e) => rejected.push((pos, e.to_string())),
        }
    }

    let mut counts: HashMap<SharedFields, usize> = HashMap::new();
    for (_, f, _) in &valid {
        *counts.entry(f.shared()).or_default() += 1;
    }
    let most = counts.values().copied().max().unwrap_or(0);
    let Some(reference) = valid.iter().map(|(_, f, _)| f).find(|f| counts[&f.shared()] == most).cloned() else {
        return Err(Error::NotEnoughPieces { have: 0, need: DATA_SHARDS });
    };
    let block_id = reference.block_id;

    let mut slots: Vec<Option<R>> = (0..TOTAL_SHARDS).map(|_| None).collect();
    for (pos, f, r) in valid {
        if f.block_id != block_id {
            rejected.push((pos, "belongs to a different block".into()));
        } else if f.shared() != reference.shared() {
            rejected.push((pos, "its footer disagrees with the block's other pieces".into()));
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

    /// For readers that start at stripe row `row` of the payload.
    pub(crate) fn start_at_row(&mut self, row: u64, f: &Footer) {
        let full = full_stripes(f.sealed_len, f.stripe_len);
        self.full_left = full.saturating_sub(row);
        self.sealed_left = f.sealed_len.saturating_sub(row * DATA_SHARDS as u64 * f.stripe_len as u64);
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

/// Decrypts the STREAM segments written by `Sealer`, from segment
/// `position` on (0 unless reading from the middle of a block). The final
/// segment is the one that ends exactly where `remaining` runs out.
pub(crate) struct Opener<R: Read> {
    stream: StreamBE32<XChaCha20Poly1305>,
    position: u32,
    done: bool,
    inner: R,
    aad: [u8; 17],
    remaining: u64,
    /// Sealed bytes `inner` can supply: less than `remaining` for a prefix,
    /// which ends before a segment that isn't wholly there.
    avail_left: u64,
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
            stream: StreamBE32::from_aead(cipher, GenericArray::from_slice(nonce_prefix)),
            position: 0,
            done: false,
            inner,
            aad,
            remaining: sealed_len,
            avail_left: sealed_len,
            seg: Vec::with_capacity(SEGMENT_LEN + TAG_LEN),
            plain: Vec::new(),
            pos: 0,
        }
    }

    fn next_segment(&mut self) -> io::Result<bool> {
        if self.done {
            return Ok(false);
        }
        let full = (SEGMENT_LEN + TAG_LEN) as u64;
        let last = self.remaining <= full;
        let n = if last { self.remaining } else { full } as usize;
        if n < TAG_LEN {
            return Err(io::Error::other(DecryptFailed));
        }
        if n as u64 > self.avail_left {
            return Err(io::Error::other(PrefixEnd));
        }
        self.seg.resize(n, 0);
        self.inner.read_exact(&mut self.seg)?;
        self.remaining -= n as u64;
        self.avail_left -= n as u64;

        let payload = Payload { msg: &self.seg, aad: &self.aad };
        self.plain = self.stream.decrypt(self.position, last, payload).map_err(|_| io::Error::other(DecryptFailed))?;
        if last {
            self.done = true;
        } else {
            self.position = self.position.checked_add(1).ok_or_else(|| io::Error::other(DecryptFailed))?;
        }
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
    use std::collections::HashSet;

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

    /// A block of ~3.5 MB (compressible text with incompressible runs) in
    /// small stripes, so prefixes cross many stripe rows and AEAD segments.
    fn small_block(key: &MasterKey) -> (Vec<u8>, Vec<Vec<u8>>, Footer) {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect()
        };
        let mut plain = Vec::new();
        for i in 0..40_000u32 {
            plain.extend_from_slice(format!("line {i} of a test file, fairly compressible\n").as_bytes());
            if i % 4_000 == 0 {
                plain.extend(noise(150_000 + i as usize));
            }
        }
        let opts = crate::EncodeOptions { stripe_len: 4096, ..Default::default() };
        let (_, pieces) = crate::encode_block(key, &mut &plain[..], vec![Vec::new(); TOTAL_SHARDS], &opts).unwrap();
        let tail: [u8; crate::piece::FOOTER_LEN] = pieces[0][pieces[0].len() - crate::piece::FOOTER_LEN..].try_into().unwrap();
        (plain, pieces, Footer::from_bytes(&tail).unwrap())
    }

    fn prefix_of(pieces: &[Vec<u8>], indices: impl Iterator<Item = usize>, have: u64) -> Vec<(u8, &[u8])> {
        indices.map(|i| (i as u8, &pieces[i][..have as usize])).collect()
    }

    /// Every prefix decodes to exactly the start of the block, further for
    /// longer prefixes, and the whole payload to all of it; with data pieces
    /// and with parity in their place.
    #[test]
    fn prefixes_decode_to_the_start_of_the_block() {
        let key = MasterKey::generate();
        let (plain, pieces, f) = small_block(&key);
        assert!(f.payload_len > 40 * f.stripe_len as u64, "the test needs many stripe rows");
        for lost in [0usize, 6] {
            let mut last = 0;
            let mut have = 0;
            loop {
                let have_now = have.min(f.payload_len);
                let mut out = Vec::new();
                let got = decode_prefix(&key, &f, prefix_of(&pieces, lost..lost + DATA_SHARDS, have_now), have_now, 0, u64::MAX, &mut out)
                    .unwrap();
                assert_eq!(out, plain[..got as usize], "have {have_now}, lost {lost}");
                assert!(got >= last, "longer prefixes reach further");
                last = got;
                if have_now == f.payload_len {
                    assert_eq!(got, plain.len() as u64);
                    break;
                }
                have += 3 * f.stripe_len as u64;
            }
        }
    }

    /// Rounds: each round decodes from the start and writes only what's new,
    /// stopping at `plain_end`.
    #[test]
    fn rounds_write_each_byte_once() {
        let key = MasterKey::generate();
        let (plain, pieces, f) = small_block(&key);
        let stripe = f.stripe_len as u64;
        let plain_end = plain.len() as u64 * 2 / 3;
        let (mut out, mut done, mut have) = (Vec::new(), 0u64, 0u64);
        while done < plain_end {
            have = (have + 7 * stripe).min(f.payload_len);
            done = decode_prefix(&key, &f, prefix_of(&pieces, 0..DATA_SHARDS, have), have, done, plain_end, &mut out).unwrap();
        }
        assert_eq!(done, plain_end);
        assert_eq!(out, plain[..plain_end as usize]);
        assert!(have < f.payload_len, "two thirds of the block needs less than the whole payload");
    }

    /// A wrong byte in a prefix can't come out as plaintext.
    #[test]
    fn a_tampered_prefix_fails_to_decrypt() {
        let key = MasterKey::generate();
        let (_, mut pieces, f) = small_block(&key);
        let have = 20 * f.stripe_len as u64;
        pieces[3][100] ^= 1;
        let r = decode_prefix(&key, &f, prefix_of(&pieces, 0..DATA_SHARDS, have), have, 0, u64::MAX, &mut Vec::new());
        assert!(matches!(r, Err(Error::Decrypt)), "{r:?}");
        // Also through a parity rebuild.
        let r = decode_prefix(&key, &f, prefix_of(&pieces, 3..13, have), have, 0, u64::MAX, &mut Vec::new());
        assert!(matches!(r, Err(Error::Decrypt)), "{r:?}");
    }

    /// A wrong byte further in fails only when its segment is reached: what
    /// was written before the error is a correct start of the block, so a
    /// caller counting bytes at its writer can carry on from there.
    #[test]
    fn a_failure_part_way_leaves_a_correct_start() {
        let key = MasterKey::generate();
        let (plain, mut pieces, f) = small_block(&key);
        let have = 30 * f.stripe_len as u64;
        // Row 12 of piece 3: sealed byte ~12 x 40,960 + 3 x 4,096, in segment 7.
        pieces[3][12 * f.stripe_len as usize + 10] ^= 1;
        let mut out = Vec::new();
        let r = decode_prefix(&key, &f, prefix_of(&pieces, 0..DATA_SHARDS, have), have, 0, u64::MAX, &mut out);
        assert!(matches!(r, Err(Error::Decrypt)), "{r:?}");
        assert!(!out.is_empty(), "segments before the bad one were written");
        assert_eq!(out, plain[..out.len()]);
    }

    /// A file's place in a framed block: plaintext `start..end`, its frame's
    /// start `(z, p)`, and the flush point after it.
    struct Placed {
        start: u64,
        end: u64,
        frame: (u64, u64),
        z_end: u64,
    }

    /// A block written the seekable way: frames cut at file boundaries once
    /// they hold 200 KB (and inside big files), a flush point after each
    /// file. Small stripes, so ranges cross rows and segments straddle them.
    fn framed_block(key: &MasterKey) -> (Vec<u8>, Vec<Vec<u8>>, Footer, Vec<Placed>) {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect()
        };
        let opts = crate::EncodeOptions { stripe_len: 4096, ..Default::default() };
        let mut w = crate::BlockWriter::new(key, vec![Vec::new(); TOTAL_SHARDS], &opts).unwrap();
        let (mut plain, mut placed, mut frame) = (Vec::new(), Vec::new(), (0u64, 0u64));
        for i in 0..400u32 {
            let file: Vec<u8> = match i % 50 {
                7 => noise(700_000),
                // Text that also repeats an earlier file, so frames lose history.
                13 => plain[..plain.len().min(300_000)].to_vec(),
                _ => (0..(i * 37 % 900) + 1).flat_map(|j| format!("file {i} line {j}\n").into_bytes()).collect(),
            };
            let start = plain.len() as u64;
            let mut first = None;
            for chunk in file.chunks(100_000) {
                if w.plain_len() - frame.1 >= 200_000 {
                    frame = (w.cut_frame().unwrap(), w.plain_len());
                }
                first.get_or_insert(frame);
                w.write_all(chunk).unwrap();
            }
            plain.extend_from_slice(&file);
            let z_end = w.flush_point().unwrap();
            placed.push(Placed { start, end: plain.len() as u64, frame: first.unwrap(), z_end });
        }
        let (_, pieces) = w.finish().unwrap();
        let tail: [u8; crate::piece::FOOTER_LEN] = pieces[0][pieces[0].len() - crate::piece::FOOTER_LEN..].try_into().unwrap();
        (plain, pieces, Footer::from_bytes(&tail).unwrap(), placed)
    }

    fn rows_of(pieces: &[Vec<u8>], indices: impl Iterator<Item = usize>, (s, e): (u64, u64)) -> Vec<(u8, &[u8])> {
        indices.map(|i| (i as u8, &pieces[i][s as usize..e as usize])).collect()
    }

    /// Older readers see one stream: a framed block decodes whole and by
    /// prefix exactly as before.
    #[test]
    fn a_framed_block_decodes_from_the_start_as_one_stream() {
        let key = MasterKey::generate();
        let (plain, pieces, f, placed) = framed_block(&key);
        assert!(placed.iter().map(|p| p.frame).collect::<HashSet<_>>().len() > 20, "the test needs many frames");
        let mut out = Vec::new();
        decode_block(&key, pieces.iter().map(|p| io::Cursor::new(p.clone())).collect(), &mut out).unwrap();
        assert_eq!(out, plain);
        for have in [10 * f.stripe_len as u64, f.payload_len / 2 / f.stripe_len as u64 * f.stripe_len as u64, f.payload_len] {
            let mut out = Vec::new();
            let got = decode_prefix(&key, &f, prefix_of(&pieces, 0..DATA_SHARDS, have), have, 0, u64::MAX, &mut out).unwrap();
            assert_eq!(out, plain[..got as usize]);
        }
    }

    /// Every file reads back from only the rows between its frame's start
    /// and its flush point, with data pieces and with parity in their place.
    #[test]
    fn each_file_decodes_from_its_frame_alone() {
        let key = MasterKey::generate();
        let (plain, pieces, f, placed) = framed_block(&key);
        let mut fetched = 0;
        for (n, file) in placed.iter().enumerate() {
            let (s, e) = range_for(f.stripe_len, file.frame.0, file.z_end);
            let rows = (s, e.min(f.payload_len));
            fetched += rows.1 - rows.0;
            let lost = if n % 3 == 0 { 6 } else { 0 };
            let mut out = Vec::new();
            let got = decode_range(&key, &f, rows_of(&pieces, lost..lost + DATA_SHARDS, rows), rows, file.frame, file.start, file.end, &mut out)
                .unwrap_or_else(|e| panic!("file {n}: {e}"));
            assert_eq!(got, file.end, "file {n} reached its end");
            assert_eq!(out, plain[file.start as usize..file.end as usize], "file {n}");
        }
        assert!(fetched < placed.len() as u64 * f.payload_len / 8, "files read far less than the whole block");
    }

    /// A range must hold the frame's start; a wrong byte inside is caught.
    #[test]
    fn a_range_is_checked_and_a_tampered_one_fails() {
        let key = MasterKey::generate();
        let (_, mut pieces, f, placed) = framed_block(&key);
        let file = placed.iter().find(|p| p.frame.0 > 300_000).unwrap();
        let (s, e) = range_for(f.stripe_len, file.frame.0, file.z_end);
        let rows = (s, e.min(f.payload_len));
        let later = (rows.0 + 2 * f.stripe_len as u64, rows.1 + 2 * f.stripe_len as u64);
        let r = decode_range(&key, &f, rows_of(&pieces, 0..DATA_SHARDS, later), later, file.frame, 0, file.end, &mut Vec::new());
        assert!(r.is_err(), "rows after the frame's start");
        let odd = (rows.0 + 2, rows.1);
        let r = decode_range(&key, &f, rows_of(&pieces, 0..DATA_SHARDS, odd), odd, file.frame, 0, file.end, &mut Vec::new());
        assert!(r.is_err(), "not whole stripes");
        // The first sealed byte of the frame's segment (bytes before it in
        // its row belong to the segment before, which isn't read).
        let (stripe, row) = (f.stripe_len as u64, 10 * f.stripe_len as u64);
        let s0 = file.frame.0 / SEGMENT_LEN as u64 * (SEGMENT_LEN + TAG_LEN) as u64;
        pieces[(s0 % row / stripe) as usize][(s0 / row * stripe + s0 % stripe) as usize] ^= 1;
        let r = decode_range(&key, &f, rows_of(&pieces, 0..DATA_SHARDS, rows), rows, file.frame, 0, file.end, &mut Vec::new());
        assert!(matches!(r, Err(Error::Decrypt)), "{r:?}");
    }

    #[test]
    fn ranges_cover_whole_segments_in_whole_rows() {
        let row = 10 * 65_536u64;
        assert_eq!(range_for(65_536, 0, 1), (0, 65_536));
        // The second segment starts at sealed byte 65,552, still row 0.
        assert_eq!(range_for(65_536, 65_536, 65_537), (0, 65_536));
        // Segment 9 runs past row 0 (ends at 655,520 + 16 bytes over a row).
        assert_eq!(range_for(65_536, 9 * 65_536, 9 * 65_536 + 10), (0, 2 * 65_536));
        // Segment 10 starts at sealed 655,520, in row 0; segment 20 in row 1.
        assert_eq!(range_for(65_536, 20 * 65_536, 20 * 65_536 + 1).0, 20 * 65_552 / row * 65_536);
    }

    #[test]
    fn prefixes_must_be_whole_stripes_of_ten_pieces() {
        let key = MasterKey::generate();
        let (_, pieces, f) = small_block(&key);
        let odd = f.stripe_len as u64 + 2;
        assert!(decode_prefix(&key, &f, prefix_of(&pieces, 0..DATA_SHARDS, odd), odd, 0, 1, &mut Vec::new()).is_err());
        let s = f.stripe_len as u64;
        assert!(decode_prefix(&key, &f, prefix_of(&pieces, 0..9, s), s, 0, 1, &mut Vec::new()).is_err());
        let twice: Vec<(u8, &[u8])> = (0..10).map(|i| ((i % 9) as u8, &pieces[i][..s as usize])).collect();
        assert!(decode_prefix(&key, &f, twice, s, 0, 1, &mut Vec::new()).is_err());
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

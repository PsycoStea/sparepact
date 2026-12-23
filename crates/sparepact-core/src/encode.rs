use std::io::{self, Read, Write};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Payload, generic_array::GenericArray, stream::EncryptorBE32},
};

use crate::{
    Error, Result,
    error::from_io,
    keys::{MasterKey, random_bytes},
    piece::{Footer, NONCE_PREFIX_LEN},
    suite::{DATA_SHARDS, DEFAULT_STRIPE_LEN, DEFAULT_ZSTD_LEVEL, PARITY_SHARDS, SEGMENT_LEN, SUITE_V1, TOTAL_SHARDS},
};

#[derive(Clone, Debug)]
pub struct EncodeOptions {
    /// Bytes each piece receives per stripe. Must be even.
    pub stripe_len: u32,
    pub zstd_level: i32,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self { stripe_len: DEFAULT_STRIPE_LEN, zstd_level: DEFAULT_ZSTD_LEVEL }
    }
}

#[derive(Clone, Debug)]
pub struct BlockInfo {
    pub block_id: [u8; 16],
    /// Plaintext bytes read from the input.
    pub plain_len: u64,
    /// Ciphertext bytes (after compression and encryption, before padding).
    pub sealed_len: u64,
    /// Size of each piece including its footer.
    pub piece_len: u64,
    /// BLAKE3 of each piece's payload, in index order: the roots the
    /// coordinator stores for storage checks.
    pub piece_hashes: Vec<blake3::Hash>,
    /// Digest of what the 16 footers have in common
    /// ([`crate::piece::SharedFields::digest`]).
    pub footer_digest: blake3::Hash,
}

/// Reads all of `input` as one block and streams it into 16 pieces, one per
/// sink (indices 0..10 data, 10..16 parity). Callers bound the block size by
/// passing e.g. `reader.take(DEFAULT_BLOCK_LEN)`.
///
/// Returns the block's details and the sinks, each now holding a complete piece.
pub fn encode_block<R: Read, W: Write>(
    master: &MasterKey,
    input: &mut R,
    sinks: Vec<W>,
    opts: &EncodeOptions,
) -> Result<(BlockInfo, Vec<W>)> {
    let mut writer = BlockWriter::new(master, sinks, opts)?;
    io::copy(input, &mut writer).map_err(from_io)?;
    writer.finish()
}

/// Push-style block encoder: write plaintext into it in as many calls as
/// convenient, then [`finish`](BlockWriter::finish). The block's ID is chosen
/// up front, so callers can record where data will live before the block is
/// complete.
///
/// A block is one zstd stream of one or more frames. [`cut_frame`] starts a
/// new frame, which decodes without the bytes before it, and
/// [`flush_point`] makes everything written so far decodable from the
/// compressed bytes up to it (docs/research/seekable-blocks.md). Readers
/// that decode from the start see one stream either way.
///
/// [`cut_frame`]: BlockWriter::cut_frame
/// [`flush_point`]: BlockWriter::flush_point
pub struct BlockWriter<W: Write> {
    /// `None` only if cutting a frame failed part way.
    zstd: Option<zstd::stream::write::Encoder<'static, Sealer<Striper<W>>>>,
    zstd_level: i32,
    block_id: [u8; 16],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    stripe_len: u32,
    plain_len: u64,
}

impl<W: Write> BlockWriter<W> {
    pub fn new(master: &MasterKey, sinks: Vec<W>, opts: &EncodeOptions) -> Result<Self> {
        if sinks.len() != TOTAL_SHARDS {
            return Err(Error::Options(format!("need {TOTAL_SHARDS} sinks, got {}", sinks.len())));
        }
        if opts.stripe_len == 0 || opts.stripe_len % 2 != 0 {
            return Err(Error::Options("stripe_len must be even and non-zero".into()));
        }
        let block_id: [u8; 16] = random_bytes();
        let nonce_prefix: [u8; NONCE_PREFIX_LEN] = random_bytes();
        let cipher = XChaCha20Poly1305::new(&master.block_key(&block_id));
        let striper = Striper::new(sinks, opts.stripe_len as usize);
        let sealer = Sealer::new(cipher, &nonce_prefix, aad(&block_id), striper);
        let zstd = zstd::stream::write::Encoder::new(sealer, opts.zstd_level)?;
        Ok(Self { zstd: Some(zstd), zstd_level: opts.zstd_level, block_id, nonce_prefix, stripe_len: opts.stripe_len, plain_len: 0 })
    }

    pub fn block_id(&self) -> [u8; 16] {
        self.block_id
    }

    /// Plaintext bytes written so far: the offset the next write lands at.
    pub fn plain_len(&self) -> u64 {
        self.plain_len
    }

    fn zstd(&mut self) -> io::Result<&mut zstd::stream::write::Encoder<'static, Sealer<Striper<W>>>> {
        self.zstd.as_mut().ok_or_else(|| io::Error::other("block writer failed earlier"))
    }

    /// Ends the current zstd block: everything written so far decodes from
    /// the compressed stream's bytes before the returned position, without
    /// the rest of the frame.
    pub fn flush_point(&mut self) -> Result<u64> {
        let zstd = self.zstd()?;
        zstd.flush()?;
        Ok(zstd.get_ref().written)
    }

    /// Ends the current zstd frame. What's written next starts a new frame
    /// at the returned compressed position, which decodes on its own.
    pub fn cut_frame(&mut self) -> Result<u64> {
        let sealer = self.zstd.take().ok_or_else(|| io::Error::other("block writer failed earlier"))?.finish()?;
        let at = sealer.written;
        self.zstd = Some(zstd::stream::write::Encoder::new(sealer, self.zstd_level)?);
        Ok(at)
    }

    pub fn finish(mut self) -> Result<(BlockInfo, Vec<W>)> {
        let zstd = self.zstd.take().ok_or_else(|| io::Error::other("block writer failed earlier"))?;
        let (striper, sealed_len) = zstd.finish()?.finish()?;
        let (mut sinks, hashes, payload_len) = striper.finish()?;
        let mut footer_digest = None;
        for (i, sink) in sinks.iter_mut().enumerate() {
            let footer = Footer {
                suite: SUITE_V1,
                index: i as u8,
                data_shards: DATA_SHARDS as u8,
                parity_shards: PARITY_SHARDS as u8,
                stripe_len: self.stripe_len,
                block_id: self.block_id,
                nonce_prefix: self.nonce_prefix,
                sealed_len,
                payload_len,
                payload_hash: hashes[i],
            };
            footer_digest.get_or_insert_with(|| footer.shared().digest());
            sink.write_all(&footer.to_bytes())?;
            sink.flush()?;
        }
        let info = BlockInfo {
            block_id: self.block_id,
            plain_len: self.plain_len,
            sealed_len,
            piece_len: payload_len + crate::piece::FOOTER_LEN as u64,
            piece_hashes: hashes,
            footer_digest: footer_digest.ok_or_else(|| io::Error::other("no pieces to write"))?,
        };
        Ok((info, sinks))
    }
}

impl<W: Write> Write for BlockWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.zstd()?.write(data)?;
        self.plain_len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Nothing is final until `finish`.
        Ok(())
    }
}

/// Associated data bound into every segment: suite + block ID. Pieces or
/// segments moved between blocks fail to decrypt.
pub(crate) fn aad(block_id: &[u8; 16]) -> [u8; 17] {
    let mut a = [0u8; 17];
    a[0] = SUITE_V1;
    a[1..].copy_from_slice(block_id);
    a
}

/// Encrypts a byte stream in `SEGMENT_LEN` segments (STREAM construction). A
/// full buffer is only sealed as "next" once more data arrives, so the final
/// segment, possibly full and possibly empty, is always sealed as "last".
pub(crate) struct Sealer<W: Write> {
    enc: Option<EncryptorBE32<XChaCha20Poly1305>>,
    buf: Vec<u8>,
    aad: [u8; 17],
    out: W,
    sealed_len: u64,
    /// Bytes taken in: the position in the compressed stream.
    written: u64,
}

impl<W: Write> Sealer<W> {
    pub(crate) fn new(cipher: XChaCha20Poly1305, nonce_prefix: &[u8; NONCE_PREFIX_LEN], aad: [u8; 17], out: W) -> Self {
        Self {
            enc: Some(EncryptorBE32::from_aead(cipher, GenericArray::from_slice(nonce_prefix))),
            buf: Vec::with_capacity(SEGMENT_LEN),
            aad,
            out,
            sealed_len: 0,
            written: 0,
        }
    }

    fn seal_next(&mut self) -> io::Result<()> {
        let enc = self.enc.as_mut().expect("sealer used after finish");
        let ct = enc
            .encrypt_next(Payload { msg: &self.buf, aad: &self.aad })
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.out.write_all(&ct)?;
        self.sealed_len += ct.len() as u64;
        self.buf.clear();
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<(W, u64)> {
        let enc = self.enc.take().expect("sealer finished twice");
        let ct = enc
            .encrypt_last(Payload { msg: &self.buf, aad: &self.aad })
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.out.write_all(&ct)?;
        self.sealed_len += ct.len() as u64;
        Ok((self.out, self.sealed_len))
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            if self.buf.len() == SEGMENT_LEN {
                self.seal_next()?;
            }
            let n = (SEGMENT_LEN - self.buf.len()).min(rest.len());
            self.buf.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        self.written += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Partial segments are only sealed at `finish`.
        Ok(())
    }
}

/// Collects ciphertext into stripes of `DATA_SHARDS × stripe_len` bytes, then
/// Reed-Solomon encodes each stripe and appends one shard to each piece.
pub(crate) struct Striper<W: Write> {
    sinks: Vec<W>,
    hashers: Vec<blake3::Hasher>,
    buf: Vec<u8>,
    stripe_len: usize,
    payload_len: u64,
}

impl<W: Write> Striper<W> {
    pub(crate) fn new(sinks: Vec<W>, stripe_len: usize) -> Self {
        Self {
            hashers: (0..sinks.len()).map(|_| blake3::Hasher::new()).collect(),
            sinks,
            buf: Vec::with_capacity(DATA_SHARDS * stripe_len),
            stripe_len,
            payload_len: 0,
        }
    }

    fn flush_stripe(&mut self, shard_len: usize) -> io::Result<()> {
        self.buf.resize(shard_len * DATA_SHARDS, 0);
        let recovery = reed_solomon_simd::encode(DATA_SHARDS, PARITY_SHARDS, self.buf.chunks(shard_len))
            .map_err(io::Error::other)?;
        let shards = self.buf.chunks(shard_len).chain(recovery.iter().map(Vec::as_slice));
        for (i, shard) in shards.enumerate() {
            self.sinks[i].write_all(shard)?;
            self.hashers[i].update(shard);
        }
        self.payload_len += shard_len as u64;
        self.buf.clear();
        Ok(())
    }

    /// Pads and writes the final partial stripe, if any.
    pub(crate) fn finish(mut self) -> io::Result<(Vec<W>, Vec<blake3::Hash>, u64)> {
        if !self.buf.is_empty() {
            let shard_len = self.buf.len().div_ceil(DATA_SHARDS).next_multiple_of(2);
            self.flush_stripe(shard_len)?;
        }
        let hashes = self.hashers.iter().map(blake3::Hasher::finalize).collect();
        Ok((self.sinks, hashes, self.payload_len))
    }
}

impl<W: Write> Write for Striper<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let cap = DATA_SHARDS * self.stripe_len;
        let mut rest = data;
        while !rest.is_empty() {
            let n = (cap - self.buf.len()).min(rest.len());
            self.buf.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if self.buf.len() == cap {
                self.flush_stripe(self.stripe_len)?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

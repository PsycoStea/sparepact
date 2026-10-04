//! The piece protocol over iroh (ALPN `sparepact/piece/0`): owners store
//! pieces on donors and fetch them back.
//!
//! Each request is one bidirectional stream:
//!
//! ```text
//! request:  op (1 byte) | header length (u32 LE) | header JSON | [piece bytes for STORE]
//! response: reply length (u32 LE) | reply JSON | [piece bytes for FETCH]
//! ```
//!
//! A donor streams an incoming piece to a temp file, checks it fully
//! (`verify_piece`: footer, payload hash, length) against what the owner
//! claimed, and only then moves it into place and signs a receipt. Storing
//! the same piece twice is harmless.
//!
//! v0 limitation (LAN alpha): any iroh peer may STORE within the donor's
//! quota and FETCH any piece it can name. Pieces are encrypted and block IDs
//! are random 128-bit values, but before the network is exposed, STORE needs
//! coordinator-signed placement tickets and FETCH needs owner authentication.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sparepact_core::{keys::random_bytes, piece::verify_piece, suite::TOTAL_SHARDS};
use sparepact_protocol::{auth::DeviceKey, is_hex_id};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
};

pub const PIECE_ALPN: &[u8] = b"sparepact/piece/0";
const OP_STORE: u8 = 1;
const OP_FETCH: u8 = 2;
const MAX_FRAME: usize = 64 * 1024;
const MAX_PIECE: u64 = 1 << 30;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreHeader {
    pub block_id: String,
    pub index: u8,
    /// BLAKE3 of the payload (hex), as recorded in the piece's footer.
    pub piece_hash: String,
    /// Whole piece file: payload + footer.
    pub piece_len: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FetchHeader {
    block_id: String,
    index: u8,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Reply {
    error: Option<String>,
    receipt: Option<String>,
    len: Option<u64>,
}

async fn write_frame<T: Serialize>(send: &mut SendStream, v: &T) -> Result<()> {
    let bytes = serde_json::to_vec(v)?;
    send.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

async fn read_frame<T: DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        bail!("frame of {len} bytes is too large");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

fn check_addr(block_id: &str, index: u8) -> Result<()> {
    if !is_hex_id(block_id, 16) || index as usize >= TOTAL_SHARDS {
        bail!("invalid piece address");
    }
    Ok(())
}

/// Pieces this device holds for others, under `<dir>/<block>/<index>.piece`,
/// within a quota of `offered` bytes.
pub struct PieceStore {
    dir: PathBuf,
    offered: u64,
    /// Bytes stored plus bytes reserved by uploads in progress.
    used: Mutex<u64>,
    key: DeviceKey,
}

impl PieceStore {
    pub fn open(dir: PathBuf, offered: u64, key: DeviceKey) -> Result<Self> {
        std::fs::create_dir_all(dir.join(".tmp"))?;
        let mut used = 0;
        for block in std::fs::read_dir(&dir)? {
            let block = block?.path();
            if block.is_dir() && block.file_name().is_some_and(|n| n != ".tmp") {
                for p in std::fs::read_dir(&block)? {
                    used += p?.metadata()?.len();
                }
            }
        }
        // Leftovers of interrupted uploads.
        for t in std::fs::read_dir(dir.join(".tmp"))? {
            let _ = std::fs::remove_file(t?.path());
        }
        Ok(Self { dir, offered, used: Mutex::new(used), key })
    }

    pub fn used(&self) -> u64 {
        *self.used.lock().unwrap()
    }

    pub fn free(&self) -> u64 {
        self.offered.saturating_sub(self.used())
    }

    fn path(&self, block_id: &str, index: u8) -> PathBuf {
        self.dir.join(block_id).join(format!("{index:02}.piece"))
    }

    fn reserve(&self, n: u64) -> bool {
        let mut used = self.used.lock().unwrap();
        if *used + n > self.offered {
            return false;
        }
        *used += n;
        true
    }

    fn release(&self, n: u64) {
        let mut used = self.used.lock().unwrap();
        *used = used.saturating_sub(n);
    }

    /// Deletes a piece (on the coordinator's instruction). Missing is fine.
    pub fn delete(&self, block_id: &str, index: u8) -> Result<()> {
        check_addr(block_id, index)?;
        let path = self.path(block_id, index);
        match std::fs::metadata(&path) {
            Ok(m) => {
                std::fs::remove_file(&path)?;
                self.release(m.len());
                let _ = std::fs::remove_dir(path.parent().unwrap()); // only if now empty
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Storage check: bytes `offset..offset+len` of a held piece's payload
    /// with the bao proof linking them to the piece hash (DESIGN.md §5). The
    /// hash tree is rebuilt from the piece each time, so proving costs no
    /// extra disk. Fails if the piece isn't held here.
    pub fn prove(&self, block_id: &str, index: u8, offset: u64, len: u64) -> Result<Vec<u8>> {
        use std::io::{Cursor, Read};
        check_addr(block_id, index)?;
        let path = self.path(block_id, index);
        if !path.exists() {
            bail!("piece not held here");
        }
        let mut bytes = std::fs::read(&path)?;
        let payload_len = bytes.len().checked_sub(sparepact_core::piece::FOOTER_LEN).context("piece too short")?;
        bytes.truncate(payload_len);
        if offset.checked_add(len).is_none_or(|end| end > payload_len as u64) {
            bail!("challenge range is outside the piece");
        }
        let (outboard, _) = bao::encode::outboard(&bytes);
        let mut proof = Vec::new();
        bao::encode::SliceExtractor::new_outboard(Cursor::new(&bytes), Cursor::new(&outboard), offset, len)
            .read_to_end(&mut proof)?;
        Ok(proof)
    }

    /// Serves one peer connection until it closes.
    pub async fn serve(self: Arc<Self>, conn: Connection) {
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(_) => return, // peer closed
            };
            let store = self.clone();
            tokio::spawn(async move {
                let reply = match store.handle(&mut send, &mut recv).await {
                    Ok(None) => return,
                    Ok(Some(r)) => r,
                    Err(e) => Reply { error: Some(format!("{e:#}")), ..Default::default() },
                };
                if write_frame(&mut send, &reply).await.is_ok() {
                    let _ = send.finish();
                }
            });
        }
    }

    /// Returns a reply to send, or `None` if the handler already replied.
    async fn handle(&self, send: &mut SendStream, recv: &mut RecvStream) -> Result<Option<Reply>> {
        let mut op = [0u8; 1];
        recv.read_exact(&mut op).await?;
        match op[0] {
            OP_STORE => {
                let h: StoreHeader = read_frame(recv).await?;
                let receipt = self.store(&h, recv).await?;
                Ok(Some(Reply { receipt: Some(receipt), ..Default::default() }))
            }
            OP_FETCH => {
                let h: FetchHeader = read_frame(recv).await?;
                self.fetch(&h, send).await?;
                Ok(None)
            }
            other => bail!("unknown op {other}"),
        }
    }

    async fn store(&self, h: &StoreHeader, recv: &mut RecvStream) -> Result<String> {
        check_addr(&h.block_id, h.index)?;
        if !is_hex_id(&h.piece_hash, 32) || h.piece_len == 0 || h.piece_len > MAX_PIECE {
            bail!("invalid store request");
        }
        let receipt = || self.key.sign_receipt(&h.block_id, h.index, &h.piece_hash, h.piece_len);
        let dest = self.path(&h.block_id, h.index);
        if let Ok(m) = fs::metadata(&dest).await
            && m.len() == h.piece_len
            && self.check(&dest, h).await.is_ok()
        {
            drain(recv).await;
            return Ok(receipt()); // already have exactly this piece
        }
        if !self.reserve(h.piece_len) {
            bail!("no space: this device's offered quota is full");
        }
        let tmp = self.dir.join(".tmp").join(hex::encode(random_bytes::<8>()));
        let result = self.receive(h, recv, &tmp, &dest).await;
        if result.is_err() {
            let _ = fs::remove_file(&tmp).await;
            self.release(h.piece_len);
        }
        result.map(|_| receipt())
    }

    async fn receive(&self, h: &StoreHeader, recv: &mut RecvStream, tmp: &Path, dest: &Path) -> Result<()> {
        let mut file = fs::File::create(tmp).await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        while let Some(n) = recv.read(&mut buf).await? {
            got += n as u64;
            if got > h.piece_len {
                bail!("piece is longer than announced");
            }
            file.write_all(&buf[..n]).await?;
        }
        if got != h.piece_len {
            bail!("piece is shorter than announced ({got} of {} bytes)", h.piece_len);
        }
        file.sync_all().await?;
        drop(file);
        self.check(tmp, h).await?;
        fs::create_dir_all(dest.parent().unwrap()).await?;
        fs::rename(tmp, dest).await?;
        Ok(())
    }

    /// The piece on disk must be intact and be exactly the piece described.
    async fn check(&self, path: &Path, h: &StoreHeader) -> Result<()> {
        let path = path.to_path_buf();
        let footer = tokio::task::spawn_blocking(move || verify_piece(&mut std::fs::File::open(path)?))
            .await?
            .map_err(|e| anyhow!("piece rejected: {e}"))?;
        if hex::encode(footer.block_id) != h.block_id || footer.index != h.index {
            bail!("piece rejected: it belongs to a different block or index");
        }
        if footer.payload_hash.to_hex().as_str() != h.piece_hash {
            bail!("piece rejected: fingerprint doesn't match");
        }
        Ok(())
    }

    async fn fetch(&self, h: &FetchHeader, send: &mut SendStream) -> Result<()> {
        check_addr(&h.block_id, h.index)?;
        let path = self.path(&h.block_id, h.index);
        let mut file = match fs::File::open(&path).await {
            Ok(f) => f,
            Err(_) => {
                write_frame(send, &Reply { error: Some("piece not held here".into()), ..Default::default() }).await?;
                send.finish()?;
                return Ok(());
            }
        };
        let len = file.metadata().await?.len();
        write_frame(send, &Reply { len: Some(len), ..Default::default() }).await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            send.write_all(&buf[..n]).await?;
        }
        send.finish()?;
        Ok(())
    }
}

async fn drain(recv: &mut RecvStream) {
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(Some(_)) = recv.read(&mut buf).await {}
}

/// Owner side: send a piece file; returns the donor's signed receipt.
pub async fn store_piece(conn: &Connection, h: &StoreHeader, file: &Path) -> Result<String> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[OP_STORE]).await?;
    write_frame(&mut send, h).await?;
    let mut f = fs::File::open(file).await.with_context(|| format!("opening {}", file.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        send.write_all(&buf[..n]).await?;
    }
    send.finish()?;
    let reply: Reply = read_frame(&mut recv).await?;
    match (reply.error, reply.receipt) {
        (Some(e), _) => bail!("donor refused piece {}: {e}", h.index),
        (None, Some(r)) => Ok(r),
        (None, None) => bail!("donor sent no receipt"),
    }
}

/// Owner side: fetch a piece into `dest`. Returns its length.
pub async fn fetch_piece(conn: &Connection, block_id: &str, index: u8, dest: &Path) -> Result<u64> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&[OP_FETCH]).await?;
    write_frame(&mut send, &FetchHeader { block_id: block_id.to_string(), index }).await?;
    send.finish()?;
    let reply: Reply = read_frame(&mut recv).await?;
    if let Some(e) = reply.error {
        bail!("piece {index}: {e}");
    }
    let len = reply.len.context("donor sent no length")?;
    if len > MAX_PIECE {
        bail!("piece {index} too large");
    }
    let mut file = fs::File::create(dest).await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0u64;
    while let Some(n) = recv.read(&mut buf).await? {
        got += n as u64;
        if got > len {
            bail!("piece {index}: more data than announced");
        }
        file.write_all(&buf[..n]).await?;
    }
    if got != len {
        bail!("piece {index}: stream ended early ({got} of {len} bytes)");
    }
    file.sync_all().await?;
    Ok(len)
}

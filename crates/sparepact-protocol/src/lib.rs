//! The Sparepact coordinator protocol, version 0: every request and response
//! body, and how requests are signed. This crate is the machine-readable half
//! of `docs/PROTOCOL.md`, the published spec the coordinator's sunset pledge
//! refers to (DESIGN.md §8).
//!
//! All bodies are JSON. IDs are lowercase hex: a device ID is its 32-byte
//! ed25519 public key (the same key as its iroh endpoint), a block ID is 16
//! bytes, a piece hash is the 32-byte BLAKE3 of the piece's payload (also its
//! storage-check root).

pub mod auth;

use serde::{Deserialize, Serialize};

pub const API_PREFIX: &str = "/v0";

/// Pieces per block (10 data + 6 parity).
pub const PIECES_PER_BLOCK: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRegistration {
    pub name: String,
    /// e.g. "linux", "windows", "macos", "docker".
    pub platform: String,
    /// Backs up its own files (limited per account, DESIGN.md §2).
    pub can_backup: bool,
    /// Stores other people's pieces.
    pub can_donate: bool,
}

/// `POST /v0/accounts`, signed by the new account's first device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAccountRequest {
    pub email: String,
    pub device: DeviceRegistration,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountCreated {
    pub account_id: String,
    pub device_id: String,
}

/// `POST /v0/link-codes`, signed by an existing device: approves one new device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkCode {
    /// Six digits, shown to the user on the existing device.
    pub code: String,
    pub expires_at: i64,
}

/// `POST /v0/devices/link`, signed by the new device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkDeviceRequest {
    pub code: String,
    pub device: DeviceRegistration,
}

/// `GET /v0/devices`: the caller's account's devices.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceList {
    pub devices: Vec<DeviceSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSummary {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub can_backup: bool,
    pub can_donate: bool,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    /// Uptime over the last 30 days, in percent (0–100).
    pub uptime_pct: u8,
}

/// How other devices reach this one over iroh.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialInfo {
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
}

/// One piece of one block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PieceAddr {
    pub block_id: String,
    pub index: u8,
}

/// `POST /v0/checkin`, every few minutes from every device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckinRequest {
    /// Space this device offers to the network (donors), in bytes.
    pub offered_bytes: u64,
    /// Of that, still free.
    pub free_bytes: u64,
    pub dial: DialInfo,
    /// Pieces from earlier `delete_pieces` lists that have now been deleted.
    pub deleted: Vec<PieceAddr>,
    pub client_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckinResponse {
    pub server_time: i64,
    /// The public address the coordinator saw (used for placement rules).
    pub observed_ip: String,
    /// Pieces this device holds that their owner deleted: remove, then
    /// report them in `deleted` on a later check-in.
    pub delete_pieces: Vec<PieceAddr>,
    pub next_checkin_secs: u32,
    /// Storage checks to answer now (`POST /v0/challenges/{id}`).
    #[serde(default)]
    pub challenges: Vec<Challenge>,
}

/// A storage check (DESIGN.md §5): prove this device still holds a piece by
/// returning bytes `offset..offset+len` of its **payload** (the piece file
/// without its footer) with the BLAKE3/bao proof linking them to the piece
/// hash. The coordinator verifies against the hash it recorded at commit.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Challenge {
    pub id: String,
    pub block_id: String,
    pub index: u8,
    pub offset: u64,
    pub len: u64,
    /// Answers after this time (Unix seconds) count as no answer.
    pub deadline: i64,
}

/// `POST /v0/challenges/{id}`: exactly one of the two fields is set.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeAnswer {
    /// bao slice (hex): the requested bytes plus their hash path.
    pub proof: Option<String>,
    /// Why no proof could be produced, e.g. the piece isn't held here.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeResult {
    /// "pass", "fail" or "void" (the block was deleted meanwhile; no penalty).
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BlockKind {
    Data,
    Tree,
}

impl BlockKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BlockKind::Data => "data",
            BlockKind::Tree => "tree",
        }
    }
}

/// `POST /v0/placements`: where should this block's 16 pieces go?
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlacementRequest {
    pub block_id: String,
    pub kind: BlockKind,
    /// Size of each piece, including its footer.
    pub piece_len: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Placement {
    /// One target per piece index, 0..16.
    pub targets: Vec<PieceTarget>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PieceTarget {
    pub index: u8,
    pub device_id: String,
    pub dial: DialInfo,
}

/// `POST /v0/blocks/{block_id}`: record where a block's pieces were stored.
/// Every piece must carry its donor's signed receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitBlockRequest {
    pub kind: BlockKind,
    pub piece_len: u64,
    pub pieces: Vec<CommittedPiece>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommittedPiece {
    pub index: u8,
    pub device_id: String,
    /// BLAKE3 of the piece payload (hex): the storage-check root.
    pub piece_hash: String,
    /// The donor's signature, see [`auth::receipt_message`].
    pub receipt: String,
}

/// `GET /v0/blocks/{block_id}`: where to fetch a block's pieces for restore.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockLocation {
    pub block_id: String,
    pub kind: BlockKind,
    pub piece_len: u64,
    pub created_at: i64,
    pub pieces: Vec<PieceLocation>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PieceLocation {
    pub index: u8,
    pub device_id: String,
    pub piece_hash: String,
    pub dial: DialInfo,
    pub last_seen: Option<i64>,
}

/// `GET /v0/blocks`: the caller's account's blocks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockList {
    pub blocks: Vec<BlockSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockSummary {
    pub block_id: String,
    pub kind: BlockKind,
    /// When the block was committed. Prune leaves young unreferenced blocks
    /// alone: they may belong to another device's backup still in progress.
    pub created_at: i64,
}

/// Where a snapshot's encrypted header lives (mirrors the backup crate's
/// `NodeRef`; opaque to the coordinator).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderPointer {
    pub block: String,
    pub offset: u64,
    pub len: u64,
    pub hash: String,
}

/// `POST /v0/snapshots` / `GET /v0/snapshots`. Contains nothing about the
/// files: just an ID, a time, a keyed folder tag and where the header is.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub created: i64,
    pub source_tag: String,
    pub header: HeaderPointer,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotList {
    pub snapshots: Vec<SnapshotRecord>,
}

/// Body of every non-2xx response.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
}

/// True for lowercase hex of exactly `bytes` bytes.
pub fn is_hex_id(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

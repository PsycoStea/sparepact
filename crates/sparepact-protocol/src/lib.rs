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
pub mod uninstall;

use serde::{Deserialize, Serialize};

pub const API_PREFIX: &str = "/v0";

/// Pieces per block (10 data + 6 parity).
pub const PIECES_PER_BLOCK: usize = 16;

/// `GET /v0/health`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Health {
    pub status: String,
    /// The coordinator's ed25519 public key (hex), which signs tickets.
    /// Agents pin it when they're set up.
    #[serde(default)]
    pub coordinator_key: Option<String>,
    /// Set (Unix seconds when it ends) while an admin has recovery mode on
    /// after restoring an older database: owner devices then claim what the
    /// database lacks (`POST /v0/recovery/claim`, docs/research/
    /// piece-map-recovery.md). Absent otherwise and from older coordinators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_until: Option<i64>,
}

/// The coordinator's permission for one piece operation
/// (docs/research/exposing-the-coordinator.md C, D): a signature over what
/// it covers, which the receiving side knows from context, plus an expiry.
/// See [`auth::verify_store_ticket`] and [`auth::verify_fetch_ticket`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ticket {
    pub expires: i64,
    pub signature: String,
    /// Store tickets only: the placement or move job this ticket is for
    /// (security audit run 1b, R1b-F3; roadmap P11.1). A donor from
    /// [`BOUND_RECEIPTS_FROM`] signs its receipt over it, so the receipt is
    /// good for that one transfer. Older coordinators never send it, and
    /// older donors and owners ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The coordinator's signature over the ticket with `nonce`.
    /// `signature` stays the old form, which older donors check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_signature: Option<String>,
}

/// The first agent version that signs receipts over the transfer's nonce and
/// sends a block's footer digest. Once the network's minimum version is this
/// or newer, the coordinator requires both.
pub const BOUND_RECEIPTS_FROM: &str = "0.2.50";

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
    /// Invite code from the coordinator's operator. Required while sign-up
    /// is invite-only (docs/research/exposing-the-coordinator.md B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    /// The account's recovery code (16 random bytes, hex), the half of the
    /// recovery kit the coordinator checks (docs/research/account-features.md
    /// 1). It stores only a hash. Older agents send none; they can add one
    /// later with `POST /v0/recovery-code`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountCreated {
    pub account_id: String,
    pub device_id: String,
}

/// `POST /v0/recovery-code`, signed by a backup device: a new recovery code.
/// It replaces the old one after [`RECOVERY_CODE_DELAY_SECS`] (cancellable,
/// see [`PendingChange`]); an account's first code takes effect at once.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetRecoveryCode {
    pub recovery_code: String,
}

/// Response to `POST /v0/recovery-code`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryCodeSet {
    /// `None`: in effect now. Otherwise the change that will put it in effect.
    pub pending: Option<PendingChange>,
}

/// `POST /v0/recover`, signed by a new device, when every device of the
/// account is lost: proves the account with its recovery code and joins as
/// the device `device` describes (past the backup-device cap). Unless `keep_devices`, every
/// other device is removed at once. The code is replaced by
/// `new_recovery_code` straight away, and pending changes made by removed
/// devices are cancelled.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverRequest {
    pub recovery_code: String,
    pub new_recovery_code: String,
    pub device: DeviceRegistration,
    #[serde(default)]
    pub keep_devices: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recovered {
    pub account_id: String,
    pub device_id: String,
    /// Devices removed because of the recovery.
    pub removed: Vec<String>,
}

/// How long removing another backup device waits (account-features.md 2).
pub const REMOVE_DEVICE_DELAY_SECS: i64 = 86_400;
/// How long a replacement recovery code waits (account-features.md 1).
pub const RECOVERY_CODE_DELAY_SECS: i64 = 86_400;
/// Account deletion's cooling-off (account-features.md 3).
pub const DELETE_ACCOUNT_DELAY_SECS: i64 = 7 * 86_400;

/// [`PendingChange::kind`] values. A string, not an enum, so agents shrug
/// off kinds added later.
pub mod change {
    pub const REMOVE_DEVICE: &str = "remove_device";
    pub const NEW_RECOVERY_CODE: &str = "new_recovery_code";
    pub const DELETE_ACCOUNT: &str = "delete_account";
}

/// An account change waiting out its delay, shown to every device of the
/// account at check-in and in `GET /v0/account`. Any device of the account
/// except the one it removes can cancel it: `DELETE /v0/pending/{id}`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingChange {
    pub id: String,
    /// See [`change`].
    pub kind: String,
    /// The device being removed ([`change::REMOVE_DEVICE`]).
    #[serde(default)]
    pub device_id: Option<String>,
    pub requested_by: String,
    pub requested_at: i64,
    pub effective_at: i64,
}

/// `GET /v0/account`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountStatus {
    pub account_id: String,
    pub has_recovery_code: bool,
    pub pending: Vec<PendingChange>,
    #[serde(default)]
    pub standing: Option<Standing>,
    /// The account's email address and whether it is confirmed
    /// (docs/research/storage-rules.md). `None` from older coordinators and
    /// ones that can't send email: there is nothing to ask the user then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<EmailStatus>,
    /// As in [`CheckinResponse::shortfalls`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortfalls: Vec<Shortfall>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailStatus {
    /// Enough to recognise the address, never the whole of it: any device of
    /// the account can ask, a donate-only one too ("m...@example.com").
    pub hint: String,
    pub confirmed: bool,
    /// New backups wait until it is confirmed.
    #[serde(default)]
    pub required: bool,
}

/// `POST /v0/email/code`: emails the account a new six-digit code (any older
/// one stops working).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailCodeSent {
    pub hint: String,
    pub expires_at: i64,
}

/// `POST /v0/email/confirm`: the code from the email.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfirmEmail {
    pub code: String,
}

/// `POST /v0/email`: corrects an address that isn't confirmed yet. A
/// confirmed one is changed by the operator only: it is where the warnings
/// about the account go, so a stolen device mustn't redirect them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeEmail {
    pub email: String,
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
    /// Set while the device is leaving properly (moving its pieces away).
    #[serde(default)]
    pub leaving_since: Option<i64>,
    /// Its bandwidth limits right now, as it last reported them (none: an
    /// older agent that doesn't say).
    #[serde(default)]
    pub limits: Option<LimitsNow>,
    /// How fast it typically serves pieces, as measured by other accounts'
    /// devices fetching them (kbps; none: not measured yet).
    #[serde(default)]
    pub serve_kbps: Option<u32>,
    /// The agent version it last reported (none: hasn't checked in since the
    /// coordinator started recording it).
    #[serde(default)]
    pub client_version: Option<String>,
}

/// A device's bandwidth limits right now (docs/research/bandwidth-limits.md),
/// in kbps; none: unlimited.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LimitsNow {
    pub up_kbps: Option<u32>,
    pub down_kbps: Option<u32>,
}

/// Piece transfers this device started with one other device, summed over an
/// hour, measured on this side (bandwidth-limits.md §5). Only transfers this
/// device's own limits didn't slow are reported.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferReport {
    /// The other device.
    pub device_id: String,
    /// `fetch`: it served pieces to this device; `store`: it received them.
    pub kind: String,
    /// The hour (Unix seconds / 3600) the transfers ended in.
    pub hour: i64,
    pub transfers: u32,
    pub bytes: u64,
    pub ms: u64,
    /// Of `transfers`, how many went through a relay.
    pub relayed: u32,
    /// Sum over the transfers of how many were going at once when each started.
    pub concurrent: u64,
    /// How long at least one of these transfers with the device was going.
    /// Several pieces from one donor at once share its bandwidth, so
    /// `bytes / busy_ms` is the speed it delivered, not `bytes / ms`.
    /// Older agents send 0.
    #[serde(default)]
    pub busy_ms: u64,
    /// Connections to the device that closed in this hour, counted under the
    /// kind of the first transfer on each (docs/research/router-types.md).
    /// Older agents send 0.
    #[serde(default)]
    pub conns: u32,
    /// Of `conns`, how many ever had a direct path selected.
    #[serde(default)]
    pub conns_direct: u32,
    /// Summed over `conns_direct`: time from the connection opening to its
    /// first direct path.
    #[serde(default)]
    pub direct_after_ms: u64,
}

pub mod transfer_kind {
    pub const FETCH: &str = "fetch";
    pub const STORE: &str = "store";
}

/// At most this many transfer reports per check-in.
pub const MAX_TRANSFER_REPORTS: usize = 200;

/// How other devices reach this one over iroh. The coordinator keeps at
/// most 64 valid `ip:port` addresses and an `http(s)` relay URL of at most
/// 256 bytes, and drops the rest.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialInfo {
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
}

/// What a device knows about its own connection to the internet, from
/// iroh's net report (docs/research/router-types.md). The coordinator turns
/// it into a router type. `None` fields: not known (yet).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetInfo {
    /// UDP works (IPv4 or IPv6).
    #[serde(default)]
    pub udp: Option<bool>,
    /// The router gives a different public port per destination (IPv4 or
    /// IPv6): a hard NAT.
    #[serde(default)]
    pub mapping_varies: Option<bool>,
    /// The public address and port seen by the relays (IPv4).
    #[serde(default)]
    pub global_v4: Option<String>,
    /// The router opened a port for this device (UPnP / NAT-PMP / PCP), or
    /// one was forwarded: a public direct address other than the one the
    /// relays see.
    #[serde(default)]
    pub portmapped: Option<bool>,
    /// A local address is itself public (no NAT).
    #[serde(default)]
    pub public_ip: Option<bool>,
    /// A captive portal intercepts HTTP.
    #[serde(default)]
    pub captive_portal: Option<bool>,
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
    /// Space this device offers to the network (donors), in bytes. The
    /// coordinator counts at most 64 TB.
    pub offered_bytes: u64,
    /// Of that, still free (counted up to `offered_bytes`).
    pub free_bytes: u64,
    pub dial: DialInfo,
    /// Pieces from earlier `delete_pieces` lists that have now been deleted.
    /// The coordinator applies at most 5,000 per check-in; the rest stay
    /// queued and are listed again.
    pub deleted: Vec<PieceAddr>,
    pub client_version: String,
    /// This device will do repair duty: rebuild blocks of other accounts whose
    /// owners are away (docs/research/leave-and-peer-repair.md). Agents send
    /// `true` unless their user opted out; older agents, which can't, send
    /// nothing and so never get peer jobs.
    #[serde(default)]
    pub peer_repair: bool,
    /// The bandwidth limits that apply on this device now (older agents: none).
    #[serde(default)]
    pub limits: Option<LimitsNow>,
    /// Measured piece transfers since the last check-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfers: Vec<TransferReport>,
    /// The device's connection to the internet (older agents: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetInfo>,
    /// The space set on this device's drives, whether or not they are
    /// plugged in (docs/research/storage-rules.md, "Sharing less than the
    /// backup needs"). Agents before [`SHORTFALL_FROM`] send none: any drop
    /// in what they offer then counts as a fault. The first report only sets
    /// the baseline, so never send one that isn't measured. Odd numbers are
    /// cut down to size, never a reason to refuse the check-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareReport>,
    /// This device has the master key and can carry out a [`TrimOrder`].
    #[serde(default)]
    pub trim_ready: bool,
    /// Why this device can't delete anything for an open [`Shortfall`] yet,
    /// one entry per case. Every `trim_ready` device reports it, not only the
    /// one asked for a plan: each device keeps its own notice period. The
    /// coordinator reads at most [`MAX_TRIM_WAITS`] and skips entries it
    /// can't use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trim_waits: Vec<TrimWait>,
}

/// `POST /v0/wait` (docs/research/instant-push.md): the coordinator holds the
/// request until something changed for this device, or it times out. A
/// timeout is an empty `204`; news is `200` with this body. It carries no
/// instruction: the device checks in, and the change comes in that reply.
pub const WAIT_PATH: &str = "/v0/wait";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WaitReply {
    /// Check in now.
    #[serde(default)]
    pub checkin: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckinResponse {
    pub server_time: i64,
    /// The public address the coordinator saw (used for placement rules).
    pub observed_ip: String,
    /// Pieces this device holds that their owner deleted: remove, then
    /// report them in `deleted` on a later check-in. Never a piece the
    /// coordinator records this device as holding.
    pub delete_pieces: Vec<PieceAddr>,
    pub next_checkin_secs: u32,
    /// Storage checks to answer now (`POST /v0/challenges/{id}`).
    #[serde(default)]
    pub challenges: Vec<Challenge>,
    /// Owner devices: blocks of this account to repair (docs/research/repair.md).
    #[serde(default)]
    pub repairs: Vec<RepairJob>,
    /// Donor devices: send a reconcile (`POST /v0/reconcile`) now. Devices
    /// also reconcile on their own at startup and when a storage location
    /// goes offline or comes back.
    #[serde(default)]
    pub reconcile: bool,
    /// Pieces to copy to new holders: a device leaving properly, or pieces
    /// that break the placement limits (per device or per connection) and
    /// are spread out to other homes.
    #[serde(default)]
    pub moves: Vec<MoveJob>,
    /// Account changes waiting out their delay. Agents warn about them, so a
    /// change the user didn't make (a stolen device) can be cancelled.
    #[serde(default)]
    pub pending: Vec<PendingChange>,
    /// The account's stars and anything holding it back.
    #[serde(default)]
    pub standing: Option<Standing>,
    /// The oldest agent version the coordinator wants (docs/research/
    /// packaging.md). Older agents update now; not enforced yet.
    #[serde(default)]
    pub min_agent_version: Option<String>,
    /// Relays run for Sparepact, used next to iroh's own
    /// (docs/research/own-relays.md). Older coordinators send none.
    #[serde(default)]
    pub relays: Vec<String>,
    /// The token our relays want (iroh-relay `access.shared_token`), sent by
    /// every endpoint of the device in its relay map for `relays`. Older
    /// coordinators, and ones whose relays are open, send none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_token: Option<String>,
    /// A speed cap an admin set on this device (account-control-p2b.md): the
    /// device uses the lower of it and its user's own limit, never below
    /// the floor. Absent: no cap (and from older coordinators).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_cap: Option<SpeedCap>,
    /// The coordinator's view of this device: its account and roles. A
    /// device moved to another account by an admin learns it here (older
    /// coordinators send none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceRoles>,
    /// Open cases of this account sharing less than its backup needs. Empty
    /// from older coordinators and while the rule is off. While it is only
    /// tried out, each says so ([`Shortfall::practice`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortfalls: Vec<Shortfall>,
    /// Snapshots this device has to delete, approved by a person: its own
    /// part of the plan only. Listed until the device reports it done or the
    /// order is void.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trim: Option<TrimOrder>,
}

/// An admin's speed cap on one device.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpeedCap {
    pub up_kbps: Option<u32>,
    pub down_kbps: Option<u32>,
    /// When it ends by itself.
    pub until: Option<i64>,
    pub reason: String,
}

/// A device as the coordinator has it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRoles {
    pub account_id: String,
    pub can_backup: bool,
    pub can_donate: bool,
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
    /// With `error`: the piece's storage location is offline (an unplugged
    /// drive), so it can't be read now but isn't known to be gone. Counts as
    /// availability, not lost data (docs/research/stars-and-penalties.md,
    /// design check 1). Older agents never set it.
    #[serde(default)]
    pub unavailable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeResult {
    /// "pass", "fail" or "void" (the block was deleted meanwhile, or the
    /// piece is no longer this device's to prove; no penalty).
    pub result: String,
    pub reason: Option<String>,
    /// See [`check_class`]. Older coordinators don't send it.
    #[serde(default)]
    pub class: Option<String>,
}

/// Storage-check classes (stars-and-penalties.md §1).
pub mod check_class {
    pub const PASS: &str = "pass";
    /// No answer, late, or the piece's drive offline: never costs a star;
    /// many of them pause new pieces for the device.
    pub const AVAILABILITY: &str = "availability";
    /// Missing or a bad proof: starts a burst of extra checks, which may end
    /// in a strike.
    pub const DURABILITY: &str = "durability";
    /// Doesn't count (the block was deleted, or the piece is no longer the
    /// device's to prove, e.g. moved). A piece the device reports
    /// unavailable or missing after the check was issued is not void: that
    /// is availability with a re-check, and twice is durability.
    pub const VOID: &str = "void";
}

/// An account's standing (DESIGN.md §6, stars-and-penalties.md): in every
/// check-in response and `GET /v0/account`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Standing {
    /// Shown stars: `earned` minus active strikes, at least 1.
    pub stars: u8,
    /// From account age and uptime alone.
    pub earned: u8,
    /// No donating device: ★1 "not donating".
    pub donating: bool,
    /// When the account's first donating device joined.
    pub donating_since: Option<i64>,
    /// 30-day uptime of the donating devices, weighted by space offered.
    /// Devices under a day old aren't counted yet.
    pub uptime_pct: u8,
    /// No donating device has a known uptime yet (all under a day old):
    /// `uptime_pct` is 0 but means "not known". Older coordinators don't
    /// send it (false).
    #[serde(default)]
    pub uptime_unknown: bool,
    pub strikes: Vec<Strike>,
    /// When the active strikes wear off, if no new one comes first.
    pub strikes_clear_at: Option<i64>,
    /// Uptime has dipped below this level's bar: the star drops then.
    pub warning: Option<StarWarning>,
    /// A strike with no star left to take: new backups are refused until it
    /// wears off (restores, repair and donating carry on).
    pub frozen: bool,
    /// Devices getting no new pieces for now.
    pub paused: Vec<PausedDevice>,
    /// What the stars give.
    pub backup_device_limit: u8,
    pub ratio: String,
    /// Credit (docs/research/credit.md): bytes of backups stored (their
    /// download size), and how much the account may store:
    /// donated space x uptime / ratio, plus any bonus.
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub allowance_bytes: u64,
    /// Granted by an admin (alpha testers; later the paid tier).
    #[serde(default)]
    pub bonus_bytes: u64,
    /// Donated space that earns credit (after the uptime floor and the
    /// new-device ramp), and its weighted uptime.
    #[serde(default)]
    pub credited_bytes: u64,
    /// Over the allowance since then: new backups are refused, and after
    /// `grace_ends` old versions and deleted files are trimmed.
    #[serde(default)]
    pub over_since: Option<i64>,
    #[serde(default)]
    pub grace_ends: Option<i64>,
    /// Download cap (docs/research/download-caps.md): bytes downloaded in the
    /// last 30 days (download size, repairs free), and the cap: 1.5x
    /// `used_bytes`, at least 5 GB, plus `download_extra_bytes` granted by an
    /// admin within the same 30 days. Over it, file data is refused.
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub download_cap_bytes: u64,
    #[serde(default)]
    pub download_extra_bytes: u64,
    /// When the oldest counted download stops counting (more becomes
    /// available then).
    #[serde(default)]
    pub download_frees_at: Option<i64>,
    /// Whether the coordinator refuses new backups over the allowance (and
    /// sends `grace_ends`, after which old versions are trimmed). `false`:
    /// the allowance is only shown, backups carry on and nothing is trimmed.
    /// Older coordinators don't send it: enforced, as they always were.
    #[serde(default)]
    pub credit_enforced: Option<bool>,
    /// While a new device's donated space still ramps up and backups use
    /// more than `allowance_bytes` but no more than this: the allowance
    /// once the ramp is done (unknown uptime counted as 100%, so "up to"),
    /// and when that is (docs/research/allowance-ramp.md). Being above
    /// today's allowance is then "building up", not over (`over_since`
    /// stays empty). Older coordinators don't send them.
    #[serde(default)]
    pub allowance_full_bytes: Option<u64>,
    #[serde(default)]
    pub ramp_ends_at: Option<i64>,
    /// The star table and the penalty periods this coordinator applies
    /// (they are settings), so the app can say how far the next star is.
    /// Older coordinators don't send it.
    #[serde(default)]
    pub levels: Option<StarTable>,
    /// Stars set by hand by an admin (account-control.md P1): `stars` and
    /// `earned` are that level until then (older coordinators: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<Pinned>,
    /// The account's devices whose new backups an admin paused
    /// (account-control-p2b.md). Older coordinators send none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backups_paused: Vec<PausedDevice>,
    /// The whole network is nearly full since then: new blocks are refused
    /// (503) for everyone until there is room again. Restores, repairs and
    /// what is stored already carry on (docs/research/storage-rules.md).
    /// Older coordinators don't send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_full_since: Option<i64>,
}

/// Stars pinned by an admin.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pinned {
    /// `None`: until an admin changes it.
    pub until: Option<i64>,
}

/// The stars as the coordinator applies them (DESIGN.md §6; every number
/// is a setting, and a lab shortens the day).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StarTable {
    /// ★1 to ★5, in order.
    pub levels: Vec<StarLevel>,
    /// Seconds in a "day" here: 86400, unless a lab shortens it.
    pub day_secs: i64,
    /// Days of warning before a star drops for uptime.
    pub warning_days: i64,
    /// Days without a new strike before strikes wear off.
    pub strike_days: i64,
    /// Days with no donating device online that restart the days donating.
    pub donating_gap_days: i64,
}

/// One star level: what it needs and what it gives.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StarLevel {
    pub stars: u8,
    /// Days donating needed (0 for ★1: a donating device is enough).
    pub days: i64,
    /// 30-day uptime needed, in percent (0 for ★1).
    pub uptime_pct: u8,
    pub backup_devices: u8,
    pub ratio: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Strike {
    pub device_id: String,
    pub at: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StarWarning {
    pub drops_to: u8,
    pub at: i64,
    pub reason: String,
    /// Where it comes from: [`WARNING_UPTIME`] (older coordinators send
    /// none, and mean this), [`WARNING_SPAREPACT`] (given by an admin: a
    /// strike when it's due, whatever the uptime), or [`WARNING_BOTH`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

pub const WARNING_UPTIME: &str = "uptime";
pub const WARNING_SPAREPACT: &str = "sparepact";
pub const WARNING_BOTH: &str = "both";

impl StarWarning {
    /// Whether keeping devices online can lift it (an uptime warning).
    pub fn uptime(&self) -> bool {
        self.source.as_deref().is_none_or(|s| s != WARNING_SPAREPACT)
    }

    /// Whether an admin gave it (it ends in a strike unless cleared).
    pub fn by_sparepact(&self) -> bool {
        matches!(self.source.as_deref(), Some(WARNING_SPAREPACT | WARNING_BOTH))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PausedDevice {
    pub device_id: String,
    /// `None`: until its checks are clean again, or for a pause Sparepact
    /// set ([`Self::by_sparepact`]), until Sparepact lifts it.
    pub until: Option<i64>,
    pub reason: String,
    /// Set by Sparepact (an admin), not by the device's checks. Coordinators
    /// from P3 send it; open-ended ones only to agents from
    /// [`OPEN_PAUSES_FROM`] (older ones word `until: None` as the checks).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_sparepact: bool,
}

/// The first agent version that words a pause Sparepact set with no end
/// (account-control-p3.md D4).
pub const OPEN_PAUSES_FROM: &str = "0.2.44";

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
    /// Size of each piece, including its footer: 1 byte to 1 GiB. The
    /// commit must send the same length.
    pub piece_len: u64,
    /// Each piece's hash, index order: the coordinator signs them into the
    /// store tickets, so donors only accept exactly these pieces.
    #[serde(default)]
    pub piece_hashes: Vec<String>,
    /// Re-place only these indices of a placement already made for this
    /// block (pieces that couldn't be sent), keeping the others where they
    /// are. Empty: place all 16 (docs/research/unreachable-donor.md).
    /// Older coordinators ignore it and place all 16.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replace: Vec<u8>,
    /// Devices to leave out: ones this backup run couldn't reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// A block written by repack, which frees older blocks minutes later: it
    /// may take the account up to one block over its allowance
    /// (docs/research/repack.md). Older coordinators ignore it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repack: bool,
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
    /// Lets this device store this piece; the donor refuses without it.
    #[serde(default)]
    pub ticket: Option<Ticket>,
}

/// `POST /v0/blocks/{block_id}`: record where a block's pieces were stored.
/// Every piece must carry its donor's signed receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitBlockRequest {
    pub kind: BlockKind,
    pub piece_len: u64,
    pub pieces: Vec<CommittedPiece>,
    /// Digest (hex) of what all 16 pieces' footers have in common
    /// (`sparepact_core::piece::SharedFields::digest`), so one holder can't
    /// change it unnoticed (security audit run 2, R2-F1; roadmap P11.2).
    /// Agents before [`BOUND_RECEIPTS_FROM`] don't send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_digest: Option<String>,
}

/// The reply to `POST /v0/blocks/{block_id}`. Older coordinators send an
/// empty body.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitBlockResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<Ownership>,
}

/// The coordinator's word that an account committed exactly this block, and
/// when (security audit run 1b, R1b-F5; roadmap P11.3). The owner journals
/// it, and shows it when it claims the block back after the coordinator's
/// database was restored from an older dump. See [`auth::ownership_message`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ownership {
    pub committed_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommittedPiece {
    pub index: u8,
    pub device_id: String,
    /// BLAKE3 of the piece payload (hex): the storage-check root.
    pub piece_hash: String,
    /// The donor's signature, see [`auth::receipt_message`] and, with a
    /// nonce, [`auth::bound_receipt_message`].
    pub receipt: String,
    /// The nonce of the store ticket the piece went with, if it had one. A
    /// commit is checked against the coordinator's own record of it; this
    /// copy is for the owner's journal, so a recovery claim can show which
    /// receipt it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// `GET /v0/blocks/{block_id}`: where to fetch a block's pieces for restore.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockLocation {
    pub block_id: String,
    pub kind: BlockKind,
    pub piece_len: u64,
    pub created_at: i64,
    pub pieces: Vec<PieceLocation>,
    /// Payload bytes `[start, end)` of each piece that the pieces'
    /// `range_ticket`s allow (asked for with `&range=start-end`,
    /// docs/research/ranged-fetch.md). Older coordinators never send one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<[u64; 2]>,
    /// The digest the owner committed ([`CommitBlockRequest::footer_digest`]):
    /// a piece whose footer doesn't match it is refused. Absent for blocks
    /// stored by older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_digest: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PieceLocation {
    pub index: u8,
    pub device_id: String,
    pub piece_hash: String,
    pub dial: DialInfo,
    pub last_seen: Option<i64>,
    /// Lets the endpoint named in the request (`?fetcher=`) fetch this piece
    /// from its holder; the holder refuses without it.
    #[serde(default)]
    pub fetch_ticket: Option<Ticket>,
    /// With a ranged request: lets the fetcher fetch `BlockLocation::range`
    /// of this piece only. `fetch_ticket` is then absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_ticket: Option<Ticket>,
    /// How fast this holder served pieces to the fetching device before
    /// (else to anyone), in kbps: a hint for choosing which 10 pieces to
    /// fetch first (fetch-fastest-10.md). Absent: not measured yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_kbps: Option<u32>,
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
    /// Size of each piece, so repack can tell what deleting the block frees.
    /// Absent from older coordinators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piece_len: Option<u64>,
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

/// `PUT /v0/snapshots/{id}`: point a snapshot at a rewritten header (repack),
/// only if it still points at `expected`; its id, time and folder tag stay.
/// 409 if it points elsewhere now, 404 if it's gone, and 400 if the new
/// header's block isn't stored; older coordinators answer 405 (the path
/// exists for `DELETE` only).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSwap {
    pub expected: HeaderPointer,
    pub header: HeaderPointer,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotList {
    pub snapshots: Vec<SnapshotRecord>,
}

/// Most blocks one [`PinRequest`] may name, and the longest pin.
pub const MAX_PIN_IDS: usize = 1000;
pub const MAX_PIN_SECS: i64 = 7 * 86_400;

/// `POST /v0/pins` (docs/research/dedup-leftovers.md): a backup about
/// to reuse content that only an older snapshot reaches pins those blocks,
/// so no prune (on any device of the account) deletes them before its own
/// snapshot is saved. Pinning and deleting take the same row lock: a block
/// is either pinned or reported missing, never deleted after the answer.
/// Older coordinators answer 404: nothing is pinned, and the backup
/// reuses only what latest snapshots reach, as before.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinRequest {
    pub block_ids: Vec<String>,
    pub secs: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinResponse {
    /// The account's blocks, pinned until at least now + `secs`.
    pub pinned: Vec<String>,
    /// Not (or no longer) stored for the account.
    pub missing: Vec<String>,
}

/// `DELETE /v0/blocks/{id}` on a pinned block: 200 with this body and
/// nothing deleted (204 and no body when deleted). Older agents see a
/// success either way, so their prune carries on.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteKept {
    pub kept: String,
}

/// Most blocks, and most snapshots, one [`ClaimRequest`] may carry.
pub const MAX_CLAIM_ITEMS: usize = 100;

/// `POST /v0/recovery/claim`: after the coordinator's database was restored
/// from an older dump, an owner device replays what it committed since, from
/// its own journal (docs/research/piece-map-recovery.md). Only while recovery
/// mode is on (403 otherwise, and for an account created after it started).
///
/// Blocks are checked as a commit is (all 16 pieces, every donor's receipt,
/// every donor known to the coordinator). A snapshot is taken only if its
/// header's block is the account's, so claim the blocks first.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimRequest {
    #[serde(default)]
    pub blocks: Vec<ClaimedBlock>,
    #[serde(default)]
    pub snapshots: Vec<SnapshotRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimedBlock {
    pub block_id: String,
    /// The commit as the owner sent it, receipts included.
    pub commit: CommitBlockRequest,
    /// What the coordinator answered to that commit. Without it (blocks
    /// committed by older agents, or a reply that was lost) the claim is held
    /// to stricter rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<Ownership>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimResponse {
    pub blocks_adopted: u32,
    /// Blocks the coordinator already had for this account.
    pub blocks_present: u32,
    pub snapshots_adopted: u32,
    pub snapshots_present: u32,
    /// Blocks or snapshots (`id`) that were not taken, and why.
    pub unclaimable: Vec<Unclaimable>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Unclaimable {
    pub id: String,
    pub reason: String,
}

/// A piece a donor actually holds, for reconcile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeldPiece {
    pub block_id: String,
    pub index: u8,
    /// When it was stored here (Unix seconds). The coordinator leaves young
    /// unknown pieces alone: their block's commit may still be on its way.
    pub stored_at: i64,
}

/// `POST /v0/reconcile`, from a donor device: the pieces it actually holds,
/// so the coordinator can find lost pieces and surplus ones.
///
/// Sent in pages, each covering the block IDs in `(after, through]` (either
/// end open when `None`). Pages split only between blocks, never inside one,
/// and together cover every block ID, so the coordinator can compare each
/// page on its own: nothing is kept between requests. Build them with
/// [`reconcile_pages`]. IDs compare as byte strings: in SQL use byte-order
/// collation (Postgres `COLLATE "C"`), or the two sides may disagree on ranges.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileRequest {
    pub after: Option<String>,
    pub through: Option<String>,
    /// Every held piece with a block ID in the range.
    pub held: Vec<HeldPiece>,
    /// Set while one of this device's storage locations is offline (a drive
    /// unplugged or missing), from the time it went offline. Expected pieces
    /// not listed may be on it, so they count as unavailable from then, not
    /// lost now (DESIGN.md §5: lost after the offline grace).
    pub offline_since: Option<i64>,
}

impl ReconcileRequest {
    /// Is `block_id` inside this page's range?
    pub fn covers(&self, block_id: &str) -> bool {
        self.after.as_deref().is_none_or(|a| block_id > a) && self.through.as_deref().is_none_or(|t| block_id <= t)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconcileResponse {
    /// Held here but not expected here: left over from an upload whose commit
    /// failed, or already rebuilt elsewhere by repair. Delete them; nothing
    /// needs to be reported back (a later reconcile would list them again).
    pub delete: Vec<PieceAddr>,
    /// Expected here but not listed: now counted lost (or unavailable, with
    /// `offline_since`).
    pub missing: u32,
    /// Unknown pieces left alone this time: young ones (their block's commit
    /// may still be on its way) and any held back by the coordinator's safety
    /// limit on deleting pieces of blocks it has no record of.
    pub kept: u32,
}

/// Splits a donor's held pieces into reconcile pages of at most about
/// `max_pieces` each (a block's pieces always stay together, so a page can go
/// over when one block has many), covering every block ID between them.
/// Always returns at least one page, so a donor holding nothing still tells
/// the coordinator so.
pub fn reconcile_pages(
    mut held: Vec<HeldPiece>,
    max_pieces: usize,
    offline_since: Option<i64>,
) -> Vec<ReconcileRequest> {
    held.sort_by(|a, b| (&a.block_id, a.index).cmp(&(&b.block_id, b.index)));
    let max_pieces = max_pieces.max(1);
    let mut pages = Vec::new();
    let mut after: Option<String> = None;
    let mut page: Vec<HeldPiece> = Vec::new();
    let mut rest = held.into_iter().peekable();
    while let Some(p) = rest.next() {
        let block_ends = rest.peek().is_none_or(|n| n.block_id != p.block_id);
        let block_id = p.block_id.clone();
        page.push(p);
        if block_ends && page.len() >= max_pieces && rest.peek().is_some() {
            let through = Some(block_id);
            pages.push(ReconcileRequest {
                after: after.clone(),
                through: through.clone(),
                held: std::mem::take(&mut page),
                offline_since,
            });
            after = through;
        }
    }
    pages.push(ReconcileRequest { after, through: None, held: page, offline_since });
    pages
}

/// A block of the caller's account that has lost pieces, leased to this
/// device to repair: fetch any 10 of its pieces (`GET /v0/blocks/{id}`),
/// regenerate the `missing` ones (no key needed), ask where they go, upload
/// them and commit. Another device gets the job if the lease runs out.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairJob {
    pub id: String,
    pub block_id: String,
    /// Piece indices to regenerate.
    pub missing: Vec<u8>,
    pub lease_expires: i64,
    /// Repair duty for another account's block (its owner is away), rather
    /// than one of this device's own account's blocks.
    #[serde(default)]
    pub peer: bool,
}

/// `POST /v0/blocks/{block_id}/repair-placement`: where should the
/// regenerated pieces go? Placement counts the block's surviving pieces
/// against its limits (DESIGN.md §4).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairPlacementRequest {
    pub job_id: String,
    pub indices: Vec<u8>,
}

/// `POST /v0/blocks/{block_id}/repair`: record where the regenerated pieces
/// went. Each must carry its new donor's receipt, and its hash must equal the
/// one recorded when the block was first committed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairCommitRequest {
    pub job_id: String,
    pub pieces: Vec<CommittedPiece>,
}

/// Why a repair job was given up (`RepairFailedRequest`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RepairFailure {
    /// The block's own pieces don't make a block agents could have written:
    /// their footers disagree with no majority of 10, or are outside what
    /// agents write (security audit run 2 R2-F1, run 5 R5-F4).
    Block,
    /// Too few holders served a good piece (unreachable, refused, or a piece
    /// whose footer was outvoted).
    Donors,
    /// This device's own trouble (disk, memory, its own connection).
    Local,
    /// A cause a newer agent knows and this side doesn't.
    #[serde(other)]
    Other,
}

/// `POST /v0/repairs/{job_id}/failed` (agents 0.2.49+): this device gives a
/// repair job back before its lease runs out, and says why, so another
/// device can take it at once. Older agents never send it: their jobs come
/// back when the lease runs out, as before. A coordinator without the route
/// answers 404, and the agent then lets the lease run out.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairFailedRequest {
    pub cause: RepairFailure,
    /// Holders whose pieces were refused or outvoted, for the operator's
    /// view only. Never used to penalise them: a forged block names every
    /// honest holder. Never this device itself.
    #[serde(default)]
    pub devices: Vec<String>,
}

/// One piece a leaving device should copy, as it is, to `target` (piece
/// protocol STORE), then commit with `POST /v0/moves/{id}` and the new
/// holder's receipt. Leased: if the lease runs out the piece is offered again,
/// possibly with another target.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MoveJob {
    pub id: String,
    pub block_id: String,
    pub index: u8,
    pub piece_hash: String,
    /// Whole piece file: payload + footer.
    pub piece_len: u64,
    pub target: PieceTarget,
    pub lease_expires: i64,
}

/// `POST /v0/moves/{id}`: the piece is stored on the target.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MoveCommitRequest {
    /// The target's signature, see [`auth::receipt_message`].
    pub receipt: String,
}

/// `POST` / `GET` / `DELETE /v0/devices/{device_id}/leave`: start leaving
/// properly, see how far it has got, or change one's mind.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaveStatus {
    /// `None` when the device isn't leaving (after a cancel).
    pub leaving_since: Option<i64>,
    /// Pieces still held here. At 0 the device is removed (event `left`).
    pub pieces_left: u64,
    pub bytes_left: u64,
}

/// Body of every non-2xx response.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
}

/// The first agent version that requires signed replies, sends
/// [`auth::HDR_VERSION`] and obeys a [`RemovalInstruction`]
/// (docs/research/account-control.md, P2a). A removed device below it gets
/// the old plain refusal.
pub const SIGNED_REPLIES_FROM: &str = "0.2.42";

/// What a [`RemovalInstruction`] tells the device to delete.
pub mod removal_kind {
    /// The device was removed (by another device, an admin, or a penalty):
    /// delete the pieces it holds for others; keep the account's keys.
    pub const REMOVED: &str = "removed";
    /// Its account was deleted: also delete the account's keys and data.
    pub const ACCOUNT_DELETED: &str = "account_deleted";
}

/// The coordinator's signed instruction to a removed device (P2 design 3):
/// verified on its own with [`auth::verify_removal`], so it can be kept in a
/// file and checked again later (by the privileged uninstall helper, P3).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemovalInstruction {
    pub device_id: String,
    /// See [`removal_kind`].
    pub kind: String,
    pub removed_at: i64,
    pub signature: String,
}

/// Body of the 410 a removed device gets (agents from
/// [`SIGNED_REPLIES_FROM`]). Acknowledge with `POST /v0/removal/ack`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemovedBody {
    pub error: String,
    pub removal: RemovalInstruction,
}

/// The first agent version that reports its [`ShareReport`] and can plan and
/// carry out a [`TrimOrder`].
pub const SHORTFALL_FROM: &str = "0.2.51";

/// Most snapshot IDs in one [`TrimPlan`] (old versions and folders together)
/// or one [`TrimOrder`].
pub const MAX_TRIM_SNAPSHOTS: usize = 10_000;
/// Most folders in one [`TrimPlan`]. Keeps the largest plan under the 1 MiB
/// the coordinator reads of a request.
pub const MAX_TRIM_FOLDERS: usize = 2_000;
/// Most folder tags in one [`KeepLast`].
pub const MAX_KEEP_TAGS: usize = 200;
/// Most [`TrimWait`]s the coordinator reads per check-in.
pub const MAX_TRIM_WAITS: usize = 20;

/// How far over [`Shortfall::keep_bytes`] still counts as fitting: 80 MiB or
/// 1%, whichever is more. One rule for both sides: if the agent stopped
/// deleting where the coordinator still sees too much, the case would never
/// close.
pub fn trim_slack(keep_bytes: u64) -> u64 {
    (80 << 20).max(keep_bytes / 100)
}

/// The space a device has set aside for the network, in
/// [`CheckinRequest::share`]. `offered_bytes` alone can't tell an unplugged
/// drive from a smaller share.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareReport {
    /// Space set on all drives together.
    pub set_bytes: u64,
    /// Of that, on drives that are offline now.
    pub away_bytes: u64,
    /// Running total, only ever growing: space given up by removing or
    /// lowering a drive while it was offline.
    pub lost_bytes: u64,
    /// Every drive of its own, so that one that is lost and another that is
    /// added don't cancel each other out. Read it with
    /// [`listed`](Self::listed). Empty from agents up to 0.2.50, and when
    /// there are more than [`MAX_SHARE_DRIVES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drives: Vec<ShareDrive>,
}

/// The most drives a [`ShareReport`] lists. With more, it lists none.
pub const MAX_SHARE_DRIVES: usize = 64;

/// One drive (storage location) of a device.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareDrive {
    /// 16 hex characters that stay the same for as long as the device shares
    /// this drive, also at another path. Made from a random ID, never from a
    /// path or a name.
    pub id: String,
    /// Space set on it.
    pub set_bytes: u64,
    /// It is offline now.
    pub away: bool,
}

/// Why a [`ShareReport`]'s list of drives can't be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    #[error("no drives listed")]
    NoList,
    #[error("{0} drives listed, at most {MAX_SHARE_DRIVES} are allowed")]
    TooMany(usize),
    #[error("a drive's ID isn't 16 hex characters")]
    BadId,
    #[error("a drive is listed twice")]
    Twice,
    #[error("the drives don't add up to the totals")]
    Totals,
}

impl ShareReport {
    /// Whether the list of drives can be used: not empty, not too long, good
    /// IDs, none twice, and the totals are its sums. The agent checks what it
    /// sends, the coordinator what it gets.
    pub fn check_drives(&self) -> Result<(), ShareError> {
        match self.drives.len() {
            0 => return Err(ShareError::NoList),
            n if n > MAX_SHARE_DRIVES => return Err(ShareError::TooMany(n)),
            _ => {}
        }
        if !self.drives.iter().all(|d| is_hex_id(&d.id, 8)) {
            return Err(ShareError::BadId);
        }
        let mut ids = std::collections::HashSet::new();
        if !self.drives.iter().all(|d| ids.insert(&d.id)) {
            return Err(ShareError::Twice);
        }
        let sum = |away_only: bool| {
            self.drives.iter().filter(|d| d.away || !away_only).try_fold(0u64, |n, d| n.checked_add(d.set_bytes))
        };
        if sum(false) != Some(self.set_bytes) || sum(true) != Some(self.away_bytes) {
            return Err(ShareError::Totals);
        }
        Ok(())
    }

    /// The drives, if the list can be used. `None`: as from an agent that
    /// sends no list.
    pub fn listed(&self) -> Option<&[ShareDrive]> {
        self.check_drives().ok().map(|()| self.drives.as_slice())
    }
}

/// [`Shortfall::cause`] and [`Shortfall::state`] values. Strings, not enums,
/// so agents shrug off ones added later.
pub mod shortfall {
    /// Cause: someone on the account chose to share less.
    pub const CHOICE: &str = "choice";
    /// Cause: a drive or computer is missing or broken.
    pub const FAULT: &str = "fault";

    /// State: the time to share more again is still running.
    pub const OPEN: &str = "open";
    /// The time is up: waiting for a plan, or for a person to approve it.
    pub const DUE: &str = "due";
    /// The time is up and no computer that backs up is connected.
    pub const NO_KEY: &str = "no_key";
    /// A plan was approved; devices get their part as a
    /// [`TrimOrder`](crate::TrimOrder).
    pub const APPROVED: &str = "approved";
    /// An order was started; the space comes back over the next days.
    pub const SETTLING: &str = "settling";
    /// Nothing happens until the user or Sparepact sorts something out
    /// ([`Shortfall::waiting_for`](crate::Shortfall::waiting_for)).
    pub const HOLD: &str = "hold";
}

/// [`SharePreview::mode`] values.
pub mod shortfall_mode {
    pub const OFF: &str = "off";
    /// The rule is only tried out: no emails, orders or deletions.
    pub const PRACTICE: &str = "practice";
    pub const ON: &str = "on";
}

/// Why a deletion waits or was refused: [`Shortfall::waiting_for`],
/// [`TrimWait::why`] and [`TrimDone::refused`]. Codes, so each side words
/// them itself; one it doesn't know gets a general text. Only lowercase
/// letters, digits and `_`, at most 40 ([`is_trim_code`]).
pub mod trim_why {
    /// A device hasn't known about the case for long enough, by its own
    /// clock.
    pub const NOTICE: &str = "notice";
    /// A computer that backs up has to work out a (new) plan. Also right
    /// after [`KeepLast`](crate::KeepLast) voided the one before.
    pub const PLAN: &str = "plan";
    /// A person at Sparepact has to approve the plan.
    pub const APPROVAL: &str = "approval";
    /// The account's email address isn't confirmed.
    pub const EMAIL: &str = "email";
    /// A warning email came back or couldn't be delivered.
    pub const UNDELIVERED: &str = "undelivered";
    /// Computers that back up are connected, but none can carry out an order
    /// (an older agent, or no key).
    pub const NOT_READY: &str = "not_ready";
    /// Part of the plan belongs to a device that is away.
    pub const DEVICE_AWAY: &str = "device_away";
    /// A device refused its order.
    pub const REFUSED: &str = "refused";
    /// The order was carried out and the backup still doesn't fit.
    pub const STILL_OVER: &str = "still_over";

    /// Recovery mode is on, or ended only recently.
    pub const RECOVERY: &str = "recovery";
    /// The coordinator doesn't know this device's newest backup: its
    /// database looks restored from an old copy.
    pub const RESTORED: &str = "restored";
    /// Credit isn't enforced ([`Standing::credit_enforced`](crate::Standing::credit_enforced)).
    pub const NOT_ENFORCED: &str = "not_enforced";
    /// The case says this device chose to share less, and it knows of no
    /// such change.
    pub const NOT_LOWERED: &str = "not_lowered";
    /// Another order was carried out here in the last day.
    pub const RECENT_ORDER: &str = "recent_order";
    /// A backup, restore or app job is running.
    pub const BUSY: &str = "busy";
    /// A snapshot can't be read, so nothing can be worked out.
    pub const UNREADABLE: &str = "unreadable";
    /// The plan would be longer than the limits allow.
    pub const TOO_LONG: &str = "too_long";

    /// The order isn't for this device, isn't signed by its coordinator, or
    /// isn't well formed.
    pub const BAD_ORDER: &str = "bad_order";
    /// The order ran out before it was started.
    pub const EXPIRED: &str = "expired";
    /// This device already finished the order.
    pub const FINISHED: &str = "finished";
    /// It lists a snapshot this device didn't plan or may not delete.
    pub const NOT_PLANNED: &str = "not_planned";
    /// A folder that would go has a newer backup than the plan knew.
    pub const NEWER_BACKUP: &str = "newer_backup";
    /// It would delete more than is needed.
    pub const TOO_MUCH: &str = "too_much";
}

/// An account shares less space than its backup needs, and what doesn't fit
/// will be deleted unless that changes. In every check-in response and
/// `GET /v0/account`. An agent notes when it first saw a case: its own
/// notice period counts from there.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Shortfall {
    /// 8 random bytes, hex.
    pub id: String,
    /// [`shortfall::CHOICE`] or [`shortfall::FAULT`]. A choice can become a
    /// fault (a stolen computer), with a longer time.
    pub cause: String,
    /// See [`shortfall`].
    pub state: String,
    pub since: i64,
    /// Nothing is deleted before this, and often later: a person approves
    /// each deletion.
    pub not_before: i64,
    pub used_bytes: u64,
    /// What the account keeps in any case. 0: the whole backup would go.
    pub keep_bytes: u64,
    /// The rule is only being tried out: nothing will be deleted. The agent
    /// plans and reports as it would, so Sparepact sees what would happen,
    /// but tells the user nothing. Switching the rule on starts new cases.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub practice: bool,
    /// The device that shares less or is missing, if it is one device (it
    /// may be removed by now). A device named here for a choice it knows
    /// nothing about refuses to delete anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<String>,
    /// The device receiving this may say "It wasn't me"
    /// (`POST /v0/shortfalls/{id}/dispute`, answered with the [`Shortfall`]
    /// as it is then).
    #[serde(default)]
    pub can_dispute: bool,
    /// The device receiving this should send a [`TrimPlan`] now, if it has
    /// nothing to report in [`CheckinRequest::trim_waits`].
    #[serde(default)]
    pub plan_wanted: bool,
    /// Folder tags ([`SnapshotRecord::source_tag`]) the member wants kept
    /// longest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep_last: Vec<String>,
    /// When `keep_last` was last set. That voided any plan, approval or order
    /// not started yet, and a plan must name this value
    /// ([`TrimPlan::kept_at`]). It grows with every choice, even two in one
    /// second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_at: Option<i64>,
    /// What the case waits for, see [`trim_why`]. None: only for its time,
    /// or for a started deletion to take effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<String>,
    /// When that wait ends, if it is known ([`trim_why::NOTICE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_until: Option<i64>,
}

/// Why a device can't plan or delete yet, in [`CheckinRequest::trim_waits`].
/// It lets Sparepact see "the computer hasn't known long enough" instead of
/// a plan that never comes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimWait {
    pub shortfall_id: String,
    /// See [`trim_why`].
    pub why: String,
    /// When it ends, if the device knows ([`trim_why::NOTICE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
}

/// One folder that goes entirely, in a [`TrimPlan`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedFolder {
    /// The device that has to delete it. None: the one sending the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Every snapshot of the folder that isn't in [`TrimPlan::versions`],
    /// oldest first: the last one is its newest.
    pub snapshots: Vec<String>,
}

/// `POST /v0/shortfalls/{id}/plan`: exactly what would be deleted to make
/// the backup fit. 204, or 409 if no plan is wanted now or `kept_at` isn't
/// the case's. Nothing is deleted until a person approves this plan.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimPlan {
    pub used_bytes: u64,
    /// What stays, worked out from the blocks the other snapshots need.
    pub after_bytes: u64,
    /// Old versions, deleted first. The device sending the plan deletes all
    /// of them, those of other devices' folders too, as its daily cleanup
    /// does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    /// Whole folders, in the order they go.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<PlannedFolder>,
    /// How many folders the backup has in all.
    pub folders_total: u32,
    /// [`Shortfall::kept_at`] as it was when the device started planning.
    /// Planning takes a while: without it, a plan made before the member
    /// chose what to keep could arrive after the choice and pass for a new
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_at: Option<i64>,
}

/// The coordinator's order to delete snapshots, after a person approved the
/// plan. Checked with [`auth::verify_trim`]; the signature covers every other
/// field. The agent then still makes its own checks, and asks with
/// [`TrimStart`] just before it deletes anything.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimOrder {
    /// 16 random bytes, hex.
    pub id: String,
    pub shortfall_id: String,
    pub account_id: String,
    /// The device that has to carry it out.
    pub device_id: String,
    /// [`shortfall::CHOICE`] or [`shortfall::FAULT`].
    pub cause: String,
    pub keep_bytes: u64,
    /// Exactly these, nothing else.
    pub snapshots: Vec<String>,
    /// For each folder that goes entirely, its newest snapshot in the plan
    /// (also in `snapshots`). The other snapshots are old versions of folders
    /// that stay. A device that didn't make the plan learns from this which
    /// folders to stop backing up, and that a newer backup of one voids the
    /// order.
    pub whole_folders: Vec<String>,
    pub issued_at: i64,
    /// Not started by then: void. A device that has started may finish later.
    pub expires_at: i64,
    pub signature: String,
}

/// `POST /v0/shortfalls/{id}/start`: may this order be carried out now? 200
/// with the [`TrimOrder`] once the coordinator has checked everything again,
/// 409 when it is void. Asked again within a day after a start (the agent was
/// interrupted), it answers with the same order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimStart {
    pub order_id: String,
}

/// `POST /v0/shortfalls/{id}/done`: the order was carried out or refused. 204.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrimDone {
    pub order_id: String,
    /// Snapshots deleted.
    pub deleted: u32,
    /// Why the device refused, see [`trim_why`]; none: carried out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// `POST /v0/shortfalls/{id}/keep`: the folders to keep longest (none: no
/// preference any more). 204. It voids any plan, approval or order that
/// hasn't been started, and asks for a new plan.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeepLast {
    pub tags: Vec<String>,
}

/// `POST /v0/share-preview`: would the backup still fit if this device
/// shared this much? Asked before the user confirms a change.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePreviewRequest {
    pub device_id: String,
    /// The space set on all its drives after the change. None: the device
    /// goes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_bytes: Option<u64>,
    /// Of the space given up, how much is on drives that are offline now
    /// (what [`ShareReport::lost_bytes`] would grow by): that part counts as
    /// a fault, so it gets the longer time.
    #[serde(default)]
    pub lost_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePreview {
    pub used_bytes: u64,
    /// The most the account can keep now, and after the change.
    pub keep_now_bytes: u64,
    pub keep_after_bytes: u64,
    /// See [`shortfall_mode`].
    pub mode: String,
    /// How the change would count: [`shortfall::CHOICE`] or
    /// [`shortfall::FAULT`].
    pub cause: String,
    /// Days to share more again before anything is deleted.
    pub days: u32,
}

/// What is wrong with one of the bodies above (their `check`).
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrimError {
    #[error("more than {0} {1}")]
    TooMany(usize, &'static str),
    #[error("{0} is not valid")]
    Invalid(&'static str),
    #[error("{0} is listed twice")]
    Twice(String),
    #[error("nothing to delete")]
    Empty,
}

/// The one check of a list of snapshot IDs or folder tags, for both sides:
/// at most `max`, each 1 to 64 hex digits (what the coordinator accepts in a
/// [`SnapshotRecord`]), and none twice. `what` names them in the error.
pub fn check_trim_ids<'a>(
    ids: impl IntoIterator<Item = &'a String>,
    max: usize,
    what: &'static str,
) -> Result<(), TrimError> {
    let mut seen = std::collections::HashSet::new();
    for id in ids {
        if seen.len() == max {
            return Err(TrimError::TooMany(max, what));
        }
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TrimError::Invalid(what));
        }
        if !seen.insert(id) {
            return Err(TrimError::Twice(id.clone()));
        }
    }
    Ok(())
}

/// Whether `s` is shaped like a [`trim_why`] code (known or not).
pub fn is_trim_code(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid(ok: bool, what: &'static str) -> Result<(), TrimError> {
    if ok { Ok(()) } else { Err(TrimError::Invalid(what)) }
}

impl TrimPlan {
    /// Well formed and within the limits. Whether the snapshots are the
    /// account's is for the coordinator to check.
    pub fn check(&self) -> Result<(), TrimError> {
        if self.folders.len() > MAX_TRIM_FOLDERS {
            return Err(TrimError::TooMany(MAX_TRIM_FOLDERS, "folders"));
        }
        valid(self.folders.len() <= self.folders_total as usize, "folders_total")?;
        for f in &self.folders {
            valid(!f.snapshots.is_empty(), "a folder without snapshots")?;
            valid(f.device_id.as_deref().is_none_or(|d| is_hex_id(d, 32)), "device_id")?;
        }
        let ids = self.versions.iter().chain(self.folders.iter().flat_map(|f| &f.snapshots));
        check_trim_ids(ids, MAX_TRIM_SNAPSHOTS, "snapshot IDs")?;
        if self.versions.is_empty() && self.folders.is_empty() { Err(TrimError::Empty) } else { Ok(()) }
    }
}

impl TrimOrder {
    /// Well formed and within the limits. Part of [`auth::verify_trim`].
    pub fn check(&self) -> Result<(), TrimError> {
        valid(is_hex_id(&self.id, 16), "id")?;
        valid(is_hex_id(&self.shortfall_id, 8), "shortfall_id")?;
        valid(is_hex_id(&self.account_id, 16), "account_id")?;
        valid(is_hex_id(&self.device_id, 32), "device_id")?;
        valid(matches!(self.cause.as_str(), shortfall::CHOICE | shortfall::FAULT), "cause")?;
        if self.snapshots.is_empty() {
            return Err(TrimError::Empty);
        }
        check_trim_ids(&self.snapshots, MAX_TRIM_SNAPSHOTS, "snapshot IDs")?;
        check_trim_ids(&self.whole_folders, MAX_TRIM_FOLDERS, "folders")?;
        let listed: std::collections::HashSet<_> = self.snapshots.iter().collect();
        valid(self.whole_folders.iter().all(|s| listed.contains(s)), "whole_folders")
    }
}

impl TrimWait {
    /// For skipping an entry, not for refusing the check-in it came with.
    pub fn check(&self) -> Result<(), TrimError> {
        valid(is_hex_id(&self.shortfall_id, 8), "shortfall_id")?;
        valid(is_trim_code(&self.why), "why")
    }
}

impl TrimStart {
    pub fn check(&self) -> Result<(), TrimError> {
        valid(is_hex_id(&self.order_id, 16), "order_id")
    }
}

impl SharePreviewRequest {
    pub fn check(&self) -> Result<(), TrimError> {
        valid(is_hex_id(&self.device_id, 32), "device_id")
    }
}

impl TrimDone {
    pub fn check(&self) -> Result<(), TrimError> {
        valid(is_hex_id(&self.order_id, 16), "order_id")?;
        valid(self.refused.as_deref().is_none_or(is_trim_code), "refused")
    }
}

impl KeepLast {
    pub fn check(&self) -> Result<(), TrimError> {
        check_trim_ids(&self.tags, MAX_KEEP_TAGS, "folder tags")
    }
}

/// True for lowercase hex of exactly `bytes` bytes.
pub fn is_hex_id(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cause this side doesn't know reads as `Other`; `devices` may be absent.
    #[test]
    fn repair_failed_request_reads_unknown_causes_and_no_devices() {
        let r: RepairFailedRequest = serde_json::from_str(r#"{"cause":"block"}"#).unwrap();
        assert_eq!(r, RepairFailedRequest { cause: RepairFailure::Block, devices: vec![] });
        let r: RepairFailedRequest = serde_json::from_str(r#"{"cause":"cosmic-rays","devices":["ab"]}"#).unwrap();
        assert_eq!(r.cause, RepairFailure::Other);
        assert_eq!(serde_json::to_string(&RepairFailure::Donors).unwrap(), r#""donors""#);
    }

    fn held(block: &str, index: u8) -> HeldPiece {
        HeldPiece { block_id: block.repeat(32), index, stored_at: 0 }
    }

    #[test]
    fn empty_holder_still_sends_one_open_page() {
        let pages = reconcile_pages(Vec::new(), 100, None);
        assert_eq!(pages.len(), 1);
        assert!(pages[0].after.is_none() && pages[0].through.is_none() && pages[0].held.is_empty());
        assert!(pages[0].covers(&"7".repeat(32)));
    }

    /// Pages tile the whole ID space, never split a block, and every piece
    /// lands in the one page that covers its block.
    #[test]
    fn pages_tile_the_id_space_and_keep_blocks_together() {
        let mut pieces = Vec::new();
        for b in ["0", "3", "5", "9", "a", "c", "f"] {
            for i in 0..3 {
                pieces.push(held(b, i));
            }
        }
        pieces.reverse(); // order doesn't matter
        let pages = reconcile_pages(pieces.clone(), 4, Some(42));
        assert!(pages.len() > 1);
        assert!(pages[0].after.is_none());
        assert!(pages.last().unwrap().through.is_none());
        for w in pages.windows(2) {
            assert_eq!(w[0].through, w[1].after, "pages must be contiguous");
        }
        for p in &pieces {
            let covering: Vec<_> = pages.iter().filter(|pg| pg.covers(&p.block_id)).collect();
            assert_eq!(covering.len(), 1, "exactly one page covers {}", p.block_id);
            assert!(covering[0].held.contains(p));
        }
        // An ID between held blocks is covered by exactly one page too.
        assert_eq!(pages.iter().filter(|pg| pg.covers(&"4".repeat(32))).count(), 1);
        assert!(pages.iter().all(|pg| pg.offline_since == Some(42)));
        assert_eq!(pages.iter().map(|pg| pg.held.len()).sum::<usize>(), pieces.len());
    }

    #[test]
    fn a_big_block_is_never_split() {
        let pieces: Vec<_> = (0..16).map(|i| held("b", i)).collect();
        let pages = reconcile_pages(pieces, 4, None);
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].held.len(), 16);
    }

    /// New response fields default, so agents and coordinators of different
    /// versions keep understanding each other.
    /// Older agents send no `peer_repair`: they never get peer jobs.
    #[test]
    fn checkin_request_without_peer_repair_means_no_duty() {
        let old = r#"{"offered_bytes":1,"free_bytes":1,"dial":{"relay_url":null,"direct_addrs":[]},"deleted":[],"client_version":"0.1.0"}"#;
        let r: CheckinRequest = serde_json::from_str(old).unwrap();
        assert!(!r.peer_repair);
        assert!(r.net.is_none());
        let t = r#"{"device_id":"d","kind":"fetch","hour":1,"transfers":1,"bytes":1,"ms":1,"relayed":0,"concurrent":1}"#;
        let t: TransferReport = serde_json::from_str(t).unwrap();
        assert_eq!((t.busy_ms, t.conns, t.conns_direct, t.direct_after_ms), (0, 0, 0, 0));
        let job = r#"{"id":"j","block_id":"b","missing":[1],"lease_expires":5}"#;
        assert!(!serde_json::from_str::<RepairJob>(job).unwrap().peer);
    }

    #[test]
    fn checkin_response_without_new_fields_still_parses() {
        let old = r#"{"server_time":1,"observed_ip":"10.0.0.1","delete_pieces":[],"next_checkin_secs":300}"#;
        let r: CheckinResponse = serde_json::from_str(old).unwrap();
        assert!(r.challenges.is_empty() && r.repairs.is_empty() && !r.reconcile && r.moves.is_empty());
        assert!(r.pending.is_empty() && r.standing.is_none() && r.relays.is_empty());
        assert!(r.relay_token.is_none());
        assert!(!serde_json::to_string(&r).unwrap().contains("relay_token"), "none isn't sent");
        let a: ChallengeAnswer = serde_json::from_str(r#"{"proof":null,"error":"gone"}"#).unwrap();
        assert!(!a.unavailable);
    }

    /// A standing from a coordinator without the star table still reads, and
    /// the table round-trips.
    #[test]
    fn standing_without_the_star_table_still_parses() {
        let old = r#"{"stars":3,"earned":3,"donating":true,"donating_since":1,"uptime_pct":99,"strikes":[],"strikes_clear_at":null,
                      "warning":null,"frozen":false,"paused":[],"backup_device_limit":4,"ratio":"2:1"}"#;
        let st: Standing = serde_json::from_str(old).unwrap();
        assert!(st.levels.is_none());
        let table = StarTable {
            levels: vec![StarLevel { stars: 1, days: 0, uptime_pct: 0, backup_devices: 3, ratio: "2:1".into() }],
            day_secs: 86_400,
            warning_days: 7,
            strike_days: 30,
            donating_gap_days: 30,
        };
        assert!(st.credit_enforced.is_none(), "older coordinators: enforced, as before");
        let st = Standing { levels: Some(table.clone()), ..st };
        let back: Standing = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back.levels, Some(table));
    }

    #[test]
    fn requests_from_older_agents_still_parse() {
        let old = r#"{"email":"a@b.c","device":{"name":"n","platform":"linux","can_backup":true,"can_donate":false}}"#;
        let r: CreateAccountRequest = serde_json::from_str(old).unwrap();
        assert!(r.invite.is_none() && r.recovery_code.is_none());
        let r = r#"{"recovery_code":"a","new_recovery_code":"b","device":{"name":"n","platform":"linux","can_backup":true,"can_donate":false}}"#;
        assert!(!serde_json::from_str::<RecoverRequest>(r).unwrap().keep_devices);
        let p = r#"{"block_id":"b","kind":"data","piece_len":1}"#;
        let p: PlacementRequest = serde_json::from_str(p).unwrap();
        assert!(p.piece_hashes.is_empty() && p.replace.is_empty() && p.exclude.is_empty() && !p.repack);
        let b = r#"{"block_id":"b","kind":"tree","created_at":5}"#;
        assert_eq!(serde_json::from_str::<BlockSummary>(b).unwrap().piece_len, None);
    }

    /// A full placement still serializes as before (no empty new fields), and
    /// a re-placement round-trips.
    #[test]
    fn placement_request_replace_and_exclude() {
        let full = PlacementRequest {
            block_id: "b".into(),
            kind: BlockKind::Data,
            piece_len: 1,
            piece_hashes: vec![],
            replace: vec![],
            exclude: vec![],
            repack: false,
        };
        let json = serde_json::to_string(&full).unwrap();
        assert!(!json.contains("replace") && !json.contains("exclude") && !json.contains("repack"));
        let again = PlacementRequest { replace: vec![3, 7], exclude: vec!["d".into()], repack: true, ..full };
        let back: PlacementRequest = serde_json::from_str(&serde_json::to_string(&again).unwrap()).unwrap();
        assert_eq!(back, again);
    }

    /// Recovery mode is invisible to old peers, and a claim round-trips.
    #[test]
    fn recovery_claim_types() {
        let h: Health = serde_json::from_str(r#"{"status":"ok"}"#).unwrap();
        assert_eq!(h.recovery_until, None);
        assert!(!serde_json::to_string(&h).unwrap().contains("recovery_until"));
        let h = Health { recovery_until: Some(9), ..h };
        assert!(serde_json::to_string(&h).unwrap().contains("\"recovery_until\":9"));
        let empty: ClaimRequest = serde_json::from_str("{}").unwrap();
        assert!(empty.blocks.is_empty() && empty.snapshots.is_empty());
        let claim = ClaimRequest {
            blocks: vec![ClaimedBlock {
                block_id: "b".repeat(32),
                commit: CommitBlockRequest {
                    kind: BlockKind::Data,
                    piece_len: 7,
                    pieces: vec![CommittedPiece {
                        index: 0,
                        device_id: "d".into(),
                        piece_hash: "h".into(),
                        receipt: "r".into(),
                        nonce: None,
                    }],
                    footer_digest: None,
                },
                ownership: None,
            }],
            snapshots: vec![SnapshotRecord {
                id: "s".into(),
                created: 1,
                source_tag: "t".into(),
                header: HeaderPointer { block: "b".into(), offset: 1, len: 2, hash: "h".into() },
            }],
        };
        let back: ClaimRequest = serde_json::from_str(&serde_json::to_string(&claim).unwrap()).unwrap();
        assert_eq!(back, claim);
    }

    #[test]
    fn account_control_p2b_fields_are_optional() {
        // A reply from a coordinator before P2b-2: no cap, no roles, no pin.
        let r: CheckinResponse = serde_json::from_str(
            r#"{"server_time":1,"observed_ip":"x","delete_pieces":[],"next_checkin_secs":300}"#,
        )
        .unwrap();
        assert_eq!((&r.speed_cap, &r.device), (&None, &None));
        let w: StarWarning = serde_json::from_str(r#"{"drops_to":2,"at":5,"reason":"uptime 80%"}"#).unwrap();
        assert!(w.uptime() && !w.by_sparepact(), "no source: an uptime warning");
        let src = |s: &str| StarWarning { drops_to: 1, at: 0, reason: String::new(), source: Some(s.into()) };
        assert!(!src(WARNING_SPAREPACT).uptime() && src(WARNING_SPAREPACT).by_sparepact());
        assert!(src(WARNING_BOTH).uptime() && src(WARNING_BOTH).by_sparepact());
        // Not sent when empty, so older agents see the replies they know.
        let st = serde_json::to_value(SpeedCap::default()).unwrap();
        assert!(st.get("up_kbps").is_some());
        let none = serde_json::to_string(&r).unwrap();
        assert!(!none.contains("speed_cap") && !none.contains("\"device\""), "{none}");
    }

    fn shortfall_case() -> Shortfall {
        Shortfall {
            id: "5a".repeat(8),
            cause: shortfall::CHOICE.into(),
            state: shortfall::DUE.into(),
            since: 1,
            not_before: 2,
            used_bytes: 500,
            keep_bytes: 300,
            practice: true,
            caused_by: Some("d0".repeat(32)),
            can_dispute: true,
            plan_wanted: true,
            keep_last: vec!["aa".repeat(16)],
            kept_at: Some(7),
            waiting_for: Some(trim_why::NOTICE.into()),
            waiting_until: Some(9),
        }
    }

    fn trim_order() -> TrimOrder {
        TrimOrder {
            id: "0d".repeat(16),
            shortfall_id: "5a".repeat(8),
            account_id: "ac".repeat(16),
            device_id: "d0".repeat(32),
            cause: shortfall::FAULT.into(),
            keep_bytes: 300,
            snapshots: vec!["01".into(), "02".into()],
            whole_folders: vec!["02".into()],
            issued_at: 10,
            expires_at: 20,
            signature: "5e".repeat(64),
        }
    }

    fn trim_plan() -> TrimPlan {
        TrimPlan {
            used_bytes: 500,
            after_bytes: 290,
            versions: vec!["01".into(), "02".into()],
            folders: vec![
                PlannedFolder { device_id: None, snapshots: vec!["03".into()] },
                PlannedFolder { device_id: Some("d0".repeat(32)), snapshots: vec!["04".into(), "05".into()] },
            ],
            folders_total: 8,
            kept_at: Some(7),
        }
    }

    fn share_report() -> ShareReport {
        let drive = |id: &str, set_bytes, away| ShareDrive { id: id.repeat(8), set_bytes, away };
        ShareReport { set_bytes: 10, away_bytes: 7, lost_bytes: 1, drives: vec![drive("0a", 3, false), drive("0b", 5, true), drive("0c", 2, true)] }
    }

    /// The list of drives came later than the totals: a report without one
    /// reads as before, and one with it reads into the older type. A list
    /// that isn't sound counts as none, and the totals stay.
    #[test]
    fn a_list_of_drives_is_optional_and_checked() {
        #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct Before {
            set_bytes: u64,
            away_bytes: u64,
            lost_bytes: u64,
        }
        let old = r#"{"set_bytes":10,"away_bytes":7,"lost_bytes":1}"#;
        let now: ShareReport = serde_json::from_str(old).unwrap();
        assert_eq!((now.check_drives(), now.listed()), (Err(ShareError::NoList), None));
        assert_eq!(serde_json::to_string(&now).unwrap(), old);
        let full = share_report();
        let json = serde_json::to_string(&full).unwrap();
        assert!(json.contains(r#""drives":[{"id":"0a0a0a0a0a0a0a0a","set_bytes":3,"away":false}"#), "{json}");
        assert_eq!(serde_json::from_str::<Before>(&json).unwrap(), serde_json::from_str::<Before>(old).unwrap());
        assert_eq!(full.listed().unwrap().len(), 3);

        let with = |f: fn(&mut ShareReport)| {
            let mut r = share_report();
            f(&mut r);
            assert_eq!(r.listed().is_some(), r.check_drives().is_ok());
            r.check_drives()
        };
        assert_eq!(with(|r| r.set_bytes += 1), Err(ShareError::Totals));
        assert_eq!(with(|r| r.away_bytes -= 1), Err(ShareError::Totals));
        assert_eq!(with(|r| r.drives[0].away = true), Err(ShareError::Totals));
        assert_eq!(with(|r| r.drives[1].set_bytes = u64::MAX), Err(ShareError::Totals), "more than fits");
        assert_eq!(with(|r| r.drives[1].id = "0a".repeat(8)), Err(ShareError::Twice));
        for id in ["", "0A0A0A0A0A0A0A0A", "0a0a", "/mnt/usb12345678", "0a0a0a0a0a0a0a0a0a"] {
            let mut r = share_report();
            r.drives[2].id = id.into();
            assert_eq!(r.check_drives(), Err(ShareError::BadId), "{id}");
        }
        let many = |n: usize| {
            let drives = (0..n).map(|i| ShareDrive { id: format!("{i:016x}"), set_bytes: 2, away: i == 0 }).collect();
            ShareReport { set_bytes: 2 * n as u64, away_bytes: 2, lost_bytes: 0, drives }.check_drives()
        };
        assert_eq!((many(MAX_SHARE_DRIVES), many(MAX_SHARE_DRIVES + 1)), (Ok(()), Err(ShareError::TooMany(65))));
    }

    #[test]
    fn shortfall_types_round_trip() {
        fn same<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(v: T) {
            let back: T = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
            assert_eq!(back, v);
        }
        same(shortfall_case());
        same(Shortfall::default());
        same(trim_order());
        same(trim_plan());
        same(ShareReport { set_bytes: 3, away_bytes: 2, lost_bytes: 1, drives: vec![] });
        same(share_report());
        same(TrimWait { shortfall_id: "5a".repeat(8), why: trim_why::NOTICE.into(), until: Some(5) });
        same(TrimStart { order_id: "0d".repeat(16) });
        same(TrimDone { order_id: "0d".repeat(16), deleted: 3, refused: None });
        same(TrimDone { order_id: "0d".repeat(16), deleted: 0, refused: Some(trim_why::TOO_MUCH.into()) });
        same(KeepLast { tags: vec!["aa".repeat(16)] });
        same(SharePreviewRequest { device_id: "d0".repeat(32), set_bytes: Some(0), lost_bytes: 4 });
        same(SharePreviewRequest { device_id: "d0".repeat(32), set_bytes: None, lost_bytes: 0 });
        same(SharePreview {
            used_bytes: 1,
            keep_now_bytes: 2,
            keep_after_bytes: 3,
            mode: shortfall_mode::ON.into(),
            cause: shortfall::CHOICE.into(),
            days: 3,
        });
    }

    /// The three bodies that gained fields, as 0.2.49 and 0.2.50 have them
    /// (the same in both; the types inside didn't change).
    mod before_shortfall {
        use super::super::*;

        #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
        pub struct CheckinRequest {
            pub offered_bytes: u64,
            pub free_bytes: u64,
            pub dial: DialInfo,
            pub deleted: Vec<PieceAddr>,
            pub client_version: String,
            #[serde(default)]
            pub peer_repair: bool,
            #[serde(default)]
            pub limits: Option<LimitsNow>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub transfers: Vec<TransferReport>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub net: Option<NetInfo>,
        }

        #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
        pub struct CheckinResponse {
            pub server_time: i64,
            pub observed_ip: String,
            pub delete_pieces: Vec<PieceAddr>,
            pub next_checkin_secs: u32,
            #[serde(default)]
            pub challenges: Vec<Challenge>,
            #[serde(default)]
            pub repairs: Vec<RepairJob>,
            #[serde(default)]
            pub reconcile: bool,
            #[serde(default)]
            pub moves: Vec<MoveJob>,
            #[serde(default)]
            pub pending: Vec<PendingChange>,
            #[serde(default)]
            pub standing: Option<Standing>,
            #[serde(default)]
            pub min_agent_version: Option<String>,
            #[serde(default)]
            pub relays: Vec<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub relay_token: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub speed_cap: Option<SpeedCap>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub device: Option<DeviceRoles>,
        }

        #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
        pub struct AccountStatus {
            pub account_id: String,
            pub has_recovery_code: bool,
            pub pending: Vec<PendingChange>,
            #[serde(default)]
            pub standing: Option<Standing>,
        }
    }

    /// What 0.2.49 and 0.2.50 send reads as "no report, can't carry out
    /// orders", and what this version sends reads into their types with
    /// nothing else changed. The same for the coordinator's replies.
    #[test]
    fn shortfall_fields_are_optional_both_ways() {
        // As sent by 0.2.49 and 0.2.50.
        let old = r#"{"offered_bytes":1000,"free_bytes":400,"dial":{"relay_url":null,"direct_addrs":["10.0.0.1:4433"]},
            "deleted":[{"block_id":"ab","index":3}],"client_version":"0.2.50","peer_repair":true,
            "limits":{"up_kbps":null,"down_kbps":800},"net":{"udp":true,"mapping_varies":false,"global_v4":null,
            "portmapped":null,"public_ip":false,"captive_portal":null}}"#;
        let was: before_shortfall::CheckinRequest = serde_json::from_str(old).unwrap();
        let now: CheckinRequest = serde_json::from_str(old).unwrap();
        assert_eq!((&now.share, now.trim_ready, now.trim_waits.len()), (&None, false, 0));
        let json = serde_json::to_string(&now).unwrap();
        assert!(!json.contains("\"share\"") && !json.contains("trim_waits"), "{json}");
        let full = CheckinRequest {
            share: Some(share_report()),
            trim_ready: true,
            trim_waits: vec![TrimWait { shortfall_id: "5a".repeat(8), why: trim_why::NOTICE.into(), until: None }],
            ..now
        };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<before_shortfall::CheckinRequest>(&json).unwrap(), was);
        assert_eq!(serde_json::from_str::<CheckinRequest>(&json).unwrap(), full);

        let old = r#"{"server_time":1,"observed_ip":"10.0.0.1","delete_pieces":[],"next_checkin_secs":300,"challenges":[],
            "repairs":[],"reconcile":true,"moves":[],"pending":[],"standing":null,"min_agent_version":"0.2.31","relays":["r"]}"#;
        let was: before_shortfall::CheckinResponse = serde_json::from_str(old).unwrap();
        let now: CheckinResponse = serde_json::from_str(old).unwrap();
        assert!(now.shortfalls.is_empty() && now.trim.is_none());
        let json = serde_json::to_string(&now).unwrap();
        assert!(!json.contains("shortfalls") && !json.contains("trim"), "{json}");
        let full = CheckinResponse { shortfalls: vec![shortfall_case()], trim: Some(trim_order()), ..now };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<before_shortfall::CheckinResponse>(&json).unwrap(), was);
        assert_eq!(serde_json::from_str::<CheckinResponse>(&json).unwrap(), full);

        let old = r#"{"account_id":"ac","has_recovery_code":true,"pending":[],"standing":null,
            "email":{"hint":"m...@example.com","confirmed":true,"required":false}}"#;
        let was: before_shortfall::AccountStatus = serde_json::from_str(old).unwrap();
        let now: AccountStatus = serde_json::from_str(old).unwrap();
        assert!(now.shortfalls.is_empty() && !serde_json::to_string(&now).unwrap().contains("shortfalls"));
        let full = AccountStatus { shortfalls: vec![shortfall_case()], ..now };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(serde_json::from_str::<before_shortfall::AccountStatus>(&json).unwrap(), was);
        assert_eq!(serde_json::from_str::<AccountStatus>(&json).unwrap(), full);
    }

    #[test]
    fn trim_slack_is_80_mib_or_one_percent() {
        assert_eq!(trim_slack(0), 80 << 20);
        assert_eq!(trim_slack(8000 << 20), 80 << 20);
        assert_eq!(trim_slack(16_000 << 20), 160 << 20);
    }

    /// `n` different IDs, `len` digits long.
    fn ids(n: usize, len: usize) -> Vec<String> {
        (0..n).map(|i| format!("{i:0len$x}")).collect()
    }

    #[test]
    fn trim_ids_are_hex_different_and_not_too_many() {
        let check = |v: &[String], max| check_trim_ids(v, max, "IDs");
        assert_eq!(check(&[], 0), Ok(()));
        assert_eq!(check(&ids(5, 64), 5), Ok(()));
        assert_eq!(check(&ids(6, 64), 5), Err(TrimError::TooMany(5, "IDs")));
        assert_eq!(check(&["a".into(), "AB12".into()], 5), Ok(()), "any length to 64, either case, as snapshots are taken");
        for bad in ["", "xy", "a b", "a\n", "é", &"a".repeat(65)] {
            assert_eq!(check(&["01".into(), bad.to_string()], 5), Err(TrimError::Invalid("IDs")), "{bad:?}");
        }
        assert_eq!(check(&["01".into(), "02".into(), "01".into()], 5), Err(TrimError::Twice("01".into())));
    }

    #[test]
    fn trim_plans_are_checked() {
        assert_eq!(trim_plan().check(), Ok(()));
        let with = |f: &dyn Fn(&mut TrimPlan)| {
            let mut p = trim_plan();
            f(&mut p);
            p.check()
        };
        assert_eq!(with(&|p| p.folders.clear()), Ok(()), "old versions alone");
        assert_eq!(with(&|p| p.versions.clear()), Ok(()), "folders alone");
        assert_eq!(with(&|p| (p.versions, p.folders) = Default::default()), Err(TrimError::Empty));
        assert_eq!(with(&|p| p.folders[1].snapshots.push("01".into())), Err(TrimError::Twice("01".into())), "across lists");
        assert_eq!(with(&|p| p.versions[0] = "zz".into()), Err(TrimError::Invalid("snapshot IDs")));
        assert_eq!(with(&|p| p.folders[1].snapshots[0] = "zz".into()), Err(TrimError::Invalid("snapshot IDs")));
        assert!(with(&|p| p.folders[0].snapshots.clear()).is_err());
        assert_eq!(with(&|p| p.folders[1].device_id = Some("d0".into())), Err(TrimError::Invalid("device_id")));
        assert_eq!(with(&|p| p.folders_total = 1), Err(TrimError::Invalid("folders_total")));
        // The limit is on old versions and folders together.
        let long = |n: usize| {
            with(&|p| {
                p.versions = ids(n, 64);
                p.folders = vec![PlannedFolder { device_id: None, snapshots: vec!["f".repeat(64)] }];
            })
        };
        assert_eq!(long(MAX_TRIM_SNAPSHOTS - 1), Ok(()));
        assert_eq!(long(MAX_TRIM_SNAPSHOTS), Err(TrimError::TooMany(MAX_TRIM_SNAPSHOTS, "snapshot IDs")));
    }

    /// The largest plan that passes still fits in a request (1 MiB).
    #[test]
    fn the_largest_trim_plan_fits_in_a_request() {
        let folders = |n: usize| -> Vec<PlannedFolder> {
            ids(MAX_TRIM_SNAPSHOTS, 64)
                .chunks(MAX_TRIM_SNAPSHOTS / n)
                .map(|c| PlannedFolder { device_id: Some("d0".repeat(32)), snapshots: c.to_vec() })
                .collect()
        };
        let plan = |folders| TrimPlan {
            used_bytes: u64::MAX,
            after_bytes: u64::MAX,
            versions: vec![],
            folders,
            folders_total: u32::MAX,
            kept_at: Some(i64::MIN),
        };
        let p = plan(folders(MAX_TRIM_FOLDERS));
        assert_eq!((p.folders.len(), p.check()), (MAX_TRIM_FOLDERS, Ok(())));
        let len = serde_json::to_vec(&p).unwrap().len();
        assert!(len < 1024 * 1024, "{len}");
        let more = plan(folders(2 * MAX_TRIM_FOLDERS));
        assert_eq!(more.check(), Err(TrimError::TooMany(MAX_TRIM_FOLDERS, "folders")));
    }

    #[test]
    fn trim_orders_and_answers_are_checked() {
        assert_eq!(trim_order().check(), Ok(()));
        let with = |f: &dyn Fn(&mut TrimOrder)| {
            let mut o = trim_order();
            f(&mut o);
            o.check()
        };
        assert_eq!(with(&|o| o.whole_folders.clear()), Ok(()), "old versions only");
        assert_eq!(with(&|o| o.id.push('0')), Err(TrimError::Invalid("id")));
        assert_eq!(with(&|o| o.shortfall_id.clear()), Err(TrimError::Invalid("shortfall_id")));
        assert_eq!(with(&|o| o.account_id = "me".into()), Err(TrimError::Invalid("account_id")));
        assert_eq!(with(&|o| o.device_id = "me".into()), Err(TrimError::Invalid("device_id")));
        assert_eq!(with(&|o| o.cause = "whim".into()), Err(TrimError::Invalid("cause")));
        assert_eq!(with(&|o| o.snapshots.clear()), Err(TrimError::Empty));
        assert_eq!(with(&|o| o.snapshots[0] = "02".into()), Err(TrimError::Twice("02".into())));
        assert_eq!(with(&|o| o.whole_folders[0] = "03".into()), Err(TrimError::Invalid("whole_folders")), "not in the list");
        assert_eq!(
            with(&|o| o.snapshots.extend(ids(MAX_TRIM_SNAPSHOTS, 64))),
            Err(TrimError::TooMany(MAX_TRIM_SNAPSHOTS, "snapshot IDs"))
        );

        let done = |refused: Option<&str>| TrimDone { order_id: "0d".repeat(16), deleted: 0, refused: refused.map(Into::into) }.check();
        assert_eq!(done(None), Ok(()));
        assert_eq!(done(Some(trim_why::NEWER_BACKUP)), Ok(()));
        for bad in ["", "/home/me/secret", "Some words", &"a".repeat(41)] {
            assert_eq!(done(Some(bad)), Err(TrimError::Invalid("refused")), "{bad:?}");
        }
        assert!(TrimDone { order_id: "x".into(), deleted: 0, refused: None }.check().is_err());

        let wait = |id: &str, why: &str| TrimWait { shortfall_id: id.into(), why: why.into(), until: None }.check();
        assert_eq!(wait(&"5a".repeat(8), trim_why::NOTICE), Ok(()));
        assert_eq!(wait("5a", trim_why::NOTICE), Err(TrimError::Invalid("shortfall_id")));
        assert_eq!(wait(&"5a".repeat(8), "<b>"), Err(TrimError::Invalid("why")));
        assert_eq!(TrimStart { order_id: "0d".repeat(16) }.check(), Ok(()));
        assert_eq!(TrimStart { order_id: "../x".into() }.check(), Err(TrimError::Invalid("order_id")));
        let preview = |id: &str| SharePreviewRequest { device_id: id.into(), set_bytes: None, lost_bytes: 0 }.check();
        assert_eq!(preview(&"d0".repeat(32)), Ok(()));
        assert_eq!(preview("d0"), Err(TrimError::Invalid("device_id")));

        assert_eq!(KeepLast::default().check(), Ok(()), "none: no preference");
        assert_eq!(KeepLast { tags: ids(MAX_KEEP_TAGS, 32) }.check(), Ok(()));
        assert_eq!(KeepLast { tags: ids(MAX_KEEP_TAGS + 1, 32) }.check(), Err(TrimError::TooMany(MAX_KEEP_TAGS, "folder tags")));
        assert_eq!(KeepLast { tags: vec!["my folder".into()] }.check(), Err(TrimError::Invalid("folder tags")));
    }
}

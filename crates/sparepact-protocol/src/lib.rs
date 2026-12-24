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
}

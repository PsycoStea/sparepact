//! Request signing and piece receipts. No passwords: a device proves who it
//! is with its ed25519 key.
//!
//! Every request carries four headers. The signature covers the method, the
//! path (with query string), the timestamp, a random nonce and the BLAKE3 of
//! the body:
//!
//! ```text
//! sparepact-v0-request\n{METHOD}\n{path}\n{timestamp}\n{nonce}\n{blake3(body) hex}
//! ```
//!
//! The server rejects timestamps more than [`MAX_CLOCK_SKEW_SECS`] away from
//! its clock and nonces it has already seen, so a captured request can't be
//! replayed.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sparepact_core::keys::random_bytes;

pub const HDR_DEVICE: &str = "x-sparepact-device";
pub const HDR_TIMESTAMP: &str = "x-sparepact-timestamp";
pub const HDR_NONCE: &str = "x-sparepact-nonce";
pub const HDR_SIGNATURE: &str = "x-sparepact-signature";
/// The coordinator's signature over its reply to a signed request
/// (docs/research/account-control.md, P2 design 1): see [`response_message`].
pub const HDR_RESPONSE_SIGNATURE: &str = "x-sparepact-response-signature";
/// The agent's version, sent with every request from 0.2.42 on. Not signed:
/// it only chooses between two refusals a removed device can get (the old
/// plain one, or the signed removal instruction), and stripping it only
/// gets the old one.
pub const HDR_VERSION: &str = "x-sparepact-version";

pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("missing or malformed {0} header")]
    Header(&'static str),
    #[error("device ID is not a valid public key")]
    BadDeviceId,
    #[error("timestamp is more than {MAX_CLOCK_SKEW_SECS}s from the server's clock")]
    ClockSkew,
    #[error("signature does not verify")]
    BadSignature,
    #[error("ticket has expired")]
    Expired,
    #[error("malformed order: {0}")]
    BadOrder(crate::TrimError),
}

/// A device's identity key.
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Self {
        Self(SigningKey::from_bytes(&random_bytes::<32>()))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Hex of the public key: the device's ID everywhere in the protocol.
    pub fn device_id(&self) -> String {
        hex::encode(self.0.verifying_key().to_bytes())
    }

    /// Headers for one request, as (name, value) pairs.
    pub fn sign_request(&self, method: &str, path: &str, body: &[u8], now: i64) -> Vec<(&'static str, String)> {
        let nonce = hex::encode(random_bytes::<16>());
        let sig = self.0.sign(&request_message(method, path, now, &nonce, body));
        vec![
            (HDR_DEVICE, self.device_id()),
            (HDR_TIMESTAMP, now.to_string()),
            (HDR_NONCE, nonce),
            (HDR_SIGNATURE, hex::encode(sig.to_bytes())),
        ]
    }

    /// The coordinator's ticket allowing `device_id` to store this piece
    /// (docs/research/exposing-the-coordinator.md C).
    pub fn sign_store_ticket(
        &self,
        block_id: &str,
        index: u8,
        device_id: &str,
        piece_hash: &str,
        piece_len: u64,
        expires: i64,
    ) -> crate::Ticket {
        let msg = store_ticket_message(block_id, index, device_id, piece_hash, piece_len, expires);
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()), nonce: None, nonce_signature: None }
    }

    /// The coordinator's ticket allowing the iroh endpoint `fetcher` to fetch
    /// this piece from `holder` (exposing-the-coordinator.md D).
    pub fn sign_fetch_ticket(
        &self,
        block_id: &str,
        index: u8,
        holder: &str,
        fetcher: &str,
        expires: i64,
    ) -> crate::Ticket {
        let msg = fetch_ticket_message(block_id, index, holder, fetcher, expires);
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()), nonce: None, nonce_signature: None }
    }

    /// The coordinator's ticket allowing `fetcher` to fetch payload bytes
    /// `start..end` of this piece from `holder` (docs/research/ranged-fetch.md).
    /// A different message from a fetch ticket, so it never allows the whole piece.
    #[allow(clippy::too_many_arguments)] // one per field the ticket covers
    pub fn sign_fetch_range_ticket(
        &self,
        block_id: &str,
        index: u8,
        holder: &str,
        fetcher: &str,
        start: u64,
        end: u64,
        expires: i64,
    ) -> crate::Ticket {
        let msg = fetch_range_ticket_message(block_id, index, holder, fetcher, start, end, expires);
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()), nonce: None, nonce_signature: None }
    }

    /// A store ticket bound to one placement or move job (roadmap P11.1):
    /// the plain ticket older donors check, plus `nonce` and a signature
    /// that covers it.
    #[allow(clippy::too_many_arguments)] // one per field the ticket covers
    pub fn sign_bound_store_ticket(
        &self,
        block_id: &str,
        index: u8,
        device_id: &str,
        piece_hash: &str,
        piece_len: u64,
        expires: i64,
        nonce: &str,
    ) -> crate::Ticket {
        let msg = bound_store_ticket_message(block_id, index, device_id, piece_hash, piece_len, expires, nonce);
        crate::Ticket {
            nonce: Some(nonce.to_string()),
            nonce_signature: Some(hex::encode(self.0.sign(&msg).to_bytes())),
            ..self.sign_store_ticket(block_id, index, device_id, piece_hash, piece_len, expires)
        }
    }

    /// A donor's receipt for a piece stored under a bound ticket: good for
    /// that placement or move job only.
    pub fn sign_bound_receipt(&self, block_id: &str, index: u8, piece_hash: &str, piece_len: u64, nonce: &str) -> String {
        hex::encode(self.0.sign(&bound_receipt_message(block_id, index, piece_hash, piece_len, nonce)).to_bytes())
    }

    /// The coordinator's word that `account_id` committed this block at
    /// `committed_at` (roadmap P11.3).
    pub fn sign_ownership(
        &self,
        account_id: &str,
        block_id: &str,
        commit: &crate::CommitBlockRequest,
        committed_at: i64,
    ) -> crate::Ownership {
        let msg = ownership_message(account_id, block_id, commit, committed_at);
        crate::Ownership { committed_at, signature: hex::encode(self.0.sign(&msg).to_bytes()) }
    }

    /// A donor's receipt for a piece it now holds.
    pub fn sign_receipt(&self, block_id: &str, index: u8, piece_hash: &str, piece_len: u64) -> String {
        hex::encode(self.0.sign(&receipt_message(block_id, index, piece_hash, piece_len)).to_bytes())
    }

    /// The coordinator's signature over its reply to one signed request
    /// (the value of [`HDR_RESPONSE_SIGNATURE`]).
    #[allow(clippy::too_many_arguments)] // one per field the signature covers
    pub fn sign_response(
        &self,
        device_id: &str,
        nonce: &str,
        method: &str,
        path: &str,
        status: u16,
        body: &[u8],
    ) -> String {
        hex::encode(self.0.sign(&response_message(device_id, nonce, method, path, status, body)).to_bytes())
    }

    /// The coordinator's instruction to a removed device to clean up
    /// (account-control.md, P2 design 3).
    pub fn sign_removal(&self, device_id: &str, kind: &str, removed_at: i64) -> crate::RemovalInstruction {
        crate::RemovalInstruction {
            device_id: device_id.to_string(),
            kind: kind.to_string(),
            removed_at,
            signature: hex::encode(self.0.sign(&removal_message(device_id, kind, removed_at)).to_bytes()),
        }
    }

    /// The coordinator's order to delete snapshots: `order` with its
    /// `signature` filled in (whatever was there is replaced).
    pub fn sign_trim(&self, order: crate::TrimOrder) -> crate::TrimOrder {
        let signature = hex::encode(self.0.sign(&trim_message(&order)).to_bytes());
        crate::TrimOrder { signature, ..order }
    }
}

/// What the coordinator signs for each reply to a signed request: bound to
/// the request's device and nonce, so a recorded reply can't answer another
/// request, and to the status and exact body bytes.
pub fn response_message(device_id: &str, nonce: &str, method: &str, path: &str, status: u16, body: &[u8]) -> Vec<u8> {
    format!(
        "sparepact-v0-response\n{device_id}\n{nonce}\n{}\n{path}\n{status}\n{}",
        method.to_ascii_uppercase(),
        blake3::hash(body).to_hex()
    )
    .into_bytes()
}

pub fn removal_message(device_id: &str, kind: &str, removed_at: i64) -> Vec<u8> {
    format!("sparepact-removal-v1\n{device_id}\n{kind}\n{removed_at}").into_bytes()
}

/// What a [`TrimOrder`](crate::TrimOrder)'s signature covers: every other
/// field, one per line, in this order.
///
/// ```text
/// sparepact-v0-trim\n{id}\n{shortfall_id}\n{account_id}\n{device_id}\n{cause}
/// \n{keep_bytes}\n{issued_at}\n{expires_at}\n{list(snapshots)}\n{list(whole_folders)}
/// ```
///
/// (one message; the line break is only for reading). Texts are written as
/// `{length in bytes}:{text}`, so nothing inside one can pass for the next
/// field. `list` is the BLAKE3 (hex) of the number of entries, `\n`, and then
/// every entry as such a text: two different lists never give the same
/// message, nor does the same list in another order.
pub fn trim_message(order: &crate::TrimOrder) -> Vec<u8> {
    // Every field by name: one added later doesn't compile until it is
    // signed too.
    let crate::TrimOrder {
        id,
        shortfall_id,
        account_id,
        device_id,
        cause,
        keep_bytes,
        snapshots,
        whole_folders,
        issued_at,
        expires_at,
        signature: _,
    } = order;
    let text = |s: &str| format!("{}:{s}", s.len());
    let list = |ids: &[String]| {
        let mut h = blake3::Hasher::new();
        h.update(format!("{}\n", ids.len()).as_bytes());
        for i in ids {
            h.update(text(i).as_bytes());
        }
        h.finalize().to_hex()
    };
    format!(
        "sparepact-v0-trim\n{}\n{}\n{}\n{}\n{}\n{keep_bytes}\n{issued_at}\n{expires_at}\n{}\n{}",
        text(id),
        text(shortfall_id),
        text(account_id),
        text(device_id),
        text(cause),
        list(snapshots),
        list(whole_folders),
    )
    .into_bytes()
}

/// Checks the coordinator's signature on a reply. `coordinator_key` is the
/// pinned key (hex); the rest is the request as sent and the reply as received.
#[allow(clippy::too_many_arguments)] // one per field the signature covers
pub fn verify_response(
    coordinator_key: &str,
    device_id: &str,
    nonce: &str,
    method: &str,
    path: &str,
    status: u16,
    body: &[u8],
    signature: Option<&str>,
) -> Result<(), AuthError> {
    let key = parse_device_id(coordinator_key)?;
    let sig = signature.and_then(parse_signature).ok_or(AuthError::Header(HDR_RESPONSE_SIGNATURE))?;
    key.verify_strict(&response_message(device_id, nonce, method, path, status, body), &sig)
        .map_err(|_| AuthError::BadSignature)
}

/// Checks a removal instruction: signed with `coordinator_key`, and naming
/// `device_id` (this device). A known kind is the caller's check.
pub fn verify_removal(coordinator_key: &str, device_id: &str, r: &crate::RemovalInstruction) -> Result<(), AuthError> {
    if r.device_id != device_id {
        return Err(AuthError::BadSignature);
    }
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&r.signature).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&removal_message(&r.device_id, &r.kind, r.removed_at), &sig).map_err(|_| AuthError::BadSignature)
}

/// Checks an order to delete snapshots: signed with `coordinator_key`, naming
/// this account and device, well formed and within the limits
/// ([`TrimOrder::check`](crate::TrimOrder::check)). Whether it has expired is
/// the caller's check: `expires_at` is the last moment to start, and a device
/// that was interrupted finishes a started order after it.
pub fn verify_trim(
    coordinator_key: &str,
    account_id: &str,
    device_id: &str,
    order: &crate::TrimOrder,
) -> Result<(), AuthError> {
    if order.account_id != account_id || order.device_id != device_id {
        return Err(AuthError::BadSignature);
    }
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&order.signature).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&trim_message(order), &sig).map_err(|_| AuthError::BadSignature)?;
    order.check().map_err(AuthError::BadOrder)
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKey({})", self.device_id())
    }
}

pub fn request_message(method: &str, path: &str, timestamp: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "sparepact-v0-request\n{}\n{path}\n{timestamp}\n{nonce}\n{}",
        method.to_ascii_uppercase(),
        blake3::hash(body).to_hex()
    )
    .into_bytes()
}

pub fn receipt_message(block_id: &str, index: u8, piece_hash: &str, piece_len: u64) -> Vec<u8> {
    format!("sparepact-v0-receipt\n{block_id}\n{index}\n{piece_hash}\n{piece_len}").into_bytes()
}

/// A receipt for one placement or move job, named by `nonce`.
pub fn bound_receipt_message(block_id: &str, index: u8, piece_hash: &str, piece_len: u64, nonce: &str) -> Vec<u8> {
    format!("sparepact-v0-bound-receipt\n{block_id}\n{index}\n{piece_hash}\n{piece_len}\n{nonce}").into_bytes()
}

pub fn bound_store_ticket_message(
    block_id: &str,
    index: u8,
    device_id: &str,
    piece_hash: &str,
    piece_len: u64,
    expires: i64,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "sparepact-v0-bound-store-ticket\n{block_id}\n{index}\n{device_id}\n{piece_hash}\n{piece_len}\n{expires}\n{nonce}"
    )
    .into_bytes()
}

/// What an ownership token covers: the account, and the whole commit except
/// its receipts. The pieces go in index order, whatever order they came in.
pub fn ownership_message(
    account_id: &str,
    block_id: &str,
    commit: &crate::CommitBlockRequest,
    committed_at: i64,
) -> Vec<u8> {
    let mut m = format!(
        "sparepact-v0-ownership\n{account_id}\n{block_id}\n{committed_at}\n{}\n{}\n{}",
        commit.kind.as_str(),
        commit.piece_len,
        commit.footer_digest.as_deref().unwrap_or("-")
    );
    let mut pieces: Vec<_> = commit.pieces.iter().collect();
    pieces.sort_by_key(|p| p.index);
    for p in pieces {
        m.push_str(&format!("\n{} {} {}", p.index, p.device_id, p.piece_hash));
    }
    m.into_bytes()
}

/// Checks an ownership token against the coordinator's key.
pub fn verify_ownership(
    coordinator_key: &str,
    account_id: &str,
    block_id: &str,
    commit: &crate::CommitBlockRequest,
    o: &crate::Ownership,
) -> Result<(), AuthError> {
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&o.signature).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&ownership_message(account_id, block_id, commit, o.committed_at), &sig)
        .map_err(|_| AuthError::BadSignature)
}

pub fn store_ticket_message(
    block_id: &str,
    index: u8,
    device_id: &str,
    piece_hash: &str,
    piece_len: u64,
    expires: i64,
) -> Vec<u8> {
    format!("sparepact-v0-store-ticket\n{block_id}\n{index}\n{device_id}\n{piece_hash}\n{piece_len}\n{expires}")
        .into_bytes()
}

pub fn fetch_ticket_message(block_id: &str, index: u8, holder: &str, fetcher: &str, expires: i64) -> Vec<u8> {
    format!("sparepact-v0-fetch-ticket\n{block_id}\n{index}\n{holder}\n{fetcher}\n{expires}").into_bytes()
}

pub fn fetch_range_ticket_message(
    block_id: &str,
    index: u8,
    holder: &str,
    fetcher: &str,
    start: u64,
    end: u64,
    expires: i64,
) -> Vec<u8> {
    format!("sparepact-v0-fetch-range-ticket\n{block_id}\n{index}\n{holder}\n{fetcher}\n{start}\n{end}\n{expires}")
        .into_bytes()
}

/// Checks a store ticket against the coordinator's key and what is actually
/// being stored: this piece, on this device, before it expires. A ticket with
/// a nonce must also carry the signature that covers it, so a nonce can't be
/// added or changed on the way.
#[allow(clippy::too_many_arguments)] // one per field the ticket covers
pub fn verify_store_ticket(
    coordinator_key: &str,
    block_id: &str,
    index: u8,
    device_id: &str,
    piece_hash: &str,
    piece_len: u64,
    ticket: &crate::Ticket,
    now: i64,
) -> Result<(), AuthError> {
    if ticket.expires < now {
        return Err(AuthError::Expired);
    }
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&ticket.signature).ok_or(AuthError::BadSignature)?;
    let msg = store_ticket_message(block_id, index, device_id, piece_hash, piece_len, ticket.expires);
    key.verify_strict(&msg, &sig).map_err(|_| AuthError::BadSignature)?;
    if let Some(nonce) = &ticket.nonce {
        let sig = ticket.nonce_signature.as_deref().and_then(parse_signature).ok_or(AuthError::BadSignature)?;
        let msg = bound_store_ticket_message(block_id, index, device_id, piece_hash, piece_len, ticket.expires, nonce);
        key.verify_strict(&msg, &sig).map_err(|_| AuthError::BadSignature)?;
    }
    Ok(())
}

/// Checks a fetch ticket: this piece, held here, for the endpoint that is
/// actually connected (iroh authenticates it), before it expires.
pub fn verify_fetch_ticket(
    coordinator_key: &str,
    block_id: &str,
    index: u8,
    holder: &str,
    fetcher: &str,
    ticket: &crate::Ticket,
    now: i64,
) -> Result<(), AuthError> {
    if ticket.expires < now {
        return Err(AuthError::Expired);
    }
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&ticket.signature).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&fetch_ticket_message(block_id, index, holder, fetcher, ticket.expires), &sig)
        .map_err(|_| AuthError::BadSignature)
}

/// Checks a range ticket: payload bytes `start..end` of this piece, held
/// here, for the endpoint that is actually connected, before it expires.
#[allow(clippy::too_many_arguments)] // one per field the ticket covers
pub fn verify_fetch_range_ticket(
    coordinator_key: &str,
    block_id: &str,
    index: u8,
    holder: &str,
    fetcher: &str,
    start: u64,
    end: u64,
    ticket: &crate::Ticket,
    now: i64,
) -> Result<(), AuthError> {
    if ticket.expires < now {
        return Err(AuthError::Expired);
    }
    let key = parse_device_id(coordinator_key)?;
    let sig = parse_signature(&ticket.signature).ok_or(AuthError::BadSignature)?;
    let msg = fetch_range_ticket_message(block_id, index, holder, fetcher, start, end, ticket.expires);
    key.verify_strict(&msg, &sig).map_err(|_| AuthError::BadSignature)
}

pub fn parse_device_id(device_id: &str) -> Result<VerifyingKey, AuthError> {
    let bytes: [u8; 32] = hex::decode(device_id).ok().and_then(|b| b.try_into().ok()).ok_or(AuthError::BadDeviceId)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| AuthError::BadDeviceId)
}

fn parse_signature(sig_hex: &str) -> Option<Signature> {
    let bytes: [u8; 64] = hex::decode(sig_hex).ok()?.try_into().ok()?;
    Some(Signature::from_bytes(&bytes))
}

/// The four header values of a signed request.
pub struct SignedHeaders<'a> {
    pub device: Option<&'a str>,
    pub timestamp: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub signature: Option<&'a str>,
}

/// A request whose signature checked out. The caller must still reject a
/// nonce it has seen before (the server keeps a short-lived record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub device_id: String,
    pub nonce: String,
    pub timestamp: i64,
}

pub fn verify_request(
    h: &SignedHeaders,
    method: &str,
    path: &str,
    body: &[u8],
    now: i64,
) -> Result<Verified, AuthError> {
    let device = h.device.ok_or(AuthError::Header(HDR_DEVICE))?;
    let timestamp: i64 = h.timestamp.and_then(|t| t.parse().ok()).ok_or(AuthError::Header(HDR_TIMESTAMP))?;
    let nonce = h.nonce.filter(|n| crate::is_hex_id(n, 16)).ok_or(AuthError::Header(HDR_NONCE))?;
    let sig = h.signature.and_then(parse_signature).ok_or(AuthError::Header(HDR_SIGNATURE))?;
    let key = parse_device_id(device)?;
    if (now - timestamp).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(AuthError::ClockSkew);
    }
    key.verify_strict(&request_message(method, path, timestamp, nonce, body), &sig)
        .map_err(|_| AuthError::BadSignature)?;
    Ok(Verified { device_id: device.to_ascii_lowercase(), nonce: nonce.to_string(), timestamp })
}

pub fn verify_receipt(
    device_id: &str,
    block_id: &str,
    index: u8,
    piece_hash: &str,
    piece_len: u64,
    receipt: &str,
) -> Result<(), AuthError> {
    let key = parse_device_id(device_id)?;
    let sig = parse_signature(receipt).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&receipt_message(block_id, index, piece_hash, piece_len), &sig)
        .map_err(|_| AuthError::BadSignature)
}

/// Checks a receipt for one placement or move job (roadmap P11.1).
pub fn verify_bound_receipt(
    device_id: &str,
    block_id: &str,
    index: u8,
    piece_hash: &str,
    piece_len: u64,
    nonce: &str,
    receipt: &str,
) -> Result<(), AuthError> {
    let key = parse_device_id(device_id)?;
    let sig = parse_signature(receipt).ok_or(AuthError::BadSignature)?;
    key.verify_strict(&bound_receipt_message(block_id, index, piece_hash, piece_len, nonce), &sig)
        .map_err(|_| AuthError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_receipt_is_good_for_one_transfer() {
        let (donor, coord) = (DeviceKey::generate(), DeviceKey::generate());
        let (id, b, h) = (donor.device_id(), "ab".repeat(16), "cd".repeat(32));
        let r = donor.sign_bound_receipt(&b, 3, &h, 4096, "n1");
        assert!(verify_bound_receipt(&id, &b, 3, &h, 4096, "n1", &r).is_ok());
        assert!(verify_bound_receipt(&id, &b, 3, &h, 4096, "n2", &r).is_err(), "another transfer's nonce");
        assert!(verify_receipt(&id, &b, 3, &h, 4096, &r).is_err(), "not an old-form receipt");
        let old = donor.sign_receipt(&b, 3, &h, 4096);
        assert!(verify_bound_receipt(&id, &b, 3, &h, 4096, "n1", &old).is_err(), "nor the other way round");

        let t = coord.sign_bound_store_ticket(&b, 3, &id, &h, 4096, 100, "n1");
        let check = |t: &crate::Ticket| verify_store_ticket(&coord.device_id(), &b, 3, &id, &h, 4096, t, 50);
        assert!(check(&t).is_ok());
        assert!(check(&crate::Ticket { nonce: Some("n2".into()), ..t.clone() }).is_err(), "a changed nonce");
        assert!(check(&crate::Ticket { nonce_signature: None, ..t.clone() }).is_err(), "an unsigned nonce");
        // What an older owner passes on (it drops the new fields), and what
        // an older donor checks: the plain ticket.
        assert!(check(&crate::Ticket { nonce: None, nonce_signature: None, ..t }).is_ok());
    }

    #[test]
    fn an_ownership_token_covers_the_account_and_the_whole_commit() {
        let coord = DeviceKey::generate();
        let (key, b) = (coord.device_id(), "ab".repeat(16));
        let piece = |i: u8| crate::CommittedPiece {
            index: i,
            device_id: format!("d{i}"),
            piece_hash: format!("h{i}"),
            receipt: "r".into(),
            nonce: None,
        };
        let c = crate::CommitBlockRequest {
            kind: crate::BlockKind::Data,
            piece_len: 4096,
            pieces: (0..16).map(piece).collect(),
            footer_digest: Some("ee".repeat(32)),
        };
        let o = coord.sign_ownership("acct", &b, &c, 1000);
        let ok = |a: &str, b: &str, c: &crate::CommitBlockRequest, o: &crate::Ownership| {
            verify_ownership(&key, a, b, c, o).is_ok()
        };
        assert!(ok("acct", &b, &c, &o));
        let mut shuffled = c.clone();
        shuffled.pieces.reverse();
        assert!(ok("acct", &b, &shuffled, &o), "the pieces' order doesn't matter");
        assert!(!ok("other", &b, &c, &o));
        assert!(!ok("acct", &"cd".repeat(16), &c, &o));
        assert!(!ok("acct", &b, &c, &crate::Ownership { committed_at: 999, ..o.clone() }));
        let changed = |f: &dyn Fn(&mut crate::CommitBlockRequest)| {
            let mut c = c.clone();
            f(&mut c);
            !ok("acct", &b, &c, &o)
        };
        assert!(changed(&|c| c.piece_len = 1));
        assert!(changed(&|c| c.kind = crate::BlockKind::Tree));
        assert!(changed(&|c| c.footer_digest = None));
        assert!(changed(&|c| c.pieces[4].piece_hash = "x".into()));
        assert!(changed(&|c| c.pieces[4].device_id = "x".into()));
    }

    fn headers<'a>(v: &'a [(&'static str, String)]) -> SignedHeaders<'a> {
        let get = |n: &str| v.iter().find(|(k, _)| *k == n).map(|(_, v)| v.as_str());
        SignedHeaders {
            device: get(HDR_DEVICE),
            timestamp: get(HDR_TIMESTAMP),
            nonce: get(HDR_NONCE),
            signature: get(HDR_SIGNATURE),
        }
    }

    #[test]
    fn signed_request_verifies() {
        let k = DeviceKey::generate();
        let h = k.sign_request("post", "/v0/checkin", b"{}", 1000);
        let v = verify_request(&headers(&h), "POST", "/v0/checkin", b"{}", 1010).unwrap();
        assert_eq!(v.device_id, k.device_id());
        assert_eq!(v.timestamp, 1000);
    }

    #[test]
    fn any_change_breaks_the_signature() {
        let k = DeviceKey::generate();
        let h = k.sign_request("POST", "/v0/checkin", b"{\"a\":1}", 1000);
        let hs = headers(&h);
        assert_eq!(verify_request(&hs, "POST", "/v0/checkin", b"{\"a\":2}", 1000), Err(AuthError::BadSignature));
        assert_eq!(verify_request(&hs, "PUT", "/v0/checkin", b"{\"a\":1}", 1000), Err(AuthError::BadSignature));
        assert_eq!(verify_request(&hs, "POST", "/v0/blocks", b"{\"a\":1}", 1000), Err(AuthError::BadSignature));
        let other = DeviceKey::generate().device_id();
        let forged = SignedHeaders { device: Some(&other), ..hs };
        assert_eq!(verify_request(&forged, "POST", "/v0/checkin", b"{\"a\":1}", 1000), Err(AuthError::BadSignature));
    }

    #[test]
    fn stale_or_future_timestamps_are_rejected() {
        let k = DeviceKey::generate();
        let h = k.sign_request("GET", "/v0/devices", b"", 1000);
        assert_eq!(verify_request(&headers(&h), "GET", "/v0/devices", b"", 1000 + 301), Err(AuthError::ClockSkew));
        assert_eq!(verify_request(&headers(&h), "GET", "/v0/devices", b"", 1000 - 301), Err(AuthError::ClockSkew));
    }

    #[test]
    fn missing_or_malformed_headers_are_named() {
        let k = DeviceKey::generate();
        let h = k.sign_request("GET", "/x", b"", 0);
        let mut hs = headers(&h);
        hs.nonce = Some("not-hex");
        assert_eq!(verify_request(&hs, "GET", "/x", b"", 0), Err(AuthError::Header(HDR_NONCE)));
        let none = SignedHeaders { device: None, timestamp: None, nonce: None, signature: None };
        assert_eq!(verify_request(&none, "GET", "/x", b"", 0), Err(AuthError::Header(HDR_DEVICE)));
    }

    #[test]
    fn receipts_bind_block_piece_hash_and_length() {
        let donor = DeviceKey::generate();
        let r = donor.sign_receipt("ab".repeat(16).as_str(), 3, &"cd".repeat(32), 4096);
        let id = donor.device_id();
        assert!(verify_receipt(&id, &"ab".repeat(16), 3, &"cd".repeat(32), 4096, &r).is_ok());
        assert!(verify_receipt(&id, &"ab".repeat(16), 4, &"cd".repeat(32), 4096, &r).is_err());
        assert!(verify_receipt(&id, &"ab".repeat(16), 3, &"cd".repeat(32), 4097, &r).is_err());
        assert!(
            verify_receipt(&DeviceKey::generate().device_id(), &"ab".repeat(16), 3, &"cd".repeat(32), 4096, &r)
                .is_err()
        );
    }

    #[test]
    fn key_roundtrips_through_bytes() {
        let k = DeviceKey::generate();
        assert_eq!(DeviceKey::from_bytes(k.to_bytes()).device_id(), k.device_id());
    }

    #[test]
    fn tickets_bind_everything_they_cover() {
        let coord = DeviceKey::generate();
        let k = coord.device_id();
        let (b, h) = ("ab".repeat(16), "cd".repeat(32));
        let t = coord.sign_store_ticket(&b, 3, "donor", &h, 1000, 500);
        assert_eq!(verify_store_ticket(&k, &b, 3, "donor", &h, 1000, &t, 400), Ok(()));
        assert_eq!(verify_store_ticket(&k, &b, 3, "donor", &h, 1000, &t, 501), Err(AuthError::Expired));
        for (idx, dev, hash, len) in [
            (4, "donor", h.as_str(), 1000),
            (3, "other", h.as_str(), 1000),
            (3, "donor", "00", 1000),
            (3, "donor", h.as_str(), 999),
        ] {
            assert_eq!(verify_store_ticket(&k, &b, idx, dev, hash, len, &t, 400), Err(AuthError::BadSignature));
        }
        // Signed by someone else (a fake coordinator).
        let fake = DeviceKey::generate().sign_store_ticket(&b, 3, "donor", &h, 1000, 500);
        assert_eq!(verify_store_ticket(&k, &b, 3, "donor", &h, 1000, &fake, 400), Err(AuthError::BadSignature));
        // A longer expiry can't be written in.
        let stretched = crate::Ticket { expires: 9999, ..t.clone() };
        assert_eq!(verify_store_ticket(&k, &b, 3, "donor", &h, 1000, &stretched, 400), Err(AuthError::BadSignature));

        let f = coord.sign_fetch_ticket(&b, 3, "donor", "fetcher", 500);
        assert_eq!(verify_fetch_ticket(&k, &b, 3, "donor", "fetcher", &f, 400), Ok(()));
        assert_eq!(verify_fetch_ticket(&k, &b, 3, "donor", "someone-else", &f, 400), Err(AuthError::BadSignature));
        // A store ticket is not a fetch ticket.
        assert_eq!(verify_fetch_ticket(&k, &b, 3, "donor", "fetcher", &t, 400), Err(AuthError::BadSignature));

        let r = coord.sign_fetch_range_ticket(&b, 3, "donor", "fetcher", 0, 65536, 500);
        assert_eq!(verify_fetch_range_ticket(&k, &b, 3, "donor", "fetcher", 0, 65536, &r, 400), Ok(()));
        assert_eq!(verify_fetch_range_ticket(&k, &b, 3, "donor", "fetcher", 0, 65536, &r, 501), Err(AuthError::Expired));
        for (idx, holder, fetcher, start, end) in [
            (4, "donor", "fetcher", 0, 65536),
            (3, "other", "fetcher", 0, 65536),
            (3, "donor", "someone-else", 0, 65536),
            (3, "donor", "fetcher", 1, 65536),
            (3, "donor", "fetcher", 0, 65537),
        ] {
            assert_eq!(
                verify_fetch_range_ticket(&k, &b, idx, holder, fetcher, start, end, &r, 400),
                Err(AuthError::BadSignature)
            );
        }
        // A range ticket never fetches the whole piece, and a fetch ticket is
        // not a range ticket.
        assert_eq!(verify_fetch_ticket(&k, &b, 3, "donor", "fetcher", &r, 400), Err(AuthError::BadSignature));
        assert_eq!(verify_fetch_range_ticket(&k, &b, 3, "donor", "fetcher", 0, 65536, &f, 400), Err(AuthError::BadSignature));
    }

    #[test]
    fn response_signature_binds_request_and_reply() {
        let coord = DeviceKey::generate();
        let k = coord.device_id();
        let sig = coord.sign_response("dev", "n1", "post", "/v0/checkin", 200, b"{}");
        let ok = |d, n, m, p, st, b: &[u8], s: Option<&str>| verify_response(&k, d, n, m, p, st, b, s);
        assert_eq!(ok("dev", "n1", "POST", "/v0/checkin", 200, b"{}", Some(&sig)), Ok(()));
        // Missing, or any field different (another nonce = a replayed reply).
        assert_eq!(
            ok("dev", "n1", "POST", "/v0/checkin", 200, b"{}", None),
            Err(AuthError::Header(HDR_RESPONSE_SIGNATURE))
        );
        for (d, n, m, p, st, b) in [
            ("other", "n1", "POST", "/v0/checkin", 200, &b"{}"[..]),
            ("dev", "n2", "POST", "/v0/checkin", 200, b"{}"),
            ("dev", "n1", "GET", "/v0/checkin", 200, b"{}"),
            ("dev", "n1", "POST", "/v0/reconcile", 200, b"{}"),
            ("dev", "n1", "POST", "/v0/checkin", 401, b"{}"),
            ("dev", "n1", "POST", "/v0/checkin", 200, b"{\"delete_pieces\":[]}"),
        ] {
            assert_eq!(ok(d, n, m, p, st, b, Some(&sig)), Err(AuthError::BadSignature), "{d} {n} {m} {p} {st}");
        }
        // Signed by another key.
        let forged = DeviceKey::generate().sign_response("dev", "n1", "POST", "/v0/checkin", 200, b"{}");
        assert_eq!(ok("dev", "n1", "POST", "/v0/checkin", 200, b"{}", Some(&forged)), Err(AuthError::BadSignature));
    }

    #[test]
    fn removal_instruction_verifies_only_for_its_device_and_key() {
        let coord = DeviceKey::generate();
        let k = coord.device_id();
        let r = coord.sign_removal("dev", crate::removal_kind::REMOVED, 1000);
        assert_eq!(verify_removal(&k, "dev", &r), Ok(()));
        assert_eq!(verify_removal(&k, "other", &r), Err(AuthError::BadSignature));
        // Kind or time changed after signing: an instruction to keep the keys
        // can't be turned into one to delete them.
        let upgraded = crate::RemovalInstruction { kind: crate::removal_kind::ACCOUNT_DELETED.into(), ..r.clone() };
        assert_eq!(verify_removal(&k, "dev", &upgraded), Err(AuthError::BadSignature));
        let moved = crate::RemovalInstruction { removed_at: 1001, ..r.clone() };
        assert_eq!(verify_removal(&k, "dev", &moved), Err(AuthError::BadSignature));
        let forged = DeviceKey::generate().sign_removal("dev", crate::removal_kind::REMOVED, 1000);
        assert_eq!(verify_removal(&k, "dev", &forged), Err(AuthError::BadSignature));
        // Another device's genuine instruction, relabelled for this one.
        let theirs = coord.sign_removal("other", crate::removal_kind::REMOVED, 1000);
        let relabelled = crate::RemovalInstruction { device_id: "dev".into(), ..theirs };
        assert_eq!(verify_removal(&k, "dev", &relabelled), Err(AuthError::BadSignature));
    }

    fn trim_order(device: &str) -> crate::TrimOrder {
        crate::TrimOrder {
            id: "0d".repeat(16),
            shortfall_id: "5a".repeat(8),
            account_id: "ac".repeat(16),
            device_id: device.into(),
            cause: crate::shortfall::CHOICE.into(),
            keep_bytes: 300,
            snapshots: vec!["01".into(), "02".into(), "03".into()],
            whole_folders: vec!["02".into(), "03".into()],
            issued_at: 1000,
            expires_at: 2000,
            signature: String::new(),
        }
    }

    #[test]
    fn a_trim_order_verifies_only_for_its_account_device_and_key() {
        let coord = DeviceKey::generate();
        let (k, me, acct) = (coord.device_id(), "d0".repeat(32), "ac".repeat(16));
        let o = coord.sign_trim(trim_order(&me));
        assert_eq!(verify_trim(&k, &acct, &me, &o), Ok(()));
        assert_eq!(verify_trim(&k, &acct, &"d1".repeat(32), &o), Err(AuthError::BadSignature));
        assert_eq!(verify_trim(&k, &"ad".repeat(16), &me, &o), Err(AuthError::BadSignature));
        let forged = DeviceKey::generate().sign_trim(trim_order(&me));
        assert_eq!(verify_trim(&k, &acct, &me, &forged), Err(AuthError::BadSignature));
        assert_eq!(verify_trim(&k, &acct, &me, &trim_order(&me)), Err(AuthError::BadSignature), "not signed");
        // Signed, but not an order an agent may follow.
        let empty = coord.sign_trim(crate::TrimOrder { snapshots: vec![], whole_folders: vec![], ..trim_order(&me) });
        assert_eq!(verify_trim(&k, &acct, &me, &empty), Err(AuthError::BadOrder(crate::TrimError::Empty)));
    }

    /// Every field of the order as it is sent, taken from its JSON so that
    /// none is forgotten.
    #[test]
    fn a_trim_order_signature_covers_every_field() {
        use serde_json::Value;
        let coord = DeviceKey::generate();
        let o = coord.sign_trim(trim_order(&"d0".repeat(32)));
        let json = serde_json::to_value(&o).unwrap();
        let fields: Vec<String> = json.as_object().unwrap().keys().filter(|k| *k != "signature").cloned().collect();
        assert_eq!(fields.len(), 10);
        for f in &fields {
            let mut changed = json.clone();
            let v = &mut changed[f.as_str()];
            *v = match &*v {
                Value::String(s) if f == "cause" => {
                    assert_eq!(s, crate::shortfall::CHOICE);
                    crate::shortfall::FAULT.into()
                }
                // Another valid ID of the same length.
                Value::String(s) => format!("{}f", &s[..s.len() - 1]).into(),
                Value::Number(n) => (n.as_i64().unwrap() + 1).into(),
                Value::Array(a) => a[1..].to_vec().into(),
                other => panic!("{f}: {other}"),
            };
            let changed: crate::TrimOrder = serde_json::from_value(changed).unwrap();
            assert_ne!(changed, o, "{f}");
            // Asked as the account and device it now names: only the
            // signature is left to refuse it.
            assert_eq!(
                verify_trim(&coord.device_id(), &changed.account_id, &changed.device_id, &changed),
                Err(AuthError::BadSignature),
                "{f}"
            );
        }
    }

    #[test]
    fn different_trim_orders_never_share_a_message() {
        let list = |snapshots: &[&str], whole: &[&str]| {
            trim_message(&crate::TrimOrder {
                snapshots: snapshots.iter().map(|s| s.to_string()).collect(),
                whole_folders: whole.iter().map(|s| s.to_string()).collect(),
                ..trim_order("d")
            })
        };
        let all = [
            list(&[], &[]),
            list(&[""], &[]),
            list(&["", ""], &[]),
            list(&["abc"], &[]),
            list(&["ab", "c"], &[]),
            list(&["a", "bc"], &[]),
            list(&["c", "ab"], &[]),
            list(&["ab\nc"], &[]),
            list(&["ab1:c"], &[]),
            list(&["ab"], &["c"]),
            list(&[], &["ab", "c"]),
        ];
        assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), all.len());
        // Text moved from one field to the next, separator included.
        let two = |id: &str, shortfall_id: &str| {
            trim_message(&crate::TrimOrder { id: id.into(), shortfall_id: shortfall_id.into(), ..trim_order("d") })
        };
        assert_ne!(two("a\nb", "c"), two("a", "b\nc"));
        assert_ne!(two("a", "bc"), two("ab", "c"));
    }

    /// Each kind of signed message starts with a line of its own, so a
    /// signature on one is never good for another.
    #[test]
    fn a_trim_order_is_no_other_signed_message() {
        let commit = crate::CommitBlockRequest { kind: crate::BlockKind::Data, piece_len: 1, pieces: vec![], footer_digest: None };
        let all = [
            trim_message(&trim_order("d")),
            removal_message("d", "k", 1),
            response_message("d", "n", "POST", "/p", 200, b""),
            request_message("POST", "/p", 1, "n", b""),
            receipt_message("b", 1, "h", 1),
            bound_receipt_message("b", 1, "h", 1, "n"),
            store_ticket_message("b", 1, "d", "h", 1, 1),
            bound_store_ticket_message("b", 1, "d", "h", 1, 1, "n"),
            fetch_ticket_message("b", 1, "h", "f", 1),
            fetch_range_ticket_message("b", 1, "h", "f", 0, 1, 1),
            ownership_message("a", "b", &commit, 1),
        ];
        let first: std::collections::HashSet<&[u8]> =
            all.iter().map(|m| m.split(|b| *b == b'\n').next().unwrap()).collect();
        assert_eq!(first.len(), all.len());
        assert!(first.contains(&b"sparepact-v0-trim"[..]));
    }
}

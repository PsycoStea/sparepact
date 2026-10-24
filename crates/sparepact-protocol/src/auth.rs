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
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()) }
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
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()) }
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
        crate::Ticket { expires, signature: hex::encode(self.0.sign(&msg).to_bytes()) }
    }

    /// A donor's receipt for a piece it now holds.
    pub fn sign_receipt(&self, block_id: &str, index: u8, piece_hash: &str, piece_len: u64) -> String {
        hex::encode(self.0.sign(&receipt_message(block_id, index, piece_hash, piece_len)).to_bytes())
    }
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
/// being stored: this piece, on this device, before it expires.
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
    key.verify_strict(&msg, &sig).map_err(|_| AuthError::BadSignature)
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

//! The recovery kit (docs/research/account-features.md 1): one line of text
//! holding the account's recovery code and, for backup accounts, its master
//! key, so there is one thing to keep safe.
//!
//! Layout: `SPR1-` then Crockford base32 (no I, L, O, U; case and dashes
//! ignored when read) of `code (16 bytes) [+ master key (32 bytes)] +
//! checksum (2 bytes, BLAKE3 of what precedes)`, in groups of four. Only the
//! code is ever sent to the coordinator, which stores a hash of it.

use anyhow::{Result, bail};
use sparepact_core::keys::{MasterKey, random_bytes};

const PREFIX: &str = "SPR1";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub struct Kit {
    pub code: [u8; 16],
    pub master: Option<MasterKey>,
}

/// Without its secrets.
impl std::fmt::Debug for Kit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Kit")
    }
}

impl Kit {
    /// A new code, with the master key if the account backs up.
    pub fn new(master: Option<MasterKey>) -> Self {
        Self { code: random_bytes(), master }
    }

    /// The code as the protocol sends it (hex).
    pub fn code_hex(&self) -> String {
        hex::encode(self.code)
    }

    pub fn encode(&self) -> String {
        let mut bytes = self.code.to_vec();
        if let Some(m) = &self.master {
            bytes.extend_from_slice(m.as_bytes());
        }
        let sum = blake3::hash(&bytes);
        bytes.extend_from_slice(&sum.as_bytes()[..2]);
        let chars = base32(&bytes);
        let groups: Vec<&str> = chars.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("{PREFIX}-{}", groups.join("-"))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase();
        let Some(body) = clean.strip_prefix(PREFIX) else {
            bail!("a recovery kit starts with {PREFIX}-");
        };
        let bytes = unbase32(body)?;
        let (payload, sum) = match bytes.len() {
            18 | 50 => bytes.split_at(bytes.len() - 2),
            _ => bail!("this recovery kit is the wrong length; check it was copied whole"),
        };
        if blake3::hash(payload).as_bytes()[..2] != *sum {
            bail!("this recovery kit has a typo (its checksum doesn't match)");
        }
        let code: [u8; 16] = payload[..16].try_into().unwrap();
        let master = (payload.len() == 48).then(|| MasterKey::from_bytes(payload[16..].try_into().unwrap()));
        Ok(Self { code, master })
    }
}

fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn unbase32(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        // Crockford: O reads as 0, I and L as 1.
        let c = match c {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let Some(v) = ALPHABET.iter().position(|&a| a as char == c) else {
            bail!("{c:?} can't be in a recovery kit");
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    Ok(out)
}

/// A pending account change in plain words, for logs and `status`.
pub fn describe(p: &sparepact_protocol::PendingChange, this_device: &str, now: i64) -> String {
    use sparepact_protocol::change;
    let short = |id: &str| id.get(..8).unwrap_or(id).to_string();
    let who = |id: &str| if id == this_device { "this device".to_string() } else { format!("device {}", short(id)) };
    let left = (p.effective_at - now).max(0);
    let when = if left >= 86_400 { format!("{}d {}h", left / 86_400, left % 86_400 / 3600) } else { format!("{}h {}m", left / 3600, left % 3600 / 60) };
    let what = match p.kind.as_str() {
        change::REMOVE_DEVICE => format!("removing {}", p.device_id.as_deref().map_or("a device".into(), who)),
        change::NEW_RECOVERY_CODE => "replacing the recovery kit".to_string(),
        change::DELETE_ACCOUNT => "DELETING THE ACCOUNT and everything backed up".to_string(),
        other => other.to_string(),
    };
    format!("{what}, asked by {}, in {when} (cancel: sparepact-agent cancel {})", who(&p.requested_by), p.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kits_round_trip_with_and_without_a_master_key() {
        let k = Kit::new(Some(MasterKey::generate()));
        let s = k.encode();
        assert!(s.starts_with("SPR1-"));
        let back = Kit::decode(&s).unwrap();
        assert_eq!(back.code, k.code);
        assert_eq!(back.master.unwrap().as_bytes(), k.master.as_ref().unwrap().as_bytes());

        let k = Kit::new(None);
        let back = Kit::decode(&k.encode()).unwrap();
        assert_eq!(back.code, k.code);
        assert!(back.master.is_none());
    }

    #[test]
    fn sloppy_typing_is_fine_but_typos_are_caught() {
        let k = Kit::new(Some(MasterKey::generate()));
        let s = k.encode();
        let sloppy = s.to_lowercase().replace('-', " ").replace('0', "o");
        assert_eq!(Kit::decode(&sloppy).unwrap().code, k.code);

        // Change one character after the prefix.
        let mut chars: Vec<char> = s.chars().collect();
        let i = 10;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(Kit::decode(&typo).is_err());
        assert!(Kit::decode(&s[..s.len() - 5]).is_err());
        assert!(Kit::decode("SPKT-0000").is_err());
    }
}

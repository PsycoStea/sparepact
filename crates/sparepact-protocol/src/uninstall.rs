//! The privileged uninstall helpers' half of a removal (account control P3,
//! docs/research/account-control-p3.md).
//!
//! An agent that obeyed a [`RemovalInstruction`](crate::RemovalInstruction)
//! and was acknowledged writes the instruction to [`REQUEST_FILE`] in its
//! state folder, but only when a helper supervises it ([`HELPER_ENV`] set).
//! The helper (root on Linux and macOS, the LocalSystem service on Windows)
//! then checks it with [`check_request`] before it uninstalls anything.
//!
//! **What the helper trusts:** the coordinator key built in here
//! ([`PRODUCTION_COORDINATOR_KEY`]), or an override in a place only root or
//! an administrator can write (for labs). Never the `coordinator_key` in the
//! agent's `config.json`: the user can write that file, so a program running
//! as the user could plant its own key with a matching instruction.

use crate::{RemovalInstruction, auth::verify_removal, removal_kind};

/// In the agent's state folder: the instruction, written once the removal
/// is acknowledged (the agent is done with it).
pub const REQUEST_FILE: &str = "uninstall.request";

/// Set to `1` in the agent's environment by a supervisor that can uninstall
/// (the Windows service, the deb unit, the Mac LaunchAgent from 0.2.44).
/// Without it the agent only shows the notice, as before.
pub const HELPER_ENV: &str = "SPAREPACT_UNINSTALL_HELPER";

/// The agent's exit code once [`REQUEST_FILE`] is written (Windows service
/// and deb unit: wakes the helper and stops restarts). Next to
/// `EXIT_RESTART` (75). Only used while [`HELPER_ENV`] is set, so an older
/// supervisor never sees it.
pub const EXIT_REMOVED: i32 = 76;

/// The live coordinator's public key (`GET /v0/health`, 2026-11-20).
/// Rotating the coordinator key means a new helper (installer) first.
pub const PRODUCTION_COORDINATOR_KEY: &str = "4ef2e4f561702ff81d6a9721108fd1d1b8757d1e436f5a2dc6e1ab8f08b7b900";

/// The key a helper trusts: the override's text (first line, hex), if an
/// override exists, otherwise the built-in key. A malformed override is an
/// error, never a fallback.
pub fn trusted_key(override_text: Option<&str>) -> Result<String, String> {
    match override_text {
        None => Ok(PRODUCTION_COORDINATOR_KEY.to_string()),
        Some(t) => {
            let k = t.lines().next().unwrap_or("").trim().to_ascii_lowercase();
            if crate::is_hex_id(&k, 32) { Ok(k) } else { Err("the coordinator key override isn't a 64-character hex key".into()) }
        }
    }
}

/// `request` (the bytes of [`REQUEST_FILE`]) as a checked instruction:
/// signed with `key`, naming `device_id`, of a known kind.
pub fn check_request(request: &[u8], device_id: &str, key: &str) -> Result<RemovalInstruction, String> {
    let r: RemovalInstruction = serde_json::from_slice(request).map_err(|e| format!("not a removal instruction: {e}"))?;
    verify_removal(key, device_id, &r).map_err(|e| format!("removal instruction refused: {e}"))?;
    if ![removal_kind::REMOVED, removal_kind::ACCOUNT_DELETED].contains(&r.kind.as_str()) {
        return Err(format!("removal instruction of an unknown kind {:?}", r.kind));
    }
    Ok(r)
}

/// The device id in the agent's `config.json` bytes.
pub fn device_id_in(config: &[u8]) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_slice(config).map_err(|e| format!("config.json: {e}"))?;
    let id = v.get("device_id").and_then(|d| d.as_str()).unwrap_or_default();
    if crate::is_hex_id(id, 32) { Ok(id.to_string()) } else { Err("config.json has no device id".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::DeviceKey;

    #[test]
    fn only_the_trusted_key_and_this_device_pass() {
        let coord = DeviceKey::generate();
        let me = DeviceKey::generate().device_id();
        let key = coord.device_id();
        let good = serde_json::to_vec(&coord.sign_removal(&me, removal_kind::ACCOUNT_DELETED, 7)).unwrap();
        assert_eq!(check_request(&good, &me, &key).unwrap().kind, removal_kind::ACCOUNT_DELETED);
        // Signed by a key the user planted (or any other), for another
        // device, of an unknown kind, or not an instruction at all.
        let planted = DeviceKey::generate();
        let forged = serde_json::to_vec(&planted.sign_removal(&me, removal_kind::REMOVED, 7)).unwrap();
        assert!(check_request(&forged, &me, &key).is_err());
        assert!(check_request(&forged, &me, &planted.device_id()).is_ok(), "the control: it verifies under its own key");
        assert!(check_request(&good, &DeviceKey::generate().device_id(), &key).is_err());
        let odd = serde_json::to_vec(&coord.sign_removal(&me, "wipe", 7)).unwrap();
        assert!(check_request(&odd, &me, &key).is_err());
        assert!(check_request(b"{}", &me, &key).is_err());
    }

    #[test]
    fn the_built_in_key_unless_a_well_formed_override() {
        assert_eq!(trusted_key(None).unwrap(), PRODUCTION_COORDINATOR_KEY);
        let k = "AB".repeat(32);
        assert_eq!(trusted_key(Some(&format!("{k}\n# lab\n"))).unwrap(), k.to_lowercase());
        assert!(trusted_key(Some("")).is_err(), "never a silent fallback");
        assert!(trusted_key(Some("abc")).is_err());
        assert!(crate::is_hex_id(PRODUCTION_COORDINATOR_KEY, 32));
    }

    #[test]
    fn the_device_id_comes_from_the_config() {
        let id = DeviceKey::generate().device_id();
        assert_eq!(device_id_in(format!(r#"{{"device_id":"{id}","x":1}}"#).as_bytes()).unwrap(), id);
        assert!(device_id_in(br#"{"device_id":"short"}"#).is_err());
        assert!(device_id_in(b"nope").is_err());
    }
}

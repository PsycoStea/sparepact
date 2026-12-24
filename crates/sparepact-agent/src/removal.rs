//! Obeying the coordinator's signed removal instruction
//! (docs/research/account-control.md, P2 design 3).
//!
//! A removed device's check-in gets a 410 carrying a [`RemovalInstruction`]
//! signed with the coordinator key and naming this device. Only then, never
//! on a plain "unknown or removed device" refusal (a coordinator restored
//! from an older database doesn't know newer devices, and piece-map
//! recovery needs their pieces), the device, in this order:
//!
//! 1. checks the signature against the pinned key and the device id;
//! 2. keeps the instruction in `removal.json` (the app shows it; the P3
//!    uninstall helper checks it again);
//! 3. deletes the pieces it holds for others and gives the space back;
//! 4. acknowledges (`POST /v0/removal/ack`, signed with the device key);
//! 5. on `account_deleted`, deletes the account's keys and data. Last,
//!    because the ack needs the device key. `config.json`, the instruction
//!    and the logs stay, so the service idles instead of restarting in a
//!    loop; the P3 helper removes the rest with the program.
//!
//! A failed step stops there; the next check-in gets the 410 again and the
//! steps run again (each is safe to repeat).

use std::path::Path;

use anyhow::{Context, Result, bail};
use sparepact_protocol::{RemovalInstruction, RemovedBody, auth::verify_removal, removal_kind, uninstall};
use tracing::{info, warn};

use crate::{coord::Coordinator, pieces::PieceStore, state::State};

pub const FILE: &str = "removal.json";

/// What the account's deletion takes from the state folder, in this order;
/// `device.key` last. Never anything outside the folder: the user's own
/// files are never touched.
const ACCOUNT_DATA: &[&str] = &["master.key", "commits.jsonl", "cache", "tmp", "device.key"];

/// The instruction this device obeyed, if any.
pub fn load(dir: &Path) -> Option<RemovalInstruction> {
    serde_json::from_slice(&std::fs::read(dir.join(FILE)).ok()?).ok()
}

/// The instruction in a 410 body, checked: signed with `coordinator_key`,
/// naming `device_id`, of a known kind.
pub fn check(body: &[u8], coordinator_key: Option<&str>, device_id: &str) -> Result<RemovalInstruction> {
    let b: RemovedBody = serde_json::from_slice(body).context("a 410 without a removal instruction")?;
    let key = coordinator_key.context("the coordinator's key isn't known: a removal can't be checked")?;
    verify_removal(key, device_id, &b.removal).map_err(|e| anyhow::anyhow!("removal instruction refused: {e}"))?;
    if ![removal_kind::REMOVED, removal_kind::ACCOUNT_DELETED].contains(&b.removal.kind.as_str()) {
        bail!("removal instruction of an unknown kind {:?}: ignored", b.removal.kind);
    }
    Ok(b.removal)
}

/// Steps 2-5 for a checked instruction. Ok once acknowledged and done; the
/// caller then marks the device left.
pub async fn obey(state: &State, store: &PieceStore, coord: &Coordinator, r: &RemovalInstruction) -> Result<()> {
    let tmp = state.dir.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
    std::fs::rename(&tmp, state.dir.join(FILE))?;

    let (held, _, offline_since) = store.reconcile_inventory();
    let mut deleted = 0usize;
    for p in &held {
        match store.delete(&p.block_id, p.index) {
            Ok(()) => deleted += 1,
            Err(e) => warn!(block = %p.block_id, index = p.index, "couldn't delete a piece held for others: {e:#}"),
        }
    }
    if offline_since.is_some() {
        warn!("a storage location is offline: pieces on it can't be deleted until it comes back");
    }
    let released = store.release_reservations();
    info!(deleted, ?released, kind = %r.kind, "removed by Sparepact: pieces held for others deleted, donated space given back");

    coord.send_empty::<()>("POST", "/v0/removal/ack", None).await.context("acknowledging the removal")?;
    info!("removal acknowledged");

    if r.kind == removal_kind::ACCOUNT_DELETED {
        delete_account_data(&state.dir);
    }
    Ok(())
}

/// Hands a finished removal to the uninstall helper (account-control-p3.md),
/// when one supervises this agent ([`uninstall::HELPER_ENV`]): writes the
/// instruction to [`uninstall::REQUEST_FILE`], which the helper checks itself
/// against the key it trusts. On Windows and Linux the agent then exits with
/// [`uninstall::EXIT_REMOVED`] (the service or unit wakes the helper); on
/// macOS a LaunchDaemon watches the file, so it returns and idles.
///
/// Call only once the removal is acknowledged: the helper takes the program
/// and, for a deleted account, the state folder. Without a helper (an older
/// installer, a hand install, Docker) it does nothing and the app shows how
/// to remove Sparepact.
pub fn hand_to_helper(dir: &Path) -> bool {
    if !std::env::var_os(uninstall::HELPER_ENV).is_some_and(|v| v == "1") {
        return false;
    }
    let Some(r) = load(dir) else { return false };
    if !request_allowed(dir, &r, crate::daemon::now_secs()) {
        return false;
    }
    if let Err(e) = write_request(dir, &r) {
        warn!("couldn't hand the removal to Sparepact's uninstaller: {e:#}");
        return false;
    }
    info!(kind = %r.kind, "handing over to Sparepact's uninstaller");
    if cfg!(target_os = "macos") {
        return true;
    }
    std::process::exit(uninstall::EXIT_REMOVED)
}

/// Whether the helper would still take `r` ([`uninstall::still_valid`]).
/// If not, exiting for it would only stop the agent for nothing: it stays,
/// and the app says how to uninstall. An earlier request goes, or the app
/// would go on saying that Sparepact is removing itself.
fn request_allowed(dir: &Path, r: &RemovalInstruction, now: i64) -> bool {
    if uninstall::still_valid(r.removed_at, now) {
        return true;
    }
    warn!("this device was removed too long ago for Sparepact to uninstall itself: uninstall it by hand");
    let _ = std::fs::remove_file(dir.join(uninstall::REQUEST_FILE));
    false
}

fn write_request(dir: &Path, r: &RemovalInstruction) -> Result<()> {
    let tmp = dir.join(format!("{}.tmp", uninstall::REQUEST_FILE));
    std::fs::write(&tmp, serde_json::to_vec_pretty(r)?)?;
    std::fs::rename(&tmp, dir.join(uninstall::REQUEST_FILE))?;
    Ok(())
}

fn delete_account_data(dir: &Path) {
    for name in ACCOUNT_DATA {
        let p = dir.join(name);
        let r = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
        match r {
            Ok(()) => info!(file = name, "account deleted: removed"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!(file = name, "account deleted: couldn't remove: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::auth::DeviceKey;

    fn body(r: &RemovalInstruction) -> Vec<u8> {
        serde_json::to_vec(&RemovedBody { error: "removed".into(), removal: r.clone() }).unwrap()
    }

    #[test]
    fn only_a_signed_instruction_for_this_device_is_obeyed() {
        let coord = DeviceKey::generate();
        let k = coord.device_id();
        let good = coord.sign_removal("me", removal_kind::REMOVED, 5);
        assert_eq!(check(&body(&good), Some(&k), "me").unwrap(), good);
        // Another key, another device, an unknown kind, no key, no instruction.
        let forged = DeviceKey::generate().sign_removal("me", removal_kind::REMOVED, 5);
        assert!(check(&body(&forged), Some(&k), "me").is_err());
        assert!(check(&body(&good), Some(&k), "you").is_err());
        assert!(check(&body(&coord.sign_removal("me", "wipe_everything", 5)), Some(&k), "me").is_err());
        assert!(check(&body(&good), None, "me").is_err());
        assert!(check(br#"{"error":"unknown or removed device"}"#, Some(&k), "me").is_err());
    }

    #[test]
    fn account_deletion_takes_keys_and_data_but_keeps_config_and_instruction() {
        let d = tempfile::tempdir().unwrap();
        for f in ["config.json", FILE, "agent.log", "master.key", "device.key", "commits.jsonl"] {
            std::fs::write(d.path().join(f), b"x").unwrap();
        }
        std::fs::create_dir_all(d.path().join("cache/sub")).unwrap();
        delete_account_data(d.path());
        for gone in ["master.key", "device.key", "commits.jsonl", "cache"] {
            assert!(!d.path().join(gone).exists(), "{gone}");
        }
        for kept in ["config.json", FILE, "agent.log"] {
            assert!(d.path().join(kept).exists(), "{kept}");
        }
    }

    /// A coordinator that answers every request with a signed 204.
    async fn acking(coord: std::sync::Arc<DeviceKey>) -> String {
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        use axum::response::IntoResponse;
        use sparepact_protocol::auth::{HDR_DEVICE, HDR_NONCE, HDR_RESPONSE_SIGNATURE};
        let app = axum::Router::new().fallback(move |m: Method, u: Uri, h: HeaderMap| {
            let coord = coord.clone();
            async move {
                let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                let sig = coord.sign_response(&get(HDR_DEVICE), &get(HDR_NONCE), m.as_str(), u.path(), 204, b"");
                let mut r = StatusCode::NO_CONTENT.into_response();
                r.headers_mut().insert(HDR_RESPONSE_SIGNATURE, sig.parse().unwrap());
                r
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn keys_go_only_after_the_ack() {
        let coord = std::sync::Arc::new(DeviceKey::generate());
        let t = tempfile::tempdir().unwrap();
        let dk = DeviceKey::generate();
        let mut cfg = crate::state::tests::cfg();
        cfg.can_donate = true;
        cfg.offered_bytes = 1_000_000;
        let state = State::create(t.path(), cfg, &dk, Some(&sparepact_core::keys::MasterKey::generate())).unwrap();
        let store = PieceStore::open(state.donation_locations(), state.device_key().unwrap()).unwrap();
        let r = coord.sign_removal(&dk.device_id(), removal_kind::ACCOUNT_DELETED, 5);

        // The ack fails (coordinator unreachable): the instruction is kept,
        // the keys are not deleted, so the ack can still be signed next time.
        let down = Coordinator::new("http://127.0.0.1:1", state.device_key().unwrap())
            .with_pinned(Some(coord.device_id()));
        assert!(obey(&state, &store, &down, &r).await.is_err());
        assert_eq!(load(t.path()), Some(r.clone()));
        assert!(t.path().join("device.key").exists() && t.path().join("master.key").exists());

        // Acknowledged: now the keys go, the config and instruction stay.
        let up = Coordinator::new(&acking(coord.clone()).await, state.device_key().unwrap())
            .with_pinned(Some(coord.device_id()));
        obey(&state, &store, &up, &r).await.unwrap();
        assert!(!t.path().join("device.key").exists() && !t.path().join("master.key").exists());
        assert!(t.path().join("config.json").exists() && load(t.path()).is_some());
    }

    #[test]
    fn the_request_the_helper_reads_is_the_signed_instruction() {
        let coord = DeviceKey::generate();
        let me = DeviceKey::generate().device_id();
        let d = tempfile::tempdir().unwrap();
        let r = coord.sign_removal(&me, removal_kind::ACCOUNT_DELETED, 9);
        write_request(d.path(), &r).unwrap();
        let bytes = std::fs::read(d.path().join(uninstall::REQUEST_FILE)).unwrap();
        assert_eq!(uninstall::check_request(&bytes, &me, &coord.device_id(), 9).unwrap(), r);
        // Too old for the helper: not handed over, and no request is left.
        assert!(request_allowed(d.path(), &r, 9 + uninstall::VALID_SECS));
        assert!(d.path().join(uninstall::REQUEST_FILE).exists());
        assert!(!request_allowed(d.path(), &r, 10 + uninstall::VALID_SECS));
        assert!(!d.path().join(uninstall::REQUEST_FILE).exists());
        // Without a helper (the variable unset in tests) nothing is handed over.
        assert!(!hand_to_helper(d.path()));
    }

    #[tokio::test]
    async fn a_plain_removal_keeps_the_keys() {
        let coord = std::sync::Arc::new(DeviceKey::generate());
        let t = tempfile::tempdir().unwrap();
        let dk = DeviceKey::generate();
        let state = State::create(t.path(), crate::state::tests::cfg(), &dk, Some(&sparepact_core::keys::MasterKey::generate())).unwrap();
        let store = PieceStore::open(state.donation_locations(), state.device_key().unwrap()).unwrap();
        let up = Coordinator::new(&acking(coord.clone()).await, state.device_key().unwrap())
            .with_pinned(Some(coord.device_id()));
        obey(&state, &store, &up, &coord.sign_removal(&dk.device_id(), removal_kind::REMOVED, 5)).await.unwrap();
        assert!(t.path().join("device.key").exists() && t.path().join("master.key").exists());
    }
}

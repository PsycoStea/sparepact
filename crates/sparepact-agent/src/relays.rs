//! Relays run for Sparepact, used next to iroh's own (docs/research/own-relays.md).
//!
//! The coordinator hands out the list at each check-in. The service adds new
//! relays to its running endpoint at once and saves the list in the state
//! folder, so one-off commands (backup, restore) and the next start use it
//! too. A device that has never checked in uses iroh's relays only.
//!
//! iroh makes the nearest relay in the map the device's home relay, so a
//! device near one of ours homes there; n0's stay as the fallback. Lab knob
//! `SPAREPACT_LAB_RELAYS_ONLY=1` leaves n0's out, so a test can force traffic
//! through ours. A relayed connection goes through the *recipient's* home
//! relay, so a test needs the knob on every donor in it too.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use iroh::{
    Endpoint, RelayConfig, RelayMap, RelayUrl,
    endpoint::{RelayMode, default_relay_mode},
};

const FILE: &str = "relays.json";

/// The list last saved, and the folder it came from.
static SAVED: Mutex<Option<(PathBuf, Vec<String>)>> = Mutex::new(None);

fn relays_only() -> bool {
    std::env::var("SPAREPACT_LAB_RELAYS_ONLY").is_ok_and(|v| v == "1")
}

/// Good relay URLs, in order, without repeats. Bad ones are left out with a
/// warning: a mistake on the coordinator mustn't stop the agent.
pub fn parse(list: &[String]) -> Vec<RelayUrl> {
    let mut out: Vec<RelayUrl> = Vec::new();
    for s in list {
        match s.parse::<RelayUrl>() {
            Ok(u) if u.scheme() == "https" => {
                if !out.contains(&u) {
                    out.push(u);
                }
            }
            Ok(_) => tracing::warn!("relay {s:?} left out: not https"),
            Err(e) => tracing::warn!("relay {s:?} left out: {e}"),
        }
    }
    out
}

/// Reads the saved list for this device (once per folder).
pub fn load(dir: &Path) {
    let mut saved = SAVED.lock().unwrap();
    if saved.as_ref().is_some_and(|(d, _)| d == dir) {
        return;
    }
    let list = fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    *saved = Some((dir.to_path_buf(), list));
}

fn saved() -> Vec<RelayUrl> {
    SAVED.lock().unwrap().as_ref().map(|(_, l)| parse(l)).unwrap_or_default()
}

/// The relay map for a new endpoint: iroh's relays plus ours.
pub fn mode() -> RelayMode {
    mode_for(&saved(), relays_only())
}

fn mode_for(ours: &[RelayUrl], only_ours: bool) -> RelayMode {
    if ours.is_empty() {
        if only_ours {
            tracing::warn!("SPAREPACT_LAB_RELAYS_ONLY is set but there's no relay list yet: using iroh's relays");
        }
        return default_relay_mode();
    }
    let map = if only_ours { RelayMap::empty() } else { default_relay_mode().relay_map() };
    for u in ours {
        map.insert(u.clone(), RelayConfig::from(u.clone()).into());
    }
    RelayMode::Custom(map)
}

fn save(dir: &Path, list: &[String]) -> std::io::Result<()> {
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(list)?)?;
    fs::rename(&tmp, dir.join(FILE)).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// A check-in's list: added to and removed from the running endpoint, and
/// saved. Nothing happens when it hasn't changed.
pub async fn apply(ep: &Endpoint, dir: &Path, list: &[String]) {
    let before = {
        let mut guard = SAVED.lock().unwrap();
        let before = match guard.as_ref() {
            Some((d, l)) if d == dir => l.clone(),
            _ => fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default(),
        };
        if before == list {
            *guard = Some((dir.to_path_buf(), before));
            return;
        }
        *guard = Some((dir.to_path_buf(), list.to_vec()));
        before
    };
    if let Err(e) = save(dir, list) {
        tracing::warn!("couldn't save the relay list: {e}");
    }
    let (old, new) = (parse(&before), parse(list));
    for u in new.iter().filter(|u| !old.contains(u)) {
        ep.insert_relay(u.clone(), RelayConfig::from(u.clone()).into()).await;
        tracing::info!("relay added: {u}");
    }
    for u in old.iter().filter(|u| !new.contains(u)) {
        ep.remove_relay(u).await;
        tracing::info!("relay removed: {u}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(m: &RelayMode) -> Vec<String> {
        let mut v: Vec<String> = m.relay_map().urls::<Vec<RelayUrl>>().iter().map(|u| u.to_string()).collect();
        v.sort();
        v
    }

    #[test]
    fn bad_urls_are_left_out() {
        let l = parse(&[
            "https://relay-za.example.com".into(),
            "http://plain.example.com".into(),
            "not a url".into(),
            "https://relay-za.example.com".into(),
        ]);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].host_str(), Some("relay-za.example.com"));
    }

    #[test]
    fn ours_are_added_to_irohs_unless_only_ours() {
        let n0 = urls(&default_relay_mode());
        assert!(!n0.is_empty());
        assert_eq!(urls(&mode_for(&[], false)), n0, "no list yet: iroh's relays");
        assert_eq!(urls(&mode_for(&[], true)), n0, "knob without a list: still iroh's");
        let ours = parse(&["https://relay-za.example.com".into()]);
        let both = urls(&mode_for(&ours, false));
        assert_eq!(both.len(), n0.len() + 1);
        assert!(both.iter().any(|u| u.contains("relay-za")));
        assert!(n0.iter().all(|u| both.contains(u)));
        let only = urls(&mode_for(&ours, true));
        assert_eq!(only.len(), 1);
        assert!(only[0].contains("relay-za"));
    }

    #[test]
    fn the_list_is_saved_and_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        save(tmp.path(), &["https://relay-za.example.com".into()]).unwrap();
        *SAVED.lock().unwrap() = None;
        load(tmp.path());
        assert_eq!(saved().len(), 1);
    }
}

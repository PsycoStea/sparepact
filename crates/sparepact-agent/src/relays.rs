//! Relays run for Sparepact, used next to iroh's own (docs/research/own-relays.md).
//!
//! The coordinator hands out the list at each check-in. The service adds new
//! relays to its running endpoint at once and saves the list in the state
//! folder, so one-off commands (backup, restore) and the next start use it
//! too. A device that has never checked in uses iroh's relays only.
//!
//! Our relays admit only clients presenting the token the coordinator hands
//! out with the list (iroh-relay `access.shared_token`), so every endpoint
//! the device makes carries it, the one-off ones with their throwaway keys
//! too. A new list or token is put on the service's endpoint and on the
//! long-lived ones it [`track`]s (the app's) at once; connections already
//! up keep going (the relay checks when a client connects). Endpoints made
//! per run (scheduled backups) are made from the current list each time.
//!
//! iroh makes the nearest relay in the map the device's home relay, so a
//! device near one of ours homes there; n0's stay as the fallback. Lab knob
//! `SPAREPACT_LAB_RELAYS_ONLY=1` leaves n0's out, so a test can force traffic
//! through ours. A relayed connection goes through the *recipient's* home
//! relay, so a test needs the knob on every donor in it too.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use iroh::{
    Endpoint, RelayConfig, RelayMap, RelayUrl,
    endpoint::{RelayMode, default_relay_mode},
};
use serde::{Deserialize, Serialize};

const FILE: &str = "relays.json";

/// What `relays.json` holds: our relays and the token they want. Agents
/// before 0.2.10 saved a bare list, which is still read.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    relays: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

/// Never shows the token: it's a credential for our relays.
impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved").field("relays", &self.relays).field("token", &self.token.as_ref().map(|_| "set")).finish()
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OnDisk {
    List(Vec<String>),
    Saved(Saved),
}

/// The saved list for this device; nothing if there's none or it can't be read.
fn read(dir: &Path) -> Saved {
    match fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice::<OnDisk>(&b).ok()) {
        Some(OnDisk::List(relays)) => Saved { relays, token: None },
        Some(OnDisk::Saved(s)) => s,
        None => Saved::default(),
    }
}

/// The list last saved, and the folder it came from.
static SAVED: Mutex<Option<(PathBuf, Saved)>> = Mutex::new(None);

/// Long-lived endpoints besides the service's (the app's, made once and
/// kept): [`apply`] puts a new list or token on them too.
static TRACKED: Mutex<Vec<Endpoint>> = Mutex::new(Vec::new());

/// Keeps `ep` up to date with the coordinator's relays from now on.
pub fn track(ep: &Endpoint) {
    TRACKED.lock().unwrap().push(ep.clone());
}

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
    *saved = Some((dir.to_path_buf(), read(dir)));
}

fn saved() -> Saved {
    SAVED.lock().unwrap().as_ref().map(|(_, s)| s.clone()).unwrap_or_default()
}

/// The relay map for a new endpoint: iroh's relays plus ours.
pub fn mode() -> RelayMode {
    let s = saved();
    mode_for(&parse(&s.relays), s.token.as_deref(), relays_only())
}

/// How to reach one of our relays: with the token, when there is one.
fn config(u: &RelayUrl, token: Option<&str>) -> Arc<RelayConfig> {
    let c = RelayConfig::from(u.clone());
    Arc::new(match token {
        Some(t) => c.with_auth_token(t),
        None => c,
    })
}

fn mode_for(ours: &[RelayUrl], token: Option<&str>, only_ours: bool) -> RelayMode {
    if ours.is_empty() {
        if only_ours {
            tracing::warn!("SPAREPACT_LAB_RELAYS_ONLY is set but there's no relay list yet: using iroh's relays");
        }
        return default_relay_mode();
    }
    let map = if only_ours { RelayMap::empty() } else { default_relay_mode().relay_map() };
    for u in ours {
        map.insert(u.clone(), config(u, token));
    }
    RelayMode::Custom(map)
}

fn save(dir: &Path, s: &Saved) -> std::io::Result<()> {
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(s)?)?;
    fs::rename(&tmp, dir.join(FILE)).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// What to add to (or put again, with a new token) and remove from a running
/// endpoint when the saved list goes from `before` to `now`. Under the lab
/// knob iroh's relays go too: an endpoint started before the first list (no
/// `relays.json` yet) has them, and would otherwise stay homed on one.
fn plan(before: &Saved, now: &Saved, only_ours: bool) -> (Vec<RelayUrl>, Vec<RelayUrl>) {
    let (old, new) = (parse(&before.relays), parse(&now.relays));
    let new_token = before.token != now.token;
    let add: Vec<RelayUrl> = new.iter().filter(|u| new_token || !old.contains(u)).cloned().collect();
    let mut remove: Vec<RelayUrl> = old.iter().filter(|u| !new.contains(u)).cloned().collect();
    if only_ours && !new.is_empty() {
        remove.extend(default_relay_mode().relay_map().urls::<Vec<RelayUrl>>().into_iter().filter(|u| !new.contains(u)));
    }
    (add, remove)
}

/// A check-in's list and token: put on the running endpoint and saved.
/// Nothing happens when neither changed, except the first time in a process
/// under the lab knob (iroh's relays are dropped then).
pub async fn apply(ep: &Endpoint, dir: &Path, list: &[String], token: Option<&str>) {
    static KNOB_APPLIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let only_ours = relays_only();
    let now = Saved { relays: list.to_vec(), token: token.map(str::to_string) };
    let before = {
        let mut guard = SAVED.lock().unwrap();
        let before = match guard.as_ref() {
            Some((d, s)) if d == dir => s.clone(),
            _ => read(dir),
        };
        let knob_first = only_ours && !list.is_empty() && !KNOB_APPLIED.load(std::sync::atomic::Ordering::Relaxed);
        if before == now && !knob_first {
            *guard = Some((dir.to_path_buf(), before));
            return;
        }
        *guard = Some((dir.to_path_buf(), now.clone()));
        before
    };
    if let Err(e) = save(dir, &now) {
        tracing::warn!("couldn't save the relay list: {e}");
    }
    let (add, remove) = plan(&before, &now, only_ours);
    let others: Vec<Endpoint> = {
        let mut tracked = TRACKED.lock().unwrap();
        tracked.retain(|e| !e.is_closed());
        tracked.clone()
    };
    for u in &add {
        let replaced = ep.insert_relay(u.clone(), config(u, token)).await.is_some();
        if replaced {
            tracing::info!("relay token changed: {u}");
        } else {
            tracing::info!("relay added: {u}");
        }
    }
    for u in &remove {
        if ep.remove_relay(u).await.is_some() {
            tracing::info!("relay removed: {u}");
        }
    }
    for other in &others {
        for u in &add {
            other.insert_relay(u.clone(), config(u, token)).await;
        }
        for u in &remove {
            other.remove_relay(u).await;
        }
    }
    if only_ours && !list.is_empty() {
        KNOB_APPLIED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Tests that touch the saved list and tracked endpoints take turns.
    pub(crate) static GLOBALS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        assert_eq!(urls(&mode_for(&[], None, false)), n0, "no list yet: iroh's relays");
        assert_eq!(urls(&mode_for(&[], None, true)), n0, "knob without a list: still iroh's");
        let ours = parse(&["https://relay-za.example.com".into()]);
        let both = urls(&mode_for(&ours, None, false));
        assert_eq!(both.len(), n0.len() + 1);
        assert!(both.iter().any(|u| u.contains("relay-za")));
        assert!(n0.iter().all(|u| both.contains(u)));
        let only = urls(&mode_for(&ours, None, true));
        assert_eq!(only.len(), 1);
        assert!(only[0].contains("relay-za"));
    }

    fn saved_list(relays: &[&str], token: Option<&str>) -> Saved {
        Saved { relays: relays.iter().map(|s| s.to_string()).collect(), token: token.map(str::to_string) }
    }

    #[test]
    fn changes_to_the_list_and_the_lab_knob() {
        let za = saved_list(&["https://relay-za.example.com"], None);
        let none = Saved::default();
        let n0 = urls(&default_relay_mode());
        let names = |v: Vec<RelayUrl>| v.iter().map(|u| u.to_string()).collect::<Vec<_>>();
        // First list: ours added, nothing removed.
        let (add, remove) = plan(&none, &za, false);
        assert_eq!((add.len(), remove.len()), (1, 0));
        // Dropped from the list: removed.
        let (add, remove) = plan(&za, &none, false);
        assert_eq!((add.len(), names(remove).len()), (0, 1));
        // Under the knob, iroh's relays go as well, even if the list didn't change
        // (an endpoint started before relays.json existed).
        let (add, remove) = plan(&za, &za, true);
        assert!(add.is_empty());
        let mut removed = names(remove);
        removed.sort();
        assert_eq!(removed, n0);
        // The knob with no list keeps iroh's.
        assert_eq!(plan(&none, &none, true), (vec![], vec![]));
    }

    #[test]
    fn a_new_token_puts_every_relay_of_ours_again() {
        let two = ["https://relay-za.example.com", "https://relay-ct.example.com"];
        let (add, remove) = plan(&saved_list(&two, None), &saved_list(&two, Some("t1")), false);
        assert_eq!((add.len(), remove.len()), (2, 0), "token given: both put again with it");
        let (add, _) = plan(&saved_list(&two, Some("t1")), &saved_list(&two, Some("t2")), false);
        assert_eq!(add.len(), 2, "rotated");
        let (add, remove) = plan(&saved_list(&two, Some("t2")), &saved_list(&two[..1], Some("t2")), false);
        assert_eq!((add.len(), remove.len()), (0, 1), "same token: only the change");
    }

    #[test]
    fn our_relays_carry_the_token_and_irohs_dont() {
        let ours = parse(&["https://relay-za.example.com".into()]);
        let map = mode_for(&ours, Some("secret-token"), false).relay_map();
        for u in map.urls::<Vec<RelayUrl>>() {
            let token = map.get(&u).unwrap().auth_token.clone();
            if u == ours[0] {
                assert_eq!(token.as_deref(), Some("secret-token"));
            } else {
                assert_eq!(token, None, "{u} is iroh's");
            }
        }
        let map = mode_for(&ours, None, false).relay_map();
        assert_eq!(map.get(&ours[0]).unwrap().auth_token, None, "open relays: no token");
    }

    #[test]
    fn the_list_is_saved_and_read_back() {
        let _g = GLOBALS.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        save(tmp.path(), &saved_list(&["https://relay-za.example.com"], Some("secret-token"))).unwrap();
        *SAVED.lock().unwrap() = None;
        load(tmp.path());
        let s = saved();
        assert_eq!((s.relays.len(), s.token.as_deref()), (1, Some("secret-token")));
        assert!(!format!("{s:?}").contains("secret-token"), "Debug hides the token");
        // What agents before 0.2.10 wrote: a bare list, no token.
        fs::write(tmp.path().join(FILE), br#"["https://relay-za.example.com"]"#).unwrap();
        assert_eq!(read(tmp.path()), saved_list(&["https://relay-za.example.com"], None));
        fs::write(tmp.path().join(FILE), b"not json").unwrap();
        assert_eq!(read(tmp.path()), Saved::default());
    }

    /// What `ep` would send to `url` now: put a probe in and read back what
    /// it replaced.
    async fn token_on(ep: &Endpoint, url: &RelayUrl) -> Option<String> {
        ep.insert_relay(url.clone(), config(url, Some("probe"))).await.and_then(|c| c.auth_token.clone())
    }

    #[tokio::test]
    async fn a_token_reaches_endpoints_made_before_it() {
        let _g = GLOBALS.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        *SAVED.lock().unwrap() = None;
        TRACKED.lock().unwrap().clear();
        let za = vec!["https://relay-za.example.com".to_string()];
        let url: RelayUrl = za[0].parse().unwrap();

        // The service's endpoint gets the list (relays still open); the app
        // makes its endpoint then, and keeps it.
        let service = crate::builder().bind().await.unwrap();
        apply(&service, tmp.path(), &za, None).await;
        let app = crate::builder().bind().await.unwrap();
        track(&app);
        assert_eq!(token_on(&app, &url).await, None);

        // The token arrives: both carry it.
        apply(&service, tmp.path(), &za, Some("tok-1")).await;
        assert_eq!(token_on(&service, &url).await.as_deref(), Some("tok-1"));
        assert_eq!(token_on(&app, &url).await.as_deref(), Some("tok-1"));
        let per_run = crate::builder().bind().await.unwrap();
        assert_eq!(token_on(&per_run, &url).await.as_deref(), Some("tok-1"), "made from the saved list");

        // Closed endpoints are let go.
        app.close().await;
        apply(&service, tmp.path(), &za, Some("tok-2")).await;
        assert!(TRACKED.lock().unwrap().is_empty());
        assert_eq!(token_on(&service, &url).await.as_deref(), Some("tok-2"));

        for ep in [service, per_run] {
            ep.close().await;
        }
        *SAVED.lock().unwrap() = None;
    }
}

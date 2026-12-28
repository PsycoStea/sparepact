//! Changing where donated space lives (one or more drives). Shared by the
//! `location` commands and the app's Donating screen. The service must not be
//! using the locations while they change: the CLI asks for it to be stopped,
//! the app pauses it (`service.rs`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::{
    locations::{LocationConfig, Locations},
    state::State,
};

pub enum LocationChange {
    Add { path: PathBuf, gb: f64 },
    Set { path: PathBuf, gb: f64 },
    Remove { path: PathBuf },
    /// "This is the right drive": the folder there counts as the location
    /// from now on, though its marker is missing or another one's.
    Accept { path: PathBuf },
}

/// What accepting a drive means, before the user does.
pub const ACCEPT_WARNING: &str = "Only do this if it really is the drive you shared here. Data that was on the drive before and isn't on this one counts as lost, and data on it that belongs to another computer is deleted.";

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn gb(b: u64) -> f64 {
    b as f64 / 1e9
}

/// Where a chosen folder's pieces go: the folder itself, or a `Sparepact`
/// folder in it when it's a whole drive (`D:\`, `/`), so the drive's top
/// stays tidy.
pub fn place_dir(chosen: &Path) -> PathBuf {
    if chosen.parent().is_none() { chosen.join("Sparepact") } else { chosen.to_path_buf() }
}

/// Setup's donate step: donate `gb` in `path`, the one place for now. The
/// default folder (or a place already set) keeps its pieces and changes
/// size; another folder becomes the place. Either way, places that hold
/// nothing (the default, on a device just set up) stop being used, so
/// nothing has to move later. 0 GB keeps the places as they are, donating
/// nothing.
pub fn place(state: &mut State, path: PathBuf, gb: f64) -> Result<String> {
    let before = state.donation_locations();
    if gb.is_nan() || gb <= 0.0 {
        let first = before.first().map(|c| c.path.clone()).unwrap_or_else(|| state.pieces_dir());
        return change(state, LocationChange::Set { path: first, gb: 0.0 });
    }
    let msg = if before.iter().any(|c| same_path(&c.path, &path)) {
        change(state, LocationChange::Set { path: path.clone(), gb })?
    } else {
        change(state, LocationChange::Add { path: path.clone(), gb })?
    };
    // A drive that was used before may have moved there, and one that is away
    // isn't one that holds nothing.
    let old: Vec<_> = before.iter().map(|c| &c.path).collect();
    for c in state.donation_locations().iter().filter(|c| old.contains(&&c.path)).filter(|c| !same_path(&c.path, &path)) {
        let now = Locations::view(std::slice::from_ref(c), &state.pieces_dir());
        if now.used() == 0 && now.locations()[0].online {
            change(state, LocationChange::Remove { path: c.path.clone() })?;
        }
    }
    Ok(msg)
}

/// If `change` shares less: the space on all drives after it, and how much
/// of what is given up is on a drive that is away. `None`: it shares more or
/// the same, or it can't be done (then [`change`] says why).
pub fn shares_less(state: &State, change: &LocationChange) -> Option<(u64, u64)> {
    let cfgs = state.donation_locations();
    let (path, after) = match change {
        LocationChange::Add { .. } | LocationChange::Accept { .. } => return None,
        LocationChange::Set { path, gb } => (path, (gb.max(0.0) * 1e9) as u64),
        LocationChange::Remove { path } => (path, 0),
    };
    let i = cfgs.iter().position(|c| same_path(&c.path, path))?;
    let less = cfgs[i].bytes.checked_sub(after).filter(|&n| n > 0)?;
    let online = Locations::view(&cfgs[i..=i], &state.pieces_dir()).locations()[0].online;
    Some((cfgs.iter().map(|c| c.bytes).sum::<u64>() - less, if online { 0 } else { less }))
}

/// Notes space given up, in the config that is saved with the change: on a
/// drive that is away it counts as lost, on one that is there as a choice.
fn given_up(state: &mut State, online: bool, bytes: u64) {
    if bytes == 0 {
        return;
    }
    if online {
        state.config.share_lowered_at = Some(crate::autobackup::now());
    } else {
        state.config.share_lost_bytes += bytes;
    }
}

/// Applies a change to the config (saved) and returns what happened, in
/// plain words.
pub fn change(state: &mut State, change: LocationChange) -> Result<String> {
    if !state.config.can_donate {
        bail!("this device was registered as backup-only, so it doesn't share space");
    }
    // Make the default location explicit before changing anything, and put
    // drives that changed places where they are now.
    state.config.locations = state.donation_locations();
    let cfgs = state.config.locations.clone();
    let find = |p: &Path| cfgs.iter().position(|c| same_path(&c.path, p));
    let msg = match change {
        LocationChange::Add { path, gb: size } => {
            if find(&path).is_some() {
                bail!("{} is already a location", path.display());
            }
            if size.is_nan() || size <= 0.0 {
                bail!("give the space to share there, in GB");
            }
            // Looked at before it is opened: that sets space aside in it.
            let marker = crate::locations::marker_in(&path)?;
            // A drive this computer uses already, back at another place (a
            // new letter, "Name 1"). The drive itself may be given, too.
            let known = std::iter::once(path.clone())
                .chain(cfgs.iter().filter_map(|c| Some(path.join(c.path.file_name()?))))
                .find_map(|p| Some((crate::locations::read_marker(&p)?, p)))
                .and_then(|(id, p)| Some((cfgs.iter().position(|c| c.marker.as_ref() == Some(&id))?, p)));
            if let Some((i, at)) = known {
                let was = cfgs[i].path.display();
                if Locations::view(&cfgs[i..=i], &state.pieces_dir()).locations()[0].online {
                    bail!("{} looks like a copy of {was}, which this computer uses already; choose an empty folder", at.display());
                }
                let msg = format!("{was} is at {} now: it shares {:.2} GB as before, and keeps its data", at.display(), gb(cfgs[i].bytes));
                state.config.locations[i].path = at;
                state.save_config()?;
                return Ok(msg);
            }
            let ours = marker.as_ref().is_some_and(|m| state.config.old_markers.contains(m));
            let holds = Locations::view(&[LocationConfig::new(path.clone(), 0)], &state.pieces_dir()).used() > 0;
            if marker.is_some() && holds && !ours {
                bail!("{} holds data that another Sparepact computer stored there (or an earlier installation of this one); choose an empty folder. If it is from an earlier installation of this computer, nothing uses that data any more: you can delete that folder", path.display());
            }
            let cfg = LocationConfig::new(path.clone(), (size * 1e9) as u64);
            let probe = Locations::open(std::slice::from_ref(&cfg));
            let l = &probe.locations()[0];
            if !l.online {
                bail!("can't use {}: {}", path.display(), l.problem.as_deref().unwrap_or("unavailable"));
            }
            // Marked from the start: later, a folder in its place without the
            // marker is an unplugged drive.
            let marker = marker.filter(|_| ours).or_else(|| crate::locations::write_marker(&path).ok()).filter(|_| path != state.pieces_dir());
            let id = marker.clone().or_else(|| Some(crate::locations::new_id()));
            state.config.locations.push(LocationConfig { marker, id, ..cfg });
            format!("added {} ({size:.2} GB)", path.display())
        }
        LocationChange::Set { path, gb: size } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            let bytes = (size.max(0.0) * 1e9) as u64;
            let now = Locations::view(&cfgs[i..=i], &state.pieces_dir());
            let used = now.used();
            if bytes < used {
                bail!("{} holds {:.2} GB of other people's backup data; can't share less than that", path.display(), gb(used));
            }
            given_up(state, now.locations()[0].online, cfgs[i].bytes.saturating_sub(bytes));
            state.config.locations[i].bytes = bytes;
            format!("{} now shares {size:.2} GB", path.display())
        }
        LocationChange::Accept { path } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            let now = Locations::view(&cfgs[i..=i], &state.pieces_dir());
            if !now.locations()[0].other_drive {
                bail!("{}", if now.locations()[0].online { "this drive is in use already" } else { "the drive isn't connected" });
            }
            crate::locations::marker_in(&cfgs[i].path)?;
            let id = crate::locations::write_marker(&cfgs[i].path).with_context(|| format!("writing to {}", path.display()))?;
            state.config.locations[i].marker = Some(id);
            format!("{} is used from now on", path.display())
        }
        LocationChange::Remove { path } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            if cfgs.len() == 1 {
                bail!("that's the only location; add another first (or stop sharing space)");
            }
            // Looked at before opening the others, which makes the folder of
            // a location that isn't marked yet.
            let online = Locations::view(&cfgs[i..=i], &state.pieces_dir()).locations()[0].online;
            let mut locs = Locations::open(&cfgs);
            let (_moved, bytes) = locs.drain(i)?;
            given_up(state, online, cfgs[i].bytes);
            if !online {
                state.config.old_markers.extend(cfgs[i].marker.clone());
            }
            state.config.locations.remove(i);
            format!("moved {:.2} GB off {}; it's no longer used", gb(bytes), path.display())
        }
    };
    state.config.offered_bytes = state.config.locations.iter().map(|l| l.bytes).sum();
    state.save_config()?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparepact_protocol::auth::DeviceKey;

    fn donor(dir: &Path, locations: Vec<LocationConfig>) -> State {
        let config = crate::state::Config { can_donate: true, locations, ..crate::state::tests::cfg() };
        State::create(&dir.join("state"), config, &DeviceKey::generate(), None).unwrap()
    }

    /// Space given up on a drive that is away counts as lost (a broken
    /// drive), on one that is there as a choice. The total only grows.
    #[test]
    fn space_given_up_on_an_offline_drive_is_counted_as_lost() {
        let t = tempfile::tempdir().unwrap();
        let (here, usb, old) = (t.path().join("here"), t.path().join("usb"), t.path().join("old"));
        // Used before, as every version leaves it.
        std::fs::create_dir_all(here.join(".tmp")).unwrap();
        let marked = |p: &Path| LocationConfig { marker: Some("ab".repeat(16)), ..LocationConfig::new(p.into(), 5_000_000) };
        let mut st = donor(t.path(), vec![LocationConfig::new(here.clone(), 9_000_000), marked(&usb), marked(&old)]);
        let lost = |st: &State| State::load(&st.dir).unwrap().config.share_lost_bytes;

        change(&mut st, LocationChange::Set { path: here.clone(), gb: 0.008 }).unwrap();
        assert_eq!(lost(&st), 0, "lowered while it is there: a choice");
        assert!(State::load(&st.dir).unwrap().config.share_lowered_at.take().is_some());
        st.config.share_lowered_at = None;
        let set = |p: &Path, gb| shares_less(&st, &LocationChange::Set { path: p.into(), gb });
        assert_eq!(set(&usb, 0.003), Some((16_000_000, 2_000_000)));
        assert_eq!(set(&here, 0.005), Some((15_000_000, 0)));
        assert_eq!((set(&here, 0.008), set(&here, 0.02)), (None, None), "the same or more");
        assert_eq!(shares_less(&st, &LocationChange::Remove { path: old.clone() }), Some((13_000_000, 5_000_000)));
        change(&mut st, LocationChange::Set { path: usb.clone(), gb: 0.003 }).unwrap();
        assert_eq!(lost(&st), 2_000_000, "lowered while it is away");
        change(&mut st, LocationChange::Set { path: usb.clone(), gb: 0.004 }).unwrap();
        assert_eq!(lost(&st), 2_000_000, "raised: the total never falls");
        // The folder alone (an empty mount point) isn't the drive.
        std::fs::create_dir(&old).unwrap();
        change(&mut st, LocationChange::Remove { path: old }).unwrap();
        change(&mut st, LocationChange::Remove { path: usb.clone() }).unwrap();
        assert_eq!(lost(&st), 11_000_000, "removed while they are away");
        assert!(!usb.exists(), "and never made again");
        assert_eq!(st.config.share_lowered_at, None, "not a choice");

        // A new one, and gone: away too.
        let new = t.path().join("new");
        change(&mut st, LocationChange::Add { path: new.clone(), gb: 0.001 }).unwrap();
        assert!(st.config.locations.last().unwrap().marker == crate::locations::read_marker(&new) && new.join(crate::locations::MARKER_FILE).is_file());
        std::fs::remove_dir_all(&new).unwrap();
        change(&mut st, LocationChange::Remove { path: new.clone() }).unwrap();
        assert_eq!(lost(&st), 12_000_000);
        // There: moved off properly, a choice.
        change(&mut st, LocationChange::Add { path: new.clone(), gb: 0.001 }).unwrap();
        change(&mut st, LocationChange::Remove { path: new }).unwrap();
        assert_eq!(lost(&st), 12_000_000);
    }

    /// A drive of this computer comes back at another place ("Name 1",
    /// another letter): given there, it is the same location. A copy of a
    /// drive that is in use isn't, and nothing suggests deleting either.
    #[test]
    fn a_drive_that_comes_back_at_another_place_can_be_added_again() {
        let t = tempfile::tempdir().unwrap();
        let (home, stick) = (t.path().join("home"), t.path().join("STICK/Sparepact"));
        let mut st = donor(t.path(), vec![]);
        change(&mut st, LocationChange::Add { path: home.clone(), gb: 0.009 }).unwrap();
        change(&mut st, LocationChange::Add { path: stick.clone(), gb: 0.005 }).unwrap();
        std::fs::create_dir_all(stick.join("ab")).unwrap();
        std::fs::write(stick.join("ab/03.piece"), [1; 100]).unwrap();
        let before = st.config.clone();
        let add = |p: &Path| LocationChange::Add { path: p.into(), gb: 0.008 };

        // A copy, while the drive itself is in use.
        let copy = t.path().join("copy");
        std::fs::create_dir_all(copy.join("ab")).unwrap();
        for f in ["ab/03.piece", crate::locations::MARKER_FILE] {
            std::fs::copy(stick.join(f), copy.join(f)).unwrap();
        }
        let e = change(&mut st, add(&copy)).unwrap_err().to_string();
        assert!(e.contains("a copy of") && e.contains("uses already") && !e.contains("delete"), "{e}");
        assert_eq!(State::load(&st.dir).unwrap().config.locations.len(), 3);

        // Its folder there, or the drive, is given.
        for (at, given) in [("STICK 1", "STICK 1/Sparepact"), ("STICK 2", "STICK 2")] {
            let was = st.config.locations.last().unwrap().path.parent().unwrap().to_path_buf();
            std::fs::rename(was, t.path().join(at)).unwrap();
            assert_eq!(st.view_locations().shared().1, 5_000_000, "away");
            let said = change(&mut st, add(&t.path().join(given))).unwrap();
            assert!(said.contains(at) && said.contains("0.01 GB as before"), "{said}");
            let now = State::load(&st.dir).unwrap();
            let (l, old) = (now.config.locations.last().unwrap(), before.locations.last().unwrap());
            assert_eq!((now.config.locations.len(), &l.path), (3, &t.path().join(at).join("Sparepact")));
            assert_eq!((l.bytes, &l.marker), (old.bytes, &old.marker));
            assert_eq!((now.config.share_lost_bytes, now.config.share_lowered_at, now.config.offered_bytes), (0, None, before.offered_bytes));
            assert_eq!((now.view_locations().shared().1, now.view_locations().used()), (0, 100));
        }

        // Setup's donate step, with the drive at yet another place; and with
        // it away: neither counts it as given up.
        std::fs::rename(t.path().join("STICK 2"), t.path().join("STICK 3")).unwrap();
        place(&mut st, t.path().join("STICK 3/Sparepact"), 0.006).unwrap();
        assert!(st.config.locations.iter().any(|l| l.path == t.path().join("STICK 3/Sparepact") && l.bytes == 5_000_000), "{:?}", st.config.locations);
        std::fs::rename(t.path().join("STICK 3"), t.path().join("away")).unwrap();
        place(&mut st, t.path().join("new"), 0.006).unwrap();
        assert_eq!((st.config.share_lost_bytes, st.view_locations().shared().1), (0, 5_000_000));
    }

    /// Two computers' drives swapped, a marker deleted, a drive removed
    /// while it was away and added again.
    #[test]
    fn the_user_can_say_that_a_drive_is_the_right_one() {
        let t = tempfile::tempdir().unwrap();
        let (home, usb) = (t.path().join("home"), t.path().join("usb"));
        std::fs::create_dir(&home).unwrap();
        let mut st = donor(t.path(), vec![LocationConfig::new(home, 9_000_000)]);
        change(&mut st, LocationChange::Add { path: usb.clone(), gb: 0.005 }).unwrap();
        let id = crate::locations::read_marker(&usb).unwrap();
        let accept = || LocationChange::Accept { path: usb.clone() };
        assert!(change(&mut st, accept()).unwrap_err().to_string().contains("in use already"));
        let online = |st: &State| st.view_locations().locations()[1].online;

        // Another computer's marker.
        let other = crate::locations::write_marker(&usb).unwrap();
        assert!(!online(&st));
        change(&mut st, accept()).unwrap();
        let now = crate::locations::read_marker(&usb).unwrap();
        assert!(online(&st) && now != other && now != id, "a new ID: the other computer won't take it for its own");
        assert_eq!(State::load(&st.dir).unwrap().config.locations[1].marker, Some(now.clone()));

        // Unplugged: nothing to accept.
        let away = t.path().join("away");
        std::fs::rename(&usb, &away).unwrap();
        assert!(change(&mut st, accept()).unwrap_err().to_string().contains("isn't connected"));
        // Given up meanwhile, and back with its pieces: this computer's own.
        change(&mut st, LocationChange::Remove { path: usb.clone() }).unwrap();
        std::fs::create_dir_all(away.join("ab")).unwrap();
        std::fs::write(away.join("ab/03.piece"), [1; 100]).unwrap();
        std::fs::rename(&away, &usb).unwrap();
        let add = || LocationChange::Add { path: usb.clone(), gb: 0.005 };
        change(&mut st, add()).unwrap();
        assert_eq!(st.config.locations[1].marker, Some(now));
        // The same folder for another computer: not its own.
        let mut st2 = donor(&t.path().join("second"), vec![]);
        let e = change(&mut st2, add()).unwrap_err().to_string();
        assert!(e.contains("another Sparepact computer") && usb.join("ab/03.piece").exists(), "{e}");
        assert!(e.contains("you can delete that folder"), "or it fills the drive for ever: {e}");
    }
}

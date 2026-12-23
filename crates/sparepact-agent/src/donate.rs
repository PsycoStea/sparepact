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
}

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
    for c in before.iter().filter(|c| !same_path(&c.path, &path)) {
        if Locations::view(std::slice::from_ref(c), &state.pieces_dir()).used() == 0 {
            change(state, LocationChange::Remove { path: c.path.clone() })?;
        }
    }
    Ok(msg)
}

/// Applies a change to the config (saved) and returns what happened, in
/// plain words.
pub fn change(state: &mut State, change: LocationChange) -> Result<String> {
    if !state.config.can_donate {
        bail!("this device was registered as backup-only, so it doesn't share space");
    }
    // Make the default location explicit before changing anything.
    if state.config.locations.is_empty() {
        state.config.locations = state.donation_locations();
    }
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
            let cfg = LocationConfig { path: path.clone(), bytes: (size * 1e9) as u64 };
            let probe = Locations::open(std::slice::from_ref(&cfg));
            let l = &probe.locations()[0];
            if !l.online {
                bail!("can't use {}: {}", path.display(), l.problem.as_deref().unwrap_or("unavailable"));
            }
            state.config.locations.push(cfg);
            format!("added {} ({size:.2} GB)", path.display())
        }
        LocationChange::Set { path, gb: size } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            let bytes = (size.max(0.0) * 1e9) as u64;
            let used = Locations::view(&cfgs[i..=i], &state.pieces_dir()).used();
            if bytes < used {
                bail!("{} holds {:.2} GB of other people's backup data; can't share less than that", path.display(), gb(used));
            }
            state.config.locations[i].bytes = bytes;
            format!("{} now shares {size:.2} GB", path.display())
        }
        LocationChange::Remove { path } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            if cfgs.len() == 1 {
                bail!("that's the only location; add another first (or stop sharing space)");
            }
            let mut locs = Locations::open(&cfgs);
            let (_moved, bytes) = locs.drain(i)?;
            state.config.locations.remove(i);
            format!("moved {:.2} GB off {}; it's no longer used", gb(bytes), path.display())
        }
    };
    state.config.offered_bytes = state.config.locations.iter().map(|l| l.bytes).sum();
    state.save_config()?;
    Ok(msg)
}

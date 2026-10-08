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

/// Applies a change to the config (saved) and returns what happened, in
/// plain words.
pub fn change(state: &mut State, change: LocationChange) -> Result<String> {
    if !state.config.can_donate {
        bail!("this device was registered as backup-only, so it doesn't donate space");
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
                bail!("give the space to donate there, in GB");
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
            let used = Locations::open(&cfgs[i..=i]).used();
            if bytes < used {
                bail!("{} holds {:.2} GB of pieces; can't donate less than that", path.display(), gb(used));
            }
            state.config.locations[i].bytes = bytes;
            format!("{} now donates {size:.2} GB", path.display())
        }
        LocationChange::Remove { path } => {
            let i = find(&path).with_context(|| format!("{} is not a location", path.display()))?;
            if cfgs.len() == 1 {
                bail!("that's the only location; add another first (or stop donating)");
            }
            let mut locs = Locations::open(&cfgs);
            let (moved, bytes) = locs.drain(i)?;
            state.config.locations.remove(i);
            format!("moved {moved} pieces ({:.2} GB) off {}; it's no longer used", gb(bytes), path.display())
        }
    };
    state.config.offered_bytes = state.config.locations.iter().map(|l| l.bytes).sum();
    state.save_config()?;
    Ok(msg)
}

//! Where a donor keeps other people's pieces: one or more **storage
//! locations** (a folder on a drive + how much to donate there).
//! See docs/research/space-donation.md.
//!
//! Each location holds a **reservation file** (`sparepact-reserved.bin`) that
//! takes up the donated space that isn't used by pieces yet. Storing a piece
//! shrinks the file first, deleting one grows it back. The donated space is
//! therefore really taken: the user can't fill it by accident, and it shows as
//! used in Explorer/Finder. Where the filesystem can't preallocate (FAT, exFAT,
//! some network drives) or there isn't room, the location falls back to a
//! quota checked against the disk's real free space.
//!
//! The coordinator only sees the device's total. A location whose drive
//! disappears (failure, unplugged USB disk) goes offline: no new pieces, and
//! its pieces count as unavailable until it comes back.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sparepact_protocol::{ShareDrive, ShareReport};

pub const RESERVATION_FILE: &str = "sparepact-reserved.bin";
/// Shows that this folder really is the location: when its drive is
/// unplugged, the folder can still be there (an empty mount point) or be made
/// again on the system disk, and pieces would go to the wrong place
/// (research/storage-rules.md).
pub const MARKER_FILE: &str = "sparepact-location";
const MARKER_TEXT: &str = "Sparepact stores encrypted backup data here for other people. This file tells it that the right drive is connected: please leave it.\nid: ";
/// Without a reservation, keep at least this much of the disk free for the user.
pub const QUOTA_ONLY_MARGIN: u64 = 1_000_000_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocationConfig {
    pub path: PathBuf,
    /// Bytes donated at this location.
    pub bytes: u64,
    /// The random ID in this drive's [`MARKER_FILE`]: from then on only the
    /// folder with that marker counts as the location (see [`present`]).
    /// Never set for the default location in the state folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// A random ID of this location's own, for good: the coordinator is told
    /// a hash of it ([`Locations::share`]), so that it can tell one drive
    /// from another. The marker gets the same one when it is written later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Whether opening it may make the folder: only while it is being added,
    /// and for the default location. One read from the config that isn't
    /// there is a drive that isn't connected; its folder, made again, would
    /// be on the system disk.
    #[serde(skip)]
    pub make: bool,
}

impl LocationConfig {
    pub fn new(path: PathBuf, bytes: u64) -> Self {
        Self { path, bytes, marker: None, id: None, make: true }
    }
}

/// Puts a marker with a new ID in a location that is there.
pub fn write_marker(dir: &Path) -> io::Result<String> {
    write_marker_as(dir, new_id())
}

pub fn new_id() -> String {
    hex::encode(sparepact_core::keys::random_bytes::<16>())
}

fn write_marker_as(dir: &Path, id: String) -> io::Result<String> {
    crate::state_file::replace(&dir.join(MARKER_FILE), format!("{MARKER_TEXT}{id}\n").as_bytes())?;
    Ok(id)
}

/// The ID in a folder's marker.
pub fn read_marker(dir: &Path) -> Option<String> {
    marker_in(dir).ok().flatten()
}

/// [`read_marker`]; an error: there is one, but it can't be read now, so it
/// mustn't be replaced.
pub fn marker_in(dir: &Path) -> io::Result<Option<String>> {
    let Some(text) = crate::state_file::bytes(&dir.join(MARKER_FILE))? else { return Ok(None) };
    let text = String::from_utf8_lossy(&text);
    let id = text.lines().find_map(|l| l.strip_prefix("id: ")).unwrap_or_default().trim();
    Ok(sparepact_protocol::is_hex_id(id, 16).then(|| id.to_string()))
}

/// Whether the location is really there: once it has a marker, only the
/// folder with that very one. Pieces prove nothing: before there were
/// markers, some could be stored on the system disk in place of an unplugged
/// drive, and another computer's drive has pieces too.
fn present(dir: &Path, marker: Option<&str>) -> bool {
    dir.is_dir() && marker.is_none_or(|id| read_marker(dir).as_deref() == Some(id))
}

/// [`present`], and not a place that was never used either: every version
/// makes `.tmp` in a location when it opens it, so a configured folder
/// (`make`: being added now, or the default one) without a marker that has
/// neither that nor anything else of Sparepact's is the empty mount point of a
/// drive that is away.
fn here(dir: &Path, marker: Option<&str>, make: bool) -> bool {
    let used = || [".tmp", RESERVATION_FILE].iter().any(|n| dir.join(n).exists()) || scan(dir).map_or(true, |p| !p.is_empty());
    present(dir, marker) && (marker.is_some() || make || used())
}

fn not_connected(dir: &Path, marker: Option<&str>) -> io::Error {
    let why = match (dir.is_dir(), marker) {
        (false, _) => "the drive isn't connected",
        (true, None) => "the folder is empty, so the drive Sparepact used here doesn't seem to be connected",
        (true, Some(_)) => "this isn't the drive Sparepact used here, or its \"sparepact-location\" file is gone",
    };
    io::Error::new(io::ErrorKind::NotFound, why)
}

/// Gives every location an ID that has none, or the same one as another. A
/// drive with a marker keeps that one, also when the settings lost it (an
/// older version saved them). Returns whether anything changed.
pub fn name(cfgs: &mut [LocationConfig]) -> bool {
    let markers: Vec<String> = cfgs.iter().filter_map(|c| c.marker.clone()).collect();
    let mut used = std::collections::HashSet::new();
    let mut changed = false;
    for c in cfgs {
        if c.id.as_ref().is_some_and(|id| used.insert(id.clone())) {
            continue;
        }
        let there = || read_marker(&c.path).filter(|id| !markers.contains(id));
        let id = c.marker.clone().or_else(there).filter(|id| !used.contains(id)).unwrap_or_else(new_id);
        used.insert(id.clone());
        (c.id, changed) = (Some(id), true);
    }
    changed
}

/// What the coordinator is told instead of a location's ID.
fn shown_id(id: &str) -> String {
    hex::encode(&blake3::derive_key("sparepact 2026-12 id of a shared drive", id.as_bytes())[..8])
}

/// Drives of this computer that changed places (Windows can give two USB
/// drives each other's letters after a restart): a drive whose ID is found at
/// the place of another location is used there, and that one's place is where
/// this one was. Only the IDs decide; another computer's in a place changes
/// nothing. Returns whether any path changed.
pub fn find_moved(cfgs: &mut [LocationConfig]) -> bool {
    // One that can't be read now is some drive's, but not known whose.
    let id = |p: &Path| marker_in(p).unwrap_or_else(|_| Some(String::new()));
    let at: HashMap<PathBuf, String> = cfgs.iter().filter_map(|c| Some((c.path.clone(), id(&c.path)?))).collect();
    let right = |c: &LocationConfig| c.marker.is_some() && at.get(&c.path) == c.marker.as_ref();
    let mut moved = false;
    // Each swap puts one in its place for good.
    for _ in 0..cfgs.len() {
        let pair = (0..cfgs.len()).filter(|&i| cfgs[i].marker.is_some() && !right(&cfgs[i])).find_map(|i| {
            // One without an ID yet can't say that it isn't at home: it moves
            // only to a place where no other drive is.
            let free = |c: &LocationConfig| c.marker.is_some() || !at.contains_key(&cfgs[i].path);
            (0..cfgs.len()).find(|&j| j != i && !right(&cfgs[j]) && at.get(&cfgs[j].path) == cfgs[i].marker.as_ref() && free(&cfgs[j])).map(|j| (i, j))
        });
        let Some((i, j)) = pair else { break };
        let there = cfgs[j].path.clone();
        cfgs[j].path = std::mem::replace(&mut cfgs[i].path, there);
        moved = true;
    }
    moved
}

/// A folder where drives are mounted, that is on the same disk as the place
/// for the mounts itself: most likely the empty place of a drive that isn't
/// connected, where an older version stored pieces. It goes on as before, but
/// isn't marked: only the user can say that it is right. (Not the disk of `/`:
/// `/run` is one of its own.)
fn in_place_of_a_drive(dir: &Path, on: &dyn Fn(&Path) -> Option<u64>) -> bool {
    ["/mnt", "/media", "/run/media", "/Volumes"].iter().map(Path::new).any(|m| {
        // Some mount a drive at /mnt itself.
        let mounted = m == Path::new("/mnt") && on(m) != on(Path::new("/"));
        dir.starts_with(m) && !mounted && on(dir).is_some_and(|d| Some(d) == on(m))
    })
}

/// Which disk a path is on.
fn disk_of(p: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::dev(&fs::metadata(p).ok()?).into()
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reservation {
    /// The reservation file currently holds this many bytes.
    Held(u64),
    /// No reservation; the quota is checked against real free space.
    QuotaOnly(String),
}

#[derive(Clone, Debug)]
pub struct Location {
    pub dir: PathBuf,
    pub quota: u64,
    /// Bytes of pieces stored, plus uploads in progress.
    pub used: u64,
    pub reservation: Reservation,
    pub online: bool,
    /// When it went offline (Unix seconds), while it is.
    pub offline_since: Option<i64>,
    pub problem: Option<String>,
    /// See [`LocationConfig::marker`].
    pub marker: Option<String>,
    /// Offline because the folder there isn't this location's: the user may
    /// say that it is the right drive.
    pub other_drive: bool,
    /// See [`LocationConfig::make`].
    make: bool,
    /// See [`LocationConfig::id`].
    id: Option<String>,
}

impl Location {
    fn here(&self) -> bool {
        here(&self.dir, self.marker.as_deref(), self.make)
    }
}

/// One held piece: which location, and its size.
type IndexEntry = (usize, u64);

pub struct Locations {
    locs: Vec<Location>,
    index: HashMap<(String, u8), IndexEntry>,
    /// Replaced copies that couldn't be removed yet, by location: open in
    /// another program (Windows), or on a drive that is away.
    leftovers: Vec<(usize, String, u8)>,
}

impl Locations {
    /// Opens every location to store in it: only for the service, or while it
    /// is stopped or paused (it deletes interrupted uploads); to look at them,
    /// [`view`](Self::view). Scans the pieces and sets each reservation
    /// to `quota - used`. Never fails as a whole: a broken location is marked
    /// offline with the reason.
    pub fn open(cfgs: &[LocationConfig]) -> Self {
        let mut this = Self { locs: Vec::new(), index: HashMap::new(), leftovers: Vec::new() };
        for cfg in cfgs {
            let loc = this.open_one(cfg, this.locs.len());
            this.locs.push(loc);
        }
        this
    }

    /// The locations as they are on disk now, changing nothing: for pages and
    /// lists shown while the service uses them (security roadmap P12.12:
    /// opening them there deleted uploads in progress and resized the
    /// reservation under the service). A folder that is missing is offline,
    /// except `own`, the default one in the state folder, which the service
    /// makes when it first starts.
    pub fn view(cfgs: &[LocationConfig], own: &Path) -> Self {
        let mut this = Self { locs: Vec::new(), index: HashMap::new(), leftovers: Vec::new() };
        for (i, cfg) in cfgs.iter().enumerate() {
            let (marker, make) = (cfg.marker.as_deref(), cfg.make || cfg.path == own);
            let here = here(&cfg.path, marker, make);
            // What is wrong with a folder that isn't there, `scan` says.
            let found = if here || (marker.is_none() && !cfg.path.is_dir()) { scan(&cfg.path) } else { Err(not_connected(&cfg.path, marker)) };
            let pieces = match found {
                Err(e) if e.kind() == io::ErrorKind::NotFound && cfg.path == own => Ok(Vec::new()),
                r => r,
            };
            let mut loc = Location {
                dir: cfg.path.clone(),
                quota: cfg.bytes,
                used: 0,
                reservation: Reservation::QuotaOnly("no space set aside".into()),
                online: pieces.is_ok(),
                offline_since: None,
                problem: None,
                marker: cfg.marker.clone(),
                other_drive: cfg.path.is_dir() && !here,
                make,
                id: cfg.id.clone(),
            };
            match pieces {
                Ok(pieces) => {
                    for (key, len) in pieces {
                        loc.used += len;
                        this.index.insert(key, (i, len));
                    }
                    if let Ok(m) = fs::symlink_metadata(cfg.path.join(RESERVATION_FILE))
                        && m.is_file()
                    {
                        loc.reservation = Reservation::Held(m.len());
                    }
                }
                Err(e) => {
                    loc.problem = Some(format!("unavailable: {e}"));
                    loc.offline_since = Some(unix_now());
                }
            }
            this.locs.push(loc);
        }
        this
    }

    fn open_one(&mut self, cfg: &LocationConfig, i: usize) -> Location {
        let mut loc = Location {
            dir: cfg.path.clone(),
            quota: cfg.bytes,
            used: 0,
            reservation: Reservation::QuotaOnly(String::new()),
            online: false,
            offline_since: None,
            problem: None,
            marker: cfg.marker.clone(),
            other_drive: false,
            make: cfg.make,
            id: cfg.id.clone(),
        };
        loc.other_drive = cfg.path.is_dir() && !loc.here();
        let scanned = (|| -> io::Result<Vec<((String, u8), u64)>> {
            if cfg.make && cfg.marker.is_none() {
                fs::create_dir_all(&cfg.path)?;
            }
            if !here(&cfg.path, cfg.marker.as_deref(), cfg.make) {
                return Err(not_connected(&cfg.path, cfg.marker.as_deref()));
            }
            fs::create_dir_all(cfg.path.join(".tmp"))?;
            for t in fs::read_dir(cfg.path.join(".tmp"))? {
                let _ = fs::remove_file(t?.path()); // interrupted uploads
            }
            scan(&cfg.path)
        })();
        match scanned {
            Ok(pieces) => {
                for (key, len) in pieces {
                    loc.used += len;
                    self.index.insert(key, (i, len));
                }
                loc.online = true;
                loc.reservation = match set_reservation(&cfg.path, loc.quota.saturating_sub(loc.used)) {
                    Ok(n) => Reservation::Held(n),
                    Err(e) => {
                        let _ = fs::remove_file(cfg.path.join(RESERVATION_FILE));
                        Reservation::QuotaOnly(format!("couldn't reserve the space ({e}); using a quota instead"))
                    }
                };
            }
            Err(e) => {
                loc.problem = Some(format!("unavailable: {e}"));
                loc.offline_since = Some(unix_now());
            }
        }
        loc
    }

    pub fn locations(&self) -> &[Location] {
        &self.locs
    }

    /// Marks every location that is online, holds pieces and has no marker
    /// yet. One that holds none isn't marked here: before there were markers,
    /// an empty folder could have been made in place of an unplugged drive.
    /// `own`, the default location in the state folder, needs none. A marker
    /// that is there already is this drive's (the config lost it when the
    /// agent went back to an older version). Returns the ones marked, for the
    /// config: the file comes first, so a crash in between finds it again.
    pub fn mark(&mut self, own: &Path) -> Vec<(PathBuf, String)> {
        let mut new = Vec::new();
        let mut taken: Vec<String> = self.locs.iter().filter_map(|l| l.marker.clone()).collect();
        for l in self.locs.iter_mut().filter(|l| l.online && l.marker.is_none() && l.used > 0 && l.dir != own) {
            if in_place_of_a_drive(&l.dir, &disk_of) {
                continue;
            }
            // Not readable now: later.
            let Ok(there) = marker_in(&l.dir) else { continue };
            // Another location's drive: not this one's.
            if there.as_ref().is_some_and(|id| taken.contains(id)) {
                continue;
            }
            // Read-only, or full: later.
            if let Some(id) = there.or_else(|| write_marker_as(&l.dir, l.id.clone().unwrap_or_else(new_id)).ok()) {
                l.marker = Some(id.clone());
                taken.push(id.clone());
                new.push((l.dir.clone(), id));
            }
        }
        new
    }

    /// Space set on all locations, and of that on ones that are offline.
    pub fn shared(&self) -> (u64, u64) {
        let sum = |all: bool| self.locs.iter().filter(|l| all || !l.online).map(|l| l.quota).sum();
        (sum(true), sum(false))
    }

    /// What the coordinator is told of the shared space: the totals, and each
    /// drive. No drives when one has no ID yet or there are too many: then
    /// every loss counts as a fault, which gets the longer time.
    pub fn share(&self, lost_bytes: u64) -> ShareReport {
        let (set_bytes, away_bytes) = self.shared();
        let drive = |l: &Location| Some(ShareDrive { id: shown_id(l.id.as_ref()?), set_bytes: l.quota, away: !l.online });
        let drives = self.locs.iter().map(drive).collect::<Option<Vec<_>>>().unwrap_or_default();
        let mut r = ShareReport { set_bytes, away_bytes, lost_bytes, drives };
        if r.check_drives().is_err() {
            r.drives.clear();
        }
        r
    }

    /// Space this location can still take for new pieces.
    pub fn available(&self, i: usize) -> u64 {
        let l = &self.locs[i];
        if !l.online {
            return 0;
        }
        let left = l.quota.saturating_sub(l.used);
        match l.reservation {
            Reservation::Held(r) => r.min(left),
            Reservation::QuotaOnly(_) => {
                let disk = fs4::available_space(&l.dir).unwrap_or(0).saturating_sub(QUOTA_ONLY_MARGIN);
                left.min(disk)
            }
        }
    }

    pub fn free(&self) -> u64 {
        (0..self.locs.len()).map(|i| self.available(i)).sum()
    }

    pub fn used(&self) -> u64 {
        self.locs.iter().map(|l| l.used).sum()
    }

    /// Donated space on locations that are online.
    pub fn offered(&self) -> u64 {
        self.locs.iter().filter(|l| l.online).map(|l| l.quota).sum()
    }

    /// Since when a storage location has been offline (the earliest, if
    /// several are), for reconcile: pieces this device can't list may be there.
    pub fn offline_since(&self) -> Option<i64> {
        self.locs.iter().filter(|l| !l.online).map(|l| l.offline_since.unwrap_or_else(unix_now)).min()
    }

    /// Deletes every location's reservation file, giving the donated space
    /// back (the device has left the network). Pieces are left alone.
    pub fn release_reservations(&mut self) -> Vec<String> {
        let mut done = Vec::new();
        for l in &mut self.locs {
            // Another computer's drive in its place is left alone.
            if !l.here() {
                continue;
            }
            if fs::remove_file(l.dir.join(RESERVATION_FILE)).is_ok() {
                done.push(l.dir.display().to_string());
            }
            if l.marker.is_some() {
                let _ = fs::remove_file(l.dir.join(MARKER_FILE));
            }
            l.reservation = Reservation::QuotaOnly("released".into());
        }
        done
    }

    /// Held pieces on online locations, with where each should be on disk.
    pub fn inventory(&self) -> Vec<(String, u8, PathBuf)> {
        self.index
            .iter()
            .filter(|(_, (i, _))| self.locs[*i].online)
            .map(|((b, idx), (i, _))| (b.clone(), *idx, self.piece_path(*i, b, *idx)))
            .collect()
    }

    pub fn piece_path(&self, i: usize, block_id: &str, index: u8) -> PathBuf {
        self.locs[i].dir.join(block_id).join(format!("{index:02}.piece"))
    }

    pub fn tmp_dir(&self, i: usize) -> PathBuf {
        self.locs[i].dir.join(".tmp")
    }

    /// Where a held piece is. Errors if its location is offline.
    /// Where a piece is, `None` if not held. A piece on an offline location
    /// is an error of type [`LocationOffline`].
    pub fn locate(&self, block_id: &str, index: u8) -> Result<Option<(PathBuf, u64)>> {
        match self.index.get(&(block_id.to_string(), index)) {
            None => Ok(None),
            Some(&(i, len)) if self.locs[i].online => Ok(Some((self.piece_path(i, block_id, index), len))),
            Some(_) => Err(LocationOffline.into()),
        }
    }

    /// A held piece couldn't be read: its location as [`LocationOffline`] if
    /// that folder is gone now (a drive unplugged since the last refresh), so
    /// the failed read counts as unavailable, not missing.
    pub fn vanished(&self, block_id: &str, index: u8) -> Option<LocationOffline> {
        let &(i, _) = self.index.get(&(block_id.to_string(), index))?;
        (!self.locs[i].here()).then_some(LocationOffline)
    }

    /// Picks the location with most room for `n` bytes and frees that much of
    /// its reservation for the incoming piece. Undo with [`abort_store`].
    pub fn begin_store(&mut self, n: u64) -> Result<usize> {
        let Some(i) = (0..self.locs.len()).filter(|&i| self.available(i) >= n).max_by_key(|&i| self.available(i))
        else {
            bail!("no space: this device's donated space is full");
        };
        if let Reservation::Held(r) = self.locs[i].reservation {
            match set_reservation(&self.locs[i].dir, r - n) {
                Ok(_) => self.locs[i].reservation = Reservation::Held(r - n),
                // The reservation file vanished and the space is gone: fall
                // back to a quota and only go ahead if the disk has room.
                Err(e) => {
                    let _ = fs::remove_file(self.locs[i].dir.join(RESERVATION_FILE));
                    let msg = format!("reservation file couldn't be adjusted ({e}); using a quota instead");
                    self.locs[i].reservation = Reservation::QuotaOnly(msg.clone());
                    self.locs[i].problem = Some(msg);
                    if self.available(i) < n {
                        bail!("no space: the donated space on this device is no longer free");
                    }
                }
            }
        }
        self.locs[i].used += n;
        Ok(i)
    }

    pub fn abort_store(&mut self, i: usize, n: u64) {
        self.locs[i].used = self.locs[i].used.saturating_sub(n);
        self.grow(i, n);
    }

    /// Indexes a stored piece. One already indexed under the same address
    /// (stored twice, or replaced) gives its space back, and its file too if
    /// it was in another location; in the same one the new file replaced it
    /// (security audit run 2, R2-F3: a second copy used to stay charged).
    pub fn commit_store(&mut self, i: usize, block_id: &str, index: u8, n: u64) {
        let old = self.index.insert((block_id.to_string(), index), (i, n));
        if let Some((j, len)) = old {
            if j != i {
                self.leftovers.push((j, block_id.to_string(), index));
                self.clear_leftovers(j);
            }
            self.locs[j].used = self.locs[j].used.saturating_sub(len);
            self.grow(j, len);
        }
    }

    /// Removes the replaced copies in location `i`; what can't go yet is
    /// tried again at the next [`refresh`](Self::refresh). Left behind, one
    /// would be charged again and could be served instead of its replacement
    /// after a restart.
    fn clear_leftovers(&mut self, i: usize) {
        let all = std::mem::take(&mut self.leftovers);
        self.leftovers = all
            .into_iter()
            .filter(|(j, block, idx)| {
                // Stored here again since: that copy is the current one.
                if *j != i || self.index.get(&(block.clone(), *idx)).is_some_and(|(at, _)| at == j) {
                    return *j != i;
                }
                let path = self.piece_path(i, block, *idx);
                let gone = match fs::remove_file(&path) {
                    Ok(()) => true,
                    // Missing with its whole drive isn't gone.
                    Err(e) => e.kind() == io::ErrorKind::NotFound && self.locs[i].here(),
                };
                let _ = fs::remove_dir(path.parent().unwrap()); // only if now empty
                !gone
            })
            .collect();
    }

    /// Deletes a held piece and gives its space back to the reservation.
    /// Missing is fine.
    pub fn delete(&mut self, block_id: &str, index: u8) -> Result<()> {
        let Some((i, len)) = self.index.get(&(block_id.to_string(), index)).copied() else { return Ok(()) };
        if !self.locs[i].online {
            bail!("the storage location holding this piece is offline");
        }
        let path = self.piece_path(i, block_id, index);
        match fs::remove_file(&path) {
            Ok(()) => {}
            // Missing with its whole drive isn't deleted.
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.locs[i].here() => {
                bail!("the storage location holding this piece is offline")
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let _ = fs::remove_dir(path.parent().unwrap()); // only if now empty
        self.index.remove(&(block_id.to_string(), index));
        self.locs[i].used = self.locs[i].used.saturating_sub(len);
        self.grow(i, len);
        Ok(())
    }

    fn grow(&mut self, i: usize, n: u64) {
        if let Reservation::Held(r) = self.locs[i].reservation {
            let target = (r + n).min(self.locs[i].quota.saturating_sub(self.locs[i].used));
            match set_reservation(&self.locs[i].dir, target) {
                Ok(n) => self.locs[i].reservation = Reservation::Held(n),
                // The space was taken meanwhile (by the user's files): keep
                // the smaller reservation rather than fail the operation.
                Err(e) => self.locs[i].problem = Some(format!("couldn't grow the reservation back: {e}")),
            }
        }
    }

    /// Notices drives that disappeared, came back or changed places. Call
    /// before each check-in.
    pub fn refresh(&mut self, cfgs: &[LocationConfig]) -> Vec<String> {
        let mut events = Vec::new();
        // Where each is by now, and its ID: `cfgs` is from the start.
        let mut cfgs: Vec<_> = cfgs
            .iter()
            .zip(&self.locs)
            .map(|(c, l)| LocationConfig { path: l.dir.clone(), marker: c.marker.clone().or_else(|| l.marker.clone()), ..c.clone() })
            .collect();
        find_moved(&mut cfgs);
        for (i, cfg) in cfgs.iter().enumerate() {
            if self.locs[i].dir != cfg.path {
                events.push(format!("{}: this drive is at {} now", self.locs[i].dir.display(), cfg.path.display()));
                self.locs[i].dir = cfg.path.clone();
                self.locs[i].offline_since.get_or_insert_with(unix_now);
                self.locs[i].online = false; // opened again below
            }
            let marker = cfg.marker.clone();
            let present = here(&cfg.path, marker.as_deref(), self.locs[i].make);
            if present {
                self.clear_leftovers(i); // before a returning drive is scanned
            }
            if self.locs[i].online && !present {
                self.locs[i].online = false;
                self.locs[i].offline_since = Some(unix_now());
                self.locs[i].problem = Some(not_connected(&cfg.path, marker.as_deref()).to_string());
                self.locs[i].other_drive = cfg.path.is_dir();
                events.push(format!("{}: drive or folder disappeared; its pieces are unavailable", cfg.path.display()));
            } else if !self.locs[i].online && !present {
                self.locs[i].other_drive = cfg.path.is_dir();
                self.locs[i].problem = Some(not_connected(&cfg.path, marker.as_deref()).to_string());
            } else if !self.locs[i].online {
                self.index.retain(|_, (j, _)| *j != i);
                self.locs[i] = self.open_one(&LocationConfig { marker, ..cfg.clone() }, i);
                events.push(format!("{}: back online", cfg.path.display()));
            } else if self.locs[i].online
                && let Some(e) = self.check_reservation(i)
            {
                events.push(format!("{}: {e}", cfg.path.display()));
            }
        }
        events
    }

    /// Makes sure the reservation file is still there at the expected size
    /// (it may have been deleted or altered by the user or other software).
    /// Recreates it if possible; otherwise falls back to an honest quota. A
    /// quota-only location is upgraded back to a reservation once there's room.
    fn check_reservation(&mut self, i: usize) -> Option<String> {
        let path = self.locs[i].dir.join(RESERVATION_FILE);
        let target = self.locs[i].quota.saturating_sub(self.locs[i].used);
        match self.locs[i].reservation.clone() {
            Reservation::Held(r) => {
                let actual = fs::metadata(&path).ok().filter(|m| m.is_file()).map(|m| m.len());
                if actual == Some(r) {
                    return None;
                }
                let what = if actual.is_none() { "missing" } else { "the wrong size" };
                match set_reservation(&self.locs[i].dir, r) {
                    Ok(n) => {
                        self.locs[i].reservation = Reservation::Held(n);
                        let msg = format!("reservation file was {what}; recreated");
                        self.locs[i].problem = Some(msg.clone());
                        Some(msg)
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&path);
                        let msg = format!(
                            "reservation file was {what} and couldn't be recreated ({e}); using a quota against the disk's real free space"
                        );
                        self.locs[i].reservation = Reservation::QuotaOnly(msg.clone());
                        self.locs[i].problem = Some(msg.clone());
                        Some(msg)
                    }
                }
            }
            Reservation::QuotaOnly(why) if why != "drained" && why != "released" => {
                match set_reservation(&self.locs[i].dir, target) {
                    Ok(n) => {
                        self.locs[i].reservation = Reservation::Held(n);
                        self.locs[i].problem = None;
                        Some("space reserved again".into())
                    }
                    Err(_) => {
                        let _ = fs::remove_file(&path);
                        None
                    }
                }
            }
            Reservation::QuotaOnly(_) => None,
        }
    }

    /// Moves every piece out of location `from` into the others (the per-drive
    /// "leave properly"), then removes its reservation. Fails, moving
    /// nothing more, if the others run out of room.
    pub fn drain(&mut self, from: usize) -> Result<(usize, u64)> {
        let pieces: Vec<((String, u8), u64)> =
            self.index.iter().filter(|(_, (i, _))| *i == from).map(|(k, (_, n))| (k.clone(), *n)).collect();
        let (mut moved, mut bytes) = (0, 0);
        for ((block, idx), n) in pieces {
            let saved = self.locs[from].online;
            self.locs[from].online = false; // never pick the source as the target
            let to = self.begin_store(n);
            self.locs[from].online = saved;
            let to =
                to.map_err(|_| anyhow::anyhow!("not enough room elsewhere: only part of the data was moved before running out"))?;
            let (src, dst) = (self.piece_path(from, &block, idx), self.piece_path(to, &block, idx));
            let copied = fs::create_dir_all(dst.parent().unwrap())
                .and_then(|_| fs::copy(&src, &dst))
                .and_then(|c| if c == n { Ok(()) } else { Err(io::Error::other("short copy")) });
            if let Err(e) = copied {
                let _ = fs::remove_file(&dst);
                self.abort_store(to, n);
                bail!("moving data ({}/{idx}): {e}", crate::short(&block));
            }
            let _ = fs::remove_file(&src);
            let _ = fs::remove_dir(src.parent().unwrap());
            self.locs[from].used = self.locs[from].used.saturating_sub(n);
            // Its space at `from` is given back here, not by commit_store.
            self.index.remove(&(block.clone(), idx));
            self.commit_store(to, &block, idx, n);
            moved += 1;
            bytes += n;
        }
        if self.locs[from].here() {
            for f in [RESERVATION_FILE, MARKER_FILE] {
                let _ = fs::remove_file(self.locs[from].dir.join(f));
            }
        }
        self.locs[from].reservation = Reservation::QuotaOnly("drained".into());
        self.locs[from].quota = 0;
        Ok((moved, bytes))
    }
}

/// Pieces under `<dir>/<block>/<index>.piece`.
fn scan(dir: &Path) -> io::Result<Vec<((String, u8), u64)>> {
    let mut out = Vec::new();
    for block in fs::read_dir(dir)? {
        let block = block?;
        let name = block.file_name().to_string_lossy().into_owned();
        if !block.file_type()?.is_dir() || name.starts_with('.') {
            continue;
        }
        for p in fs::read_dir(block.path())? {
            let p = p?;
            let file = p.file_name().to_string_lossy().into_owned();
            if let Some(idx) = file.strip_suffix(".piece").and_then(|s| s.parse::<u8>().ok()) {
                out.push(((name.clone(), idx), p.metadata()?.len()));
            }
        }
    }
    Ok(out)
}

/// Makes the reservation file exactly `len` bytes, with the space really
/// allocated (not a sparse file). Returns `len`.
fn set_reservation(dir: &Path, len: u64) -> io::Result<u64> {
    let path = dir.join(RESERVATION_FILE);
    let f: File = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path)?;
    let current = f.metadata()?.len();
    if len < current {
        f.set_len(len)?;
    } else if len > current {
        preallocate(&f, len)?;
        f.set_len(len)?;
    }
    f.sync_all()?;
    check_allocated(&f, len)?;
    Ok(len)
}

#[cfg(not(target_os = "macos"))]
fn preallocate(f: &File, len: u64) -> io::Result<()> {
    fs4::FileExt::allocate(f, len)
}

/// fs4 (via rustix) asks APFS for contiguous space first, without
/// F_ALLOCATEALL. When the disk is busy that can succeed with only part of
/// the space allocated, and the rest of the file is left sparse. Ask for all
/// of it, contiguous or not: all-or-nothing.
#[cfg(target_os = "macos")]
fn preallocate(f: &File, len: u64) -> io::Result<()> {
    use std::os::unix::{fs::MetadataExt, io::AsRawFd};
    let have = f.metadata()?.blocks() * 512;
    if have >= len {
        return Ok(());
    }
    let mut store = libc::fstore_t {
        fst_flags: libc::F_ALLOCATEALL,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: libc::off_t::try_from(len - have).map_err(io::Error::other)?,
        fst_bytesalloc: 0,
    };
    // SAFETY: F_PREALLOCATE takes a pointer to an fstore_t that outlives the call.
    if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_PREALLOCATE, &mut store) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A reservation that is partly sparse reserves nothing for that part, so
/// treat it as a failure (the caller falls back to an honest quota).
#[cfg(unix)]
fn check_allocated(f: &File, len: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let have = f.metadata()?.blocks() * 512;
    if have < len {
        return Err(io::Error::other(format!("only {have} of {len} bytes could really be reserved")));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_allocated(_f: &File, _len: u64) -> io::Result<()> {
    Ok(())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path, bytes: u64) -> LocationConfig {
        LocationConfig::new(dir.to_path_buf(), bytes)
    }

    /// Bytes actually allocated on disk (catches sparse files).
    #[cfg(unix)]
    fn allocated(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).unwrap().blocks() * 512
    }

    fn put(l: &mut Locations, block: &str, idx: u8, n: u64) -> usize {
        let i = l.begin_store(n).unwrap();
        let p = l.piece_path(i, block, idx);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, vec![7u8; n as usize]).unwrap();
        l.commit_store(i, block, idx, n);
        i
    }

    #[test]
    fn reservation_takes_the_space_and_tracks_pieces() {
        let t = tempfile::tempdir().unwrap();
        let mut l = Locations::open(&[cfg(t.path(), 10_000_000)]);
        let res = t.path().join(RESERVATION_FILE);
        assert_eq!(l.locations()[0].reservation, Reservation::Held(10_000_000));
        assert_eq!(fs::metadata(&res).unwrap().len(), 10_000_000);
        #[cfg(unix)]
        assert!(allocated(&res) >= 10_000_000, "space must be really allocated, not sparse");

        put(&mut l, "aa", 0, 3_000_000);
        assert_eq!(fs::metadata(&res).unwrap().len(), 7_000_000, "storing a piece shrinks the reservation");
        assert_eq!((l.used(), l.free()), (3_000_000, 7_000_000));

        l.delete("aa", 0).unwrap();
        assert_eq!(fs::metadata(&res).unwrap().len(), 10_000_000, "deleting gives the space back");
        assert_eq!((l.used(), l.free()), (0, 10_000_000));
    }

    #[test]
    fn reopening_rebuilds_from_the_pieces_on_disk() {
        let t = tempfile::tempdir().unwrap();
        {
            let mut l = Locations::open(&[cfg(t.path(), 10_000_000)]);
            put(&mut l, "bb", 3, 4_000_000);
        }
        let l = Locations::open(&[cfg(t.path(), 10_000_000)]);
        assert_eq!(l.used(), 4_000_000);
        assert_eq!(fs::metadata(t.path().join(RESERVATION_FILE)).unwrap().len(), 6_000_000);
        assert!(l.locate("bb", 3).unwrap().is_some());
    }

    #[test]
    fn several_locations_add_up_and_the_roomiest_is_used() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut l = Locations::open(&[cfg(a.path(), 5_000_000), cfg(b.path(), 8_000_000)]);
        assert_eq!((l.offered(), l.free()), (13_000_000, 13_000_000));
        assert_eq!(put(&mut l, "cc", 0, 4_000_000), 1, "b had more room");
        assert_eq!(put(&mut l, "cc", 1, 4_000_000), 0, "now a has more room");
        assert!(l.begin_store(6_000_000).is_err(), "no single location has 6 MB left");
    }

    #[test]
    fn inventory_lists_online_pieces_and_offline_since_tracks_drives() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let bdir = b.path().join("drive");
        fs::create_dir(&bdir).unwrap();
        let cfgs = [cfg(a.path(), 10_000_000), cfg(&bdir, 10_000_000)];
        let mut l = Locations::open(&cfgs);
        assert_eq!(l.offline_since(), None);
        let i = put(&mut l, "aa", 0, 1000);
        let j = put(&mut l, "bb", 1, 1000);
        let mut inv = l.inventory();
        inv.sort();
        assert_eq!(inv.len(), 2);
        assert_eq!(inv[0].2, l.piece_path(i, "aa", 0));
        assert_eq!(inv[1].2, l.piece_path(j, "bb", 1));

        // The second drive disappears: its piece leaves the inventory and the
        // time it went offline is reported.
        let gone = if j == 1 { "bb" } else { "aa" };
        fs::rename(&bdir, b.path().join("away")).unwrap();
        l.refresh(&cfgs);
        let since = l.offline_since().expect("a location is offline");
        assert!((unix_now() - since).abs() < 5);
        assert!(l.inventory().iter().all(|(blk, _, _)| blk != gone));
        fs::rename(b.path().join("away"), &bdir).unwrap();
        l.refresh(&cfgs);
        assert_eq!(l.offline_since(), None);
        assert_eq!(l.inventory().len(), 2);
    }

    #[test]
    fn a_missing_drive_goes_offline_and_comes_back() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let cfgs = [cfg(a.path(), 5_000_000), cfg(&b.path().join("usb"), 5_000_000)];
        let mut l = Locations::open(&cfgs);
        let i = put(&mut l, "dd", 0, 1_000_000);
        let held = l.locs[i].dir.clone();
        let parked = b.path().join("parked");
        if held.ends_with("usb") {
            fs::rename(&held, &parked).unwrap(); // "unplug"
            // Before the next refresh it still looks online: a failed read
            // finds the folder gone.
            assert!(l.locate("dd", 0).unwrap().is_some());
            assert!(l.vanished("dd", 0).is_some());
            l.refresh(&cfgs);
            assert!(!l.locations()[1].online);
            assert_eq!(l.offered(), 5_000_000);
            let e = l.locate("dd", 0).unwrap_err();
            assert!(e.downcast_ref::<LocationOffline>().is_some(), "pieces on an offline drive are unavailable: {e}");
            fs::rename(&parked, &held).unwrap(); // "plug back in"
            l.refresh(&cfgs);
            assert!(l.locations()[1].online);
            assert!(l.locate("dd", 0).unwrap().is_some());
        }
    }

    /// An unplugged drive stays offline after the service restarts, whether
    /// its folder is gone or an empty one is in its place, and nothing is
    /// made or stored there (it would be on the system disk).
    #[test]
    fn an_unplugged_marked_drive_stays_offline_after_a_restart() {
        for empty_folder_left in [false, true] {
            let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (drive, parked) = (b.path().join("drive"), b.path().join("parked"));
            let mut cfgs = [cfg(a.path(), 5_000_000), cfg(&drive, 8_000_000)];
            let mut l = Locations::open(&cfgs);
            assert_eq!(put(&mut l, "dd", 0, 1_000_000), 1);
            let marked = l.mark(a.path());
            assert_eq!((marked.len(), &marked[0].0), (1, &drive), "the default location needs no marker");
            assert!(!a.path().join(MARKER_FILE).exists() && l.mark(a.path()).is_empty());
            assert_eq!(l.used(), 1_000_000, "the marker isn't a piece");
            cfgs[1].marker = Some(marked[0].1.clone());
            drop(l);
            fs::rename(&drive, &parked).unwrap(); // "unplug"
            if empty_folder_left {
                fs::create_dir(&drive).unwrap();
            }
            let mut l = Locations::open(&cfgs); // the service restarts
            assert!(!l.locations()[1].online, "empty folder left: {empty_folder_left}");
            assert_eq!((l.offered(), l.shared()), (5_000_000, (13_000_000, 8_000_000)));
            assert_eq!(Locations::view(&cfgs, a.path()).shared(), (13_000_000, 8_000_000));
            assert!(l.refresh(&cfgs).is_empty() && l.mark(a.path()).is_empty());
            assert_eq!(put(&mut l, "ee", 0, 1_000_000), 0, "stored on the drive that is there");
            assert_eq!(drive.exists(), empty_folder_left);
            assert!(!drive.exists() || fs::read_dir(&drive).unwrap().next().is_none(), "nothing written");
            if empty_folder_left {
                fs::remove_dir(&drive).unwrap();
            }
            fs::rename(&parked, &drive).unwrap(); // "plug back in"
            l.refresh(&cfgs);
            assert!(l.locations()[1].online && l.locate("dd", 0).unwrap().is_some());
            assert_eq!(l.shared(), (13_000_000, 0));
        }
    }

    /// The first start after the update, with the drive unplugged: it isn't
    /// marked yet, and its folder must be neither made nor marked, or the
    /// system disk would stand in for the drive for good.
    #[test]
    fn an_unmarked_missing_drive_is_not_made_or_marked() {
        let t = tempfile::tempdir().unwrap();
        let drive = t.path().join("drive");
        let saved = serde_json::json!({"path": drive, "bytes": 5_000_000});
        let cfgs: [LocationConfig; 1] = [serde_json::from_value(saved).unwrap()];
        let mut l = Locations::open(&cfgs);
        assert!(!l.locations()[0].online && l.mark(t.path()).is_empty());
        l.refresh(&cfgs);
        assert!(!drive.exists());
        // An empty folder in its place, as a mount point is: no version ever
        // used it, so the drive is away, now and after a restart.
        fs::create_dir(&drive).unwrap();
        l.refresh(&cfgs);
        for l in [&mut l, &mut Locations::open(&cfgs), &mut Locations::view(&cfgs, t.path())] {
            assert!(!l.locations()[0].online && l.locations()[0].other_drive && l.offline_since().is_some());
            assert!(l.locations()[0].problem.as_ref().unwrap().contains("empty") && l.mark(t.path()).is_empty() && l.begin_store(10).is_err());
        }
        assert_eq!(fs::read_dir(&drive).unwrap().count(), 0, "nothing written there");
        // The drive itself, as 0.2.50 left it.
        fs::create_dir(drive.join(".tmp")).unwrap();
        l.refresh(&cfgs);
        assert!(l.locations()[0].online && l.mark(t.path()).is_empty());
        put(&mut l, "aa", 0, 1000);
        assert_eq!(l.mark(t.path())[0].0, drive, "with a piece in it, it gets one");
        // Unplugged before it was marked: the pieces are away, not lost.
        let mut l = Locations::open(&cfgs);
        fs::rename(&drive, t.path().join("away")).unwrap();
        fs::create_dir(&drive).unwrap();
        assert!(l.vanished("aa", 0).is_some() && l.delete("aa", 0).is_err());
        l.refresh(&cfgs);
        assert!(!l.locations()[0].online);
    }

    /// While running: the mount point stays behind, empty, when the drive
    /// goes. The pieces are away, not lost, and a delete isn't "done".
    #[test]
    fn an_empty_mount_point_is_an_unplugged_drive() {
        let t = tempfile::tempdir().unwrap();
        let (drive, parked) = (t.path().join("drive"), t.path().join("parked"));
        let cfgs = [cfg(&drive, 8_000_000)];
        let mut l = Locations::open(&cfgs);
        put(&mut l, "dd", 0, 1_000_000);
        l.mark(t.path());
        fs::rename(&drive, &parked).unwrap();
        fs::create_dir(&drive).unwrap();
        assert!(l.vanished("dd", 0).is_some());
        assert!(l.delete("dd", 0).is_err());
        l.refresh(&cfgs); // the config the service started with: not marked yet
        assert!(!l.locations()[0].online);
        fs::remove_dir(&drive).unwrap();
        fs::rename(&parked, &drive).unwrap();
        l.refresh(&cfgs);
        assert!(l.locations()[0].online);
        l.delete("dd", 0).unwrap();
    }

    /// Nothing that leaves this device names its folders.
    #[test]
    fn errors_for_others_hold_no_path() {
        let t = tempfile::tempdir().unwrap();
        let drive = t.path().join("drive of Jan");
        let cfgs = [cfg(&drive, 8_000_000)];
        let mut l = Locations::open(&cfgs);
        put(&mut l, "dd", 0, 1000);
        fs::rename(&drive, t.path().join("away")).unwrap();
        let early = l.vanished("dd", 0).unwrap().into();
        l.refresh(&cfgs);
        for e in [early, l.locate("dd", 0).unwrap_err()] {
            let said = said_outside(&e);
            assert!(said.contains("storage location") && said.contains("offline"), "the coordinator looks for these: {said}");
            assert!(!said.contains("Jan") && !said.contains('/'), "{said}");
        }
        for path in ["/home/jan/x: no access", r"C:\Users\Jan: no access"] {
            let e = anyhow::anyhow!("{path}").context("opening the piece");
            assert!(!said_outside(&e).to_lowercase().contains("jan"));
        }
        assert_eq!(said_outside(&anyhow::anyhow!("piece not held here")), "piece not held here");
    }

    /// Pieces don't make a folder the right drive: an older version may have
    /// left some on the system disk where the drive is mounted, and another
    /// computer's drive holds its own. Without this location's marker it is
    /// offline: nothing in it is counted, deleted, changed or added.
    #[test]
    fn another_folder_with_pieces_is_not_the_drive() {
        let t = tempfile::tempdir().unwrap();
        let (drive, parked) = (t.path().join("drive"), t.path().join("parked"));
        let mut cfgs = [cfg(&drive, 8_000_000)];
        let mut l = Locations::open(&cfgs);
        put(&mut l, "mine", 0, 1_000_000);
        cfgs[0].marker = Some(l.mark(t.path())[0].1.clone());
        for theirs_marked in [false, true] {
            fs::rename(&drive, &parked).unwrap();
            {
                let mut other = Locations::open(&[cfg(&drive, 5_000_000)]);
                put(&mut other, "theirs", 3, 2_000_000);
                assert_eq!(theirs_marked, theirs_marked && !other.mark(t.path()).is_empty());
            }
            let before = |d: &Path| {
                let mut v: Vec<_> = fs::read_dir(d).unwrap().flatten().map(|e| (e.file_name(), e.metadata().unwrap().len())).collect();
                v.sort();
                v
            };
            let was = before(&drive);
            // Noticed while running, and after a restart.
            l.refresh(&cfgs);
            let again = Locations::open(&cfgs);
            for l in [&l, &again] {
                assert!(!l.locations()[0].online && l.locations()[0].other_drive && l.offline_since().is_some());
                assert!(l.inventory().is_empty(), "nothing is reported as held or as gone");
            }
            assert!(l.delete("mine", 0).is_err() && l.locate("mine", 0).is_err());
            assert!(l.release_reservations().is_empty());
            assert_eq!(before(&drive), was);
            fs::remove_dir_all(&drive).unwrap();
            fs::rename(&parked, &drive).unwrap();
            l.refresh(&cfgs);
            assert!(l.locations()[0].online && !l.locations()[0].other_drive && l.locate("mine", 0).unwrap().is_some());
        }
    }

    /// Two drives of this computer that swapped drive letters: each is found
    /// by its ID and used where it is now, while running and after a restart.
    /// Also when only one of them is connected. Another computer's ID in a
    /// place still means offline.
    #[test]
    fn drives_of_this_computer_may_swap_places() {
        let t = tempfile::tempdir().unwrap();
        let at = |n: &str| t.path().join(n);
        let mv = |a: &str, b: &str| fs::rename(at(a), at(b)).unwrap();
        let mut cfgs = vec![cfg(&at("e"), 5_000_000), cfg(&at("f"), 8_000_000), cfg(&at("g"), 3_000_000)];
        for c in &mut cfgs {
            let mut one = Locations::open(std::slice::from_ref(c));
            put(&mut one, &format!("on-{}", c.path.file_name().unwrap().to_str().unwrap()), 1, c.bytes / 10);
            c.marker = Some(one.mark(t.path())[0].1.clone());
        }
        let mut st = crate::state::tests::cfg();
        (st.can_donate, st.locations) = (true, cfgs.clone());
        let st = crate::state::State::create(&at("state"), st, &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        let mut l = Locations::open(&cfgs);
        let all_there = |l: &Locations, what: &str| {
            assert_eq!(l.shared(), (16_000_000, 0), "{what}: {:?}", l.locations());
            assert_eq!(l.used(), 1_600_000, "{what}");
            for n in ["on-e", "on-f", "on-g"] {
                let (p, _) = l.locate(n, 1).unwrap().unwrap();
                assert!(p.is_file(), "{what}: {}", p.display());
            }
        };
        // Two swap.
        for (a, b) in [("e", "x"), ("f", "e"), ("x", "f")] {
            mv(a, b);
        }
        l.refresh(&cfgs);
        all_there(&l, "two, running");
        all_there(&Locations::open(&st.donation_locations()), "two, restarted");
        all_there(&st.view_locations(), "two, looked at");
        // Each drive keeps the space set for it.
        assert_eq!(l.locations().iter().map(|l| (l.dir.clone(), l.quota)).collect::<Vec<_>>(), [(at("f"), 5_000_000), (at("e"), 8_000_000), (at("g"), 3_000_000)]);
        // Then all three change places.
        for (a, b) in [("e", "x"), ("g", "e"), ("f", "g"), ("x", "f")] {
            mv(a, b);
        }
        l.refresh(&cfgs);
        all_there(&l, "three, running");
        all_there(&Locations::open(&st.donation_locations()), "three, restarted");
        // Only the first drive is connected, at the third one's place.
        mv("e", "away1");
        mv("f", "away2");
        l.refresh(&cfgs);
        for l in [&l, &Locations::open(&st.donation_locations())] {
            assert_eq!(l.shared(), (16_000_000, 11_000_000), "{:?}", l.locations());
            assert!(l.locate("on-e", 1).unwrap().unwrap().0.is_file());
        }
        assert!(!at("e").exists() && !at("f").exists(), "nothing made in their places");
        // Another computer's drive in one of the places.
        fs::create_dir(at("f")).unwrap();
        write_marker(&at("f")).unwrap();
        l.refresh(&cfgs);
        for l in [&l, &Locations::open(&st.donation_locations())] {
            assert_eq!(l.shared().1, 11_000_000);
            assert!(l.locations().iter().any(|l| l.dir == at("f") && l.other_drive));
        }
        assert_eq!(fs::read_dir(at("f")).unwrap().count(), 1, "nothing written to it");
        // And no place in the settings changes for it.
        fs::create_dir(at("h")).unwrap();
        let mut two = [cfg(&at("f"), 1), cfg(&at("h"), 1)].map(|c| LocationConfig { marker: Some("ab".repeat(16)), ..c });
        two[1].marker = Some("cd".repeat(16));
        assert!(!find_moved(&mut two) && two[0].path == at("f"), "{two:?}");
    }

    /// A location that has no ID yet, with this computer's other drive in its
    /// place: that drive is used there. The one without an ID goes where that
    /// drive was, but never onto another computer's, and takes no other's ID.
    #[test]
    fn a_drive_without_an_id_never_takes_another_ones() {
        for foreign in [false, true] {
            let t = tempfile::tempdir().unwrap();
            let (a, b, x) = (t.path().join("a"), t.path().join("b"), t.path().join("x"));
            let mut cfgs = [cfg(&a, 5_000_000), cfg(&b, 8_000_000)];
            cfgs.iter_mut().for_each(|c| c.make = false);
            for (c, n) in cfgs.iter().zip(["on-a", "on-b"]) {
                let mut one = Locations::open(&[cfg(&c.path, c.bytes)]);
                put(&mut one, n, 1, 100_000);
            }
            cfgs[0].marker = Some(write_marker(&a).unwrap());
            for (from, to) in [(&a, &x), (&b, &a), (&x, &b)] {
                fs::rename(from, to).unwrap();
            }
            let theirs = foreign.then(|| write_marker(&a).unwrap());
            let mut now = cfgs.to_vec();
            assert_eq!(find_moved(&mut now), !foreign);
            let mut l = Locations::open(&now);
            let marked = l.mark(t.path());
            assert!(marked.iter().all(|(_, id)| Some(id) != cfgs[0].marker.as_ref() && Some(id) != theirs.as_ref()), "{marked:?}");
            if !foreign {
                assert_eq!((l.shared(), l.locations()[0].dir.clone(), marked.len()), ((13_000_000, 0), b, 1));
                assert!(l.locate("on-a", 1).unwrap().is_some() && l.locate("on-b", 1).unwrap().is_some());
            }
        }
    }

    /// The marker can't be opened (another program has it): it isn't
    /// replaced, and nobody else's place.
    #[cfg(unix)]
    #[test]
    fn a_marker_that_cant_be_read_is_not_replaced() {
        use crate::state_file::tests::lock;
        let t = tempfile::tempdir().unwrap();
        let cfgs = [cfg(t.path(), 8_000_000)];
        let mut l = Locations::open(&cfgs);
        put(&mut l, "dd", 0, 1000);
        let id = write_marker(t.path()).unwrap();
        let file = t.path().join(MARKER_FILE);
        lock(&file, true);
        assert!(l.mark(Path::new("/own")).is_empty() && marker_in(t.path()).is_err());
        lock(&file, false);
        assert_eq!(read_marker(t.path()), Some(id.clone()));
        assert_eq!(l.mark(Path::new("/own"))[0].1, id);
    }

    /// The marker deleted by hand: offline until the user says it is right.
    /// Left properly, the marker goes with the reservation.
    #[test]
    fn a_deleted_marker_means_offline() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut c = cfg(b.path(), 8_000_000);
        let mut l = Locations::open(std::slice::from_ref(&c));
        put(&mut l, "dd", 0, 1_000_000);
        c.marker = Some(l.mark(a.path())[0].1.clone());
        assert_eq!(c.marker, read_marker(b.path()));
        fs::remove_file(b.path().join(MARKER_FILE)).unwrap();
        assert_eq!(l.refresh(std::slice::from_ref(&c)).len(), 1);
        assert!(!l.locations()[0].online && l.locations()[0].other_drive && l.mark(a.path()).is_empty());
        c.marker = Some(write_marker(b.path()).unwrap());
        let cfgs = [cfg(a.path(), 9_000_000), c.clone()];
        let mut l = Locations::open(&cfgs);
        assert!(l.locations()[1].online);
        l.drain(1).unwrap();
        assert!(!b.path().join(MARKER_FILE).exists() && !b.path().join(RESERVATION_FILE).exists());
        // And when the device leaves the network.
        c.marker = Some(write_marker(b.path()).unwrap());
        let mut l = Locations::open(&[c]);
        assert_eq!(l.release_reservations().len(), 1);
        assert!(!b.path().join(MARKER_FILE).exists());
    }

    /// Only a folder for drives that is on the system disk is doubtful.
    #[test]
    fn a_mount_point_on_the_system_disk_is_not_marked() {
        let on = |p: &Path| Some(if p.starts_with("/mnt/usb") { 2 } else { 1 });
        let doubt = |p: &str| in_place_of_a_drive(Path::new(p), &on);
        // `/run` (and with it `/run/media`) is a disk of its own.
        let run = |p: &Path| Some(if p.starts_with("/run/media/jan/USB") { 3 } else if p.starts_with("/run") { 2 } else { 1 });
        assert!(in_place_of_a_drive(Path::new("/run/media/jan/OLD"), &run) && !in_place_of_a_drive(Path::new("/run/media/jan/USB"), &run));
        let whole = |p: &Path| Some(if p.starts_with("/mnt") { 2 } else { 1 });
        assert!(!in_place_of_a_drive(Path::new("/mnt/sparepact"), &whole), "a drive mounted at /mnt itself");
        assert!(doubt("/mnt/disk/sparepact") && doubt("/media/jan/STICK") && doubt("/Volumes/Backup"));
        assert!(!doubt("/mnt/usb/sparepact"), "a real drive");
        assert!(!doubt("/home/jan/share") && !doubt("/srv/sparepact"));
        assert!(!in_place_of_a_drive(Path::new("/mnt/disk"), &|_| None), "not known: as elsewhere");
    }

    /// The state folder of 0.2.50, updated with the drive connected and
    /// with it unplugged.
    #[test]
    fn an_update_from_0_2_50() {
        for connected in [true, false] {
            let t = tempfile::tempdir().unwrap();
            let (state, drive, away) = (t.path().join("state"), t.path().join("drive"), t.path().join("away"));
            let pieces = state.join("pieces");
            fs::create_dir_all(&pieces).unwrap();
            // As 0.2.50 left it: pieces in both places, no markers.
            {
                let mut l = Locations::open(&[cfg(&pieces, 3_000_000), cfg(&drive, 8_000_000)]);
                assert_eq!(put(&mut l, "dd", 0, 1_000_000), 1);
            }
            let json = serde_json::json!({
                "coordinator": "http://c", "account_id": "a", "device_id": "d", "name": "n", "can_backup": true, "can_donate": true,
                "offered_bytes": 11_000_000, "repair_duty": true, "locations": [
                    {"path": pieces, "bytes": 3_000_000}, {"path": drive, "bytes": 8_000_000}]
            });
            fs::write(state.join("config.json"), json.to_string()).unwrap();
            if !connected {
                fs::rename(&drive, &away).unwrap();
            }
            let st = crate::state::State::load(&state).unwrap();
            let mut l = Locations::open(&st.donation_locations());
            assert_eq!((l.locations()[0].online, l.locations()[1].online), (true, connected));
            let marked = l.mark(&st.pieces_dir());
            assert_eq!(marked.len(), usize::from(connected), "only the real drive");
            assert_eq!(l.shared(), (11_000_000, if connected { 0 } else { 8_000_000 }));
            if !connected {
                assert!(!drive.exists());
                fs::rename(&away, &drive).unwrap();
                l.refresh(&st.donation_locations());
                assert_eq!(l.mark(&st.pieces_dir()).len(), 1, "once it is back");
            }
            assert!(l.locate("dd", 0).unwrap().is_some());
        }
    }

    /// Every drive is reported under an ID of its own that stays the same:
    /// from the first start after the update from 0.2.50, over restarts, at
    /// another path, swapped with another one, when the marker is written
    /// later, and when 0.2.50 saved the settings in between.
    #[test]
    fn a_drive_keeps_its_id() {
        use crate::{donate::{LocationChange, change}, state::State};
        let t = tempfile::tempdir().unwrap();
        let at = |n: &str| t.path().join(n);
        let dir = at("state");
        fs::create_dir_all(dir.join("pieces")).unwrap();
        // As 0.2.50 left it: a used drive, and one that holds nothing yet.
        for (d, n) in [("a", 1), ("b", 0)] {
            let mut l = Locations::open(&[cfg(&at(d), 5_000_000)]);
            if n > 0 {
                put(&mut l, "aa", 0, 1000);
            }
        }
        let json = |locations: serde_json::Value| {
            serde_json::json!({"coordinator": "http://c", "account_id": "a", "device_id": "d", "name": "n", "can_backup": true, "can_donate": true,
                "offered_bytes": 11_000_000, "repair_duty": true, "locations": locations})
        };
        let places = serde_json::json!([{"path": dir.join("pieces"), "bytes": 3_000_000}, {"path": at("a"), "bytes": 5_000_000}, {"path": at("b"), "bytes": 6_000_000}]);
        fs::write(dir.join("config.json"), json(places).to_string()).unwrap();
        // One start of the service; by size, as the drives are told apart here.
        let start = || {
            let st = State::load(&dir).unwrap();
            st.name_drives().unwrap();
            let st = State::load(&dir).unwrap();
            let mut l = Locations::open(&st.donation_locations());
            st.save_moved_locations().unwrap();
            for (p, id) in l.mark(&st.pieces_dir()) {
                st.update_saved_config(|c| c.locations.iter_mut().filter(|l| l.path == p).for_each(|l| l.marker = Some(id.clone()))).unwrap();
            }
            let r = l.share(0);
            assert_eq!((r.check_drives(), r.set_bytes), (Ok(()), 14_000_000));
            let view = State::load(&dir).unwrap().view_locations().share(0);
            assert_eq!(view, r, "the pages see the same");
            r.drives.into_iter().map(|d| (d.set_bytes, (d.id, d.away))).collect::<std::collections::BTreeMap<_, _>>()
        };
        let first = start();
        assert!(first.values().all(|(_, away)| !away));
        let raw = fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(first.values().all(|(id, _)| !raw.contains(id.as_str())), "not the ID itself");
        assert_eq!(start(), first, "a restart");
        // The empty one gets a piece, and with it a marker.
        fs::create_dir_all(at("b/bb")).unwrap();
        fs::write(at("b/bb/01.piece"), [1; 10]).unwrap();
        assert_eq!(start(), first);
        assert!(read_marker(&at("b")).is_some());
        assert_eq!(start(), first, "marked by now");
        for (a, b) in [("a", "x"), ("b", "a"), ("x", "b")] {
            fs::rename(at(a), at(b)).unwrap();
        }
        assert_eq!(start(), first, "swapped");
        // Away, and back somewhere else.
        fs::rename(at("b"), at("c")).unwrap();
        let away = start();
        assert_eq!(away[&5_000_000], (first[&5_000_000].0.clone(), true));
        change(&mut State::load(&dir).unwrap(), LocationChange::Add { path: at("c"), gb: 1.0 }).unwrap();
        assert_eq!(start(), first, "back at another path");
        // 0.2.50 drops what it doesn't know from the settings.
        let mut c: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("config.json")).unwrap()).unwrap();
        for l in c["locations"].as_array_mut().unwrap() {
            let l = l.as_object_mut().unwrap();
            l.remove("id");
            l.remove("marker");
        }
        fs::write(dir.join("config.json"), c.to_string()).unwrap();
        let again = start();
        assert_eq!((&again[&5_000_000], &again[&6_000_000]), (&first[&5_000_000], &first[&6_000_000]), "known by their markers");

        // Given up while it was away, and added again later: the same drive.
        fs::rename(at("c"), at("x")).unwrap();
        let mut st = State::load(&dir).unwrap();
        change(&mut st, LocationChange::Remove { path: at("c") }).unwrap();
        fs::rename(at("x"), at("c")).unwrap();
        change(&mut st, LocationChange::Add { path: at("c"), gb: 0.005 }).unwrap();
        assert_eq!(start()[&5_000_000], first[&5_000_000]);
        // Removed properly, its marker goes too: a new one.
        change(&mut st, LocationChange::Remove { path: at("c") }).unwrap();
        change(&mut st, LocationChange::Add { path: at("c"), gb: 0.005 }).unwrap();
        assert_ne!(start()[&5_000_000].0, first[&5_000_000].0);
    }

    /// The default location isn't in the settings: it has an ID all the same.
    /// Without IDs, or with more than 64 drives, only the totals are sent.
    #[test]
    fn the_default_location_and_too_many() {
        let t = tempfile::tempdir().unwrap();
        let config = crate::state::Config { can_donate: true, offered_bytes: 1_000_000, ..crate::state::tests::cfg() };
        let dir = t.path().join("state");
        let st = crate::state::State::create(&dir, config, &sparepact_protocol::auth::DeviceKey::generate(), None).unwrap();
        assert!(st.view_locations().share(0).drives.is_empty(), "not named yet");
        let share = || {
            crate::state::State::load(&dir).unwrap().name_drives().unwrap();
            crate::state::State::load(&dir).unwrap().view_locations().share(7)
        };
        let r = share();
        assert_eq!((r.drives.len(), r.lost_bytes, share()), (1, 7, r.clone()));
        assert!(crate::state::State::load(&dir).unwrap().config.locations.is_empty(), "the state folder may move");
        // With a second drive it is written down, as the same one.
        let mut st = crate::state::State::load(&dir).unwrap();
        crate::donate::change(&mut st, crate::donate::LocationChange::Add { path: t.path().join("usb"), gb: 0.002 }).unwrap();
        let two = share();
        assert!(two.drives.len() == 2 && two.drives.contains(&r.drives[0]), "{two:?}");

        let mut many: Vec<_> = (0..65).map(|i| cfg(&t.path().join(format!("d{i}")), 10)).collect();
        assert!(name(&mut many) && !name(&mut many));
        assert_eq!(Locations::view(&many[..64], t.path()).share(0).drives.len(), 64);
        let r = Locations::view(&many, t.path()).share(0);
        assert_eq!((r.drives.len(), r.set_bytes), (0, 650));
        many[1].id = many[0].id.clone();
        assert!(name(&mut many) && many[0].id != many[1].id, "a copied entry");
    }

    #[test]
    fn draining_moves_pieces_to_the_other_locations() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut l = Locations::open(&[cfg(a.path(), 5_000_000), cfg(b.path(), 9_000_000)]);
        for idx in 0..2 {
            assert_eq!(put(&mut l, "ee", idx, 2_000_000), 1);
        }
        let (moved, bytes) = l.drain(1).unwrap();
        assert_eq!((moved, bytes), (2, 4_000_000));
        let (p, _) = l.locate("ee", 0).unwrap().unwrap();
        assert!(p.starts_with(a.path()), "moved to the other drive");
        assert!(!b.path().join(RESERVATION_FILE).exists());
        assert_eq!(fs::metadata(a.path().join(RESERVATION_FILE)).unwrap().len(), 1_000_000);
    }

    /// R2-F3, inverted: a piece stored a second time (two full uploads at
    /// once used to be both charged, and the copy in another location left
    /// behind) leaves one copy, charged once, after reopening and deleting.
    #[test]
    fn storing_a_held_piece_again_keeps_one_copy_charged_once() {
        // The same location: the second file replaced the first.
        let t = tempfile::tempdir().unwrap();
        let mut l = Locations::open(&[cfg(t.path(), 10_000_000)]);
        put(&mut l, "hh", 2, 1_000_000);
        put(&mut l, "hh", 2, 1_000_000);
        assert_eq!((l.used(), l.free()), (1_000_000, 9_000_000), "charged once");
        assert_eq!(fs::metadata(t.path().join(RESERVATION_FILE)).unwrap().len(), 9_000_000);

        // Two locations: the second copy lands in the other one.
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let cfgs = [cfg(a.path(), 5_000_000), cfg(b.path(), 5_000_000)];
        let mut l = Locations::open(&cfgs);
        let first = put(&mut l, "ii", 4, 1_000_000);
        let second = put(&mut l, "ii", 4, 1_000_000);
        assert_ne!(first, second, "the roomier location took the second copy");
        assert_eq!(l.used(), 1_000_000, "charged once");
        assert_eq!((l.locations()[first].used, l.locations()[second].used), (0, 1_000_000));
        assert!(!l.piece_path(first, "ii", 4).exists(), "the first copy is gone, not orphaned");
        assert_eq!(l.inventory().len(), 1);
        let reopened = Locations::open(&cfgs);
        assert_eq!(reopened.used(), 1_000_000, "nothing extra on disk");
        drop(reopened);
        let mut l = Locations::open(&cfgs);
        l.delete("ii", 4).unwrap();
        assert_eq!(l.used(), 0);
        assert_eq!(Locations::open(&cfgs).used(), 0, "no copy left behind");
    }

    /// A piece stored again while the drive with its old copy is away: the
    /// old copy goes when the drive is back.
    #[test]
    fn a_returning_drive_does_not_bring_back_a_replaced_piece() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (held, parked) = (b.path().join("drive"), b.path().join("parked"));
        fs::create_dir(&held).unwrap();
        let cfgs = [cfg(a.path(), 5_000_000), cfg(&held, 6_000_000)];
        for noticed in [true, false] {
            let mut l = Locations::open(&cfgs);
            assert_eq!(put(&mut l, "rr", 1, 1_000_000), 1);
            fs::rename(&held, &parked).unwrap(); // "unplug"
            if noticed {
                l.refresh(&cfgs);
            } else {
                l.locs[1].quota = 0; // full, so the new copy goes elsewhere
            }
            assert_eq!(put(&mut l, "rr", 1, 1_000_000), 0);
            fs::rename(&parked, &held).unwrap(); // "plug back in"
            l.refresh(&cfgs);
            assert!(!l.piece_path(1, "rr", 1).exists(), "noticed {noticed}: the old copy is removed");
            assert_eq!(l.index.get(&("rr".to_string(), 1)), Some(&(0, 1_000_000)), "noticed {noticed}");
            let mut l = Locations::open(&cfgs);
            assert_eq!(l.used(), 1_000_000, "noticed {noticed}: charged once");
            l.delete("rr", 1).unwrap();
        }
    }

    /// A replaced copy waiting to be removed isn't, if the piece has since
    /// been stored in that place again.
    #[test]
    fn a_leftover_that_is_current_again_is_kept() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let cfgs = [cfg(a.path(), 5_000_000), cfg(b.path(), 5_000_000)];
        let mut l = Locations::open(&cfgs);
        let i = put(&mut l, "cc", 1, 1_000_000);
        l.leftovers.push((i, "cc".into(), 1));
        l.refresh(&cfgs);
        assert!(l.piece_path(i, "cc", 1).exists() && l.leftovers.is_empty());
    }

    /// Windows only: the old copy may be open while a new one lands in
    /// another location (the agent serving it, or another program).
    #[cfg(windows)]
    #[test]
    fn an_open_old_copy_does_not_come_back() {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_WRITE: u32 = 1 | 2; // FILE_SHARE_READ | FILE_SHARE_WRITE: no deleting
        for share in [None, Some(READ_WRITE)] {
            let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let cfgs = [cfg(a.path(), 5_000_000), cfg(b.path(), 5_000_000)];
            let mut l = Locations::open(&cfgs);
            let first = put(&mut l, "oo", 4, 1_000_000);
            let old = l.piece_path(first, "oo", 4);
            let mut o = OpenOptions::new();
            o.read(true);
            if let Some(s) = share {
                o.share_mode(s);
            }
            let held = o.open(&old).unwrap();
            let second = put(&mut l, "oo", 4, 1_000_000);
            assert_ne!(first, second);
            assert_eq!(old.exists(), share.is_some(), "share {share:?}: only a handle that forbids it stops the removal");
            drop(held);
            l.refresh(&cfgs);
            assert!(!old.exists(), "share {share:?}: removed at the next check-in");
            drop(l);
            let l = Locations::open(&cfgs);
            assert_eq!(l.used(), 1_000_000, "share {share:?}: one copy");
        }
    }

    #[test]
    fn a_deleted_reservation_file_is_noticed_and_recreated() {
        let t = tempfile::tempdir().unwrap();
        let cfgs = [cfg(t.path(), 10_000_000)];
        let mut l = Locations::open(&cfgs);
        put(&mut l, "ff", 0, 2_000_000);
        let res = t.path().join(RESERVATION_FILE);
        fs::remove_file(&res).unwrap();
        let events = l.refresh(&cfgs);
        assert!(events[0].contains("missing; recreated"), "{events:?}");
        assert_eq!(fs::metadata(&res).unwrap().len(), 8_000_000);
        #[cfg(unix)]
        assert!(allocated(&res) >= 8_000_000);
        assert!(l.refresh(&cfgs).is_empty(), "nothing to report once fixed");
    }

    #[test]
    fn if_the_space_is_gone_it_falls_back_honestly_and_recovers_later() {
        let t = tempfile::tempdir().unwrap();
        let cfgs = [cfg(t.path(), 10_000_000)];
        let mut l = Locations::open(&cfgs);
        let res = t.path().join(RESERVATION_FILE);
        // Something replaces the file with a folder: the reservation can't
        // be recreated (stands in for "the space was used up meanwhile").
        fs::remove_file(&res).unwrap();
        fs::create_dir(&res).unwrap();
        let events = l.refresh(&cfgs);
        assert!(events[0].contains("couldn't be recreated"), "{events:?}");
        assert!(matches!(l.locations()[0].reservation, Reservation::QuotaOnly(_)));
        let disk = fs4::available_space(t.path()).unwrap().saturating_sub(QUOTA_ONLY_MARGIN);
        assert!(l.free() <= disk.min(10_000_000), "free is honest");
        // Once the obstacle is gone, the reservation comes back by itself.
        fs::remove_dir(&res).unwrap();
        let events = l.refresh(&cfgs);
        assert_eq!(events, vec![format!("{}: space reserved again", t.path().display())]);
        assert_eq!(l.locations()[0].reservation, Reservation::Held(10_000_000));
    }

    #[test]
    fn storing_survives_a_vanished_reservation_file() {
        let t = tempfile::tempdir().unwrap();
        let mut l = Locations::open(&[cfg(t.path(), 10_000_000)]);
        let res = t.path().join(RESERVATION_FILE);
        fs::remove_file(&res).unwrap();
        fs::create_dir(&res).unwrap(); // can't be recreated
        put(&mut l, "gg", 1, 1_000_000); // still stored, under a quota
        assert!(matches!(l.locations()[0].reservation, Reservation::QuotaOnly(_)));
        assert!(l.locate("gg", 1).unwrap().is_some());
    }

    #[test]
    fn too_big_to_reserve_falls_back_to_a_quota() {
        let t = tempfile::tempdir().unwrap();
        let l = Locations::open(&[cfg(t.path(), 1 << 50)]); // a petabyte
        assert!(matches!(l.locations()[0].reservation, Reservation::QuotaOnly(_)));
        assert!(!t.path().join(RESERVATION_FILE).exists());
        // Tests running in parallel share the disk and may claim space between
        // the two readings, so allow some slack: the point is that the
        // petabyte offered is never promised.
        let disk = fs4::available_space(t.path()).unwrap();
        let slack = 200_000_000;
        assert!(l.free() <= (disk + slack).saturating_sub(QUOTA_ONLY_MARGIN), "never promise more than the disk has");
    }
}

/// The storage location holding a piece is offline (e.g. an unplugged
/// drive): the piece can't be read now, but isn't known to be gone. Storage
/// checks report this as `unavailable` (availability, not lost data).
#[derive(Debug)]
pub struct LocationOffline;

/// An error in words that may leave this device. File errors can name
/// folders, and with them the user: anything with a path in it is said in
/// general, and in full only in this device's own log.
pub fn said_outside(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    if text.contains(['/', '\\']) {
        tracing::warn!("told another device only that something went wrong here: {text}");
        return "something went wrong on this device (its own log says what)".into();
    }
    text
}

impl std::fmt::Display for LocationOffline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No path: this goes to the coordinator, which looks for these words,
        // and to other members' devices (roadmap P16.1).
        f.write_str("the storage location holding this piece is offline")
    }
}

impl std::error::Error for LocationOffline {}

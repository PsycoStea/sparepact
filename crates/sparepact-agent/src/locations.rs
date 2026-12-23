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

pub const RESERVATION_FILE: &str = "sparepact-reserved.bin";
/// Without a reservation, keep at least this much of the disk free for the user.
pub const QUOTA_ONLY_MARGIN: u64 = 1_000_000_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocationConfig {
    pub path: PathBuf,
    /// Bytes donated at this location.
    pub bytes: u64,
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
            let pieces = match scan(&cfg.path) {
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
        };
        let scanned = (|| -> io::Result<Vec<((String, u8), u64)>> {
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
            if fs::remove_file(l.dir.join(RESERVATION_FILE)).is_ok() {
                done.push(l.dir.display().to_string());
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
            Some(&(i, _)) => Err(LocationOffline(self.locs[i].dir.clone()).into()),
        }
    }

    /// A held piece couldn't be read: its location as [`LocationOffline`] if
    /// that folder is gone now (a drive unplugged since the last refresh), so
    /// the failed read counts as unavailable, not missing.
    pub fn vanished(&self, block_id: &str, index: u8) -> Option<LocationOffline> {
        let &(i, _) = self.index.get(&(block_id.to_string(), index))?;
        (!self.locs[i].dir.is_dir()).then(|| LocationOffline(self.locs[i].dir.clone()))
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
                    Err(e) => e.kind() == io::ErrorKind::NotFound && self.locs[i].dir.is_dir(),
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

    /// Notices drives that disappeared or came back. Call before each check-in.
    pub fn refresh(&mut self, cfgs: &[LocationConfig]) -> Vec<String> {
        let mut events = Vec::new();
        for (i, cfg) in cfgs.iter().enumerate().take(self.locs.len()) {
            let present = cfg.path.is_dir();
            if present {
                self.clear_leftovers(i); // before a returning drive is scanned
            }
            if self.locs[i].online && !present {
                self.locs[i].online = false;
                self.locs[i].offline_since = Some(unix_now());
                self.locs[i].problem = Some("drive or folder disappeared".into());
                events.push(format!("{}: drive or folder disappeared; its pieces are unavailable", cfg.path.display()));
            } else if !self.locs[i].online && present {
                self.index.retain(|_, (j, _)| *j != i);
                self.locs[i] = self.open_one(cfg, i);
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
                bail!("moving data ({}/{idx}): {e}", &block[..8.min(block.len())]);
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
        let _ = fs::remove_file(self.locs[from].dir.join(RESERVATION_FILE));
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
        LocationConfig { path: dir.to_path_buf(), bytes }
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
pub struct LocationOffline(pub PathBuf);

impl std::fmt::Display for LocationOffline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the storage location holding this piece is offline ({})", self.0.display())
    }
}

impl std::error::Error for LocationOffline {}

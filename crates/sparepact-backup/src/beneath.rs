//! Files and folders below one folder, reached without ever following a
//! link there (security audit run 5, R5-F3, F5, F6; roadmap P12.4-P12.8).
//!
//! A backup reads, and a restore writes, folders another user of the computer
//! may be able to rename things in. By path, a name checked one moment can be
//! a link to somewhere else the next. Here every step below the top folder is
//! opened relative to its open parent and refuses links; a folder or file the
//! caller has met before must also still be the same one ([`Id`]).
//!
//! The top folder is the user's own choice: a link there, or above it, is
//! followed once, when it's opened.
//!
//! The rules are here; `sys` has each system's calls, which take an open
//! folder and one name in it.

use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::{Component, Path, PathBuf},
    rc::Rc,
    time::SystemTime,
};

#[cfg(unix)]
#[path = "beneath/unix.rs"]
mod sys;
#[cfg(windows)]
#[path = "beneath/windows.rs"]
mod sys;

#[cfg(windows)]
pub(crate) use sys::{index_and_change_time, set_attributes};
#[cfg(all(test, windows))]
pub(crate) use sys::tests::junction;
pub(crate) use sys::{Id, renumbers};

/// Folders kept open along the path last used. Deeper ones are opened each
/// time: macOS allows a process 256 open files by default.
const KEPT: usize = 32;

/// The name isn't the file or folder it was any more (or it's a link now).
#[derive(Debug)]
pub(crate) struct Swapped;

impl std::fmt::Display for Swapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("something else took its name meanwhile (links are never followed), so it was left alone")
    }
}

impl std::error::Error for Swapped {}

fn swapped() -> io::Error {
    io::Error::other(Swapped)
}

pub(crate) fn is_swapped(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Swapped>())
}

/// Another user can have done this to a file or folder met before: swapped
/// it, moved it away, or put one there this user can't open. Not a fault of
/// the disk, so the rest can carry on.
pub(crate) fn taken_away(e: &io::Error) -> bool {
    is_swapped(e) || matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied)
}

pub(crate) struct Beneath {
    root: PathBuf,
    top: Rc<File>,
    /// The open folders from the top to the one last used.
    open: RefCell<Vec<(OsString, Rc<File>)>>,
    /// Folders met so far.
    ids: RefCell<HashMap<PathBuf, Id>>,
}

impl Beneath {
    pub(crate) fn new(root: &Path) -> io::Result<Self> {
        let top = Rc::new(sys::open_top(root)?);
        Ok(Self { root: root.to_path_buf(), top, open: RefCell::default(), ids: RefCell::default() })
    }

    /// The folder at `path` (the top, or below it), open. The first time, it
    /// is remembered; from then on it must be that folder.
    pub(crate) fn dir(&self, path: &Path) -> io::Result<Rc<File>> {
        let parts = self.parts(path)?;
        let mut open = self.open.borrow_mut();
        let same = open.iter().zip(&parts).take_while(|((a, _), b)| a == *b).count();
        open.truncate(same);
        let mut at = open.last().map_or_else(|| self.top.clone(), |(_, f)| f.clone());
        let mut full: PathBuf = self.root.clone();
        full.extend(&parts[..same]);
        for (depth, name) in parts.iter().enumerate().skip(same) {
            full.push(name);
            let f = sys::open_dir(&at, name, false)?;
            let id = Id::of(&f)?;
            let known = *self.ids.borrow_mut().entry(full.clone()).or_insert(id);
            check(&f, known, id)?;
            at = Rc::new(f);
            if open.len() == depth && depth < KEPT {
                open.push((name.clone(), at.clone()));
            }
        }
        Ok(at)
    }

    /// The folder at `path`, below the top, open for setting its time and
    /// permissions. It must be the one met before.
    pub(crate) fn dir_to_set(&self, path: &Path) -> io::Result<File> {
        let known = Id::of(&*self.dir(path)?)?;
        let (d, name) = self.parent(path)?;
        let f = sys::open_dir(&d, name, true)?;
        check(&f, known, Id::of(&f)?)?;
        Ok(f)
    }

    /// Done with the folder at `path`: forgets which one it was.
    pub(crate) fn forget(&self, path: &Path) {
        self.ids.borrow_mut().remove(path);
    }

    /// The names in the folder `dir`, and whether each is a folder.
    pub(crate) fn list(&self, dir: &Path) -> io::Result<Vec<(OsString, bool)>> {
        sys::list(&*self.dir(dir)?)
    }

    /// Opens the plain file at `path`, to read or to read and write.
    pub(crate) fn file(&self, path: &Path, write: bool) -> io::Result<File> {
        let (d, name) = self.parent(path)?;
        sys::open_file(&d, name, write)
    }

    /// [`file`](Self::file), if it's still the file `id`.
    pub(crate) fn same_file(&self, path: &Path, id: Id, write: bool) -> io::Result<File> {
        let f = self.file(path, write)?;
        check(&f, id, Id::of(&f)?)?;
        Ok(f)
    }

    /// Whether the file or folder at `path` is `id`, whatever its
    /// permissions are. A link never is.
    pub(crate) fn is(&self, path: &Path, id: Id) -> io::Result<bool> {
        let (d, name) = self.parent(path)?;
        Ok(sys::id_at(&d, name)?.is_some_and(|now| still(&d, id, now)))
    }

    /// Makes a new file, readable only by this user until its permissions
    /// are set. A name that's there already is an error. (On Windows it has
    /// the folder's permissions from the start, which are also its last.)
    pub(crate) fn create_file(&self, path: &Path) -> io::Result<File> {
        let (d, name) = self.parent(path)?;
        sys::create_file(&d, name, true)
    }

    /// Makes a new file with this user's usual permissions.
    pub(crate) fn create_usual(&self, path: &Path) -> io::Result<File> {
        let (d, name) = self.parent(path)?;
        sys::create_file(&d, name, false)
    }

    /// Makes a folder, open only to this user until its permissions are set
    /// (Windows: as for a file), and says which one it is.
    pub(crate) fn create_dir(&self, path: &Path) -> io::Result<Id> {
        let (d, name) = self.parent(path)?;
        sys::create_dir(&d, name, true)?;
        self.forget(path);
        let new = self.dir(path)?;
        // Between the two calls it could have been swapped for another
        // user's folder (FAT and such show one owner for everything).
        if !sys::mine(&new)? && !renumbers(&new) {
            self.forget(path);
            return Err(swapped());
        }
        Id::of(&new)
    }

    /// The permissions a new file and a new folder get in the top folder
    /// (the umask, or the folder's default ACL), found by making one of each.
    #[cfg(unix)]
    pub(crate) fn usual_modes(&self) -> io::Result<(u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let probe = self.root.join(format!(".sparepact-probe-{:016x}", u64::from_le_bytes(sparepact_core::keys::random_bytes::<8>())));
        let f = self.create_usual(&probe)?.metadata();
        self.remove(&probe, false)?;
        let (top, name) = self.parent(&probe)?;
        sys::create_dir(&top, name, false)?;
        let d = self.dir(&probe).and_then(|d| d.metadata());
        self.open.borrow_mut().clear();
        self.forget(&probe);
        self.remove(&probe, true)?;
        Ok((f?.mode() & 0o7777, d?.mode() & 0o7777))
    }

    /// Windows has no such permissions, and nothing asks there.
    #[cfg(windows)]
    pub(crate) fn usual_modes(&self) -> io::Result<(u32, u32)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn remove(&self, path: &Path, dir: bool) -> io::Result<()> {
        let (d, name) = self.parent(path)?;
        sys::remove(&d, name, dir)
    }

    /// Renames the file `from`, which is `id`, over `to`. Neither is followed
    /// if it's a link. Unix renames by name, so another file could take the
    /// name `from` just before: what arrived is compared, and reported.
    pub(crate) fn replace(&self, from: &Path, to: &Path, id: Id) -> io::Result<()> {
        let ((fd, f), (td, t)) = (self.parent(from)?, self.parent(to)?);
        sys::replace((&fd, f), (&td, t), id)?;
        if self.is(to, id)? { Ok(()) } else { Err(io::Error::other("another file took the verified copy's name meanwhile")) }
    }

    /// Makes a link at `path`; `dir`: it points at a folder, which only
    /// Windows asks. A name that's there already is an error.
    pub(crate) fn symlink(&self, target: &Path, path: &Path, dir: bool) -> io::Result<()> {
        let (d, name) = self.parent(path)?;
        sys::symlink(target, &d, name, path, dir)
    }

    /// Where the link at `path` points. An error if it isn't a link.
    pub(crate) fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        let (d, name) = self.parent(path)?;
        sys::read_link(&d, name)
    }

    /// Sets the modified time of what's at `path` itself, never of what a
    /// link there points at.
    pub(crate) fn set_link_time(&self, path: &Path, t: SystemTime) -> io::Result<()> {
        let (d, name) = self.parent(path)?;
        sys::set_link_time(&d, name, t)
    }

    fn parent<'p>(&self, path: &'p Path) -> io::Result<(Rc<File>, &'p OsStr)> {
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        Ok((self.dir(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?, name))
    }

    /// The names from the top folder down to `path`.
    fn parts(&self, path: &Path) -> io::Result<Vec<OsString>> {
        let rel = path.strip_prefix(&self.root).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        rel.components()
            .map(|c| match c {
                Component::Normal(n) => Ok(n.to_os_string()),
                _ => Err(io::ErrorKind::InvalidInput.into()),
            })
            .collect()
    }
}

fn check(f: &File, known: Id, now: Id) -> io::Result<()> {
    if still(f, known, now) { Ok(()) } else { Err(swapped()) }
}

/// `now` is the file or folder `known`; `f` is on the same disk. On disks that number their files anew
/// as they go, only "not a link" is known (they hold no links either).
fn still(f: &File, known: Id, now: Id) -> bool {
    known == now || renumbers(f)
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        io::{Read, Write},
        os::unix::fs::{PermissionsExt, symlink},
    };

    use super::*;

    fn names(b: &Beneath, d: &Path) -> Vec<(String, bool)> {
        let mut v: Vec<_> = b.list(d).unwrap().into_iter().map(|(n, d)| (n.into_string().unwrap(), d)).collect();
        v.sort();
        v
    }

    #[test]
    fn a_link_below_the_top_is_never_followed_and_one_at_the_top_is() {
        let t = tempfile::tempdir().unwrap();
        let (real, out) = (t.path().join("real"), t.path().join("outside"));
        fs::create_dir_all(real.join("a/b")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("secret"), b"s").unwrap();
        symlink(&out, real.join("a/link")).unwrap();
        symlink(out.join("secret"), real.join("a/flink")).unwrap();
        symlink(&real, t.path().join("top")).unwrap();
        let top = t.path().join("top");
        let b = Beneath::new(&top).unwrap();
        assert_eq!(names(&b, &top.join("a")), [("b".into(), true), ("flink".into(), false), ("link".into(), false)]);
        for e in [
            b.dir(&top.join("a/link")).map(drop).unwrap_err(),
            b.file(&top.join("a/link/secret"), false).map(drop).unwrap_err(),
            b.file(&top.join("a/flink"), true).map(drop).unwrap_err(),
            b.create_file(&top.join("a/link/new")).map(drop).unwrap_err(),
        ] {
            assert!(is_swapped(&e), "{e}");
        }
        assert_eq!(b.read_link(&top.join("a/flink")).unwrap(), out.join("secret"));
        assert!(b.dir(&top.join("a/../..")).is_err() && b.dir(t.path()).is_err(), "never above the top");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn a_folder_or_file_met_before_must_still_be_the_same_one() {
        let t = tempfile::tempdir().unwrap();
        let top = t.path();
        for d in ["one", "two"] {
            fs::create_dir(top.join(d)).unwrap();
            fs::write(top.join(d).join("f"), d).unwrap();
        }
        let b = Beneath::new(top).unwrap();
        b.dir(&top.join("one")).unwrap();
        b.dir(&top.join("two")).unwrap(); // "one" isn't kept open any more
        let id = Id::of(&b.file(&top.join("two/f"), false).unwrap()).unwrap();
        fs::rename(top.join("one"), top.join("old")).unwrap();
        fs::rename(top.join("two"), top.join("one")).unwrap();
        assert!(is_swapped(&b.dir(&top.join("one")).unwrap_err()));
        b.forget(&top.join("one"));
        let mut s = String::new();
        b.same_file(&top.join("one/f"), id, false).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "two");
        fs::rename(top.join("old/f"), top.join("one/f")).unwrap();
        assert!(is_swapped(&b.same_file(&top.join("one/f"), id, false).unwrap_err()));
    }

    /// Below the folders kept open, each step is still checked.
    #[test]
    fn a_folder_swapped_far_down_is_noticed() {
        let t = tempfile::tempdir().unwrap();
        let mut p = t.path().to_path_buf();
        let mut all = Vec::new();
        for i in 0..KEPT + 10 {
            p.push(format!("d{i}"));
            fs::create_dir(&p).unwrap();
            all.push(p.clone());
        }
        fs::write(p.join("f"), "x").unwrap();
        let b = Beneath::new(t.path()).unwrap();
        b.file(&p.join("f"), false).unwrap();
        assert!(b.open.borrow().len() <= KEPT);
        let mid = &all[KEPT + 4];
        fs::rename(mid, t.path().join("aside")).unwrap();
        std::os::unix::fs::symlink(t.path().join("aside"), mid).unwrap();
        assert!(is_swapped(&b.file(&p.join("f"), false).unwrap_err()), "a link");
        fs::remove_file(mid).unwrap();
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("f"), "x").unwrap();
        assert!(is_swapped(&b.file(&p.join("f"), false).unwrap_err()), "another folder");
    }

    #[test]
    fn is_tells_a_file_from_another_whatever_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let (a, other) = (t.path().join("a"), t.path().join("b"));
        let b = Beneath::new(t.path()).unwrap();
        let id = Id::of(&b.create_file(&a).unwrap()).unwrap();
        b.create_file(&other).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o0)).unwrap();
        assert!(b.is(&a, id).unwrap());
        assert!(!b.is(&other, id).unwrap());
        std::os::unix::fs::symlink(&a, t.path().join("l")).unwrap();
        assert!(!b.is(&t.path().join("l"), id).unwrap());
        assert_eq!(b.is(&t.path().join("none"), id).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn new_entries_are_private_and_never_replace_anything() {
        let t = tempfile::tempdir().unwrap();
        let top = t.path();
        let b = Beneath::new(top).unwrap();
        b.create_dir(&top.join("d")).unwrap();
        b.create_file(&top.join("d/f")).unwrap().write_all(b"x").unwrap();
        let mode = |p: &str| fs::metadata(top.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!((mode("d"), mode("d/f")), (0o700, 0o600));
        assert_eq!(b.create_dir(&top.join("d")).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(b.create_file(&top.join("d/f")).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        // The usual permissions, as std makes them, and nothing left behind.
        fs::write(top.join("uf"), b"").unwrap();
        fs::create_dir(top.join("ud")).unwrap();
        assert_eq!(b.usual_modes().unwrap(), (mode("uf"), mode("ud")));
        assert_eq!(names(&b, top), [("d".into(), true), ("ud".into(), true), ("uf".into(), false)]);
    }

    #[test]
    fn a_pipe_is_refused_without_waiting_for_its_other_end() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("pipe");
        let c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str())).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let b = Beneath::new(t.path()).unwrap();
        assert!(is_swapped(&b.file(&p, false).unwrap_err()));
    }

    #[test]
    fn deep_folders_keep_few_files_open() {
        let t = tempfile::tempdir().unwrap();
        let mut p = t.path().to_path_buf();
        let b = Beneath::new(t.path()).unwrap();
        for i in 0..100 {
            p.push(format!("d{i}"));
            b.create_dir(&p).unwrap();
        }
        b.create_file(&p.join("f")).unwrap();
        assert_eq!(b.open.borrow().len(), KEPT);
        assert_eq!(names(&b, &p), [("f".into(), false)]);
        b.dir(t.path()).unwrap();
        assert!(b.open.borrow().is_empty());
        assert!(b.file(&p.join("f"), false).is_ok());
    }
}

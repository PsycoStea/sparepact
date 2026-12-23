//! The Unix calls of [`Beneath`](super::Beneath).

use std::{
    ffi::{CString, OsStr, OsString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, ffi::OsStringExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use super::swapped;

/// Which file or folder this is. The owner too: a deleted file's number is
/// given out again, perhaps to another user's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Id {
    dev: u64,
    ino: u64,
    uid: u32,
}

impl Id {
    pub(crate) fn of(f: &File) -> io::Result<Id> {
        let m = f.metadata()?;
        Ok(Id { dev: m.dev(), ino: m.ino(), uid: m.uid() })
    }
}

pub(super) fn open_top(root: &Path) -> io::Result<File> {
    let f = File::open(root)?;
    if f.metadata()?.is_dir() { Ok(f) } else { Err(io::Error::from_raw_os_error(libc::ENOTDIR)) }
}

/// (`_set`: to set its time and permissions, which any handle can here.)
pub(super) fn open_dir(at: &File, name: &OsStr, _set: bool) -> io::Result<File> {
    open_at(at, name, libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(|e| match e.raw_os_error() {
        Some(libc::ENOTDIR | libc::ELOOP) => swapped(),
        _ => e,
    })
}

pub(super) fn list(d: &File) -> io::Result<Vec<(OsString, bool)>> {
    // Opened anew: reading a folder moves its handle's position.
    let fresh = open_at(d, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    read_names(fresh, d)
}

pub(super) fn open_file(at: &File, name: &OsStr, write: bool) -> io::Result<File> {
    // O_NONBLOCK: opening a named pipe would wait for its other end. It
    // changes nothing for the plain files let through below.
    let how = if write { libc::O_RDWR } else { libc::O_RDONLY };
    let f = open_at(at, name, how | libc::O_NONBLOCK, 0).map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP | libc::EISDIR | libc::ENXIO) => swapped(),
        _ => e,
    })?;
    if !f.metadata()?.is_file() {
        return Err(swapped());
    }
    Ok(f)
}

/// What's called `name`, without opening it. `None`: a link.
pub(super) fn id_at(at: &File, name: &OsStr) -> io::Result<Option<Id>> {
    let c = c(name)?;
    // SAFETY: all zeroes is a valid stat; the call fills it in.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: an open folder, a NUL-terminated name and a stat.
    done(unsafe { libc::fstatat(at.as_raw_fd(), c.as_ptr(), &mut s, libc::AT_SYMLINK_NOFOLLOW) })?;
    #[allow(clippy::unnecessary_cast)] // their sizes differ by system
    let id = Id { dev: s.st_dev as u64, ino: s.st_ino as u64, uid: s.st_uid };
    Ok((s.st_mode & libc::S_IFMT != libc::S_IFLNK).then_some(id))
}

pub(super) fn create_file(at: &File, name: &OsStr, private: bool) -> io::Result<File> {
    open_at(at, name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, if private { 0o600 } else { 0o666 })
}

pub(super) fn create_dir(at: &File, name: &OsStr, private: bool) -> io::Result<()> {
    let c = c(name)?;
    // SAFETY: an open folder and a NUL-terminated name, alive for the call.
    done(unsafe { libc::mkdirat(at.as_raw_fd(), c.as_ptr(), if private { 0o700 } else { 0o777 }) })
}

/// This user owns it.
pub(super) fn mine(f: &File) -> io::Result<bool> {
    // SAFETY: no arguments, can't fail.
    Ok(f.metadata()?.uid() == unsafe { libc::geteuid() })
}

pub(super) fn remove(at: &File, name: &OsStr, dir: bool) -> io::Result<()> {
    let c = c(name)?;
    // SAFETY: as in `create_dir`.
    done(unsafe { libc::unlinkat(at.as_raw_fd(), c.as_ptr(), if dir { libc::AT_REMOVEDIR } else { 0 }) })
}

pub(super) fn replace(from: (&File, &OsStr), to: (&File, &OsStr), _: Id) -> io::Result<()> {
    let (f, t) = (c(from.1)?, c(to.1)?);
    // SAFETY: as in `create_dir`, twice.
    done(unsafe { libc::renameat(from.0.as_raw_fd(), f.as_ptr(), to.0.as_raw_fd(), t.as_ptr()) })
}

pub(super) fn symlink(target: &Path, at: &File, name: &OsStr, _: &Path, _: bool) -> io::Result<()> {
    let (t, n) = (c(target.as_os_str())?, c(name)?);
    // SAFETY: as in `create_dir`, with two names.
    done(unsafe { libc::symlinkat(t.as_ptr(), at.as_raw_fd(), n.as_ptr()) })
}

pub(super) fn read_link(at: &File, name: &OsStr) -> io::Result<PathBuf> {
    let c = c(name)?;
    let mut buf = vec![0u8; 1024];
    loop {
        // SAFETY: `buf` is valid for its length; the rest as in `create_dir`.
        let n = unsafe { libc::readlinkat(at.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(OsString::from_vec(buf).into());
        }
        buf.resize(buf.len() * 2, 0); // perhaps cut off
    }
}

pub(super) fn set_link_time(at: &File, name: &OsStr, t: SystemTime) -> io::Result<()> {
    let (sec, nsec) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
        Err(e) => {
            let d = e.duration();
            match d.subsec_nanos() {
                0 => (-(d.as_secs() as i64), 0),
                n => (-(d.as_secs() as i64) - 1, 1_000_000_000 - i64::from(n)),
            }
        }
    };
    let times = [
        libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
        libc::timespec { tv_sec: sec as libc::time_t, tv_nsec: nsec as _ },
    ];
    let c = c(name)?;
    // SAFETY: as in `create_dir`; `times` is two timespecs.
    done(unsafe { libc::utimensat(at.as_raw_fd(), c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })
}

/// FAT, exFAT, FUSE and SMB: a file's number can change while nothing
/// happened to it.
#[cfg(target_os = "macos")]
pub(crate) fn renumbers(f: &File) -> bool {
    // SAFETY: all zeroes is a valid statfs; the call fills it in.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open file and a statfs, alive for the call.
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut s) } != 0 {
        return false;
    }
    let name: Vec<u8> = s.f_fstypename.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    matches!(name.as_slice(), b"msdos" | b"exfat" | b"smbfs" | b"macfuse" | b"osxfuse" | b"fusefs")
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn renumbers(f: &File) -> bool {
    // SAFETY: all zeroes is a valid statfs; the call fills it in.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open file and a statfs, alive for the call.
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut s) } != 0 {
        return false;
    }
    // MSDOS, EXFAT, FUSE, CIFS, SMB2.
    matches!(s.f_type as u32, 0x4d44 | 0x2011_bab0 | 0x6573_5546 | 0xff53_4d42 | 0xfe53_4d42)
}

fn c(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn done(r: libc::c_int) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn open_at(dir: &File, name: &OsStr, how: libc::c_int, mode: libc::c_uint) -> io::Result<File> {
    let c = c(name)?;
    loop {
        // SAFETY: an open folder and a NUL-terminated name, alive for the call.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), how | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode) };
        if fd >= 0 {
            // SAFETY: just opened, owned by nothing else.
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Reads the folder `d` to its end. `at` is the same folder, for asking
/// about a name whose kind the listing doesn't say.
fn read_names(d: File, at: &File) -> io::Result<Vec<(OsString, bool)>> {
    use std::os::fd::IntoRawFd;
    struct Dir(*mut libc::DIR);
    impl Drop for Dir {
        fn drop(&mut self) {
            // SAFETY: from fdopendir, closed once.
            unsafe { libc::closedir(self.0) };
        }
    }
    let fd = d.into_raw_fd();
    // SAFETY: `fd` is an open folder; on success the DIR owns it.
    let p = unsafe { libc::fdopendir(fd) };
    if p.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: still ours.
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(e);
    }
    let dir = Dir(p);
    let mut out = Vec::new();
    loop {
        // The end and an error both give null: only errno tells them apart.
        // SAFETY: this thread's errno; `dir` is open.
        let e = unsafe {
            *errno() = 0;
            libc::readdir(dir.0)
        };
        if e.is_null() {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(0) { Ok(out) } else { Err(err) };
        }
        // SAFETY: a record of the listing, valid until the next readdir; its
        // name is NUL-terminated.
        let (name, kind) = unsafe { (std::ffi::CStr::from_ptr((*e).d_name.as_ptr()), (*e).d_type) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let is_dir = match kind {
            libc::DT_DIR => true,
            libc::DT_UNKNOWN => {
                // SAFETY: all zeroes is a valid stat; the call fills it in.
                let mut s: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: an open folder, a NUL-terminated name and a stat.
                unsafe { libc::fstatat(at.as_raw_fd(), name.as_ptr(), &mut s, libc::AT_SYMLINK_NOFOLLOW) == 0 && s.st_mode & libc::S_IFMT == libc::S_IFDIR }
            }
            _ => false,
        };
        out.push((OsStr::from_bytes(name.to_bytes()).to_os_string(), is_dir));
    }
}

#[cfg(target_os = "macos")]
unsafe fn errno() -> *mut libc::c_int {
    // SAFETY: always valid for the calling thread.
    unsafe { libc::__error() }
}

#[cfg(not(target_os = "macos"))]
unsafe fn errno() -> *mut libc::c_int {
    // SAFETY: always valid for the calling thread.
    unsafe { libc::__errno_location() }
}


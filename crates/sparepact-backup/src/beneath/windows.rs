//! The Windows calls of [`Beneath`](super::Beneath): `NtCreateFile`, the one
//! that opens a name relative to an open folder.

use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::SystemTime,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
            FileRenameInformation, FileRenameInformationEx, NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_FILE_IS_A_DIRECTORY,
            STATUS_NOT_A_DIRECTORY, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_WRITE_ATTRIBUTES, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo, FileFullDirectoryInfo,
            FileFullDirectoryRestartInfo, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            GetVolumeInformationByHandleW, SYNCHRONIZE, SetFileInformationByHandle,
        },
        System::{
            IO::{DeviceIoControl, IO_STATUS_BLOCK},
            Ioctl::FSCTL_GET_REPARSE_POINT,
        },
    },
};

use super::swapped;

/// Read, write and delete: never in another program's way.
const SHARE_ALL: u32 = 7;
/// The bit of a reparse tag that says it stands for another name: symbolic
/// links, junctions, WSL's links. Not set on OneDrive's or deduplicated files.
const NAME_SURROGATE: u32 = 0x2000_0000;

/// Which file or folder this is. NTFS doesn't give a deleted file's ID out
/// again (it holds a counter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Id {
    volume: u64,
    file: u128,
}

impl Id {
    pub(crate) fn of(f: &File) -> io::Result<Id> {
        if let Ok(i) = get::<FILE_ID_INFO>(f, FileIdInfo) {
            return Ok(Id { volume: i.VolumeSerialNumber, file: u128::from_le_bytes(i.FileId.Identifier) });
        }
        // FAT and some shares have only the older call.
        let i = by_handle(f)?;
        Ok(Id { volume: i.dwVolumeSerialNumber.into(), file: index(&i).into() })
    }
}

/// The 64-bit file ID, as a folder's listing gives it, and the change time.
pub(crate) fn index_and_change_time(f: &File) -> io::Result<(u64, i64)> {
    Ok((index(&by_handle(f)?), get::<FILE_BASIC_INFO>(f, FileBasicInfo)?.ChangeTime))
}

fn index(i: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    u64::from(i.nFileIndexHigh) << 32 | u64::from(i.nFileIndexLow)
}

fn by_handle(f: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open file and a struct for the call to fill in.
    done(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) })?;
    Ok(i)
}

fn get<T: Default>(f: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut i = T::default();
    // SAFETY: each caller names the plain struct `T` that `class` fills in,
    // valid for its size.
    done(unsafe { GetFileInformationByHandleEx(f.as_raw_handle(), class, (&raw mut i).cast(), size_of::<T>() as u32) })?;
    Ok(i)
}

fn set<T>(f: &File, class: FILE_INFO_BY_HANDLE_CLASS, i: &T) -> io::Result<()> {
    // SAFETY: as in `get`, only read.
    done(unsafe { SetFileInformationByHandle(f.as_raw_handle(), class, (&raw const *i).cast(), size_of::<T>() as u32) })
}

fn done(ok: i32) -> io::Result<()> {
    if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn nt(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a plain number in and out.
    Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32))
}

/// One name, as the kernel takes it. Unlike the usual calls it doesn't tidy
/// names: a separator would leave the folder, a colon open a hidden stream.
fn wide(name: &OsStr) -> io::Result<Vec<u16>> {
    let w: Vec<u16> = name.encode_wide().collect();
    let bad = |c: &u16| [0, u16::from(b'\\'), u16::from(b'/'), u16::from(b':')].contains(c);
    if w.is_empty() || w.len() > 255 || w.iter().any(bad) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(w)
}

fn open_at(at: &File, name: &OsStr, access: u32, disposition: u32, options: u32) -> io::Result<File> {
    let mut w = wide(name)?;
    let bytes = (w.len() * 2) as u16;
    let name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: w.as_mut_ptr() };
    let about = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: at.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut h: HANDLE = null_mut();
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a local that outlives the call.
    let status = unsafe {
        NtCreateFile(
            &mut h,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &about,
            &mut io,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    // One kind was asked for and the other is there.
    if status == STATUS_NOT_A_DIRECTORY || status == STATUS_FILE_IS_A_DIRECTORY {
        return Err(swapped());
    }
    nt(status)?;
    // SAFETY: just opened, owned by nothing else.
    Ok(unsafe { File::from_raw_handle(h) })
}

/// The reparse tag, or 0.
fn tag(f: &File) -> io::Result<u32> {
    let i: FILE_ATTRIBUTE_TAG_INFO = get(f, FileAttributeTagInfo)?;
    Ok(if i.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 { i.ReparseTag } else { 0 })
}

/// Opens what's called `name` if it isn't a link.
fn open_no_link(at: &File, name: &OsStr, access: u32, kind: u32) -> io::Result<File> {
    let f = open_at(at, name, access, FILE_OPEN, kind | FILE_OPEN_REPARSE_POINT)?;
    match tag(&f)? {
        0 => Ok(f),
        t if t & NAME_SURROGATE != 0 => Err(swapped()),
        // A OneDrive, deduplicated or compressed file: its content comes
        // through the driver that knows the tag, so it's opened the usual
        // way. That would follow a link put there meanwhile, so it must be
        // the same file.
        _ => {
            let usual = open_at(at, name, access, FILE_OPEN, kind)?;
            if Id::of(&usual)? == Id::of(&f)? { Ok(usual) } else { Err(swapped()) }
        }
    }
}

pub(super) fn open_top(root: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    if f.metadata()?.is_dir() { Ok(f) } else { Err(io::ErrorKind::NotADirectory.into()) }
}

/// `set`: to set its time and attributes too.
pub(super) fn open_dir(at: &File, name: &OsStr, set: bool) -> io::Result<File> {
    open_no_link(at, name, FILE_LIST_DIRECTORY | if set { FILE_WRITE_ATTRIBUTES } else { 0 }, FILE_DIRECTORY_FILE)
}

pub(super) fn open_file(at: &File, name: &OsStr, write: bool) -> io::Result<File> {
    open_no_link(at, name, FILE_GENERIC_READ | if write { FILE_GENERIC_WRITE } else { 0 }, FILE_NON_DIRECTORY_FILE)
}

/// What's called `name`. `None`: a link.
pub(super) fn id_at(at: &File, name: &OsStr) -> io::Result<Option<Id>> {
    let f = open_at(at, name, 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT)?;
    if tag(&f)? & NAME_SURROGATE != 0 { Ok(None) } else { Id::of(&f).map(Some) }
}

/// (`_private`: a new file has the folder's permissions here.)
pub(super) fn create_file(at: &File, name: &OsStr, _private: bool) -> io::Result<File> {
    open_at(at, name, FILE_GENERIC_READ | FILE_GENERIC_WRITE, FILE_CREATE, FILE_NON_DIRECTORY_FILE)
}

pub(super) fn create_dir(at: &File, name: &OsStr, _private: bool) -> io::Result<()> {
    open_at(at, name, FILE_LIST_DIRECTORY, FILE_CREATE, FILE_DIRECTORY_FILE).map(drop)
}

/// Not asked here: a folder swapped in has permissions of its own, and gets
/// none of this restore's.
#[allow(clippy::unnecessary_wraps)]
pub(super) fn mine(_: &File) -> io::Result<bool> {
    Ok(true)
}

pub(super) fn remove(at: &File, name: &OsStr, dir: bool) -> io::Result<()> {
    let kind = if dir { FILE_DIRECTORY_FILE } else { FILE_NON_DIRECTORY_FILE };
    let f = open_at(at, name, DELETE, FILE_OPEN, kind | FILE_OPEN_REPARSE_POINT)?;
    set(&f, FileDispositionInfo, &FILE_DISPOSITION_INFO { DeleteFile: true })
}

/// Renames through the open file, so it's `id` that moves. Windows refuses
/// to replace a read-only file, which Linux and macOS don't: the user chose
/// to replace it, so the flag is cleared first, and put back if it fails.
pub(super) fn replace(from: (&File, &OsStr), to: (&File, &OsStr), id: Id) -> io::Result<()> {
    let f = open_at(from.0, from.1, DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT)?;
    super::check(&f, id, Id::of(&f)?)?;
    let Err(first) = rename(&f, to) else { return Ok(()) };
    let Ok(old) = open_at(to.0, to.1, FILE_WRITE_ATTRIBUTES, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT) else {
        return Err(first);
    };
    let had = old.metadata()?.file_attributes();
    if had & FILE_ATTRIBUTE_READONLY == 0 {
        return Err(first);
    }
    write_attributes(&old, had & !FILE_ATTRIBUTE_READONLY)?;
    // Its own open handle would stand in the way of the replace.
    drop(old);
    rename(&f, to).inspect_err(|_| {
        if let Ok(old) = open_at(to.0, to.1, FILE_WRITE_ATTRIBUTES, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT) {
            let _ = write_attributes(&old, had);
        }
    })
}

/// `FILE_RENAME_INFORMATION` up to its name.
#[repr(C)]
struct RenameHead {
    flags: u32,
    root: HANDLE,
    name_len: u32,
}
const RENAME_NAME: usize = std::mem::offset_of!(RenameHead, name_len) + 4;
const _: () = {
    use std::mem::offset_of;
    use windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_INFORMATION as I;
    assert!(offset_of!(I, RootDirectory) == offset_of!(RenameHead, root));
    assert!(offset_of!(I, FileNameLength) == offset_of!(RenameHead, name_len));
    assert!(offset_of!(I, FileName) == RENAME_NAME);
};

fn rename(f: &File, to: (&File, &OsStr)) -> io::Result<()> {
    let w = wide(to.1)?;
    let len = RENAME_NAME + w.len() * 2;
    let mut buf = vec![0u64; len.div_ceil(8).max(size_of::<RenameHead>().div_ceil(8))];
    let p = buf.as_mut_ptr().cast::<u8>();
    let go = |flags: u32, class| {
        let head = RenameHead { flags, root: to.0.as_raw_handle(), name_len: (w.len() * 2) as u32 };
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: `buf` is aligned and has room for the head and the name,
        // which start where the struct has them; it outlives the call.
        nt(unsafe {
            p.cast::<RenameHead>().write(head);
            p.add(RENAME_NAME).copy_from_nonoverlapping(w.as_ptr().cast(), w.len() * 2);
            NtSetInformationFile(f.as_raw_handle(), &mut io, p.cast(), len as u32, class)
        })
    };
    // 1: replace. If that's refused, 3: also a file others have open, as
    // long as they allow it (Windows 10 1709 and later, NTFS).
    go(1, FileRenameInformation).or_else(|e| go(3, FileRenameInformationEx).map_err(|_| e))
}

fn write_attributes(f: &File, attrs: u32) -> io::Result<()> {
    // Times of 0 are left alone; so would attributes of 0 be.
    let i = FILE_BASIC_INFO { FileAttributes: if attrs == 0 { FILE_ATTRIBUTE_NORMAL } else { attrs }, ..Default::default() };
    set(f, FileBasicInfo, &i)
}

/// Sets the attributes in `mask` to those in `want`, keeping the others.
pub(crate) fn set_attributes(f: &File, mask: u32, want: u32) -> io::Result<()> {
    let now = f.metadata()?.file_attributes();
    let new = (now & !mask) | want;
    if new == now { Ok(()) } else { write_attributes(f, new) }
}

/// Windows makes links only by path. `path`'s folder was just checked, and
/// afterwards the link must be in it.
pub(super) fn symlink(target: &Path, at: &File, name: &OsStr, path: &Path, dir: bool) -> io::Result<()> {
    if dir { std::os::windows::fs::symlink_dir(target, path) } else { std::os::windows::fs::symlink_file(target, path) }?;
    match read_link(at, name) {
        Ok(_) => Ok(()),
        Err(_) => Err(swapped()),
    }
}

pub(super) fn read_link(at: &File, name: &OsStr) -> io::Result<PathBuf> {
    let f = open_at(at, name, 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT)?;
    let mut buf = vec![0u8; 16 * 1024]; // the most a reparse point holds
    let mut got = 0;
    // SAFETY: `buf` is valid for its length; no overlapped call.
    done(unsafe {
        DeviceIoControl(f.as_raw_handle(), FSCTL_GET_REPARSE_POINT, null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut got, null_mut())
    })?;
    buf.truncate(got as usize);
    link_target(&buf).ok_or_else(|| io::Error::other("not a link this version can read"))
}

/// The target in a symbolic link's or junction's reparse data.
fn link_target(b: &[u8]) -> Option<PathBuf> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let names = match u32::from_le_bytes(b.get(..4)?.try_into().ok()?) {
        0xA000_000C => 20,
        0xA000_0003 => 16,
        _ => return None,
    };
    let (at, len) = (names + usize::from(u16_at(8)?), usize::from(u16_at(10)?));
    let mut w: Vec<u16> = b.get(at..at + len)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    // A full path is stored the kernel's way, `\??\C:\x`: `\\?\C:\x`.
    if w.starts_with(&[92, 63, 63, 92]) {
        w[1] = 92;
    }
    Some(OsString::from_wide(&w).into())
}

pub(super) fn set_link_time(at: &File, name: &OsStr, t: SystemTime) -> io::Result<()> {
    open_at(at, name, FILE_WRITE_ATTRIBUTES, FILE_OPEN, FILE_OPEN_REPARSE_POINT)?.set_modified(t)
}

/// The names in `d`, and whether each is a folder (a link to one isn't).
pub(super) fn list(d: &File) -> io::Result<Vec<(OsString, bool)>> {
    let mut buf = vec![0u64; 8 * 1024]; // 64 KiB, aligned for the records
    let bytes = buf.len() * 8;
    let mut out = Vec::new();
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: `buf` is valid for `bytes` bytes for the call.
        if let Err(e) = done(unsafe { GetFileInformationByHandleEx(d.as_raw_handle(), class, buf.as_mut_ptr().cast(), bytes as u32) }) {
            return if e.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) { Ok(out) } else { Err(e) };
        }
        class = FileFullDirectoryInfo;
        // SAFETY: plain bytes, the same allocation.
        let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes) };
        parse_names(raw, &mut out).ok_or_else(|| io::Error::other("the folder's listing doesn't add up"))?;
    }
}

const ATTRS: usize = 56;
const NAME_LEN: usize = 60;
/// For a reparse point, its tag.
const EA_SIZE: usize = 64;
const NAME: usize = 68;
const _: () = {
    use std::mem::offset_of;
    use windows_sys::Win32::Storage::FileSystem::FILE_FULL_DIR_INFO as I;
    assert!(offset_of!(I, NextEntryOffset) == 0);
    assert!(offset_of!(I, FileAttributes) == ATTRS);
    assert!(offset_of!(I, FileNameLength) == NAME_LEN);
    assert!(offset_of!(I, EaSize) == EA_SIZE);
    assert!(offset_of!(I, FileName) == NAME);
};

fn parse_names(buf: &[u8], out: &mut Vec<(OsString, bool)>) -> Option<()> {
    let u32_at = |o: usize| Some(u32::from_le_bytes(buf.get(o..o + 4)?.try_into().ok()?));
    let mut at = 0;
    loop {
        let (next, attrs, len, ea) = (u32_at(at)?, u32_at(at + ATTRS)?, u32_at(at + NAME_LEN)?, u32_at(at + EA_SIZE)?);
        let name: Vec<u16> =
            buf.get(at + NAME..at + NAME + len as usize)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let link = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && ea & NAME_SURROGATE != 0;
        if name != [46] && name != [46, 46] {
            out.push((OsString::from_wide(&name), attrs & FILE_ATTRIBUTE_DIRECTORY != 0 && !link));
        }
        if next == 0 {
            return Some(());
        }
        at += next as usize;
    }
}

/// Not NTFS or ReFS (FAT, exFAT, some shares): a file's ID can change while
/// nothing happened to it.
pub(crate) fn renumbers(f: &File) -> bool {
    let mut name = [0u16; 32];
    // SAFETY: `name` is valid for its length; the rest isn't asked for.
    let ok = unsafe {
        GetVolumeInformationByHandleW(f.as_raw_handle(), null_mut(), 0, null_mut(), null_mut(), null_mut(), name.as_mut_ptr(), name.len() as u32)
    };
    let name = String::from_utf16_lossy(&name);
    ok != 0 && !matches!(name.trim_end_matches('\0'), "NTFS" | "ReFS")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{fs, os::windows::fs::symlink_file};

    use super::{
        super::{Beneath, is_swapped},
        *,
    };

    /// Makes the junction `at`, pointing at the folder `to`.
    pub(crate) fn junction(to: &Path, at: &Path) {
        let plain = |p: &Path| p.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
        let out = std::process::Command::new("cmd").args(["/c", "mklink", "/J", &plain(at), &plain(to)]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    /// Links nobody has met before, so only the look at them tells.
    /// (Symbolic links need an elevated session or developer mode.)
    #[test]
    fn a_link_below_the_top_is_never_followed_and_one_at_the_top_is() {
        let t = tempfile::tempdir().unwrap();
        let (real, out) = (t.path().join("real"), t.path().join("outside"));
        fs::create_dir_all(real.join("a")).unwrap();
        fs::create_dir(&out).unwrap();
        fs::write(out.join("key"), "KEY").unwrap();
        junction(&out, &real.join("a\\junction"));
        symlink_file(out.join("key"), real.join("a\\file")).unwrap();
        let top = t.path().join("top");
        junction(&real, &top);
        let b = Beneath::new(&top).unwrap();
        for e in [
            b.dir(&top.join("a\\junction")).map(drop).unwrap_err(),
            b.list(&top.join("a\\junction")).map(drop).unwrap_err(),
            b.file(&top.join("a\\junction\\key"), false).map(drop).unwrap_err(),
            b.file(&top.join("a\\file"), false).map(drop).unwrap_err(),
            b.create_file(&top.join("a\\junction\\new")).map(drop).unwrap_err(),
        ] {
            assert!(is_swapped(&e), "{e}");
        }
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        let mut names = b.list(&top.join("a")).unwrap();
        names.sort();
        assert_eq!(names, [("file".into(), false), ("junction".into(), false)]);
        assert!(b.read_link(&top.join("a\\file")).unwrap().ends_with("outside\\key"));
        // The links themselves can be dated and removed; their targets stay.
        let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        b.set_link_time(&top.join("a\\file"), old).unwrap();
        assert_eq!(fs::symlink_metadata(real.join("a\\file")).unwrap().modified().unwrap(), old);
        assert_ne!(fs::metadata(out.join("key")).unwrap().modified().unwrap(), old);
        b.remove(&top.join("a\\file"), false).unwrap();
        assert_eq!(fs::read_to_string(out.join("key")).unwrap(), "KEY");
    }

    /// The kernel takes names as they are: these would leave the folder or
    /// open a hidden stream.
    #[test]
    fn a_name_that_is_more_than_a_name_is_refused() {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("f"), "x").unwrap();
        let top = open_top(t.path()).unwrap();
        for n in ["", "a\\b", "a/b", "f:stream", "f::$DATA", "..\\f"] {
            assert_eq!(create_file(&top, OsStr::new(n), true).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{n}");
        }
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 1);
        open_file(&top, OsStr::new("F"), false).unwrap(); // any case, as usual
    }

    #[test]
    fn a_file_or_folder_met_before_must_still_be_the_same_one() {
        let t = tempfile::tempdir().unwrap();
        let (d, f) = (t.path().join("d"), t.path().join("f"));
        let b = Beneath::new(t.path()).unwrap();
        let made = b.create_dir(&d).unwrap();
        let id = Id::of(&b.create_file(&f).unwrap()).unwrap();
        assert!(b.is(&d, made).unwrap() && b.is(&f, id).unwrap() && !b.is(&f, made).unwrap());
        b.same_file(&f, id, true).unwrap();
        b.dir(t.path()).unwrap(); // `d` isn't kept open any more
        for (p, aside) in [(&d, "d2"), (&f, "f2")] {
            fs::rename(p, t.path().join(aside)).unwrap();
        }
        fs::create_dir(&d).unwrap();
        fs::write(&f, "").unwrap();
        assert!(is_swapped(&b.dir(&d).unwrap_err()));
        assert!(is_swapped(&b.same_file(&f, id, true).unwrap_err()));
        assert!(is_swapped(&b.replace(&f, &t.path().join("to"), id).unwrap_err()), "another file isn't renamed");
        assert_eq!(b.create_file(&f).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    }
}

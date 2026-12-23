use std::{collections::HashMap, fs::Metadata, path::Path, time::UNIX_EPOCH};

use crate::tree::Link;

pub(crate) fn mtime(meta: &Metadata) -> (i64, u32) {
    match meta.modified().ok().map(|t| t.duration_since(UNIX_EPOCH)) {
        Some(Ok(d)) => (d.as_secs() as i64, d.subsec_nanos()),
        Some(Err(e)) => {
            // Before 1970: store as negative seconds.
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
        None => (0, 0),
    }
}

/// File ID and change time of each entry in one folder, from a single
/// listing (Windows: research/windows-change-detection.md). Empty on Linux
/// and macOS, which read both from each file's own metadata.
/// Name -> (file ID, change time in nanoseconds since 1970).
type Ids = HashMap<String, (Option<u64>, Option<i64>)>;

#[derive(Default)]
pub(crate) struct DirIds {
    #[cfg_attr(unix, allow(dead_code))]
    ids: Ids,
    /// The listing failed: this folder's files have neither (the old rule).
    pub(crate) failed: bool,
}

/// Lists `dir` for its files' IDs and change times. Taken before the files'
/// metadata, so a stored change time is never newer than the content read.
/// A folder that can't be listed this way gives none (the old rule).
#[cfg(windows)]
pub(crate) fn dir_ids(dir: &Path) -> DirIds {
    match windows_dir_ids(dir) {
        Ok(ids) => DirIds { ids, failed: false },
        Err(_) => DirIds { ids: HashMap::new(), failed: true },
    }
}

#[cfg(not(windows))]
pub(crate) fn dir_ids(_: &Path) -> DirIds {
    DirIds::default()
}

/// Inode number (Windows: file ID) and change time (nanoseconds since 1970).
/// Linux and macOS: from the metadata already read.
#[cfg(unix)]
pub(crate) fn ino_ctime(meta: &Metadata, _: &DirIds, _: &str) -> (Option<u64>, Option<i64>) {
    use std::os::unix::fs::MetadataExt;
    (Some(meta.ino()), Some(meta.ctime().saturating_mul(1_000_000_000).saturating_add(meta.ctime_nsec())))
}

/// Windows: from the folder's listing (`dir_ids`).
#[cfg(not(unix))]
pub(crate) fn ino_ctime(_: &Metadata, ids: &DirIds, name: &str) -> (Option<u64>, Option<i64>) {
    ids.ids.get(name).copied().unwrap_or((None, None))
}

/// [`ino_ctime`] of a file now open, `listed` when it was looked at.
#[cfg(unix)]
pub(crate) fn ino_ctime_open(_: &std::fs::File, meta: &Metadata, _: (Option<u64>, Option<i64>)) -> (Option<u64>, Option<i64>) {
    ino_ctime(meta, &DirIds::default(), "")
}

/// The listing's as long as it's that file: a folder's listing can show a
/// change time later than the file itself does, and the next backup compares
/// with a listing again. A listing without them (the old rule) stays so.
#[cfg(windows)]
pub(crate) fn ino_ctime_open(f: &std::fs::File, _: &Metadata, listed: (Option<u64>, Option<i64>)) -> (Option<u64>, Option<i64>) {
    match (listed.0, crate::beneath::index_and_change_time(f)) {
        (Some(was), Ok((now, changed))) if was != now => (Some(now), Some(filetime_ns(changed))),
        _ => listed,
    }
}

#[cfg(windows)]
fn windows_dir_ids(dir: &Path) -> std::io::Result<Ids> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Foundation::ERROR_NO_MORE_FILES,
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
            GetFileInformationByHandleEx,
        },
    };
    // Lists the folder without opening anything in it, so online-only
    // (OneDrive) files stay online. `std` handles long paths.
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(7) // read, write and delete: never in anyone's way
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    let mut buf = vec![0u64; 8 * 1024]; // 64 KiB, aligned for the records
    let bytes = buf.len() * 8;
    let mut out = HashMap::new();
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: `buf` is valid for `bytes` bytes for the call.
        let ok = unsafe { GetFileInformationByHandleEx(f.as_raw_handle(), class, buf.as_mut_ptr().cast(), bytes as u32) };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Ok(out);
            }
            return Err(e);
        }
        class = FileIdBothDirectoryInfo;
        // SAFETY: plain bytes, the same allocation.
        let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes) };
        parse_dir_info(raw, &mut out);
    }
}

// `FILE_ID_BOTH_DIR_INFO` offsets, checked against windows-sys when built
// for Windows.
const NEXT_ENTRY: usize = 0;
const CHANGE_TIME: usize = 32;
const NAME_LEN: usize = 60;
const FILE_ID: usize = 96;
const NAME: usize = 104;

#[cfg(windows)]
const _: () = {
    use std::mem::offset_of;
    use windows_sys::Win32::Storage::FileSystem::FILE_ID_BOTH_DIR_INFO as I;
    assert!(offset_of!(I, NextEntryOffset) == NEXT_ENTRY);
    assert!(offset_of!(I, ChangeTime) == CHANGE_TIME);
    assert!(offset_of!(I, FileNameLength) == NAME_LEN);
    assert!(offset_of!(I, FileId) == FILE_ID);
    assert!(offset_of!(I, FileName) == NAME);
};

/// Adds the records of one `FileIdBothDirectoryInfo` buffer to `out`, by
/// name. A zero file ID or change time (a filesystem without them) is none.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_dir_info(buf: &[u8], out: &mut Ids) {
    let u32_at = |o: usize| buf.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let i64_at = |o: usize| buf.get(o..o + 8).map(|b| i64::from_le_bytes(b.try_into().unwrap()));
    let mut at = 0;
    loop {
        let (Some(next), Some(change), Some(name_len), Some(id)) =
            (u32_at(at + NEXT_ENTRY), i64_at(at + CHANGE_TIME), u32_at(at + NAME_LEN), i64_at(at + FILE_ID))
        else {
            return;
        };
        let Some(name) = buf.get(at + NAME..at + NAME + name_len as usize) else { return };
        let wide: Vec<u16> = name.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        if let Ok(name) = String::from_utf16(&wide)
            && name != "."
            && name != ".."
        {
            out.insert(name, ((id != 0).then_some(id as u64), (change != 0).then(|| filetime_ns(change))));
        }
        if next == 0 {
            return;
        }
        at += next as usize;
    }
}

/// Windows file time (100 ns ticks since 1601) to nanoseconds since 1970.
fn filetime_ns(ticks: i64) -> i64 {
    ticks.saturating_sub(116_444_736_000_000_000).saturating_mul(100)
}

#[cfg(unix)]
pub(crate) fn mode(meta: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
pub(crate) fn mode(_: &Metadata) -> Option<u32> {
    None
}

/// The Windows attributes a backup keeps (read-only, hidden, system), if any is set.
#[cfg(windows)]
pub(crate) fn attrs(meta: &Metadata) -> Option<u32> {
    use std::os::windows::fs::MetadataExt;
    Some(meta.file_attributes() & crate::tree::ATTRS_KEPT).filter(|a| *a != 0)
}

#[cfg(not(windows))]
pub(crate) fn attrs(_: &Metadata) -> Option<u32> {
    None
}

/// Windows' own links, such as `My Music` in Documents (left for old
/// programs): hidden and system. A junction like that is never anyone's
/// files, so a backup leaves it out without reporting it.
#[cfg(windows)]
pub(crate) fn windows_own(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const HIDDEN_SYSTEM: u32 = 0x2 | 0x4;
    meta.file_attributes() & HIDDEN_SYSTEM == HIDDEN_SYSTEM
}

#[cfg(not(windows))]
pub(crate) fn windows_own(_: &Metadata) -> bool {
    false
}

/// What a symbolic link found by the walk is (research/symlinks.md).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkOf {
    Link(Link),
    /// A Windows junction: not backed up (decided 2026-10-28).
    #[cfg_attr(not(windows), allow(dead_code))]
    Junction,
}

/// The link at `path`, whose target `read` gives. `meta` is its own
/// metadata; `depth` is how many folders down the backed-up folder its own
/// folder is. A target that isn't UTF-8 is an error, like such a name.
pub(crate) fn link_of(read: impl Fn() -> std::io::Result<std::path::PathBuf>, path: &Path, meta: &Metadata, depth: usize) -> std::io::Result<LinkOf> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        match windows_reparse_tag(path)? {
            IO_REPARSE_TAG_SYMLINK => {}
            IO_REPARSE_TAG_MOUNT_POINT => return Ok(LinkOf::Junction),
            tag => return Err(std::io::Error::other(format!("a Windows link of another kind (reparse tag {tag:#x})"))),
        }
        let _ = depth;
        let target = read()?;
        let target = target.to_str().ok_or_else(not_utf8)?;
        Ok(LinkOf::Link(Link { target: stored_target(target), dir: meta.file_attributes() & 0x10 != 0 }))
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        let target = read()?;
        let target = target.to_str().ok_or_else(not_utf8)?.to_string();
        let dir = path.parent().is_some_and(|from| folder_inside(from, Path::new(&target), depth));
        Ok(LinkOf::Link(Link { dir, target }))
    }
}

/// Whether the relative `target`, from the folder `from` (`depth` folders
/// down the backed-up folder), is a folder inside the backed-up folder,
/// found without following anything: one `lstat` per step, never past
/// another link, never out of the folder the backup reads anyway. Absolute
/// targets and the rest are "not a folder": stat-ing them could hang on a
/// dead network mount. Only Windows uses the answer, to make a folder link.
#[cfg_attr(windows, allow(dead_code))]
fn folder_inside(from: &Path, target: &Path, depth: usize) -> bool {
    use std::path::Component;
    let (mut cur, mut level) = (from.to_path_buf(), depth);
    if target.as_os_str().is_empty() {
        return false;
    }
    for c in target.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir if level > 0 => {
                cur.pop();
                level -= 1;
            }
            Component::Normal(n) => {
                cur.push(n);
                if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_dir()) {
                    return false;
                }
                level += 1;
            }
            _ => return false,
        }
    }
    true
}

fn not_utf8() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "the link's target is not valid UTF-8")
}

/// A Windows target as stored: `/` between parts, and a drive path without
/// its `\\?\` prefix (`\\?\C:\x` -> `C:/x`).
pub(crate) fn stored_target(t: &str) -> String {
    let t = match t.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest,
        _ => t,
    };
    t.replace('\\', "/")
}

/// A target read back from this disk, as it would be stored.
pub(crate) fn as_stored(t: &str) -> String {
    if cfg!(windows) { stored_target(t) } else { t.to_string() }
}

/// The target as this OS writes it: on Windows `/` becomes `\`.
pub(crate) fn os_target(t: &str) -> std::path::PathBuf {
    if cfg!(windows) { t.replace('/', "\\").into() } else { t.into() }
}

#[cfg(windows)]
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
#[cfg(windows)]
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// The reparse tag of the link at `path`, opened without following it.
#[cfg(windows)]
fn windows_reparse_tag(path: &Path) -> std::io::Result<u32> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FileAttributeTagInfo, GetFileInformationByHandleEx,
    };
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
    // SAFETY: `info` is valid for its size for the call.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.ReparseTag)
}

/// The file's content is only in a cloud service (OneDrive or another
/// Windows cloud provider, iCloud on a Mac), not on this computer: reading
/// it would download it. Its metadata alone doesn't.
pub(crate) fn online_only(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        windows_online_only(meta.file_attributes())
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        mac_dataless(meta.st_flags())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = meta;
        false
    }
}

/// `FILE_ATTRIBUTE_OFFLINE`, `_RECALL_ON_OPEN` or `_RECALL_ON_DATA_ACCESS`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_online_only(attrs: u32) -> bool {
    attrs & (0x1000 | 0x4_0000 | 0x40_0000) != 0
}

/// `SF_DATALESS`: an iCloud file with "Optimise Mac Storage".
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn mac_dataless(flags: u32) -> bool {
    flags & 0x4000_0000 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_is_a_folder_link_only_when_its_folder_is_inside_and_reached_without_links() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/f"), b"").unwrap();
        let inside = |from: &str, target: &str, depth| folder_inside(&root.join(from), Path::new(target), depth);
        assert!(inside("a", "b", 1));
        assert!(inside("a/b", "../../a", 2));
        assert!(inside("a", ".", 1));
        assert!(!inside("a", "f", 1), "a file");
        assert!(!inside("a", "missing", 1));
        assert!(!inside("a", "../..", 1), "leaves the backed-up folder");
        assert!(!inside("a", "/tmp", 1), "absolute: never looked at");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("b", root.join("a/via")).unwrap();
            assert!(!inside("a", "via", 1), "through another link");
        }
    }

    #[test]
    fn windows_targets_are_stored_with_slashes() {
        assert_eq!(stored_target(r"..\lib\x.dll"), "../lib/x.dll");
        assert_eq!(stored_target(r"\\?\C:\Users\me"), "C:/Users/me");
        assert_eq!(stored_target(r"\\?\UNC\server\share"), "//?/UNC/server/share");
        assert_eq!(stored_target("plain"), "plain");
    }

    #[test]
    fn online_only_flags() {
        // OneDrive: an online-only file, one kept on this device, a plain file.
        assert!(windows_online_only(0x0040_0020 | 0x400));
        assert!(windows_online_only(0x1000));
        assert!(!windows_online_only(0x20 | 0x400 | 0x8_0000));
        assert!(!windows_online_only(0x20));
        assert!(mac_dataless(0x4000_0000) && !mac_dataless(0x20));
    }

    /// One `FILE_ID_BOTH_DIR_INFO` record, padded to 8 bytes as Windows does.
    fn record(name: &str, change: i64, id: i64, last: bool) -> Vec<u8> {
        let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (NAME + wide.len()).next_multiple_of(8);
        let mut r = vec![0u8; len];
        r[NEXT_ENTRY..NEXT_ENTRY + 4].copy_from_slice(&(if last { 0 } else { len as u32 }).to_le_bytes());
        r[CHANGE_TIME..CHANGE_TIME + 8].copy_from_slice(&change.to_le_bytes());
        r[NAME_LEN..NAME_LEN + 4].copy_from_slice(&(wide.len() as u32).to_le_bytes());
        r[FILE_ID..FILE_ID + 8].copy_from_slice(&id.to_le_bytes());
        r[NAME..NAME + wide.len()].copy_from_slice(&wide);
        r
    }

    #[test]
    fn folder_listing_records() {
        // 2026-10-25 12:00:00.1234567 UTC in Windows ticks.
        let ticks = 116_444_736_000_000_000 + 1_792_929_600 * 10_000_000 + 1_234_567;
        let mut buf = [
            record(".", ticks, 1, false),
            record("..", ticks, 2, false),
            record("report é.docx", ticks, 0x0005_0000_0000_1234, false),
            record("fat.txt", 0, 0, true),
        ]
        .concat();
        buf.extend_from_slice(&[0xff; 64]); // the rest of the buffer: not read
        let mut out = HashMap::new();
        parse_dir_info(&buf, &mut out);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out["report é.docx"], (Some(0x0005_0000_0000_1234), Some(1_792_929_600_123_456_700)));
        assert_eq!(out["fat.txt"], (None, None));

        // A cut-off record is left out, not misread.
        let mut out = HashMap::new();
        let cut = record("cut.txt", ticks, 9, true);
        parse_dir_info(&cut[..cut.len() - 4], &mut out);
        assert!(out.is_empty());
    }
}

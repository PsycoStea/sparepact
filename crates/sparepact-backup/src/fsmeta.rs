use std::{fs::Metadata, time::UNIX_EPOCH};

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

/// Inode number and change time (nanoseconds since 1970), where the
/// platform gives them from the metadata already read: Linux and macOS.
#[cfg(unix)]
pub(crate) fn ino_ctime(meta: &Metadata) -> (Option<u64>, Option<i64>) {
    use std::os::unix::fs::MetadataExt;
    (Some(meta.ino()), Some(meta.ctime().saturating_mul(1_000_000_000).saturating_add(meta.ctime_nsec())))
}

/// Windows: not yet (research/change-detection.md, decided 2026-10-24).
#[cfg(not(unix))]
pub(crate) fn ino_ctime(_: &Metadata) -> (Option<u64>, Option<i64>) {
    (None, None)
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
    fn online_only_flags() {
        // OneDrive: an online-only file, one kept on this device, a plain file.
        assert!(windows_online_only(0x0040_0020 | 0x400));
        assert!(windows_online_only(0x1000));
        assert!(!windows_online_only(0x20 | 0x400 | 0x8_0000));
        assert!(!windows_online_only(0x20));
        assert!(mac_dataless(0x4000_0000) && !mac_dataless(0x20));
    }
}

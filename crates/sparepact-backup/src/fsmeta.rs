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

#[cfg(unix)]
pub(crate) fn mode(meta: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
pub(crate) fn mode(_: &Metadata) -> Option<u32> {
    None
}

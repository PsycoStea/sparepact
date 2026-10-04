use std::{
    fs::{self, Metadata},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub(crate) struct ScannedFile {
    pub rel: String,
    pub abs: PathBuf,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub mode: Option<u32>,
}

#[derive(Default)]
pub(crate) struct Scan {
    pub files: Vec<ScannedFile>,
    pub dirs: Vec<String>,
    pub skipped: Vec<String>,
}

/// Walks `root` in sorted order. Symlinks, special files and names that
/// aren't valid UTF-8 are skipped and reported rather than followed.
pub(crate) fn scan(root: &Path) -> Scan {
    let mut out = Scan::default();
    walk(root, "", &mut out);
    out
}

fn walk(dir: &Path, rel: &str, out: &mut Scan) {
    let mut entries = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(Result::ok).collect::<Vec<_>>(),
        Err(e) => {
            out.skipped.push(format!("{}: {e}", display(rel)));
            return;
        }
    };
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            out.skipped.push(format!("{}/{}: name is not valid UTF-8", display(rel), name.to_string_lossy()));
            continue;
        };
        let child_rel = if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
        let meta = match entry.path().symlink_metadata() {
            Ok(m) => m,
            Err(e) => {
                out.skipped.push(format!("{child_rel}: {e}"));
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_dir() {
            out.dirs.push(child_rel.clone());
            walk(&entry.path(), &child_rel, out);
        } else if ft.is_file() {
            let (mtime_secs, mtime_nanos) = mtime(&meta);
            out.files.push(ScannedFile {
                rel: child_rel,
                abs: entry.path(),
                size: meta.len(),
                mtime_secs,
                mtime_nanos,
                mode: mode(&meta),
            });
        } else if ft.is_symlink() {
            out.skipped.push(format!("{child_rel}: symlinks are not backed up yet"));
        } else {
            out.skipped.push(format!("{child_rel}: not a regular file"));
        }
    }
}

fn display(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}

fn mtime(meta: &Metadata) -> (i64, u32) {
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
fn mode(meta: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode(_: &Metadata) -> Option<u32> {
    None
}

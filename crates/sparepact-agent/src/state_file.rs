//! Reading and replacing the small files in the state folder.
//!
//! On Windows another program (antivirus, a backup tool, the indexer) can
//! have a file for itself for a moment. A file that can't be opened isn't
//! damaged, and must never be taken for an empty one and written over: only
//! content that was read and makes no sense is damage.

use std::{fs, io, path::Path, time::Duration};

use serde::de::DeserializeOwned;

/// Tries, with a wait that differs each time (not in step with a program
/// that opens the file again and again): about 0.4 s in all.
const TRIES: u64 = 12;

pub(crate) fn again<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut n = 0;
    loop {
        match f() {
            Err(e) if e.kind() != io::ErrorKind::NotFound && n < TRIES => {
                n += 1;
                std::thread::sleep(Duration::from_millis(10 + n * 7 % 50));
            }
            r => return r,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Content<T> {
    /// There is no such file.
    None,
    Good(T),
    /// It was read, and makes no sense.
    Damaged,
}

/// The file's bytes; an error: it's there, but can't be read now.
pub fn bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match again(|| fs::read(path)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{} can't be read now: {e}", name(path)))),
    }
}

/// What a file holds. After an error nothing may be written to it.
pub fn read<T: DeserializeOwned>(path: &Path) -> io::Result<Content<T>> {
    Ok(match bytes(path)? {
        None => Content::None,
        Some(b) => serde_json::from_slice(&b).map_or(Content::Damaged, Content::Good),
    })
}

/// Replaces a file as a whole. If that fails, the old one is still there.
pub fn replace(path: &Path, content: &[u8]) -> io::Result<()> {
    replace_with(path, &path.with_file_name(format!("{}.tmp", name(path))), content)
}

/// [`replace`] through this temporary file: for files that several processes
/// write.
pub fn replace_with(path: &Path, tmp: &Path, content: &[u8]) -> io::Result<()> {
    let mut f = again(|| fs::File::create(tmp))?;
    io::Write::write_all(&mut f, content)?;
    f.sync_all()?;
    drop(f);
    again(|| fs::rename(tmp, path)).map_err(|e| io::Error::new(e.kind(), format!("{} can't be replaced now: {e}", name(path))))
}

fn name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Nobody can open the file, as while another program has it for itself
    /// on Windows. It can still be replaced.
    pub(crate) fn lock(path: &Path, on: bool) {
        fs::set_permissions(path, fs::Permissions::from_mode(if on { 0o000 } else { 0o600 })).unwrap();
    }

    #[test]
    fn locked_is_not_damaged_and_a_failed_replacement_keeps_the_file() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("x.json");
        assert_eq!(read::<u32>(&f).unwrap(), Content::None);
        fs::write(&f, "{").unwrap();
        assert_eq!(read::<u32>(&f).unwrap(), Content::Damaged);
        fs::write(&f, "7").unwrap();
        lock(&f, true);
        assert!(read::<u32>(&f).is_err());
        // Only for a moment: read after all.
        let g = f.clone();
        let free = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            lock(&g, false);
        });
        assert_eq!(read::<u32>(&f).unwrap(), Content::Good(7));
        free.join().unwrap();
        // The folder can't be changed: the old file stays.
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o500)).unwrap();
        assert!(replace(&f, b"8").is_err());
        let g = t.path().to_path_buf();
        assert_eq!(fs::read(&f).unwrap(), b"7");
        let free = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            fs::set_permissions(&g, fs::Permissions::from_mode(0o700)).unwrap();
        });
        replace(&f, b"9").unwrap();
        free.join().unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"9");
    }
}

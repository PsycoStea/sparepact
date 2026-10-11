//! `run --log-file`: the service's log in `<state>/agent.log` as plain UTF-8,
//! kept to `MAX_BYTES` with one old file (`agent.log.1`). For the Windows
//! service, where nothing captures the agent's stderr
//! (docs/research/windows-installer.md, "Logging").

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const MAX_BYTES: u64 = 10 * 1024 * 1024;

pub struct LogFile {
    path: PathBuf,
    max: u64,
    file: Option<File>,
    size: u64,
}

impl LogFile {
    pub fn open(path: &Path, max: u64) -> io::Result<LogFile> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut log = LogFile { path: path.to_path_buf(), max, file: None, size: 0 };
        log.reopen()?;
        Ok(log)
    }

    fn reopen(&mut self) -> io::Result<()> {
        let f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        self.size = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }

    /// Moves the full log to `.1` (replacing the older one) and starts afresh.
    fn rotate(&mut self) -> io::Result<()> {
        // Closed first: Windows won't rename an open file.
        self.file = None;
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        fs::rename(&self.path, old)?;
        self.reopen()
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size + buf.len() as u64 > self.max {
            // A failed rotation keeps logging to the same file.
            if self.rotate().is_err() && self.file.is_none() {
                self.reopen()?;
            }
        }
        let n = self.file.as_mut().ok_or_else(|| io::Error::other("log file closed"))?.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |f| f.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_into_one_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let mut log = LogFile::open(&path, 100).unwrap();
        log.write_all(&[b'a'; 60]).unwrap();
        log.write_all(&[b'b'; 60]).unwrap();
        assert_eq!(fs::read(dir.path().join("agent.log.1")).unwrap(), [b'a'; 60]);
        assert_eq!(fs::read(&path).unwrap(), [b'b'; 60]);
        log.write_all(&[b'c'; 60]).unwrap();
        assert_eq!(fs::read(dir.path().join("agent.log.1")).unwrap(), [b'b'; 60], "only one old file");
        assert_eq!(fs::read(&path).unwrap(), [b'c'; 60]);
    }

    #[test]
    fn appends_to_an_existing_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        fs::write(&path, b"before\n").unwrap();
        let mut log = LogFile::open(&path, 1000).unwrap();
        log.write_all(b"after\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "before\nafter\n");
    }
}

//! A local cache of this account's **tree blocks** (folder lists and snapshot
//! headers), so backups and restores don't re-download them every time.
//!
//! It stores the blocks' encrypted *pieces*, exactly as donors hold them,
//! never decrypted contents: nothing readable (not even file names) sits in
//! the cache. Any 10 valid pieces rebuild a block. Entries are verified on
//! use like pieces from the network; a damaged entry is dropped and the block
//! is fetched again. The cache is capped; least recently used blocks go first.

use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::Result;
use sparepact_core::suite::DATA_SHARDS;

pub struct BlockCache {
    dir: PathBuf,
    cap_bytes: u64,
}

impl BlockCache {
    pub fn open(dir: PathBuf, cap_bytes: u64) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir, cap_bytes })
    }

    fn entry(&self, block_id: &str) -> PathBuf {
        self.dir.join(block_id)
    }

    /// Piece files for a cached block (at least 10), refreshing its LRU time.
    pub fn get(&self, block_id: &str) -> Option<Vec<PathBuf>> {
        let dir = self.entry(block_id);
        let pieces: Vec<PathBuf> = fs::read_dir(&dir)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "piece"))
            .collect();
        if pieces.len() < DATA_SHARDS {
            return None;
        }
        touch(&dir);
        Some(pieces)
    }

    /// Copies a block's pieces into the cache (any 10+ will do), then evicts
    /// old entries if over the cap. Failures are harmless: it's only a cache.
    pub fn put(&self, block_id: &str, pieces: &[PathBuf]) {
        if pieces.len() < DATA_SHARDS {
            return;
        }
        let tmp = self.dir.join(format!(".{block_id}.tmp"));
        let ok = (|| -> std::io::Result<()> {
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(&tmp)?;
            for p in pieces.iter().take(DATA_SHARDS) {
                fs::copy(p, tmp.join(p.file_name().unwrap()))?;
            }
            let dest = self.entry(block_id);
            let _ = fs::remove_dir_all(&dest);
            fs::rename(&tmp, &dest)?;
            touch(&dest);
            Ok(())
        })();
        if ok.is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return;
        }
        self.evict();
    }

    pub fn remove(&self, block_id: &str) {
        let _ = fs::remove_dir_all(self.entry(block_id));
    }

    /// Drops least recently used blocks until the cache fits its cap.
    fn evict(&self) {
        let Ok(rd) = fs::read_dir(&self.dir) else { return };
        let mut entries: Vec<(SystemTime, u64, PathBuf)> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| !n.starts_with('.')))
            .map(|e| {
                let path = e.path();
                let used = fs::metadata(path.join(USED))
                    .or_else(|_| e.metadata())
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                (used, dir_size(&path), path)
            })
            .collect();
        let mut total: u64 = entries.iter().map(|(_, s, _)| s).sum();
        entries.sort_by_key(|(t, _, _)| *t);
        for (_, size, path) in entries {
            if total <= self.cap_bytes {
                break;
            }
            let _ = fs::remove_dir_all(&path);
            total = total.saturating_sub(size);
        }
    }

    pub fn size(&self) -> u64 {
        dir_size(&self.dir)
    }
}

fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| match e.metadata() {
                    Ok(m) if m.is_dir() => dir_size(&e.path()),
                    Ok(m) => m.len(),
                    Err(_) => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

/// A cache entry's marker file: its modified time is when the entry was
/// last used. (A folder's own time can't be set on Windows through a plain
/// open, so the marker works the same everywhere.)
const USED: &str = ".used";

/// Marks a cache entry as just used.
fn touch(dir: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).create(true).truncate(false).open(dir.join(USED)) {
        let _ = f.set_modified(SystemTime::now());
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn pieces(dir: &Path, n: usize, size: usize) -> Vec<PathBuf> {
        fs::create_dir_all(dir).unwrap();
        (0..n)
            .map(|i| {
                let p = dir.join(format!("p{i:02}.piece"));
                fs::write(&p, vec![i as u8; size]).unwrap();
                p
            })
            .collect()
    }

    #[test]
    fn put_get_remove() {
        let t = tempfile::tempdir().unwrap();
        let c = BlockCache::open(t.path().join("cache"), 1_000_000).unwrap();
        assert!(c.get("aa").is_none());
        c.put("aa", &pieces(&t.path().join("src"), 16, 100));
        let got = c.get("aa").unwrap();
        assert_eq!(got.len(), 10, "only 10 pieces are kept");
        c.remove("aa");
        assert!(c.get("aa").is_none());
    }

    #[test]
    fn too_few_pieces_are_not_cached() {
        let t = tempfile::tempdir().unwrap();
        let c = BlockCache::open(t.path().join("cache"), 1_000_000).unwrap();
        c.put("bb", &pieces(&t.path().join("src"), 9, 100));
        assert!(c.get("bb").is_none());
    }

    #[test]
    fn least_recently_used_blocks_are_evicted() {
        let t = tempfile::tempdir().unwrap();
        // Each block: 10 x 1000 bytes. Room for two.
        let c = BlockCache::open(t.path().join("cache"), 25_000).unwrap();
        let src = pieces(&t.path().join("src"), 10, 1000);
        c.put("one", &src);
        std::thread::sleep(Duration::from_millis(20));
        c.put("two", &src);
        std::thread::sleep(Duration::from_millis(20));
        assert!(c.get("one").is_some()); // "one" is now the most recently used
        std::thread::sleep(Duration::from_millis(20));
        c.put("three", &src);
        assert!(c.get("two").is_none(), "least recently used goes first");
        assert!(c.get("one").is_some() && c.get("three").is_some());
        assert!(c.size() <= 25_000);
    }
}

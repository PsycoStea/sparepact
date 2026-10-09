//! Writes a release's `manifest.json` (docs/research/packaging.md), with the
//! same types the agent reads it with. Used by `scripts/release.sh`:
//!
//!   release_manifest <version> <dir> <platform>=<file> [<platform>=<file> ...]
//!
//! Each file must already be in `<dir>`; its size and BLAKE3 go in the
//! manifest. Signing is a separate step (minisign).

use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, bail};
use sparepact_agent::update::{FileEntry, Manifest, parse_version};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [version, dir, files @ ..] = args.as_slice() else {
        bail!("usage: release_manifest <version> <dir> <platform>=<file>...");
    };
    if parse_version(version).is_none() || files.is_empty() {
        bail!("usage: release_manifest <version> <dir> <platform>=<file>... (version like 0.2.1)");
    }
    let dir = Path::new(dir);
    let mut entries = BTreeMap::new();
    for f in files {
        let (platform, name) = f.split_once('=').context("expected <platform>=<file>")?;
        let bytes = fs::read(dir.join(name)).with_context(|| format!("reading {name}"))?;
        entries.insert(
            platform.to_string(),
            FileEntry { name: name.to_string(), size: bytes.len() as u64, blake3: blake3::hash(&bytes).to_hex().to_string() },
        );
    }
    let published_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let m = Manifest { version: version.clone(), published_at, files: entries };
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&m)?)?;
    println!("{}", serde_json::to_string_pretty(&m)?);
    Ok(())
}

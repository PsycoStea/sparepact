//! Developer CLI for the Sparepact block pipeline.
//!
//!   sparepact split <file> --out <dir> --key <keyfile> [--block-mb 64]
//!   sparepact join  <dir>  --out <file> --key <keyfile>
//!   sparepact bench <file> [--block-mb 64]
//!
//! Pieces are laid out as `<dir>/<block>/pNN.piece`, with block directories
//! numbered in file order. Key handling here is for development only: the real
//! app derives and protects keys as described in DESIGN.md §2.

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sparepact_core::{
    EncodeOptions, MasterKey, decode_block, encode_block,
    suite::{DEFAULT_BLOCK_LEN, PARITY_SHARDS, TOTAL_SHARDS},
};

#[derive(Parser)]
#[command(version, about = "Sparepact block pipeline (developer tool)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Split a file into blocks of 16 pieces.
    Split {
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Master key file; created if it doesn't exist.
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = DEFAULT_BLOCK_LEN / (1024 * 1024))]
        block_mb: u64,
    },
    /// Rebuild a file from whatever valid pieces are present.
    Join {
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Split, delete 6 random pieces from every block, rebuild, verify, and
    /// report speed and peak memory.
    Bench {
        file: PathBuf,
        #[arg(long, default_value_t = DEFAULT_BLOCK_LEN / (1024 * 1024))]
        block_mb: u64,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Split { file, out, key, block_mb } => {
            let key = load_or_create_key(&key)?;
            let s = split(&file, &out, &key, block_mb * 1024 * 1024)?;
            println!(
                "split {} into {} block(s) in {:.2}s ({:.0} MB/s)",
                file.display(),
                s.blocks,
                s.secs,
                mb(s.plain) / s.secs
            );
            println!(
                "  original {:.1} MB -> pieces {:.1} MB ({:.2}x)",
                mb(s.plain),
                mb(s.stored),
                s.stored as f64 / s.plain.max(1) as f64
            );
        }
        Cmd::Join { dir, out, key } => {
            let key = load_key(&key)?;
            let j = join(&dir, &out, &key, true)?;
            println!(
                "rebuilt {} ({:.1} MB) in {:.2}s ({:.0} MB/s)",
                out.display(),
                mb(j.plain),
                j.secs,
                mb(j.plain) / j.secs
            );
        }
        Cmd::Bench { file, block_mb } => bench(&file, block_mb * 1024 * 1024)?,
    }
    Ok(())
}

struct SplitStats {
    blocks: u32,
    plain: u64,
    stored: u64,
    secs: f64,
}

fn split(file: &Path, out: &Path, key: &MasterKey, block_len: u64) -> Result<SplitStats> {
    let t = Instant::now();
    let mut input = BufReader::new(File::open(file).with_context(|| format!("opening {}", file.display()))?);
    let opts = EncodeOptions::default();
    let (mut blocks, mut plain, mut stored) = (0u32, 0u64, 0u64);
    loop {
        if blocks > 0 && input.fill_buf()?.is_empty() {
            break;
        }
        let dir = out.join(format!("{blocks:06}"));
        fs::create_dir_all(&dir)?;
        let sinks = (0..TOTAL_SHARDS)
            .map(|i| File::create(dir.join(format!("p{i:02}.piece"))).map(BufWriter::new))
            .collect::<std::io::Result<Vec<_>>>()?;
        let (info, _) = encode_block(key, &mut (&mut input).take(block_len), sinks, &opts)?;
        plain += info.plain_len;
        stored += info.piece_len * TOTAL_SHARDS as u64;
        blocks += 1;
        if info.plain_len < block_len {
            break;
        }
    }
    Ok(SplitStats { blocks, plain, stored, secs: t.elapsed().as_secs_f64() })
}

struct JoinStats {
    plain: u64,
    secs: f64,
}

fn join(dir: &Path, out: &Path, key: &MasterKey, verbose: bool) -> Result<JoinStats> {
    let t = Instant::now();
    let mut blocks: Vec<PathBuf> =
        fs::read_dir(dir)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    blocks.sort();
    if blocks.is_empty() {
        bail!("no block directories in {}", dir.display());
    }

    // Write to a temporary file and only rename once every block succeeded.
    let tmp = out.with_extension("partial");
    let mut output = BufWriter::new(File::create(&tmp)?);
    let mut plain = 0;
    for block in &blocks {
        let pieces = fs::read_dir(block)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "piece"))
            .map(|p| File::open(&p).map(BufReader::new))
            .collect::<std::io::Result<Vec<_>>>()?;
        let report =
            decode_block(key, pieces, &mut output).with_context(|| format!("rebuilding block {}", block.display()))?;
        if verbose && (!report.missing.is_empty() || !report.rejected.is_empty()) {
            println!(
                "  block {}: missing {:?}, rejected {}",
                block.file_name().unwrap().to_string_lossy(),
                report.missing,
                report.rejected.len()
            );
        }
        plain += report.plain_len;
    }
    output.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    fs::rename(&tmp, out)?;
    Ok(JoinStats { plain, secs: t.elapsed().as_secs_f64() })
}

fn bench(file: &Path, block_len: u64) -> Result<()> {
    let work = std::env::temp_dir().join(format!("sparepact-bench-{}", std::process::id()));
    let pieces = work.join("pieces");
    let rebuilt = work.join("rebuilt.bin");
    let key = MasterKey::generate();

    let s = split(file, &pieces, &key, block_len)?;
    let split_rss = peak_rss_mb();

    let mut rng = XorShift(Instant::now().elapsed().as_nanos() as u64 | 1);
    for entry in fs::read_dir(&pieces)? {
        let block = entry?.path();
        let mut files: Vec<PathBuf> = fs::read_dir(&block)?.filter_map(|e| e.ok().map(|e| e.path())).collect();
        for _ in 0..PARITY_SHARDS {
            let i = rng.below(files.len());
            fs::remove_file(files.swap_remove(i))?;
        }
    }

    let j = join(&pieces, &rebuilt, &key, false)?;
    let same = hash_file(file)? == hash_file(&rebuilt)?;
    let total_rss = peak_rss_mb();
    fs::remove_dir_all(&work)?;

    println!(
        "{}: {:.1} MB, {} block(s) of up to {} MB",
        file.display(),
        mb(s.plain),
        s.blocks,
        block_len / (1024 * 1024)
    );
    println!(
        "  split:   {:.2}s = {:.0} MB/s, pieces total {:.2}x original",
        s.secs,
        mb(s.plain) / s.secs,
        s.stored as f64 / s.plain.max(1) as f64
    );
    println!("  rebuild with 6 of 16 pieces deleted per block: {:.2}s = {:.0} MB/s", j.secs, mb(j.plain) / j.secs);
    println!("  byte-identical: {}", if same { "yes" } else { "NO" });
    match (split_rss, total_rss) {
        (Some(a), Some(b)) => println!("  peak memory: {a:.1} MB after split, {b:.1} MB overall"),
        _ => println!("  peak memory: not available on this platform"),
    }
    if !same {
        bail!("rebuilt file differs from the original");
    }
    Ok(())
}

fn load_key(path: &Path) -> Result<MasterKey> {
    let bytes = fs::read(path).with_context(|| format!("reading key {}", path.display()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("key file must be exactly 32 bytes"))?;
    Ok(MasterKey::from_bytes(arr))
}

fn load_or_create_key(path: &Path) -> Result<MasterKey> {
    if path.exists() {
        return load_key(path);
    }
    let key = MasterKey::generate();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = File::create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(key.as_bytes())?;
    eprintln!("created new key {} (keep it: without it the pieces are unreadable)", path.display());
    Ok(key)
}

fn hash_file(path: &Path) -> Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    h.update_reader(File::open(path)?)?;
    Ok(h.finalize())
}

/// Peak resident memory of this process, in MB (Linux only).
fn peak_rss_mb() -> Option<f64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kb: f64 = status.lines().find(|l| l.starts_with("VmHWM:"))?.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn mb(bytes: u64) -> f64 {
    bytes as f64 / 1e6
}

struct XorShift(u64);
impl XorShift {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

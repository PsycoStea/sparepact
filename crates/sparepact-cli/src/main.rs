//! Developer CLI for Sparepact.
//!
//! Folder backups (local repository standing in for the network):
//!   sparepact backup <folder> --repo <dir> --key <keyfile>
//!   sparepact snapshots --repo <dir>
//!   sparepact ls <snapshot|latest> --repo <dir> --key <keyfile>
//!   sparepact restore <snapshot|latest> --repo <dir> --key <keyfile> --to <dir> [--path docs]
//!   sparepact prune --repo <dir> --key <keyfile> [--keep-days 14]
//!
//! Single-file block pipeline:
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
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sparepact_backup::{BackupOptions, DEFAULT_RETENTION_SECS, Kind, Repo, TreeReader, ask, backup, prune, restore_choosing, scan, walk};
use sparepact_core::{
    EncodeOptions, MasterKey, decode_block, encode_block,
    suite::{DEFAULT_BLOCK_LEN, PARITY_SHARDS, TOTAL_SHARDS},
};

#[derive(Parser)]
#[command(version, about = "Sparepact developer tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Back up a folder as a new snapshot (incremental, deduplicated).
    Backup {
        folder: PathBuf,
        #[arg(long)]
        repo: PathBuf,
        /// Master key file; created if it doesn't exist.
        #[arg(long)]
        key: PathBuf,
    },
    /// List snapshots (shows only IDs and times: names are encrypted).
    Snapshots {
        #[arg(long)]
        repo: PathBuf,
    },
    /// List the files in a snapshot.
    Ls {
        snapshot: String,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Restore a snapshot, or one folder/file from it, and verify every file.
    Restore {
        snapshot: String,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: PathBuf,
        /// Only restore this relative path (a file or folder).
        #[arg(long)]
        path: Option<String>,
    },
    /// Drop snapshots older than the retention period (keeping each folder's
    /// latest) and delete blocks nothing needs any more.
    Prune {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = DEFAULT_RETENTION_SECS / 86_400)]
        keep_days: i64,
    },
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
        Cmd::Backup { folder, repo, key } => {
            let key = load_or_create_key(&key)?;
            let repo = Repo::open(repo)?;
            let t = Instant::now();
            // Prune keeps everything of a folder whose snapshots don't say
            // which computer made them.
            let opts = BackupOptions { device: Some("cli".into()), ..Default::default() };
            let (r, h, s) = backup(&repo, &key, &folder, &opts, now())?;
            let secs = t.elapsed().as_secs_f64();
            for w in &s.warnings {
                println!("warning: {w}");
            }
            if s.new_snapshot {
                println!("snapshot {} of {} in {secs:.2}s", r.id, h.source);
            } else {
                println!("no changes since snapshot {} of {} (checked in {secs:.2}s)", r.id, h.source);
            }
            println!(
                "  {} files ({:.1} MB), {} folders, {}{} skipped ({} online-only)",
                s.files,
                mb(s.bytes),
                s.dirs,
                if s.links > 0 { format!("{} symbolic link(s), ", s.links) } else { String::new() },
                s.skipped,
                s.online_only
            );
            println!(
                "  {} unchanged{}, {} deduplicated, {} packed ({:.1} MB into {} new data block(s))",
                s.unchanged,
                if s.rechecked > 0 { format!(", {} read again to check ({} same content)", s.rechecked, s.rechecked_same) } else { String::new() },
                s.deduplicated,
                s.packed_files,
                mb(s.packed_bytes),
                s.new_data_blocks
            );
            println!(
                "  folders: {} reused unchanged, {:.1} KB of folder index written",
                s.dirs_reused,
                s.tree_bytes_written as f64 / 1e3
            );
            if s.deduplicated_history > 0 {
                println!("  {} file(s) ({:.1} MB) found in an earlier backup, not uploaded again", s.deduplicated_history, mb(s.deduplicated_history_bytes));
            }
            if s.deduplicated_device > 0 {
                println!("  {} file(s) ({:.1} MB) already stored by another device, not uploaded again", s.deduplicated_device, mb(s.deduplicated_device_bytes));
            }
            if s.reused_files > 0 {
                println!("  {} changed file(s) kept {:.1} MB of their previous version, not uploaded again", s.reused_files, mb(s.reused_bytes));
            }
            if s.no_file_ids > 0 {
                println!("  {} folder(s) without file IDs: their files compared by size and modified time only", s.no_file_ids);
            }
            for why in &h.skipped {
                println!("  skipped {why}");
            }
        }
        Cmd::Snapshots { repo } => {
            for r in Repo::open(repo)?.snapshots()? {
                println!("{}  {}  folder {}", r.id, r.created, &r.source_tag[..8]);
            }
        }
        Cmd::Ls { snapshot, repo, key } => {
            let (key, repo) = (load_key(&key)?, Repo::open(repo)?);
            let h = repo.load_header(&key, &repo.find(&snapshot)?)?;
            println!(
                "snapshot {} of {} ({} files, {} folders, {:.1} MB)",
                h.id,
                h.source,
                h.files,
                h.dirs,
                mb(h.bytes)
            );
            walk(&mut TreeReader::new(repo.store(), &key), &h.root, &mut |path, e| match e.kind {
                Kind::File => match &e.link {
                    Some(l) => println!("{:>12}  {path} -> {}", "link", l.target),
                    None => println!("{:>12}  {path}", e.size),
                },
                Kind::Dir => println!("{:>12}  {path}/", ""),
            })?;
        }
        Cmd::Restore { snapshot, repo, key, to, path } => {
            let (key, repo) = (load_key(&key)?, Repo::open(repo)?);
            let h = repo.load_header(&key, &repo.find(&snapshot)?)?;
            let scan = scan(&repo, &key, &h, &to, path.as_deref())?;
            let keep = ask::on_terminal(&scan.conflicts);
            let t = Instant::now();
            let s = restore_choosing(&repo, &key, &h, &to, path.as_deref(), &scan, &keep)?;
            println!(
                "restored {} files ({:.1} MB) and {} folders to {} in {:.2}s ({} block decode(s))",
                s.files,
                mb(s.bytes),
                s.dirs,
                to.display(),
                t.elapsed().as_secs_f64(),
                s.block_decodes
            );
            for l in s.lines() {
                println!("  {l}");
            }
            if !s.failed.is_empty() {
                bail!("{} file(s) or folder(s) not restored or not verified", s.failed.len());
            }
        }
        Cmd::Prune { repo, key, keep_days } => {
            let (key, repo) = (load_key(&key)?, Repo::open(repo)?);
            let p = prune(&repo, &key, keep_days * 86_400, now())?;
            println!(
                "snapshots: kept {}, removed {} | blocks: kept {}, removed {}, in use by a backup {} | {} folder nodes checked",
                p.snapshots_kept, p.snapshots_removed, p.blocks_kept, p.blocks_removed, p.blocks_pinned, p.nodes_visited
            );
        }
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

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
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

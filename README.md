# Sparepact

**Your files are encrypted on your own device, split into pieces, and stored on other people's always-on devices, and you pay for that by lending the network twice the space you use.**

A decentralised, **storage-only** backup network. No file sharing, no tokens, no ads.

> Status: **early development**. The core mechanisms are proven in spikes. `sparepact-core` (block pipeline) and `sparepact-backup` (folder snapshots) are built and tested, and can back up and restore real folders to a local repository.

## Code

| Path | What it is |
|---|---|
| [crates/sparepact-core/](crates/sparepact-core/) | **Block pipeline library**: zstd → XChaCha20-Poly1305 (STREAM) → Reed-Solomon 10+6 → 16 pieces with self-verifying footers, and back. Streams end to end (~20 MB peak RAM for 64 MB blocks) |
| [crates/sparepact-backup/](crates/sparepact-backup/) | **Folder snapshots**: an encrypted Merkle tree of folder nodes (unchanged folders reused), packing many files into shared blocks, incremental runs, deduplication, 14-day retention/prune, batched verified restore. 200k files back up in ~21 MB RAM |
| [crates/sparepact-protocol/](crates/sparepact-protocol/) | **Coordinator protocol**: request/response types, signed requests (ed25519, timestamp + nonce), donor piece receipts. The published spec; prose in [docs/PROTOCOL.md](docs/PROTOCOL.md) |
| [crates/sparepact-cli/](crates/sparepact-cli/) | `sparepact` developer CLI: `backup`, `snapshots`, `ls`, `restore`, `prune`, plus single-file `split`, `join`, `bench` |
| [admin/sparepact-coordinator](https://coordinator.example) | **Coordinator** (separate repo): accounts, devices, placement, piece records, snapshot pointers. v0 running on coordinator.example:8080 (alpha, dev placement) |
| [spike/](spike/) | Throwaway prototypes that proved networking, erasure coding and storage checks |

```sh
cargo test --release --workspace           # 37 tests, including all 8008 piece-loss patterns
cargo build --release

# Back up a folder into a local repository (stands in for the network)
./target/release/sparepact backup ~/Documents --repo repo --key dev.key
./target/release/sparepact snapshots --repo repo
./target/release/sparepact ls latest --repo repo --key dev.key
./target/release/sparepact restore latest --repo repo --key dev.key --to restored [--path some/folder]
./target/release/sparepact prune --repo repo --key dev.key

# Single file, block pipeline only
./target/release/sparepact bench <file>    # split, delete 6 pieces per block, rebuild, verify
./target/release/sparepact split <file> --out pieces --key dev.key
./target/release/sparepact join pieces --out restored.bin --key dev.key
```

## Documents

| Doc | What it covers |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | Full network design: components, accounts, data path, placement, health, economics, abuse/legal, resilience, roadmap |
| [docs/RESPONSIBLE-USE.md](docs/RESPONSIBLE-USE.md) | "A tool, not a weapon": our public position on misuse and legal orders |
| [spike/iroh-transfer/](spike/iroh-transfer/) | Prototype: encrypted store/restore between devices over iroh 1.2 |
| [spike/erasure/](spike/erasure/) | Prototype: compress, encrypt, split into 10-of-16 pieces, rebuild; tests + benchmarks |
| [spike/storage-check/](spike/storage-check/) | Prototype: Merkle-proof storage checks against the piece hash; cost + cheat-detection numbers |
| [docs/archive/](docs/archive/) | Original 2023 brainstorm notes (historical, superseded) |

## Licence

The app and background service are **AGPL-3.0** (see [LICENSE](LICENSE)). The coordinator is closed source, with a published protocol spec and a sunset pledge (see DESIGN.md §8).

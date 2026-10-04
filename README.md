# Sparepact

**Your files are encrypted on your own device, split into pieces, and stored on other people's always-on devices, and you pay for that by lending the network twice the space you use.**

A decentralised, **storage-only** backup network. No file sharing, no tokens, no ads.

> Status: **early development**. The core mechanisms are proven in spikes, and the first production crate, `sparepact-core` (the block pipeline), is built and tested.

## Code

| Path | What it is |
|---|---|
| [crates/sparepact-core/](crates/sparepact-core/) | **Block pipeline library**: zstd → XChaCha20-Poly1305 (STREAM) → Reed-Solomon 10+6 → 16 pieces with self-verifying footers, and back. Streams end to end (~20 MB peak RAM for 64 MB blocks) |
| [crates/sparepact-cli/](crates/sparepact-cli/) | `sparepact` developer CLI: `split`, `join`, `bench` |
| [spike/](spike/) | Throwaway prototypes that proved networking, erasure coding and storage checks |

```sh
cargo test --release --workspace           # 13 tests, including all 8008 piece-loss patterns
cargo build --release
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

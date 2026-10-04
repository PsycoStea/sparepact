# Sparepact

**Your files are encrypted on your own device, split into pieces, and stored on other people's always-on devices, and you pay for that by lending the network twice the space you use.**

A decentralised, **storage-only** backup network. No file sharing, no tokens, no ads.

> Status: **design phase**. The first networking spike ([spike/iroh-transfer](spike/iroh-transfer)) works across networks with no router setup: **direct** between two ordinary home connections, relayed on a network that blocks hole-punching.

## Documents

| Doc | What it covers |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | Full network design: components, accounts, data path, placement, health, economics, abuse/legal, resilience, roadmap |
| [docs/RESPONSIBLE-USE.md](docs/RESPONSIBLE-USE.md) | "A tool, not a weapon": our public position on misuse and legal orders |
| [spike/iroh-transfer/](spike/iroh-transfer/) | Throwaway prototype: encrypted store/restore between devices over iroh 1.2 |
| [spike/erasure/](spike/erasure/) | Prototype: compress, encrypt, split into 10-of-16 pieces, rebuild; tests + benchmarks |
| [spike/storage-check/](spike/storage-check/) | Prototype: Merkle-proof storage checks against the piece hash; cost + cheat-detection numbers |
| [docs/archive/](docs/archive/) | Original 2023 brainstorm notes (historical, superseded) |

## Licence

The app and background service will be **AGPL-3.0**. The coordinator is closed source, with a published protocol spec and a sunset pledge (see DESIGN.md §8).

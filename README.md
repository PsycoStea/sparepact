<p align="center"><a href="https://sparepact.co.za"><img src=".github/assets/banner.png" alt="Sparepact. Free backup, because we share." width="100%"></a></p>

<p align="center">
<a href="https://sparepact.co.za"><img src="https://img.shields.io/badge/waiting_list-open-ff9b3d?style=flat-square&labelColor=15171c" alt="Waiting list: open"></a>
<img src="https://img.shields.io/badge/version-0.2.52-ff9b3d?style=flat-square&labelColor=15171c" alt="Version 0.2.52">
<img src="https://img.shields.io/badge/runs_on-Windows_%7C_Mac_%7C_Linux-ff9b3d?style=flat-square&labelColor=15171c" alt="Runs on Windows, Mac and Linux">
<a href="LICENSE"><img src="https://img.shields.io/badge/licence-AGPL--3.0-ff9b3d?style=flat-square&labelColor=15171c" alt="Licence: AGPL-3.0"></a>
</p>

<p align="center">
<a href="https://sparepact.co.za"><b>Website</b></a> &nbsp;·&nbsp;
<a href="https://sparepact.co.za/information"><b>How it works</b></a> &nbsp;·&nbsp;
<a href="https://sparepact.co.za/security"><b>Security</b></a> &nbsp;·&nbsp;
<a href="docs/PROTOCOL.md"><b>Protocol</b></a> &nbsp;·&nbsp;
<a href="mailto:hello@sparepact.co.za"><b>Contact</b></a>
</p>

You lend some disk space you aren't using, and your files are backed up on other members' computers. They are encrypted on your own device first, and only you have the key.

This is the source of the app and the background service.

> [!NOTE]
> **Sparepact isn't open yet.** Sign-up is by invite only, there is a [waiting list](https://sparepact.co.za), and this repository has no installers. The code is here so that anyone can check how the encryption works. It is early development: version 0.2.52 plus unreleased changes. Don't rely on it as your only copy of anything.

## What happens to a file

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/pieces-dark.png">
  <img src=".github/assets/pieces-light.png" alt="A file is encrypted on your computer, then split into 16 pieces kept by members. If 6 pieces are gone, the other 10 are enough to get the file back." width="100%">
</picture>

1. **Compressed** with zstd.
2. **Encrypted** on your device with XChaCha20-Poly1305, in 64 KiB segments. Each block of up to 64 MiB has its own key, derived with BLAKE3 from a random 256-bit master key and the block's random ID.
3. **Split** with Reed-Solomon coding into 16 pieces (10 data, 6 parity). Any 10 of the 16 rebuild the block.
4. **Sent** to other members' devices over QUIC ([iroh](https://github.com/n0-computer/iroh)). Each piece carries a BLAKE3 hash, so a damaged one is noticed and ignored.

The master key is made on your device. It is never sent to the server. You get a copy in your recovery kit. If you lose all your devices and the kit, nobody can open your backup.

Lost pieces can be rebuilt from any 10 others without the key.

## Code

| Path | What it is |
|---|---|
| [crates/sparepact-core](crates/sparepact-core/) | Compression, encryption and splitting. Start with `src/suite.rs`, `src/keys.rs` and `src/encode.rs` |
| [crates/sparepact-backup](crates/sparepact-backup/) | Folder snapshots, deduplication, pruning and restore |
| [crates/sparepact-protocol](crates/sparepact-protocol/) | What the agent and the coordinator say to each other; described in [docs/PROTOCOL.md](docs/PROTOCOL.md) |
| [crates/sparepact-agent](crates/sparepact-agent/) | The background service and its local web app |
| [crates/sparepact-desktop](crates/sparepact-desktop/) | The desktop window and tray icon (Tauri). Built separately |
| [crates/sparepact-service](crates/sparepact-service/) | The Windows service |
| [crates/sparepact-cli](crates/sparepact-cli/) | A developer tool that backs up to a local folder, without the network |

Many comments in the code point to `DESIGN.md` or to a file in `docs/research/`. Those are private design notes and aren't published, so you won't find them here.

## Build and try it

```sh
cargo build --release --locked
cargo test --release --locked --workspace

# Back up a folder into a local repository, without the network
./target/release/sparepact backup ~/Documents --repo repo --key dev.key
./target/release/sparepact restore latest --repo repo --key dev.key --to restored
```

## What isn't here

- **The coordinator**, the server that keeps track of accounts, devices and pieces. It is closed source. The agent's side of the protocol is in [docs/PROTOCOL.md](docs/PROTOCOL.md).
- **The internal design notes.** This is a filtered copy of a private repository. Dates and commit titles are the original ones, but files that aren't published were removed from every commit, and so were details about my own network and some commit descriptions. Because of that, older commits may not build. Some comments and commits also mention roadmap items, a release script or a security audit's finding numbers (such as `R2-F1`), which aren't published either.

## Security

See [SECURITY.md](SECURITY.md). For how the network can be misused and what is done about it, see [docs/RESPONSIBLE-USE.md](docs/RESPONSIBLE-USE.md).

## Licence

[AGPL-3.0-only](LICENSE). The bundled fonts are under the SIL Open Font License (see `crates/sparepact-agent/assets/fonts/`).

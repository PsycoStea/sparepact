#!/usr/bin/env bash
# Builds the Windows installer (docs/research/windows-installer.md):
#
#   scripts/build-windows-installer.sh <version> <agent.exe> <out dir>
#
# Cross-builds sparepact-service for x86_64-pc-windows-gnu (honouring
# SPAREPACT_BUILD_VERSION, as release.sh --lab sets it) and packs it with the
# given agent (the same file the manifest names) into
# <out dir>/Sparepact-<version>-setup.exe, whose path it prints. Needs
# makensis (Debian package nsis).
set -euo pipefail

[[ $# == 3 ]] || { echo "usage: $0 <version> <agent.exe> <out dir>" >&2; exit 2; }
version="$1" agent="$2" out="$3"
[[ -f "$agent" ]] || { echo "no agent at $agent" >&2; exit 1; }
command -v makensis >/dev/null || { echo "makensis not found: sudo apt install nsis" >&2; exit 1; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
cargo zigbuild --release --target x86_64-pc-windows-gnu -p sparepact-service >&2
service="$repo/target/x86_64-pc-windows-gnu/release/sparepact-service.exe"

mkdir -p "$out"
setup="$(cd "$out" && pwd)/Sparepact-$version-setup.exe"
makensis -V2 -DVERSION="$version" -DAGENT="$(realpath "$agent")" -DSERVICE="$service" -DOUTFILE="$setup" \
  packaging/windows/sparepact.nsi >&2
echo "$setup"

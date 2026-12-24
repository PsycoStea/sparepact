#!/usr/bin/env bash
# Builds the Windows installer (docs/research/windows-installer.md):
#
#   scripts/build-windows-installer.sh <version> <agent.exe> <app dir> <out dir>
#
# Cross-builds sparepact-service for x86_64-pc-windows-gnu (honouring
# SPAREPACT_BUILD_VERSION, as release.sh --lab sets it) and packs it with the
# given agent (the same file the manifest names) and the desktop app (<app
# dir>: sparepact-desktop.exe and WebView2Loader.dll, from
# scripts/build-desktop.sh <version> windows) into
# <out dir>/Sparepact-<version>-setup.exe, whose path it prints. Needs
# makensis 3.11 or later (Debian package nsis). WV2_CLIENT=<GUID> (lab only) builds an
# installer that finds no WebView2.
set -euo pipefail

[[ $# == 4 ]] || { echo "usage: $0 <version> <agent.exe> <app dir> <out dir>" >&2; exit 2; }
version="$1" agent="$2" app="$3" out="$4"
[[ -f "$agent" ]] || { echo "no agent at $agent" >&2; exit 1; }
[[ -f "$app/sparepact-desktop.exe" && -f "$app/WebView2Loader.dll" ]] || { echo "no sparepact-desktop.exe + WebView2Loader.dll in $app" >&2; exit 1; }
command -v makensis >/dev/null || { echo "makensis not found: sudo apt install nsis" >&2; exit 1; }
# NSIS before 3.11 makes its temp folders so that another user can get into
# them (CVE-2023-37378, CVE-2025-43715), and the installer runs elevated.
nsis="$(makensis -VERSION | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
[[ -n "$nsis" && "$(printf '%s\n' 3.11 "$nsis" | sort -V | head -1)" == 3.11 ]] || { echo "makensis is '${nsis:-unknown}': the installer needs NSIS 3.11 or later" >&2; exit 1; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
cargo zigbuild --release --locked --target x86_64-pc-windows-gnu -p sparepact-service >&2
service="$repo/target/x86_64-pc-windows-gnu/release/sparepact-service.exe"

mkdir -p "$out"
setup="$(cd "$out" && pwd)/Sparepact-$version-setup.exe"
makensis -V2 -DVERSION="$version" -DAGENT="$(realpath "$agent")" -DSERVICE="$service" -DAPP="$(realpath "$app")" \
  ${WV2_CLIENT:+-DWV2_CLIENT="$WV2_CLIENT"} -DOUTFILE="$setup" packaging/windows/sparepact.nsi >&2
echo "$setup"

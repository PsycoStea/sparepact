#!/usr/bin/env bash
# Builds the desktop app (crates/sparepact-desktop, docs/research/desktop-app.md)
# in its container:
#
#   scripts/build-desktop.sh <version> <linux|windows> <out dir>
#
# linux:   <out dir>/sparepact-desktop, built in Debian 12 (the oldest with
#          WebKitGTK 4.1), so it runs on Debian 12, Ubuntu 22.04 and later
# windows: <out dir>/sparepact-desktop.exe and WebView2Loader.dll (MinGW;
#          the .dll must sit beside the .exe)
# Prints the paths it wrote, one per line. The Mac app is built on the
# Mac (release.sh --mac-pkg).
#
# The app's version must be <version>: its own Cargo.toml (it's outside the
# workspace, so bump it, and its Cargo.lock, with the workspace's), or
# SPAREPACT_BUILD_VERSION for lab builds (release.sh --lab). Builds with
# --locked: a Cargo.lock that doesn't match fails here, not after the
# release's clean-tree check. The images (packaging/desktop/Containerfile.*)
# are built when missing (~5 minutes each, ~1.4 GB); the build itself needs
# ~2.5 GB in crates/sparepact-desktop/target-<os>, deleted once the binaries
# are copied out (the build machine's disk can't hold both OSes' builds beside the
# agent's; each run is a cold build, ~5-7 minutes). SPAREPACT_KEEP_DESKTOP_TARGET=1
# keeps it for repeated local builds.
set -euo pipefail

[[ $# == 3 ]] || { echo "usage: $0 <version> <linux|windows> <out dir>" >&2; exit 2; }
version="$1" os="$2" out="$3"
[[ "$os" == linux || "$os" == windows ]] || { echo "os must be linux or windows" >&2; exit 2; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
crate="$repo/crates/sparepact-desktop"
crate_version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$crate/Cargo.toml" | head -1)"
if [[ -n "${SPAREPACT_BUILD_VERSION:-}" ]]; then
  [[ "$SPAREPACT_BUILD_VERSION" == "$version" ]] || { echo "SPAREPACT_BUILD_VERSION is $SPAREPACT_BUILD_VERSION, not $version" >&2; exit 1; }
elif [[ "$crate_version" != "$version" ]]; then
  echo "crates/sparepact-desktop/Cargo.toml says $crate_version, not $version: bump it (and its Cargo.lock) with the workspace" >&2
  exit 1
fi

# rootless podman on the build machine: the systemd cgroup manager fails there, and
# image RUN steps need chroot isolation.
pod() { podman --cgroup-manager=cgroupfs "$@"; }
# Tagged with a hash of the Containerfiles, so a change to one (a new base
# image) is built rather than the old image used again. Images from other
# Containerfiles go first: the disk can't hold two sets.
tag="$(cat "$repo"/packaging/desktop/Containerfile.linux "$repo"/packaging/desktop/Containerfile.windows | sha256sum | cut -c1-12)"
linux_image="localhost/sparepact-desktop-build:deb12-$tag"
windows_image="localhost/sparepact-desktop-build:win-$tag"
image() {
  pod image exists "$1" && return
  local old
  for old in $(pod images --format '{{.Repository}}:{{.Tag}}' | grep '^localhost/sparepact-desktop-build:' | grep -v -- "-$tag\$" | sort -r); do
    pod image rm "$old" >&2 || true
  done
  pod build --isolation=chroot --build-arg BASE="$linux_image" -t "$1" -f "$repo/packaging/desktop/$2" "$repo/packaging/desktop" >&2
}
# Runs $3... in image $1 at the crate, with target dir $2 and the host's Rust.
in_box() {
  local img="$1" target="$2"
  shift 2
  pod run --rm --cgroups=disabled -v "$repo:/src" -v "$HOME/.cargo:/root/.cargo" -v "$HOME/.rustup:/root/.rustup" \
    -e CARGO_HOME=/root/.cargo -e RUSTUP_HOME=/root/.rustup -e PATH=/root/.cargo/bin:/usr/bin:/bin \
    -e CARGO_INCREMENTAL=0 -e CARGO_TARGET_DIR="/src/crates/sparepact-desktop/$target" \
    -e CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
    ${SPAREPACT_BUILD_VERSION:+-e SPAREPACT_BUILD_VERSION} \
    -w /src/crates/sparepact-desktop "$img" "$@"
}

mkdir -p "$out"
out="$(cd "$out" && pwd)"
image "$linux_image" Containerfile.linux
if [[ $os == linux ]]; then
  in_box "$linux_image" target-linux cargo build --release --locked >&2
  said="$(in_box "$linux_image" target-linux target-linux/release/sparepact-desktop --version)"
  [[ "$said" == "sparepact-desktop $version" ]] || { echo "the Linux app says '$said', not $version" >&2; exit 1; }
  cp "$crate/target-linux/release/sparepact-desktop" "$out/"
  [[ -n "${SPAREPACT_KEEP_DESKTOP_TARGET:-}" ]] || rm -rf "$crate/target-linux"
  echo "$out/sparepact-desktop"
else
  image "$windows_image" Containerfile.windows
  in_box "$windows_image" target-win cargo build --release --locked --target x86_64-pc-windows-gnu >&2
  rel="$crate/target-win/x86_64-pc-windows-gnu/release"
  cp "$rel/sparepact-desktop.exe" "$rel/WebView2Loader.dll" "$out/"
  [[ -n "${SPAREPACT_KEEP_DESKTOP_TARGET:-}" ]] || rm -rf "$crate/target-win"
  echo "$out/sparepact-desktop.exe"
  echo "$out/WebView2Loader.dll"
fi

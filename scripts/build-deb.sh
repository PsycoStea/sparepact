#!/usr/bin/env bash
# Packs an agent binary into a .deb (docs/research/packaging.md):
#
#   scripts/build-deb.sh <version> <amd64|arm64> <binary> <out dir>
#
# Writes <out dir>/sparepact-agent_<version>_<arch>.deb (the name the agent's
# update notice gives, update::deb_name). The binary is used as is: the same
# file the manifest names, built for glibc 2.31 (release.sh). The menu entry
# belongs to the desktop app's package, sparepact (build-desktop-deb.sh).
set -euo pipefail

[[ $# == 4 ]] || { echo "usage: $0 <version> <amd64|arm64> <binary> <out dir>" >&2; exit 2; }
version="$1" arch="$2" bin="$3" out="$4"
[[ "$arch" == amd64 || "$arch" == arm64 ]] || { echo "arch must be amd64 or arm64" >&2; exit 2; }
[[ -f "$bin" ]] || { echo "no binary at $bin" >&2; exit 1; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
src="$repo/packaging/deb"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"

install -Dm755 "$bin" "$root/usr/bin/sparepact-agent"
install -Dm644 "$src/sparepact-agent@.service" "$root/usr/lib/systemd/system/sparepact-agent@.service"
install -Dm644 "$src/copyright" "$root/usr/share/doc/sparepact-agent/copyright"
install -d "$root/DEBIAN"
install -m755 "$src/postinst" "$src/prerm" "$src/postrm" "$root/DEBIAN/"

size="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
cat > "$root/DEBIAN/control" <<EOF
Package: sparepact-agent
Version: $version
Architecture: $arch
Maintainer: Sparepact <sparepact@psyconet.co.za>
Installed-Size: $size
Depends: libc6 (>= 2.31), libgcc-s1 | libgcc1
Suggests: sparepact, xdg-utils
Section: utils
Priority: optional
Homepage: https://sparepact.psyconet.co.za/download
Description: back up your files and donate spare disk space
 Sparepact backs up your folders to other people's computers, encrypted on
 yours first, in exchange for donating spare space on your own. This package
 runs the Sparepact service for the user who installed it. On a desktop,
 install the sparepact package as well for the Sparepact app; without it,
 the command "sparepact-agent app" opens Sparepact in your browser.
EOF

mkdir -p "$out"
deb="$out/sparepact-agent_${version}_${arch}.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"

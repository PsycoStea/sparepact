#!/usr/bin/env bash
# Packs the Linux desktop app into the `sparepact` .deb
# (docs/research/desktop-app.md, Build plan stage 3):
#
#   scripts/build-desktop-deb.sh <version> <app binary> <out dir>
#
# Writes <out dir>/sparepact_<version>_amd64.deb (the name the agent's update
# notice gives beside its own when the app is installed) and prints its path.
# <app binary> is scripts/build-desktop.sh's Linux build. 64-bit PCs only
# (decision B).
#
# The package brings the app, the menu entry (moved here from
# sparepact-agent, which no longer ships it, hence Replaces/Breaks), its
# icon in every hicolor size, and the sign-in entry for the tray icon
# (/etc/xdg/autostart, a conffile; `sparepact-desktop --tray` stops by
# itself when there's no tray, Sparepact isn't set up for that account, or
# its user turned "Start at sign-in" off). It recommends the indicator
# library the tray needs and gdbus (it asks the session bus whether a tray
# exists); without them the app works as before, with no icon. It depends on the agent of the same version or newer (the app
# relies on its /login next=) and on the libraries the binary links,
# measured with dpkg-shlibdeps in the Debian 12 build image (the oldest
# release it supports), not written by hand.
set -euo pipefail

[[ $# == 3 ]] || { echo "usage: $0 <version> <app binary> <out dir>" >&2; exit 2; }
version="$1" bin="$2" out="$3"
[[ -f "$bin" ]] || { echo "no app at $bin" >&2; exit 1; }
bin="$(realpath "$bin")"

repo="$(cd "$(dirname "$0")/.." && pwd)"
source "$repo/scripts/desktop-images.sh"
image="$linux_image"
podman --cgroup-manager=cgroupfs image exists "$image" || { echo "no $image: run scripts/build-desktop.sh first" >&2; exit 1; }

# shlibs:Depends=libc6 (>= 2.34), libgtk-3-0 (>= 3.24.20), ...
shlibs="$(podman --cgroup-manager=cgroupfs run --rm --cgroups=disabled -v "$bin:/work/sparepact-desktop:ro" "$image" sh -c \
  'mkdir -p /tmp/p/debian && cd /tmp/p && printf "Source: sparepact\n\nPackage: sparepact\nArchitecture: amd64\n" >debian/control && dpkg-shlibdeps -O /work/sparepact-desktop 2>/dev/null')"
libs="${shlibs#shlibs:Depends=}"
[[ "$shlibs" == shlibs:Depends=* && "$libs" == *libwebkit2gtk-4.1* ]] || { echo "dpkg-shlibdeps said: $shlibs" >&2; exit 1; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
install -Dm755 "$bin" "$root/usr/bin/sparepact-desktop"
install -Dm644 "$repo/packaging/desktop/sparepact.desktop" "$root/usr/share/applications/sparepact.desktop"
for png in "$repo"/crates/sparepact-desktop/icons/hicolor/*.png; do
  n="$(basename "$png" .png)"
  install -Dm644 "$png" "$root/usr/share/icons/hicolor/$n/apps/sparepact.png"
done
install -Dm644 "$repo/crates/sparepact-desktop/icons/sparepact.svg" "$root/usr/share/icons/hicolor/scalable/apps/sparepact.svg"
install -Dm644 "$repo/packaging/desktop/sparepact-autostart.desktop" "$root/etc/xdg/autostart/sparepact-desktop.desktop"
install -Dm644 "$repo/packaging/deb/copyright" "$root/usr/share/doc/sparepact/copyright"
install -d "$root/DEBIAN"
echo /etc/xdg/autostart/sparepact-desktop.desktop > "$root/DEBIAN/conffiles"

size="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
cat > "$root/DEBIAN/control" <<EOF
Package: sparepact
Version: $version
Architecture: amd64
Maintainer: Sparepact <sparepact@psyconet.co.za>
Installed-Size: $size
Depends: sparepact-agent (>= $version), $libs
Recommends: libayatana-appindicator3-1, libglib2.0-bin
Replaces: sparepact-agent (<< $version)
Breaks: sparepact-agent (<< $version)
Section: utils
Priority: optional
Homepage: https://sparepact.psyconet.co.za/download
Description: Sparepact desktop app
 Sparepact backs up your folders to other people's computers, encrypted on
 yours first, in exchange for donating spare space on your own. This package
 is the Sparepact app for your desktop: a window for the Sparepact service
 (package sparepact-agent), in your applications menu, and its icon in the
 tray with the backup status.
EOF

mkdir -p "$out"
deb="$(cd "$out" && pwd)/sparepact_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"

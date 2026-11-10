#!/usr/bin/env bash
# Builds the Mac installer (docs/research/mac-pkg-and-docker.md). Runs on a
# Mac (pkgbuild and productbuild are macOS-only); release.sh --mac-pkg runs
# it on a Mac at the release's commit:
#
#   scripts/build-mac-pkg.sh <version> <agent> <app> <out dir>
#
# Packs packaging/mac/Sparepact.app (the desktop app <app>, built on this Mac
# from crates/sparepact-desktop, carrying the given agent, the same file the
# manifest names, for postinstall to set up) and packaging/mac/scripts into
# <out dir>/Sparepact-<version>.pkg, whose path it prints. Unsigned.
set -euo pipefail

[[ $# == 4 ]] || { echo "usage: $0 <version> <agent> <app> <out dir>" >&2; exit 2; }
version="$1" agent="$2" desktop="$3" out="$4"
[[ -f "$agent" ]] || { echo "no agent at $agent" >&2; exit 1; }
[[ -f "$desktop" ]] || { echo "no app at $desktop" >&2; exit 1; }
command -v pkgbuild >/dev/null || { echo "pkgbuild not found: this runs on a Mac" >&2; exit 1; }

repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"
mkdir -p "$root" "$work/resources" "$out"
cp -R "$repo/packaging/mac/Sparepact.app" "$root/"
app="$root/Sparepact.app/Contents"
sed -i '' "s/@VERSION@/$version/g" "$app/Info.plist"
mkdir -p "$app/MacOS" "$app/Resources"
cp "$desktop" "$app/MacOS/sparepact-desktop"
cp "$repo/crates/sparepact-desktop/icons/icon.icns" "$app/Resources/sparepact.icns"
cp "$agent" "$app/Resources/sparepact-agent"
chmod 755 "$app/Resources/sparepact-agent" "$app/MacOS/sparepact-desktop"

# Not relocatable: otherwise Installer puts it wherever another
# Sparepact.app was found, and postinstall wouldn't find the agent.
pkgbuild --analyze --root "$root" "$work/component.plist" >&2
# (Newer pkgbuild leaves the key out; add it either way.)
/usr/libexec/PlistBuddy -c "Delete :0:BundleIsRelocatable" "$work/component.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" "$work/component.plist"
# Replace the Sparepact.app already there even when its identifier differs
# (0.2.38-0.2.40 shipped org.sparepact.app, the browser launcher). With the
# default (strict) Installer keeps that bundle and puts this one in
# /Applications/Sparepact.localized/ instead, decided before preinstall runs
# (found in stage 4, docs/research/desktop-app.md; a dummy-bundle lab showed
# strict relocating and false replacing in place).
/usr/libexec/PlistBuddy -c "Delete :0:BundleHasStrictIdentifier" "$work/component.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :0:BundleHasStrictIdentifier bool false" "$work/component.plist"
pkgbuild --root "$root" --component-plist "$work/component.plist" --scripts "$repo/packaging/mac/scripts" \
  --identifier org.sparepact.pkg --version "$version" --install-location /Applications --ownership recommended \
  "$work/sparepact-component.pkg" >&2
sed "s/@VERSION@/$version/g" "$repo/packaging/mac/distribution.xml" > "$work/distribution.xml"
cp "$repo/packaging/mac/conclusion.html" "$work/resources/"
pkg="$(cd "$out" && pwd)/Sparepact-$version.pkg"
productbuild --distribution "$work/distribution.xml" --resources "$work/resources" --package-path "$work" "$pkg" >&2
echo "$pkg"

#!/usr/bin/env bash
# Every icon file of the desktop app, from the logo's SVG source
# (crates/sparepact-desktop/icons/src/make_svgs.py). Needs python3 and
# google-chrome (or CHROME=<path>), which rasterises the SVGs.
#
#   scripts/make-icons.sh
#
# Writes into crates/sparepact-desktop/icons/:
#   icon.png (256), icon.ico, icon.icns, sparepact.svg
#   hicolor/<n>x<n>.png              the deb's icon theme sizes
#   tray/<state>.png, tray/<state>-white.png   32 px (Windows, Linux): black
#                                    or white devices for light or dark bars
#   tray/mac/<state>[-white].png     36 px (18 pt @2x, macOS menu bar)
#   (<state>: normal, attn, busy-0 .. busy-4)
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
icons="$repo/crates/sparepact-desktop/icons"
chrome=${CHROME:-google-chrome}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 "$icons/src/make_svgs.py" "$work/svg" >/dev/null

# render SRC.svg SIZE OUT.png: the SVG at SIZE px, transparent.
render() {
  local src=$1 size=$2 out=$3
  local tmp="$work/r-$size-$(basename "$src")"
  sed -e "s/width=\"[0-9]*\" height=\"[0-9]*\" viewBox/width=\"$size\" height=\"$size\" viewBox/" "$src" > "$tmp"
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --no-first-run --no-default-browser-check \
    --user-data-dir="$work/chrome" --default-background-color=00000000 \
    --window-size="$size,$size" --screenshot="$out" "file://$tmp" >/dev/null 2>&1
  python3 "$icons/src/pack.py" check "$out" "$size" "$size"
}

mkdir -p "$work/app" "$icons/hicolor" "$icons/tray/mac"
for s in 16 20 22 24 32 40 48 64 128 256 512 1024; do
  render "$work/svg/app.svg" "$s" "$work/app/$s.png"
done
cp "$work/app/256.png" "$icons/icon.png"
cp "$work/svg/app.svg" "$icons/sparepact.svg"
python3 "$icons/src/pack.py" ico "$icons/icon.ico" $(for s in 16 20 24 32 40 48 64 256; do echo "$work/app/$s.png"; done)
python3 "$icons/src/pack.py" icns "$icons/icon.icns" "$work/app"
for s in 16 22 24 32 48 64 128 256 512; do
  cp "$work/app/$s.png" "$icons/hicolor/${s}x${s}.png"
done

for f in "$work"/svg/tray-*.svg; do
  name=$(basename "$f" .svg); name=${name#tray-}
  render "$f" 32 "$icons/tray/$name.png"
  render "$f" 36 "$icons/tray/mac/$name.png"
done
echo "icons written to $icons"

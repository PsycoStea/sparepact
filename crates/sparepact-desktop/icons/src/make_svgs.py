#!/usr/bin/env python3
"""The Sparepact logo ("Constellation") as SVG files: the app icon and the
tray icon in its states. One source of truth for every icon file;
`scripts/make-icons.sh` turns these into PNG, ICO and ICNS.

Picked and tuned with /design on 2026-11-21 (design/icon/DESIGN.md, the
settings in design/.tune/sparepact-icon.json). The numbers below are those
settings; the drawing code is the tuning page's, in Python.

    python3 make_svgs.py OUT_DIR

Writes:
    app.svg                 the app icon, 64-unit grid (tile included)
    tray-normal.svg         tray, normal: orange links and centre, black devices
    tray-attn.svg           tray, needs attention (red "!" badge)
    tray-busy-0..N-1.svg    tray, backing up: one device dimmed per frame
    tray-*-white.svg        the same with white devices (dark bars)

The tray is in colour (option B "Colour mark", picked 2026-11-22 over the
one-colour template: design/icon/colour-tray.py shows the options): only
the devices follow the bar, so every OS, the macOS menu bar included, gets
a black and a white set.
"""
import os
import sys

# Tuned values (tray units; the app icon draws them 1.5x).
ACC, INK, ALERT = "#ff9b3d", "#15171c", "#e5484d"
TILE_RADIUS = 8          # on the 64 grid
SPREAD = 1.1
LINE, NODE, HUB_R = 2.0, 3.5, 4.2
DIM = 0.2                # a dimmed device's opacity in a busy frame
# Round 2's hand-placed network (tray units), your device at HUB.
NODES = [(5, 7), (26.5, 5.5), (27.5, 21.5), (17.5, 28.5), (4, 24)]
HUB = (14.5, 16.5)


def f2(n):
    return f"{n:.2f}".rstrip("0").rstrip(".")


def fitted(lo, hi, cen):
    """Points scaled to fill [lo, hi] (keeping the aspect), then spread."""
    pts = [((x - 16) / 12.5, (y - 16) / 12.5) for x, y in NODES + [HUB]]
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    k = min((hi - lo) / (max(xs) - min(xs)), (hi - lo) / (max(ys) - min(ys)))
    ox = lo + ((hi - lo) - (max(xs) - min(xs)) * k) / 2 - min(xs) * k
    oy = lo + ((hi - lo) - (max(ys) - min(ys)) * k) / 2 - min(ys) * k
    out = [(ox + x * k, oy + y * k) for x, y in pts]
    if SPREAD > 1:
        out = [(cen + (x - cen) * SPREAD, cen + (y - cen) * SPREAD) for x, y in out]
    return out[:-1], out[-1]


def network(scale, box_lo, box_hi, cen, line_c, node_c, hub_c, dim=None):
    ns, hs, lw = NODE * scale, HUB_R * scale, LINE * scale
    pad = max(ns, hs) + 0.5
    nodes, hub = fitted(box_lo + pad, box_hi - pad, cen)
    lines = "".join(f'<path d="M{f2(hub[0])} {f2(hub[1])}L{f2(x)} {f2(y)}" stroke="{line_c}" stroke-width="{f2(lw)}"/>' for x, y in nodes)
    dots = "".join(
        f'<circle cx="{f2(x)}" cy="{f2(y)}" r="{f2(ns)}" fill="{node_c}"' + (f' opacity="{DIM}"' if i == dim else "") + "/>"
        for i, (x, y) in enumerate(nodes)
    )
    return lines + dots + f'<circle cx="{f2(hub[0])}" cy="{f2(hub[1])}" r="{f2(hs)}" fill="{hub_c}"/>'


def svg(size, body):
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 {size} {size}">{body}</svg>\n'


def app():
    tile = (
        f'<rect x=".5" y=".5" width="63" height="63" rx="{f2(TILE_RADIUS - .5)}" fill="{INK}" '
        'stroke="#fff" stroke-opacity=".16" stroke-width="1"/>'
    )
    return svg(64, tile + network(1.5, 10, 54, 32, ACC, "#fff", ACC))


def tray(dim=None, attn=False, c="#000"):
    """`c`: the devices' colour, the bar's ink (black on light bars, white
    on dark ones); the links and your device stay orange."""
    body = network(1.0, 0, 32, 16, ACC, c, ACC, dim)
    if not attn:
        return svg(32, body)
    # The "!" badge: space cut out of the network around a red disc with a
    # white "!" (red and white read on light and dark bars alike).
    return svg(32, (
        '<defs><mask id="a"><rect width="32" height="32" fill="#fff"/><circle cx="25.5" cy="25" r="8.6" fill="#000"/></mask></defs>'
        f'<g mask="url(#a)">{body}</g><circle cx="25.5" cy="25" r="6.6" fill="{ALERT}"/>'
        '<path d="M25.5 21.4v4M25.5 28.4v.1" stroke="#fff" stroke-width="2.3" stroke-linecap="round"/>'
    ))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    files = {"app.svg": app()}
    for suffix, c in (("", "#000"), ("-white", "#fff")):
        files[f"tray-normal{suffix}.svg"] = tray(c=c)
        files[f"tray-attn{suffix}.svg"] = tray(attn=True, c=c)
        for i in range(len(NODES)):
            files[f"tray-busy-{i}{suffix}.svg"] = tray(dim=i, c=c)
    for name, text in files.items():
        with open(os.path.join(out, name), "w") as f:
            f.write(text)
    print(f"wrote {len(files)} files to {out}")


if __name__ == "__main__":
    main()

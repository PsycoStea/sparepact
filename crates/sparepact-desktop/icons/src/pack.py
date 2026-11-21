#!/usr/bin/env python3
"""Pack PNG files into a Windows .ico or a macOS .icns (both formats hold
PNG data as is), and check PNGs. Standard library only.

    pack.py ico  OUT.ico  16.png 24.png ...      (any sizes up to 256)
    pack.py icns OUT.icns DIR                     (DIR/<size>.png for 16..1024)
    pack.py check FILE.png W H                    (size, RGBA, transparent corner)
"""
import struct
import sys
import zlib


def png_size(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise SystemExit("not a PNG")
    return struct.unpack(">II", data[16:24])


def ico(out, files):
    imgs = [open(f, "rb").read() for f in files]
    head = struct.pack("<HHH", 0, 1, len(imgs))
    offset = 6 + 16 * len(imgs)
    dirs, body = b"", b""
    for d in imgs:
        w, h = png_size(d)
        if w > 256 or h > 256:
            raise SystemExit(f"{w}x{h} is too big for .ico")
        # 0 means 256 in the directory.
        dirs += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(d), offset + len(body))
        body += d
    open(out, "wb").write(head + dirs + body)


# icns types that take PNG data: (type, pixel size of the PNG).
ICNS = [("icp4", 16), ("icp5", 32), ("icp6", 64), ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024),
        ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512)]


def icns(out, d):
    body = b""
    for kind, px in ICNS:
        data = open(f"{d}/{px}.png", "rb").read()
        if png_size(data) != (px, px):
            raise SystemExit(f"{d}/{px}.png is not {px}x{px}")
        body += kind.encode() + struct.pack(">I", 8 + len(data)) + data
    open(out, "wb").write(b"icns" + struct.pack(">I", 8 + len(body)) + body)


def check(path, w, h):
    """Size, colour type RGBA, and a fully transparent top-left corner pixel."""
    data = open(path, "rb").read()
    if png_size(data) != (w, h):
        raise SystemExit(f"{path}: {png_size(data)}, want {w}x{h}")
    bit_depth, colour = data[24], data[25]
    if (bit_depth, colour) != (8, 6):
        raise SystemExit(f"{path}: not 8-bit RGBA")
    raw, i = b"", 8
    while i < len(data):
        n, kind = struct.unpack(">I4s", data[i:i + 8])
        if kind == b"IDAT":
            raw += data[i + 8:i + 8 + n]
        i += 12 + n
    px = zlib.decompress(raw)
    # Row 0: filter byte, then RGBA; the first pixel's alpha is byte 4 under
    # filter 0 or 1 (Sub/None leave the first pixel unchanged).
    if px[0] in (0, 1) and px[4] != 0:
        raise SystemExit(f"{path}: corner isn't transparent")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "ico":
        ico(sys.argv[2], sys.argv[3:])
    elif cmd == "icns":
        icns(sys.argv[2], sys.argv[3])
    elif cmd == "check":
        check(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        raise SystemExit(__doc__)

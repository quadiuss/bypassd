"""Draws the Bypass icon (the same shape as bypassd/gui/static/icon.svg) and writes it as a
Windows .ico with 16-256 px images. Standard library only, so it runs anywhere the build runs.

    python make_icon.py out.ico
"""
import math
import struct
import sys
import zlib

HI = 1024                      # drawing resolution; sizes are averaged down from it
U = HI / 64                    # the SVG's 64-unit grid
BLUE = (0x0B, 0x63, 0xC9)


def _rounded_rect(mask, x0, y0, x1, y1, r):
    x0, y0, x1, y1, r = (v * U for v in (x0, y0, x1, y1, r))
    for y in range(int(y0), int(math.ceil(y1))):
        cy = y + 0.5
        dy = max(y0 + r - cy, cy - (y1 - r), 0)
        if dy > r:
            continue
        inset = r - math.sqrt(r * r - dy * dy) if dy else 0
        a, b = int(round(x0 + inset)), int(round(x1 - inset))
        row = mask[y]
        row[a:b] = b"\x01" * (b - a)


def _disc(mask, cx, cy, r):
    for y in range(int(cy - r), int(cy + r) + 1):
        if 0 <= y < HI:
            dy = y + 0.5 - cy
            if abs(dy) <= r:
                w = math.sqrt(r * r - dy * dy)
                a, b = max(0, int(round(cx - w))), min(HI, int(round(cx + w)))
                mask[y][a:b] = b"\x01" * (b - a)


def _stroke_cubic(mask, p0, p1, p2, p3, width):
    r = width * U / 2
    steps = 240
    for i in range(steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt ** 3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t ** 3 * p3[0]
        y = mt ** 3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t ** 3 * p3[1]
        _disc(mask, x * U, y * U, r)


def draw():
    new = lambda: [bytearray(HI) for _ in range(HI)]   # noqa: E731
    bg, bar, fg = new(), new(), new()
    _rounded_rect(bg, 0, 0, 64, 64, 14)
    _rounded_rect(bar, 28, 30, 36, 52, 3)
    _stroke_cubic(fg, (12, 44), (12, 20), (52, 20), (52, 44), 7)
    _disc(fg, 52 * U, 44 * U, 6.5 * U)
    return bg, bar, fg


def render(layers, size, back=BLUE):
    """RGBA rows (top-down) at `size`, by averaging the high-resolution masks."""
    bg, bar, fg = layers
    edges = [round(i * HI / size) for i in range(size + 1)]
    rows = []
    for j in range(size):
        y0, y1 = edges[j], edges[j + 1]
        out = bytearray()
        for i in range(size):
            x0, x1 = edges[i], edges[i + 1]
            n = (y1 - y0) * (x1 - x0)
            a = sum(sum(bg[y][x0:x1]) for y in range(y0, y1)) / n
            b = sum(sum(bar[y][x0:x1]) for y in range(y0, y1)) / n
            f = sum(sum(fg[y][x0:x1]) for y in range(y0, y1)) / n
            col = []
            for c in back:
                v = c + (255 - c) * 0.45 * b       # the bar: white at 45 %
                v = v + (255 - v) * f              # the arc and dot: white
                col.append(int(round(v)))
            out += bytes(col) + bytes([int(round(255 * a))])
        rows.append(bytes(out))
    return rows


def png(rows, size):
    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def dib(rows, size):
    """A classic 32-bit icon image (BGRA, bottom-up, then an all-clear AND mask)."""
    head = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    px = b"".join(bytes(b for k in range(0, len(r), 4) for b in (r[k + 2], r[k + 1], r[k], r[k + 3]))
                  for r in reversed(rows))
    mask_row = ((size + 31) // 32) * 4
    return head + px + b"\x00" * (mask_row * size)


def ico(images):
    out = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    blobs = b""
    for size, data in images:
        out += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs += data
    return out + blobs


def tray_icons(folder):
    """The two notification-area icons (blue: on, grey: off), kept in the repository."""
    layers = draw()
    for name, back in (("tray-on.ico", BLUE), ("tray-off.ico", (0x6B, 0x6F, 0x76))):
        with open(f"{folder}/{name}", "wb") as fh:
            fh.write(ico([(s, dib(render(layers, s, back), s)) for s in (16, 20, 24, 32, 48)]))


def main(path):
    layers = draw()
    images = []
    for size in (16, 20, 24, 32, 40, 48, 64, 256):
        rows = render(layers, size)
        images.append((size, png(rows, size) if size >= 256 else dib(rows, size)))
    with open(path, "wb") as fh:
        fh.write(ico(images))
    if len(sys.argv) > 2:                      # optional: a PNG preview
        with open(sys.argv[2], "wb") as fh:
            fh.write(png(render(layers, 256), 256))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--tray"]:
        tray_icons(sys.argv[2])
        sys.exit(0)
    main(sys.argv[1] if len(sys.argv) > 1 else "bypass.ico")

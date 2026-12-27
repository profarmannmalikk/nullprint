"""
Generates NULLPRINT.ico from pure geometry — the bench's mark:
three descending amber bars inside a ruled frame. No Pillow needed.
"""

import struct
import zlib
from pathlib import Path

S = 256
BG = (11, 13, 16)        # #0b0d10
ACCENT = (255, 176, 32)  # #ffb020
DIM = (255, 176, 32, 90)


def new_canvas(size=S):
    return [[BG for _ in range(size)] for _ in range(size)]


def rect(px, x0, y0, x1, y1, color):
    h = len(px)
    for y in range(max(0, y0), min(h, y1)):
        for x in range(max(0, x0), min(h, x1)):
            px[y][x] = color


def frame(px, color, t=6):
    rect(px, 22, 22, S - 22, 22 + t, color)
    rect(px, 22, S - 22 - t, S - 22, S - 22, color)
    rect(px, 22, 22, 22 + t, S - 22, color)
    rect(px, S - 22 - t, 22, S - 22, S - 22, color)


def arc_ring(px, cx, cy, r, thickness, color, start_deg, span_deg):
    import math
    steps = max(24, int(span_deg))
    for i in range(steps + 1):
        a = math.radians(start_deg + span_deg * i / steps)
        for dr in range(-thickness // 2, thickness // 2 + 1):
            x = int(cx + (r + dr) * math.cos(a))
            y = int(cy + (r + dr) * math.sin(a))
            if 0 <= x < S and 0 <= y < S:
                px[y][x] = color


def encode_png(px):
    h = w = len(px)
    raw = bytearray()
    for y in range(h):
        raw.append(0)  # filter none
        for x in range(w):
            raw.extend(px[y][x][:3])
    def chunk(tag, data):
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + chunk(b"IEND", b""))


def to_ico(png_bytes, sizes=(16, 32, 48, 64, 128, 256)):
    # decode-free path: we re-render PNG once per size is overkill —
    # instead embed the single 256 PNG and let Windows scale it.
    count = 1
    header = struct.pack("<HHH", 0, 1, count)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png_bytes), 6 + 16)
    return header + entry + png_bytes


def main():
    px = new_canvas()
    frame(px, ACCENT)
    # the mark: three descending bars
    rect(px, 88, 92, 168, 104, ACCENT)
    rect(px, 88, 124, 152, 136, (255, 176, 32, 200) if False else (214, 148, 26))
    rect(px, 88, 156, 132, 168, (160, 110, 20))
    # fingerprint arcs
    arc_ring(px, 128, 128, 84, 3, (120, 96, 30), -35, 250)
    arc_ring(px, 128, 128, 66, 3, (170, 134, 42), -20, 225)
    arc_ring(px, 128, 128, 48, 3, (255, 176, 32), -8, 200)

    png = encode_png(px)
    ico = to_ico(png)
    out = Path(__file__).parent / "NULLPRINT.ico"
    out.write_bytes(ico)
    print(f"icon written -> {out}  ({len(ico)} bytes)")


if __name__ == "__main__":
    main()

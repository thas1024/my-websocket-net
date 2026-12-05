"""Writes the four template favicons as 16x16 32-bit ICO files.

Kept as a script rather than checked-in binary blobs nobody can review: the icon
is sixteen lines of pixel math, and re-running this is the way to change it.
"""
import struct
import pathlib

W = H = 16


def ico(pixels):
    xor = bytearray()
    for y in range(H - 1, -1, -1):          # bottom-up
        for x in range(W):
            r, g, b, a = pixels[y][x]
            xor += bytes((b, g, r, a))
    and_mask = bytearray()
    for y in range(H - 1, -1, -1):
        row = 0
        for x in range(W):
            if pixels[y][x][3] == 0:
                row |= 1 << (15 - x)
        and_mask += struct.pack("<H", row) + b"\x00\x00"
    dib = struct.pack("<IiiHHIIiiII", 40, W, H * 2, 1, 32, 0,
                      len(xor) + len(and_mask), 0, 0, 0, 0)
    image = dib + bytes(xor) + bytes(and_mask)
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", W, H, 0, 0, 1, 32, len(image), 22)
    return header + entry + image


def canvas():
    return [[(0, 0, 0, 0) for _ in range(W)] for _ in range(H)]


def rounded(px, color, radius=3, inset=1):
    for y in range(inset, H - inset):
        for x in range(inset, W - inset):
            cx = min(x - inset, W - inset - 1 - x)
            cy = min(y - inset, H - inset - 1 - y)
            if cx < radius and cy < radius:
                if (radius - cx) ** 2 + (radius - cy) ** 2 > radius ** 2 + 1:
                    continue
            px[y][x] = color


def lines(px, color):
    for y in (5, 8, 11):
        for x in range(4, 12):
            px[y][x] = color


def chevron(px, color):
    for x, y in [(6, 4), (7, 5), (8, 6), (9, 7), (8, 8), (7, 9), (6, 10),
                 (9, 5), (9, 6), (9, 8), (9, 9)]:
        px[y][x] = color
        px[y][x + 1] = color


def folder(px, color):
    for x in range(4, 12):
        px[6][x] = color
    for y in range(7, 12):
        for x in range(4, 12):
            px[y][x] = color
    for x in range(4, 7):
        px[5][x] = color


def bolt(px, color):
    for x, y in [(9, 3), (8, 4), (7, 5), (6, 6), (8, 6), (7, 7), (6, 8),
                 (5, 9), (6, 9), (7, 9), (8, 9), (9, 9), (8, 10), (7, 11), (6, 12)]:
        px[y][x] = color


SPECS = {
    "forum": ((122, 59, 46), lines),
    "ai-relay": ((92, 225, 160), chevron),
    "netdisk": ((47, 111, 208), folder),
    "cdn": ((91, 70, 217), bolt),
}

root = pathlib.Path(__file__).resolve().parents[1] / "web" / "site"
for name, (accent, glyph) in SPECS.items():
    px = canvas()
    rounded(px, (*accent, 255))
    glyph(px, (255, 255, 255, 235))
    path = root / name / "favicon.ico"
    path.write_bytes(ico(px))
    print(f"{path.relative_to(root.parent.parent)}  {path.stat().st_size} bytes")

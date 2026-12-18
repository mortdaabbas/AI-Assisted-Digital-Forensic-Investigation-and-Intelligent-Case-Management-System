"""Generate the Windows/Tauri icon assets for AI-Assisted Digital Forensic Investigation and Intelligent Case Management System.

The repository's logo is an SVG (public/logo.svg). Build tooling in this repo
has no Pillow/cairo dependency, so this script renders the same visual identity
procedurally (bronze/gold eight-pointed star over a dark radial field, cyan
sensor, stepped ziggurat) into RGBA PNGs and a multi-size ICO file using only
the Python standard library.

Run:  python scripts/generate_icons.py
Outputs: src-tauri/icons/{32x32,128x128,128x128@2x,icon}.png and icon.ico
"""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ICONS = ROOT / "src-tauri" / "icons"

GOLD = (207, 165, 94)
GOLD_LIGHT = (226, 194, 131)
GOLD_DARK = (138, 95, 42)
CYAN = (78, 210, 228)
CYAN_LIGHT = (181, 242, 250)
BG_INNER = (19, 42, 69)
BG_MID = (10, 22, 38)
BG_OUTER = (5, 9, 16)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * max(0.0, min(1.0, t))


def mix(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[float, float, float]:
    return (lerp(c1[0], c2[0], t), lerp(c1[1], c2[1], t), lerp(c1[2], c2[2], t))


def blend(dst: tuple[float, float, float], src: tuple[int, int, int], alpha: float) -> tuple[float, float, float]:
    return (
        lerp(dst[0], src[0], alpha),
        lerp(dst[1], src[1], alpha),
        lerp(dst[2], src[2], alpha),
    )


def in_rounded_rect(x: float, y: float, left: float, top: float, right: float, bottom: float, radius: float) -> bool:
    if x < left or x > right or y < top or y > bottom:
        return False
    cx = min(max(x, left + radius), right - radius)
    cy = min(max(y, top + radius), bottom - radius)
    dx = x - cx
    dy = y - cy
    return dx * dx + dy * dy <= radius * radius


def in_trapezoid(x: float, y: float, top_y: float, bottom_y: float, half_top: float, half_bottom: float, cx: float) -> bool:
    if y < top_y or y > bottom_y:
        return False
    t = (y - top_y) / max(1e-6, bottom_y - top_y)
    half = half_top + (half_bottom - half_top) * t
    return abs(x - cx) <= half


def sample(px: float, py: float) -> tuple[float, float, float, float]:
    """Return RGBA in 0..255 for normalised coordinates (0..1, origin top-left)."""
    # Base rounded card.
    radius = 0.2
    inside = in_rounded_rect(px, py, 0.016, 0.016, 0.984, 0.984, radius)
    if not inside:
        return (0.0, 0.0, 0.0, 0.0)
    dx = px - 0.5
    dy = py - 0.36
    dist = math.sqrt(dx * dx + dy * dy) / 0.72
    if dist < 0.48:
        color = mix(BG_INNER, BG_MID, dist / 0.48)
    else:
        color = mix(BG_MID, BG_OUTER, (dist - 0.48) / 0.52)

    # Outer rings.
    d = math.hypot(px - 0.5, py - 0.5)
    if abs(d - 0.4) < 0.006:
        color = blend(color, GOLD_LIGHT, 0.28)
    if abs(d - 0.36) < 0.0025 and int((math.atan2(py - 0.5, px - 0.5) / math.tau) * 64) % 2 == 0:
        color = blend(color, GOLD_LIGHT, 0.2)

    # Cyan circuit traces.
    for sign in (-1.0, 1.0):
        for base_y, dx2, dy2 in ((0.49, 0.1, 0.035), (0.58, 0.12, -0.045), (0.66, 0.08, 0.045)):
            x0 = 0.5 + sign * 0.13
            if abs(py - base_y) < 0.005 and (px - x0) * sign > 0 and (px - x0) * sign < 0.16:
                color = blend(color, CYAN, 0.5)
            ex = x0 + sign * (0.16 + 0.0)
            if abs(px - ex) < 0.02 and abs(py - (base_y + dy2)) < 0.02:
                color = blend(color, CYAN, 0.45)

    # Ziggurat steps: dark fill with gold outline.
    steps = [
        (0.79, 0.875, 0.31, 0.35),
        (0.735, 0.79, 0.255, 0.295),
        (0.68, 0.735, 0.2, 0.24),
        (0.63, 0.68, 0.14, 0.185),
    ]
    for top_y, bottom_y, half_top, half_bottom in steps:
        if in_trapezoid(px, py, top_y, bottom_y, half_top, half_bottom, 0.5):
            color = blend(color, (11, 23, 39), 0.92)
            edge_outer = not in_trapezoid(px, py, top_y + 0.012, bottom_y - 0.012, half_top - 0.012, half_bottom - 0.012, 0.5)
            if edge_outer:
                color = blend(color, GOLD, 0.88)

    # Eight-pointed star (two rotated squares) near the top.
    cx, cy, r = 0.5, 0.19, 0.075
    sx, sy = px - cx, py - cy
    on_star = (abs(sx) <= r and abs(sy) <= r) or (abs(sx + sy) / math.sqrt(2) <= r and abs(sx - sy) / math.sqrt(2) <= r)
    if on_star:
        t = max(0.0, min(1.0, (sx + sy + 2 * r) / (4 * r)))
        color = mix(GOLD_LIGHT, GOLD_DARK, t)
    if math.hypot(sx, sy) < 0.036:
        color = blend(color, (7, 16, 28), 0.96)
    if abs(math.hypot(sx, sy) - 0.034) < 0.008:
        color = blend(color, CYAN, 0.95)
    if math.hypot(sx, sy) < 0.012:
        color = blend(color, CYAN_LIGHT, 0.95)

    # Gold markers on the flanks (cuneiform/circuit ticks).
    for sign in (-1.0, 1.0):
        for y0 in (0.46, 0.56, 0.66):
            if abs(py - y0) < 0.006 and 0.08 < (px if sign > 0 else 1.0 - px) < 0.2:
                color = blend(color, GOLD, 0.55)

    return (color[0], color[1], color[2], 255.0)


def render(size: int) -> bytes:
    """Render RGBA bytes at 2x supersampling, then box downsample."""
    ss = 2
    big = size * ss
    acc = [[0.0, 0.0, 0.0, 0.0] for _ in range(size * size)]
    for by in range(big):
        py = (by + 0.5) / big
        for bx in range(big):
            px = (bx + 0.5) / big
            r, g, b, a = sample(px, py)
            idx = (by // ss) * size + (bx // ss)
            cell = acc[idx]
            cell[0] += r
            cell[1] += g
            cell[2] += b
            cell[3] += a
    n = ss * ss
    out = bytearray(size * size * 4)
    for i, cell in enumerate(acc):
        out[i * 4 : i * 4 + 4] = bytes((
            int(round(cell[0] / n)),
            int(round(cell[1] / n)),
            int(round(cell[2] / n)),
            int(round(cell[3] / n)),
        ))
    return bytes(out)


def png_bytes(size: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    rows = bytearray()
    stride = size * 4
    for y in range(size):
        rows.append(0)
        rows.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + chunk(b"IEND", b"")
    )


def ico_dib(size: int, rgba: bytes) -> bytes:
    header = struct.pack(
        "<IiiHHIIiiII",
        40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0,
    )
    pixels = bytearray()
    for y in range(size - 1, -1, -1):
        row = rgba[y * size * 4 : (y + 1) * size * 4]
        for x in range(size):
            r, g, b, a = row[x * 4 : x * 4 + 4]
            pixels.extend((b, g, r, a))
    mask_stride = ((size + 31) // 32) * 4
    mask = bytes(mask_stride * size)
    return header + bytes(pixels) + mask


def ico_file(sizes: list[int]) -> bytes:
    entries: list[tuple[int, bytes]] = []
    for size in sizes:
        rgba = render(size)
        if size >= 256:
            data = png_bytes(size, rgba)
        else:
            data = ico_dib(size, rgba)
        entries.append((size, data))
    out = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    offset = 6 + 16 * len(entries)
    for size, data in entries:
        dim = 0 if size >= 256 else size
        out.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    for _, data in entries:
        out.extend(data)
    return bytes(out)


def main() -> None:
    ICONS.mkdir(parents=True, exist_ok=True)
    targets = {
        "32x32.png": 32,
        "128x128.png": 128,
        "128x128@2x.png": 256,
        "icon.png": 512,
    }
    for name, size in targets.items():
        rgba = render(size)
        (ICONS / name).write_bytes(png_bytes(size, rgba))
        print(f"wrote {name} ({size}x{size})")
    ico = ico_file([16, 24, 32, 48, 64, 128, 256])
    (ICONS / "icon.ico").write_bytes(ico)
    print(f"wrote icon.ico ({len(ico):,} bytes)")


if __name__ == "__main__":
    main()

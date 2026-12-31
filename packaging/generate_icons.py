#!/usr/bin/env python3
"""Generate zipR PNG, ICO, and macOS iconset assets using pure Python stdlib.

Outputs inside ``--out-dir``:
  - ``zipr.ico`` (multi-size PNG-in-ICO: 16, 24, 32, 48, 64, 128, 256 px)
  - ``zipr.png`` (512 px)
  - ``zipr.iconset/icon_{16,32,128,256,512}x{size}.png`` and ``@2x`` variants
"""

import argparse
import math
import struct
import zlib
from pathlib import Path

COLOR_DENIM_TOP = (0x2F, 0x46, 0xA8, 255)
COLOR_DENIM_BOT = (0x26, 0x39, 0x8C, 255)
COLOR_INK = (0x10, 0x16, 0x3A, 255)
COLOR_BRASS = (0xE8, 0xB5, 0x5A, 255)
COLOR_STITCH = (0xE8, 0xB5, 0x5A, 97)
COLOR_ACCENT = (0xF0, 0x5A, 0x37, 255)
COLOR_BORDER = (0xE8, 0xB5, 0x5A, 56)

# All geometry matches packaging/zipr.svg on a 512x512 virtual canvas.
CANVAS_SIZE = 512.0

ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)
ICONSET_ENTRIES = (
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
)

UPPER_TEETH = (
    (176.0, 48.0, 38.0, 18.0, 6.0),
    (298.0, 64.0, 38.0, 18.0, 6.0),
    (192.0, 88.0, 38.0, 18.0, 6.0),
    (282.0, 106.0, 38.0, 18.0, 6.0),
    (208.0, 128.0, 38.0, 18.0, 6.0),
    (266.0, 148.0, 38.0, 18.0, 6.0),
    (220.0, 168.0, 36.0, 18.0, 6.0),
)

LOWER_TEETH = (
    (222.0, 406.0, 38.0, 18.0, 6.0),
    (252.0, 434.0, 38.0, 18.0, 6.0),
    (222.0, 460.0, 38.0, 16.0, 5.0),
)


def _clamp01(v: float) -> float:
    if v <= 0.0:
        return 0.0
    if v >= 1.0:
        return 1.0
    return v


def _sd_rounded_rect(px: float, py: float, cx: float, cy: float, hw: float, hh: float, r: float) -> float:
    dx = abs(px - cx) - (hw - r)
    dy = abs(py - cy) - (hh - r)
    ox = dx if dx > 0.0 else 0.0
    oy = dy if dy > 0.0 else 0.0
    outside = math.hypot(ox, oy)
    inside = min(max(dx, dy), 0.0)
    return outside + inside - r


def _blend_pixel(buf: bytearray, idx: int, sr: int, sg: int, sb: int, sa: float, clip_a: float = 1.0) -> None:
    alpha = sa * clip_a
    if alpha <= 0.0005:
        return
    if alpha > 1.0:
        alpha = 1.0
    dr = buf[idx]
    dg = buf[idx + 1]
    db = buf[idx + 2]
    da = buf[idx + 3] / 255.0

    out_a = alpha + da * (1.0 - alpha)
    if out_a <= 0.0005:
        buf[idx] = 0
        buf[idx + 1] = 0
        buf[idx + 2] = 0
        buf[idx + 3] = 0
        return

    inv = 1.0 / out_a
    da_rem = da * (1.0 - alpha)
    buf[idx] = int((sr * alpha + dr * da_rem) * inv + 0.5)
    buf[idx + 1] = int((sg * alpha + dg * da_rem) * inv + 0.5)
    buf[idx + 2] = int((sb * alpha + db * da_rem) * inv + 0.5)
    buf[idx + 3] = int(out_a * 255.0 + 0.5)


def _draw_rounded_rect(
    buf: bytearray,
    size: int,
    x: float,
    y: float,
    w: float,
    h: float,
    r: float,
    color: tuple[int, int, int, int],
    clip_mask: list[float] | None = None,
) -> None:
    scale = size / CANVAS_SIZE
    aa = 1.0 / scale
    cx = x + w * 0.5
    cy = y + h * 0.5
    hw = w * 0.5
    hh = h * 0.5
    sr, sg, sb, sa_byte = color
    base_a = sa_byte / 255.0

    px0 = max(0, int(math.floor((x - aa) * scale)))
    px1 = min(size, int(math.ceil((x + w + aa) * scale)) + 1)
    py0 = max(0, int(math.floor((y - aa) * scale)))
    py1 = min(size, int(math.ceil((y + h + aa) * scale)) + 1)

    for py_i in range(py0, py1):
        py = (py_i + 0.5) / scale
        row_off = py_i * size
        for px_i in range(px0, px1):
            m_idx = row_off + px_i
            clip_a = clip_mask[m_idx] if clip_mask is not None else 1.0
            if clip_a <= 0.0005:
                continue
            px = (px_i + 0.5) / scale
            dist = _sd_rounded_rect(px, py, cx, cy, hw, hh, r)
            cov = _clamp01(0.5 - dist * scale)
            if cov > 0.0:
                _blend_pixel(buf, m_idx * 4, sr, sg, sb, base_a * cov, clip_a)


def _draw_v_notch(
    buf: bytearray,
    size: int,
    clip_mask: list[float],
    color: tuple[int, int, int, int],
) -> None:
    # Opened V-seam trapezoid: (180,28)-(332,28)-(272,204)-(240,204)
    scale = size / CANVAS_SIZE
    sr, sg, sb, sa_byte = color
    base_a = sa_byte / 255.0
    y_top, y_bot = 28.0, 204.0
    half_top, half_bot = 76.0, 16.0
    slope = (half_top - half_bot) / (y_bot - y_top)
    inv_norm = 1.0 / math.hypot(1.0, slope)

    py0 = max(0, int(math.floor((y_top - 1.0 / scale) * scale)))
    py1 = min(size, int(math.ceil((y_bot + 1.0 / scale) * scale)) + 1)

    for py_i in range(py0, py1):
        py = (py_i + 0.5) / scale
        t = _clamp01((py - y_top) / (y_bot - y_top))
        half_w = half_top + (half_bot - half_top) * t
        px0 = max(0, int(math.floor((256.0 - half_w - 2.0 / scale) * scale)))
        px1 = min(size, int(math.ceil((256.0 + half_w + 2.0 / scale) * scale)) + 1)
        row_off = py_i * size
        for px_i in range(px0, px1):
            m_idx = row_off + px_i
            clip_a = clip_mask[m_idx]
            if clip_a <= 0.0005:
                continue
            px = (px_i + 0.5) / scale
            dy_out = max(y_top - py, py - y_bot)
            dx_out = (abs(px - 256.0) - half_w) * inv_norm
            dist = max(dy_out, dx_out)
            cov = _clamp01(0.5 - dist * scale)
            if cov > 0.0:
                _blend_pixel(buf, m_idx * 4, sr, sg, sb, base_a * cov, clip_a)


def render_icon(size: int) -> bytearray:
    buf = bytearray(size * size * 4)
    scale = size / CANVAS_SIZE
    clip_mask = [0.0] * (size * size)

    # Outer tile gradient and clip mask matching x=32,y=32,w=448,h=448,r=104.
    r_top, g_top, b_top, _ = COLOR_DENIM_TOP
    r_bot, g_bot, b_bot, _ = COLOR_DENIM_BOT
    br, bg, bb, ba_byte = COLOR_BORDER
    border_a = ba_byte / 255.0

    for py_i in range(size):
        py = (py_i + 0.5) / scale
        gt = _clamp01((py - 32.0) / 448.0)
        tr = int(r_top + (r_bot - r_top) * gt + 0.5)
        tg = int(g_top + (g_bot - g_top) * gt + 0.5)
        tb = int(b_top + (b_bot - b_top) * gt + 0.5)
        row_off = py_i * size
        for px_i in range(size):
            px = (px_i + 0.5) / scale
            dist = _sd_rounded_rect(px, py, 256.0, 256.0, 224.0, 224.0, 104.0)
            cov = _clamp01(0.5 - dist * scale)
            if cov > 0.0:
                m_idx = row_off + px_i
                clip_mask[m_idx] = cov
                idx = m_idx * 4
                buf[idx] = tr
                buf[idx + 1] = tg
                buf[idx + 2] = tb
                buf[idx + 3] = int(cov * 255.0 + 0.5)

    # Subtle vertical dashed denim stitching flanking the zipper (skip tiny icons).
    if size >= 24:
        dash_y = 32.0
        while dash_y < 480.0:
            _draw_rounded_rect(buf, size, 151.5, dash_y, 5.0, 14.0, 2.5, COLOR_STITCH, clip_mask)
            _draw_rounded_rect(buf, size, 355.5, dash_y, 5.0, 14.0, 2.5, COLOR_STITCH, clip_mask)
            dash_y += 28.0

    # Opened V-seam above slider and straight channel below.
    _draw_v_notch(buf, size, clip_mask, COLOR_INK)
    _draw_rounded_rect(buf, size, 242.0, 204.0, 28.0, 284.0, 0.0, COLOR_INK, clip_mask)

    # Zipper teeth above and below slider.
    for x, y, w, h, r in UPPER_TEETH:
        _draw_rounded_rect(buf, size, x, y, w, h, r, COLOR_BRASS, clip_mask)
    for x, y, w, h, r in LOWER_TEETH:
        _draw_rounded_rect(buf, size, x, y, w, h, r, COLOR_BRASS, clip_mask)

    # Brass slider body and dark cutout slot.
    _draw_rounded_rect(buf, size, 210.0, 196.0, 92.0, 78.0, 22.0, COLOR_BRASS, clip_mask)
    _draw_rounded_rect(buf, size, 238.0, 220.0, 36.0, 22.0, 8.0, COLOR_INK, clip_mask)

    # Coral accent pull tab, cutout hole, and brass staple.
    _draw_rounded_rect(buf, size, 222.0, 252.0, 68.0, 140.0, 34.0, COLOR_ACCENT, clip_mask)
    _draw_rounded_rect(buf, size, 242.0, 308.0, 28.0, 58.0, 14.0, COLOR_INK, clip_mask)
    _draw_rounded_rect(buf, size, 242.0, 236.0, 28.0, 44.0, 10.0, COLOR_BRASS, clip_mask)

    # Crisp outer brass hairline (2px stroke centered at 1px inset).
    for py_i in range(size):
        py = (py_i + 0.5) / scale
        row_off = py_i * size
        for px_i in range(size):
            px = (px_i + 0.5) / scale
            dist = _sd_rounded_rect(px, py, 256.0, 256.0, 223.0, 223.0, 103.0)
            ring_dist = abs(dist) - 1.0
            cov = _clamp01(0.5 - ring_dist * scale)
            if cov > 0.0:
                m_idx = row_off + px_i
                _blend_pixel(buf, m_idx * 4, br, bg, bb, border_a * cov, clip_mask[m_idx])

    return buf


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_png(size: int, rgba: bytearray) -> bytes:
    stride = size * 4
    raw = bytearray((stride + 1) * size)
    for y in range(size):
        dst = y * (stride + 1)
        src = y * stride
        raw[dst] = 0  # Filter type None
        raw[dst + 1 : dst + 1 + stride] = rgba[src : src + stride]

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def encode_ico(png_entries: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(png_entries))
    offset = 6 + 16 * len(png_entries)
    dir_entries = bytearray()
    payload = bytearray()

    for size, png_data in png_entries:
        dim_byte = 0 if size >= 256 else size
        dir_entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim_byte,
                dim_byte,
                0,
                0,
                1,
                32,
                len(png_data),
                offset,
            )
        )
        payload.extend(png_data)
        offset += len(png_data)

    return header + bytes(dir_entries) + bytes(payload)


def generate_icons(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    iconset_dir = out_dir / "zipr.iconset"
    iconset_dir.mkdir(parents=True, exist_ok=True)

    needed_sizes = sorted(
        set(ICO_SIZES) | {512} | {size for _, size in ICONSET_ENTRIES}
    )
    rendered: dict[int, bytes] = {}
    for size in needed_sizes:
        rendered[size] = encode_png(size, render_icon(size))

    (out_dir / "zipr.png").write_bytes(rendered[512])

    ico_entries = [(size, rendered[size]) for size in ICO_SIZES]
    (out_dir / "zipr.ico").write_bytes(encode_ico(ico_entries))

    for filename, size in ICONSET_ENTRIES:
        (iconset_dir / filename).write_bytes(rendered[size])


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate zipR PNG, ICO, and macOS iconset icons without external deps."
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Destination directory for zipr.ico, zipr.png, and zipr.iconset/",
    )
    args = parser.parse_args()
    generate_icons(args.out_dir)


if __name__ == "__main__":
    main()

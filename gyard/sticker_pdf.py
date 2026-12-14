# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure-Python A4 PDF sticker sheet and Silhouette Studio cut-line SVG generator.

Generates:
1. A print-ready A4 (210 x 297 mm) PDF containing a 2 x 4 grid of up to 8 A7
   (105 x 74.25 mm) sticker packs, with vector QR codes (Version 2-M Byte mode),
   the vector ``goat.svg`` mark, and ``Hack-Regular.ttf`` embedded so ``l``,
   ``1``, ``I``, ``0``, ``O``, and ``2`` are unambiguous. No sticker outlines are
   printed on the PDF so slight print-and-cut registration drift never shows.
2. A matching 210 x 297 mm Silhouette Studio cut-line SVG with rounded kiss-cut
   sticker rectangles (red) and single-pass A7 card grid lines (blue).
"""

from __future__ import annotations

import argparse
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .config import DEFAULT_HACK_FONT_PATH
from .qr import SIZE as QR_SIZE
from .qr import encode_v2_m_bytes

A4_W_MM = 210.0
A4_H_MM = 297.0
A7_W_MM = 105.0
A7_H_MM = 74.25
MM_TO_PT = 72.0 / 25.4

_DEFAULT_GOAT_SVG = Path(__file__).resolve().parent / "static" / "goat.svg"
_HACK_FONT_FALLBACKS = (
    DEFAULT_HACK_FONT_PATH,
    "/usr/share/fonts/truetype/hack/Hack-Regular.ttf",
    "/usr/share/fonts/TTF/Hack-Regular.ttf",
)

_SVG_CMD_RE = re.compile(r"[MLCZmlcz]|-?\d+(?:\.\d+)?")


@dataclass(frozen=True)
class StickerSlot:
    """Sticker placement relative to the top-left of its 105 x 74.25 mm A7 card."""

    kind: str
    x_mm: float
    y_mm: float
    w_mm: float
    h_mm: float
    r_mm: float


#: 4 stickers per A7 card with 7.0-8.0 mm cutting margins around every sticker.
A7_STICKER_SLOTS: tuple[StickerSlot, ...] = (
    StickerSlot("case", 7.0, 7.125, 15.0, 28.0, 1.5),
    StickerSlot("case", 30.0, 7.125, 15.0, 28.0, 1.5),
    StickerSlot("medium", 7.0, 43.125, 38.0, 24.0, 2.0),
    StickerSlot("large", 53.0, 7.125, 45.0, 60.0, 2.5),
)


@dataclass(frozen=True)
class _TtfMetrics:
    bbox: tuple[int, int, int, int]
    ascent: int
    descent: int
    cap_height: int
    widths_1000: list[int]


def split_sticker_url(url: str) -> tuple[str, str, str]:
    """Split a sticker URL into ``(scheme, host_and_prefix, code)`` for narrow labels.

    >>> split_sticker_url("https://goat.coop/i/ApZ3E0")
    ('https://', 'goat.coop/i/', 'ApZ3E0')
    >>> split_sticker_url("http://goat.coop/i/a_9-Z0")
    ('http://', 'goat.coop/i/', 'a_9-Z0')
    """
    scheme = ""
    rest = url
    if "://" in url:
        head, rest = url.split("://", 1)
        scheme = head + "://"
    if "/" in rest:
        prefix, code = rest.rsplit("/", 1)
        return scheme, prefix + "/", code
    return scheme, rest, ""


def resolve_hack_font_path(font_path: Path | str | None = None) -> Path:
    """Locate ``Hack-Regular.ttf`` or raise a clear ``FileNotFoundError``."""
    candidates: list[Path] = []
    if font_path is not None:
        candidates.append(Path(font_path))
    for fallback in _HACK_FONT_FALLBACKS:
        p = Path(fallback)
        if p not in candidates:
            candidates.append(p)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    tried = ", ".join(str(c) for c in candidates)
    raise FileNotFoundError(f"Hack-Regular.ttf not found (tried: {tried})")


def _parse_ttf_metrics(ttf_bytes: bytes) -> _TtfMetrics:
    if len(ttf_bytes) < 12:
        raise ValueError("Invalid TrueType font data")
    _, num_tables = struct.unpack(">IH", ttf_bytes[:6])
    tables: dict[str, tuple[int, int]] = {}
    for i in range(num_tables):
        pos = 12 + i * 16
        tag, _cs, offset, length = struct.unpack(">4sIII", ttf_bytes[pos:pos + 16])
        tables[tag.decode("latin1")] = (offset, length)

    for required in ("head", "hhea", "cmap", "hmtx"):
        if required not in tables:
            raise ValueError(f"TrueType font missing required '{required}' table")

    head_off, _ = tables["head"]
    units_per_em, = struct.unpack(">H", ttf_bytes[head_off + 18:head_off + 20])
    xmin, ymin, xmax, ymax = struct.unpack(">hhhh", ttf_bytes[head_off + 36:head_off + 44])

    hhea_off, _ = tables["hhea"]
    ascent, descent = struct.unpack(">hh", ttf_bytes[hhea_off + 4:hhea_off + 8])
    num_hmetrics, = struct.unpack(">H", ttf_bytes[hhea_off + 34:hhea_off + 36])

    cap_height = round(ascent * 0.72)
    if "OS/2" in tables:
        os2_off, os2_len = tables["OS/2"]
        os2_ver, = struct.unpack(">H", ttf_bytes[os2_off:os2_off + 2])
        if os2_ver >= 2 and os2_len >= 90:
            cap_val, = struct.unpack(">h", ttf_bytes[os2_off + 88:os2_off + 90])
            if cap_val > 0:
                cap_height = cap_val

    cmap_off, _ = tables["cmap"]
    _, num_sub = struct.unpack(">HH", ttf_bytes[cmap_off:cmap_off + 4])
    chosen_sub: int | None = None
    fallback_sub: int | None = None
    for i in range(num_sub):
        pid, eid, sub_rel = struct.unpack(">HHI", ttf_bytes[cmap_off + 4 + i * 8:cmap_off + 12 + i * 8])
        sub_abs = cmap_off + sub_rel
        fmt, = struct.unpack(">H", ttf_bytes[sub_abs:sub_abs + 2])
        if fmt == 4:
            if (pid, eid) in ((3, 1), (0, 3), (0, 4)):
                chosen_sub = sub_abs
                break
            if fallback_sub is None:
                fallback_sub = sub_abs
    sub_off = chosen_sub if chosen_sub is not None else fallback_sub
    if sub_off is None:
        raise ValueError("TrueType font has no format-4 Unicode cmap subtable")

    seg_count_x2, = struct.unpack(">H", ttf_bytes[sub_off + 6:sub_off + 8])
    seg_count = seg_count_x2 // 2
    end_codes = struct.unpack(f">{seg_count}H", ttf_bytes[sub_off + 14:sub_off + 14 + seg_count_x2])
    start_base = sub_off + 16 + seg_count_x2
    start_codes = struct.unpack(f">{seg_count}H", ttf_bytes[start_base:start_base + seg_count_x2])
    delta_base = start_base + seg_count_x2
    id_deltas = struct.unpack(f">{seg_count}h", ttf_bytes[delta_base:delta_base + seg_count_x2])
    ro_base = delta_base + seg_count_x2
    id_ros = struct.unpack(f">{seg_count}H", ttf_bytes[ro_base:ro_base + seg_count_x2])

    def glyph_id(cp: int) -> int:
        for idx in range(seg_count):
            if start_codes[idx] <= cp <= end_codes[idx]:
                if id_ros[idx] == 0:
                    return (cp + id_deltas[idx]) & 0xFFFF
                glyph_off = ro_base + idx * 2 + id_ros[idx] + 2 * (cp - start_codes[idx])
                gid, = struct.unpack(">H", ttf_bytes[glyph_off:glyph_off + 2])
                return (gid + id_deltas[idx]) & 0xFFFF if gid else 0
        return 0

    hmtx_off, _ = tables["hmtx"]
    scale = 1000.0 / units_per_em
    widths_1000: list[int] = []
    for cp in range(32, 127):
        gid = glyph_id(cp)
        metric_idx = min(gid, max(num_hmetrics - 1, 0))
        adv, = struct.unpack(">H", ttf_bytes[hmtx_off + metric_idx * 4:hmtx_off + metric_idx * 4 + 2])
        widths_1000.append(round(adv * scale))

    return _TtfMetrics(
        bbox=(round(xmin * scale), round(ymin * scale), round(xmax * scale), round(ymax * scale)),
        ascent=round(ascent * scale),
        descent=round(descent * scale),
        cap_height=round(cap_height * scale),
        widths_1000=widths_1000,
    )


def _goat_svg_pdf_ops(svg_path: Path) -> tuple[bytes, float, float]:
    """Convert ``goat.svg`` paths into a flipped PDF Form XObject stream."""
    root = ET.fromstring(svg_path.read_text(encoding="utf-8"))
    vb = root.attrib.get("viewBox", "0 0 1200 1200").replace(",", " ").split()
    vb_w = float(vb[2]) if len(vb) == 4 else 1200.0
    vb_h = float(vb[3]) if len(vb) == 4 else 1200.0

    ops: list[str] = [f"q 1 0 0 -1 0 {vb_h:.4f} cm 0 g"]
    for elem in root.iter():
        if not elem.tag.endswith("path"):
            continue
        d = elem.attrib.get("d", "")
        if not d:
            continue
        tokens = _SVG_CMD_RE.findall(d)
        i = 0
        cmd = ""
        cur_x = 0.0
        cur_y = 0.0
        start_x = 0.0
        start_y = 0.0
        while i < len(tokens):
            tok = tokens[i]
            if tok.isalpha():
                cmd = tok
                i += 1
                if cmd in ("Z", "z"):
                    ops.append("h")
                    cur_x, cur_y = start_x, start_y
                continue

            if cmd in ("M", "m"):
                x, y = float(tokens[i]), float(tokens[i + 1])
                i += 2
                if cmd == "m":
                    x += cur_x
                    y += cur_y
                ops.append(f"{x:.3f} {y:.3f} m")
                cur_x, cur_y = x, y
                start_x, start_y = x, y
                cmd = "L" if cmd == "M" else "l"
            elif cmd in ("L", "l"):
                x, y = float(tokens[i]), float(tokens[i + 1])
                i += 2
                if cmd == "l":
                    x += cur_x
                    y += cur_y
                ops.append(f"{x:.3f} {y:.3f} l")
                cur_x, cur_y = x, y
            elif cmd in ("C", "c"):
                coords = [float(tokens[i + k]) for k in range(6)]
                i += 6
                if cmd == "c":
                    coords = [
                        coords[0] + cur_x, coords[1] + cur_y,
                        coords[2] + cur_x, coords[3] + cur_y,
                        coords[4] + cur_x, coords[5] + cur_y,
                    ]
                ops.append(
                    f"{coords[0]:.3f} {coords[1]:.3f} "
                    f"{coords[2]:.3f} {coords[3]:.3f} "
                    f"{coords[4]:.3f} {coords[5]:.3f} c"
                )
                cur_x, cur_y = coords[4], coords[5]
            else:
                raise ValueError(f"Unsupported SVG path command {cmd!r} in {svg_path}")
        ops.append("f*")

    ops.append("Q")
    return "\n".join(ops).encode("ascii"), vb_w, vb_h


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _text_width_pt(text: str, font_size_pt: float, widths_1000: list[int]) -> float:
    total = 0
    for ch in text:
        idx = ord(ch) - 32
        total += widths_1000[idx] if 0 <= idx < len(widths_1000) else 602
    return total * font_size_pt / 1000.0


def _append_qr_ops(ops: list[str], url: str, x_mm: float, y_top_mm: float, size_mm: float) -> None:
    matrix = encode_v2_m_bytes(url)
    mod_pt = (size_mm / QR_SIZE) * MM_TO_PT
    x0_pt = x_mm * MM_TO_PT
    y_top_pt = (A4_H_MM - y_top_mm) * MM_TO_PT
    rects: list[str] = ["0 g"]
    for r, row in enumerate(matrix):
        c = 0
        while c < QR_SIZE:
            if row[c]:
                start = c
                while c < QR_SIZE and row[c]:
                    c += 1
                rx = x0_pt + start * mod_pt
                ry = y_top_pt - (r + 1) * mod_pt
                rw = (c - start) * mod_pt
                rects.append(f"{rx:.3f} {ry:.3f} {rw:.3f} {mod_pt:.3f} re")
            else:
                c += 1
    rects.append("f")
    ops.append(" ".join(rects))


def _append_goat_ops(
    ops: list[str],
    x_mm: float,
    y_top_mm: float,
    size_mm: float,
    vb_w: float,
    vb_h: float,
) -> None:
    scale_x = (size_mm * MM_TO_PT) / vb_w
    scale_y = (size_mm * MM_TO_PT) / vb_h
    bx_pt = x_mm * MM_TO_PT
    by_pt = (A4_H_MM - (y_top_mm + size_mm)) * MM_TO_PT
    ops.append(f"q {scale_x:.6f} 0 0 {scale_y:.6f} {bx_pt:.3f} {by_pt:.3f} cm /Goat Do Q")


def _append_centered_text(
    ops: list[str],
    text: str,
    cx_mm: float,
    baseline_y_top_mm: float,
    font_size_pt: float,
    widths_1000: list[int],
) -> None:
    w_pt = _text_width_pt(text, font_size_pt, widths_1000)
    x_pt = cx_mm * MM_TO_PT - w_pt / 2.0
    y_pt = (A4_H_MM - baseline_y_top_mm) * MM_TO_PT
    ops.append(f"BT /F1 {font_size_pt:.2f} Tf {x_pt:.3f} {y_pt:.3f} Td ({_pdf_escape(text)}) Tj ET")


def _render_card_ops(
    ops: list[str],
    url: str,
    card_x_mm: float,
    card_y_mm: float,
    widths_1000: list[int],
    vb_w: float,
    vb_h: float,
) -> None:
    scheme, host_path, code = split_sticker_url(url)
    for slot in A7_STICKER_SLOTS:
        sx = card_x_mm + slot.x_mm
        sy = card_y_mm + slot.y_mm
        if slot.kind == "case":
            cx = sx + slot.w_mm / 2.0
            _append_goat_ops(ops, cx - 2.1, sy + 1.2, 4.2, vb_w, vb_h)
            _append_qr_ops(ops, url, sx + 2.0, sy + 7.0, 11.0)
            _append_centered_text(ops, scheme, cx, sy + 21.3, 4.4, widths_1000)
            _append_centered_text(ops, host_path, cx, sy + 23.3, 4.4, widths_1000)
            _append_centered_text(ops, code, cx, sy + 26.0, 6.5, widths_1000)
        elif slot.kind == "medium":
            _append_qr_ops(ops, url, sx + 3.0, sy + 4.0, 16.0)
            rx_center = sx + 28.5
            _append_goat_ops(ops, rx_center - 4.25, sy + 2.8, 8.5, vb_w, vb_h)
            _append_centered_text(ops, scheme, rx_center, sy + 14.3, 5.0, widths_1000)
            _append_centered_text(ops, host_path, rx_center, sy + 16.7, 5.0, widths_1000)
            _append_centered_text(ops, code, rx_center, sy + 20.0, 7.5, widths_1000)
        elif slot.kind == "large":
            cx = sx + slot.w_mm / 2.0
            _append_goat_ops(ops, cx - 5.25, sy + 3.2, 10.5, vb_w, vb_h)
            _append_qr_ops(ops, url, cx - 13.25, sy + 17.8, 26.5)
            _append_centered_text(ops, url, cx, sy + 50.0, 6.8, widths_1000)
            _append_centered_text(ops, code, cx, sy + 55.2, 9.0, widths_1000)


def render_sticker_sheet_pdf(
    urls: Sequence[str],
    *,
    font_path: Path | str | None = None,
    goat_svg_path: Path | str | None = None,
) -> bytes:
    """Render an A4 (210 x 297 mm) PDF sheet for up to 8 sticker URLs.

    >>> pdf = render_sticker_sheet_pdf(["https://goat.coop/i/ApZ3E0"])
    >>> pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    True
    """
    ttf_path = resolve_hack_font_path(font_path)
    ttf_bytes = ttf_path.read_bytes()
    metrics = _parse_ttf_metrics(ttf_bytes)
    ttf_compressed = zlib.compress(ttf_bytes, level=9)

    svg_path = Path(goat_svg_path) if goat_svg_path is not None else _DEFAULT_GOAT_SVG
    goat_ops, vb_w, vb_h = _goat_svg_pdf_ops(svg_path)
    goat_compressed = zlib.compress(goat_ops, level=9)

    page_ops: list[str] = ["0 g 0 G"]
    for idx, url in enumerate(list(urls)[:8]):
        col = idx % 2
        row = idx // 2
        _render_card_ops(
            page_ops,
            url,
            col * A7_W_MM,
            row * A7_H_MM,
            metrics.widths_1000,
            vb_w,
            vb_h,
        )
    content_compressed = zlib.compress("\n".join(page_ops).encode("ascii"), level=9)

    page_w_pt = A4_W_MM * MM_TO_PT
    page_h_pt = A4_H_MM * MM_TO_PT
    widths_str = " ".join(str(w) for w in metrics.widths_1000)
    bx0, by0, bx1, by1 = metrics.bbox

    objects: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: (
            f"<< /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 {page_w_pt:.4f} {page_h_pt:.4f}] "
            f"/Resources << /Font << /F1 5 0 R >> /XObject << /Goat 8 0 R >> >> "
            f"/Contents 4 0 R >>"
        ).encode("ascii"),
        4: (
            f"<< /Length {len(content_compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + content_compressed
            + b"\nendstream"
        ),
        5: (
            f"<< /Type /Font /Subtype /TrueType /BaseFont /Hack-Regular "
            f"/Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 126 "
            f"/Widths [{widths_str}] /FontDescriptor 6 0 R >>"
        ).encode("ascii"),
        6: (
            f"<< /Type /FontDescriptor /FontName /Hack-Regular /Flags 33 "
            f"/FontBBox [{bx0} {by0} {bx1} {by1}] /ItalicAngle 0 "
            f"/Ascent {metrics.ascent} /Descent {metrics.descent} "
            f"/CapHeight {metrics.cap_height} /StemV 80 /FontFile2 7 0 R >>"
        ).encode("ascii"),
        7: (
            f"<< /Length {len(ttf_compressed)} /Length1 {len(ttf_bytes)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + ttf_compressed
            + b"\nendstream"
        ),
        8: (
            f"<< /Type /XObject /Subtype /Form /FormType 1 "
            f"/BBox [0 0 {vb_w:.3f} {vb_h:.3f}] "
            f"/Length {len(goat_compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + goat_compressed
            + b"\nendstream"
        ),
    }

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    max_id = max(objects)
    for obj_id in range(1, max_id + 1):
        offsets[obj_id] = len(buf)
        buf.extend(f"{obj_id} 0 obj\n".encode("ascii"))
        buf.extend(objects[obj_id])
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for obj_id in range(1, max_id + 1):
        buf.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def render_silhouette_cut_svg(card_count: int = 8) -> str:
    """Render a 210 x 297 mm Silhouette Studio cut-line SVG matching the A4 PDF sheet.

    Red paths (``#e11d48``) kiss-cut each sticker; blue paths (``#2563eb``) cut
    the 1/8th A4 (A7) sheet boundaries in a single non-overlapping pass.

    >>> svg = render_silhouette_cut_svg(8)
    >>> 'viewBox="0 0 210 297"' in svg and svg.count("<rect ") == 33
    True
    """
    count = max(0, min(8, card_count))
    kiss_rects: list[str] = []
    for idx in range(count):
        col = idx % 2
        row = idx // 2
        cx = col * A7_W_MM
        cy = row * A7_H_MM
        for slot in A7_STICKER_SLOTS:
            x = cx + slot.x_mm
            y = cy + slot.y_mm
            kiss_rects.append(
                f'    <rect x="{x:.3f}" y="{y:.3f}" width="{slot.w_mm:.3f}" '
                f'height="{slot.h_mm:.3f}" rx="{slot.r_mm:.3f}" ry="{slot.r_mm:.3f}"/>'
            )

    card_lines = [
        f'    <rect x="0" y="0" width="{A4_W_MM:.3f}" height="{A4_H_MM:.3f}"/>',
        f'    <line x1="{A7_W_MM:.3f}" y1="0" x2="{A7_W_MM:.3f}" y2="{A4_H_MM:.3f}"/>',
    ]
    for row_idx in range(1, 4):
        y = row_idx * A7_H_MM
        card_lines.append(f'    <line x1="0" y1="{y:.3f}" x2="{A4_W_MM:.3f}" y2="{y:.3f}"/>')

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="210mm" height="297mm" viewBox="0 0 210 297">',
        '  <g id="kiss-cut-stickers" fill="none" stroke="#e11d48" stroke-width="0.2">',
        *kiss_rects,
        "  </g>",
        '  <g id="cut-a7-cards" fill="none" stroke="#2563eb" stroke-width="0.2">',
        *card_lines,
        "  </g>",
        "</svg>",
        "",
    ]
    return "\n".join(parts)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to generate an A4 sticker PDF and matching Silhouette cut SVG."""
    parser = argparse.ArgumentParser(description="Generate A4 sticker PDF and Silhouette cut SVG.")
    parser.add_argument(
        "codes",
        nargs="*",
        default=["ApZ3E0"],
        help="Up to 8 6-char base64url codes (default: ApZ3E0)",
    )
    parser.add_argument("--base", default="https://goat.coop/i/", help="URL prefix before each code")
    parser.add_argument("--out", default="gprint-stickers-a4.pdf", help="Output PDF path")
    parser.add_argument("--cut", default="", help="Optional output Silhouette cut SVG path")
    parser.add_argument("--font", default=None, help="Path to Hack-Regular.ttf")
    args = parser.parse_args(argv)

    base = args.base if args.base.endswith("/") else args.base + "/"
    urls = [f"{base}{code}" for code in args.codes[:8]]
    pdf_bytes = render_sticker_sheet_pdf(urls, font_path=args.font)
    Path(args.out).write_bytes(pdf_bytes)
    if args.cut:
        Path(args.cut).write_text(render_silhouette_cut_svg(len(urls)), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

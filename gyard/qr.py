# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure-Python ISO/IEC 18004 Version 2 (25x25), Error Correction M QR encoder.

Supports both Byte mode (max 26 bytes, e.g. ``https://goat.coop/i/ApZ3E0``)
and legacy Alphanumeric mode (max 38 chars) so unit stickers stay tiny and crisp
on a GPrint case.
"""

from __future__ import annotations

ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_ALNUM_INDEX = {ch: idx for idx, ch in enumerate(ALNUM)}

VERSION = 2
SIZE = 4 * VERSION + 17  # 25x25
DATA_CODEWORDS = 28
ECC_CODEWORDS = 16
MAX_ALNUM_CHARS = 38
MAX_BYTE_LEN = 26


def _init_gf256() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        log[val] = i
        val <<= 1
        if val & 0x100:
            val ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _init_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


_RS_GEN_16 = _rs_generator(ECC_CODEWORDS)


def _rs_remainder(data: list[int]) -> list[int]:
    buf = list(data) + [0] * ECC_CODEWORDS
    for i in range(len(data)):
        factor = buf[i]
        if factor != 0:
            for j in range(1, len(_RS_GEN_16)):
                buf[i + j] ^= _gf_mul(_RS_GEN_16[j], factor)
    return buf[len(data):]


def _finalize_data_bits(bits: list[int]) -> list[int]:
    capacity_bits = DATA_CODEWORDS * 8
    term = min(4, capacity_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)

    out = []
    for pos in range(0, len(bits), 8):
        byte = 0
        for bit in bits[pos:pos + 8]:
            byte = (byte << 1) | bit
        out.append(byte)

    pad = (0xEC, 0x11)
    pad_idx = 0
    while len(out) < DATA_CODEWORDS:
        out.append(pad[pad_idx & 1])
        pad_idx += 1
    return out


def _encode_alnum_data(text: str) -> list[int]:
    if len(text) > MAX_ALNUM_CHARS:
        raise ValueError(f"QR V2-M alphanumeric supports at most {MAX_ALNUM_CHARS} chars, got {len(text)}")
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0010, 4)  # Alphanumeric mode
    push(len(text), 9)  # 9-bit character count for Versions 1..9

    i = 0
    while i + 1 < len(text):
        a = _ALNUM_INDEX.get(text[i])
        b = _ALNUM_INDEX.get(text[i + 1])
        if a is None or b is None:
            raise ValueError(f"Unsupported QR alphanumeric character in {text!r}")
        push(a * 45 + b, 11)
        i += 2
    if i < len(text):
        a = _ALNUM_INDEX.get(text[i])
        if a is None:
            raise ValueError(f"Unsupported QR alphanumeric character in {text!r}")
        push(a, 6)

    return _finalize_data_bits(bits)


def _encode_byte_data(payload: bytes) -> list[int]:
    if len(payload) > MAX_BYTE_LEN:
        raise ValueError(f"QR V2-M byte mode supports at most {MAX_BYTE_LEN} bytes, got {len(payload)}")
    bits: list[int] = []

    def push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(payload), 8)  # 8-bit character count for Versions 1..9
    for b in payload:
        push(b, 8)

    return _finalize_data_bits(bits)


def _format_bits_m(mask: int) -> int:
    # Level M is 0b00; 5 data bits = (0b00 << 3) | mask.
    data = mask & 0b111
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


_MASK_FNS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: ((r // 2) + (c // 3)) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
)


def _penalty(grid: list[list[bool]]) -> int:
    score = 0
    # Rule 1: 5+ consecutive same-color modules in rows and columns.
    for r in range(SIZE):
        row_run = 1
        col_run = 1
        for i in range(1, SIZE):
            if grid[r][i] == grid[r][i - 1]:
                row_run += 1
                if row_run == 5:
                    score += 3
                elif row_run > 5:
                    score += 1
            else:
                row_run = 1

            if grid[i][r] == grid[i - 1][r]:
                col_run += 1
                if col_run == 5:
                    score += 3
                elif col_run > 5:
                    score += 1
            else:
                col_run = 1

    # Rule 2: 2x2 blocks of same color.
    for r in range(SIZE - 1):
        for c in range(SIZE - 1):
            v = grid[r][c]
            if grid[r][c + 1] == v and grid[r + 1][c] == v and grid[r + 1][c + 1] == v:
                score += 3

    # Rule 3: finder-like 1:1:3:1:1 patterns with 4-module light quiet zone.
    pat_a = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    pat_b = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    for r in range(SIZE):
        row_vals = tuple(1 if grid[r][c] else 0 for c in range(SIZE))
        col_vals = tuple(1 if grid[c][r] else 0 for c in range(SIZE))
        for start in range(SIZE - 10):
            if row_vals[start:start + 11] in (pat_a, pat_b):
                score += 40
            if col_vals[start:start + 11] in (pat_a, pat_b):
                score += 40

    # Rule 4: dark module proportion balance.
    dark = sum(1 for r in range(SIZE) for c in range(SIZE) if grid[r][c])
    pct = (dark * 100) // (SIZE * SIZE)
    score += (abs(pct - 50) // 5) * 10
    return score


def _build_base_matrix() -> tuple[list[list[bool]], list[list[bool]]]:
    grid = [[False] * SIZE for _ in range(SIZE)]
    fn = [[False] * SIZE for _ in range(SIZE)]

    def set_fn(r: int, c: int, dark: bool) -> None:
        grid[r][c] = dark
        fn[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < SIZE and 0 <= c < SIZE):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_fn(r, c, False)
                else:
                    dark = dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)
                    set_fn(r, c, dark)

    place_finder(0, 0)
    place_finder(0, SIZE - 7)
    place_finder(SIZE - 7, 0)

    # Alignment pattern centered at (18, 18) for Version 2.
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            dark = abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)
            set_fn(18 + dr, 18 + dc, dark)

    # Timing patterns.
    for i in range(8, SIZE - 8):
        dark = i % 2 == 0
        set_fn(6, i, dark)
        set_fn(i, 6, dark)

    # Dark module + reserved format info strips.
    set_fn(4 * VERSION + 9, 8, True)
    for i in range(9):
        if i != 6:
            fn[8][i] = True
            fn[i][8] = True
    for i in range(8):
        fn[8][SIZE - 1 - i] = True
        fn[SIZE - 1 - i][8] = True

    return grid, fn


def _write_format(grid: list[list[bool]], mask: int) -> None:
    fmt = _format_bits_m(mask)

    def bit(idx: int) -> bool:
        return bool((fmt >> idx) & 1)

    # Copy 1: top-left finder edges.
    for idx, col in enumerate((0, 1, 2, 3, 4, 5, 7, 8)):
        grid[8][col] = bit(14 - idx)
    grid[7][8] = bit(6)
    for row in range(6):
        grid[row][8] = bit(row)

    # Copy 2: bottom-left and top-right finder edges.
    for i in range(7):
        grid[SIZE - 1 - i][8] = bit(14 - i)
    for i in range(8):
        grid[8][SIZE - 8 + i] = bit(7 - i)


def _matrix_from_data(data: list[int]) -> list[list[bool]]:
    codewords = data + _rs_remainder(data)
    bits = [(byte >> shift) & 1 for byte in codewords for shift in range(7, -1, -1)]

    base, fn = _build_base_matrix()

    # Place data bits in upward/downward 2-column zigzag from bottom-right.
    bit_idx = 0
    col = SIZE - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(SIZE - 1, -1, -1) if upward else range(SIZE)
        for r in rows:
            for c in (col, col - 1):
                if not fn[r][c]:
                    b = bits[bit_idx] if bit_idx < len(bits) else 0
                    base[r][c] = bool(b)
                    bit_idx += 1
        upward = not upward
        col -= 2

    best_grid: list[list[bool]] | None = None
    best_score: int | None = None
    for mask_id, mask_fn in enumerate(_MASK_FNS):
        cand = [
            [
                base[r][c] ^ (not fn[r][c] and mask_fn(r, c))
                for c in range(SIZE)
            ]
            for r in range(SIZE)
        ]
        _write_format(cand, mask_id)
        score = _penalty(cand)
        if best_score is None or score < best_score:
            best_score = score
            best_grid = cand

    assert best_grid is not None
    return best_grid


def encode_v2_m_bytes(text: str | bytes) -> list[list[bool]]:
    """Encode a UTF-8 string or bytes (up to 26 bytes) into a 25x25 Version 2-M QR matrix.

    >>> m = encode_v2_m_bytes("https://goat.coop/i/ApZ3E0")
    >>> len(m), len(m[0]), m[17][8], m[0][0], m[18][18]
    (25, 25, True, True, True)
    """
    payload = text.encode("utf-8") if isinstance(text, str) else text
    return _matrix_from_data(_encode_byte_data(payload))


def encode_v2_m_alphanumeric(text: str) -> list[list[bool]]:
    """Encode an alphanumeric string into a 25x25 Version 2-M QR boolean matrix.

    >>> m = encode_v2_m_alphanumeric("HTTPS://GOAT.COOP/I/INYDVW7KPMRGA46Z")
    >>> len(m), len(m[0]), m[17][8], m[0][0], m[18][18]
    (25, 25, True, True, True)
    """
    return _matrix_from_data(_encode_alnum_data(text))


def qr_svg(text: str, *, quiet: int = 4, css_class: str = "qr") -> str:
    """Render a Version 2-M byte-mode QR code as a crisp inline SVG.

    >>> svg = qr_svg("https://goat.coop/i/ApZ3E0")
    >>> svg.startswith('<svg ') and 'viewBox="0 0 33 33"' in svg and '<path d="' in svg
    True
    """
    matrix = encode_v2_m_bytes(text)
    total = SIZE + 2 * quiet
    cmds = []
    for r, row in enumerate(matrix):
        c = 0
        while c < SIZE:
            if row[c]:
                start = c
                while c < SIZE and row[c]:
                    c += 1
                cmds.append(f"M{start + quiet},{r + quiet}h{c - start}v1h-{c - start}z")
            else:
                c += 1
    path_d = "".join(cmds)
    return (
        f'<svg class="{css_class}" viewBox="0 0 {total} {total}" '
        f'shape-rendering="crispEdges" aria-hidden="true">'
        f'<rect width="{total}" height="{total}" fill="#fff"/>'
        f'<path d="{path_d}" fill="#000"/></svg>'
    )

# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import re
import struct
from datetime import timedelta

import pytest

from conftest import bearer, register
from gyard.models import GPrintUnit, UnitInvite, utcnow
from gyard.qr import (
    SIZE,
    _MASK_FNS,
    _build_base_matrix,
    _rs_remainder,
    encode_v2_m_bytes,
    qr_svg,
)
from gyard.tokens import INVITE_ALPHABET, hash_token, new_invite_code, normalize_invite_code
from gyard.tunnel import TunnelHub


def _csrf(client, path):
    page = client.get(path)
    return re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()


def _web_login(client, login, password="correct horse battery", next_="/account/"):
    token = _csrf(client, "/account/login")
    return client.post(
        "/account/login",
        data={"csrf": token, "login": login, "password": password, "next": next_},
    )


def test_invite_code_alphabet_and_normalization():
    assert len(INVITE_ALPHABET) == 64
    assert "-" in INVITE_ALPHABET and "_" in INVITE_ALPHABET

    for _ in range(20):
        code = new_invite_code()
        assert len(code) == 6
        assert all(ch in INVITE_ALPHABET for ch in code)
        assert normalize_invite_code(code) == code

    assert normalize_invite_code(" ApZ3E0 ") == "ApZ3E0"
    assert normalize_invite_code("a_9-Z0") == "a_9-Z0"
    assert normalize_invite_code("apz3e0") != "ApZ3E0"
    assert normalize_invite_code("SHORT") is None
    assert normalize_invite_code("ApZ 3E0") is None
    assert normalize_invite_code("ApZ3E+") is None
    assert normalize_invite_code("1234567") is None


def test_qr_v2_m_bytes_and_svg():
    url = "https://goat.coop/i/ApZ3E0"
    m = encode_v2_m_bytes(url)
    assert len(m) == SIZE == 25
    assert all(len(row) == 25 for row in m)
    # Dark module (row 17, col 8), top-left finder center (3, 3), alignment center (18, 18).
    assert m[17][8] is True
    assert m[3][3] is True
    assert m[18][18] is True
    # Separator around top-left finder is white.
    assert all(m[7][c] is False for c in range(8))

    # Decode format bits from row 8 cols 0..4 to recover mask_id and verify bitstream + RS ECC.
    fmt_top5 = 0
    for col in range(5):
        fmt_top5 = (fmt_top5 << 1) | (1 if m[8][col] else 0)
    mask_id = (fmt_top5 ^ 0b10101) & 0b111
    mask_fn = _MASK_FNS[mask_id]

    _, fn = _build_base_matrix()
    bits: list[int] = []
    col = SIZE - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(SIZE - 1, -1, -1) if upward else range(SIZE)
        for r in rows:
            for c in (col, col - 1):
                if not fn[r][c]:
                    bits.append(1 if (m[r][c] ^ mask_fn(r, c)) else 0)
        upward = not upward
        col -= 2

    codewords = [
        int("".join(str(b) for b in bits[i:i + 8]), 2)
        for i in range(0, 44 * 8, 8)
    ]
    assert _rs_remainder(codewords[:28]) == codewords[28:]

    bitstr = "".join(str(b) for b in bits)
    assert bitstr[:4] == "0100"  # Byte mode
    byte_len = int(bitstr[4:12], 2)
    assert byte_len == len(url.encode("utf-8")) == 26
    decoded = bytes(int(bitstr[12 + i * 8:20 + i * 8], 2) for i in range(byte_len))
    assert decoded == url.encode("utf-8")

    with pytest.raises(ValueError):
        encode_v2_m_bytes("https://goat.coop/i/ApZ3E0X")

    svg = qr_svg(url, quiet=4, css_class="qr qr-large")
    assert 'viewBox="0 0 33 33"' in svg
    assert 'class="qr qr-large"' in svg
    assert '<path d="M' in svg


def test_redeem_unit_claim_and_invite_flows(app, client):
    from gyard import db as database

    register(client, "ada")
    register(client, "bob")

    unit_code = "ApZ3E0"
    with app.app_context():
        db = database.session()
        db.add(GPrintUnit(code=unit_code, secret_hash=hash_token("unit-secret"), name="Shop Box"))
        db.commit()

    # Unauthenticated scan redirects through registration (preserving exact base64url case).
    anon = client.get(f"/i/{unit_code}")
    assert anon.status_code == 302
    assert anon.headers["Location"].endswith(f"/account/register?next=/i/{unit_code}")

    # Ada signs in and claims the unclaimed unit; wrong case does not match.
    _web_login(client, "ada")
    assert client.get(f"/i/{unit_code.lower()}").status_code == 404
    claim = client.get(f"/i/{unit_code}")
    assert claim.status_code == 302
    assert f"ws/client/{unit_code}" in claim.headers["Location"]

    # Bob cannot claim an already-owned unit directly.
    _web_login(client, "bob")
    denied = client.get(f"/I/{unit_code}")
    assert denied.status_code == 403
    assert b"already claimed" in denied.data

    # Ada creates an invite via API; Bob redeems it and gets access.
    ada_api = client.post(
        "/auth/login", json={"email": "ada", "password": "correct horse battery"}
    ).get_json()["token"]
    inv_resp = client.post(
        f"/api/units/{unit_code}/invites",
        headers=bearer(ada_api),
        json={"label": "Dreamer sticker", "max_uses": 1},
    )
    assert inv_resp.status_code == 201
    inv = inv_resp.get_json()
    assert inv["unit_code"] == unit_code
    assert inv["url"].endswith(f"/i/{inv['code']}")

    joined = client.get(f"/i/{inv['code']}")
    assert joined.status_code == 302
    assert f"ws/client/{unit_code}" in joined.headers["Location"]

    # A third user hits max_uses=1 -> 410 Gone.
    register(client, "carol")
    _web_login(client, "carol")
    exhausted = client.get(f"/i/{inv['code']}")
    assert exhausted.status_code == 410
    assert b"maximum" in exhausted.data

    # Expired and revoked invites also return 410.
    exp_code = "b_9-Xy"
    rev_code = "cD2eF4"
    with app.app_context():
        db = database.session()
        owner_id = db.get(GPrintUnit, unit_code).owner_id
        db.add(
            UnitInvite(
                code=exp_code,
                unit_code=unit_code,
                created_by=owner_id,
                expires_at=utcnow() - timedelta(seconds=5),
            )
        )
        db.add(
            UnitInvite(
                code=rev_code,
                unit_code=unit_code,
                created_by=owner_id,
                revoked_at=utcnow(),
            )
        )
        db.commit()
    assert client.get(f"/i/{exp_code}").status_code == 410
    assert client.get(f"/i/{rev_code}").status_code == 410
    assert client.get("/i/NOTVALID").status_code == 404


def test_provision_8_units_and_render_a4_sticker_sheet(client):
    register(client, "ada")
    _web_login(client, "ada")
    token = _csrf(client, "/account/")

    resp = client.post("/account/units/provision", data={"csrf": token})
    assert resp.status_code == 302
    sheet = client.get(resp.headers["Location"])
    assert sheet.status_code == 200
    html = sheet.data.decode("utf-8")

    cards = re.findall(r'data-unit-code="([A-Za-z0-9_-]{6})"', html)
    assert len(cards) == 8
    assert html.count('class="qr qr-case"') == 16  # 2 case stickers per A7 card
    assert html.count('class="qr qr-med"') == 8    # 1 medium sticker per A7 card
    assert html.count('class="qr qr-large"') == 8  # 1 large sticker per A7 card
    assert f"https://goat.coop/i/{cards[0]}" in html
    assert "gyard_" in html  # one-time device bridge secrets shown once

    codes_q = ",".join(cards)
    pdf_resp = client.get(f"/account/stickers.pdf?codes={codes_q}")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-1.4")
    assert pdf_resp.data.rstrip().endswith(b"%%EOF")
    assert b"/Hack-Regular" in pdf_resp.data
    assert b"/FontFile2" in pdf_resp.data

    cut_resp = client.get(f"/account/stickers-cut.svg?codes={codes_q}")
    assert cut_resp.status_code == 200
    assert cut_resp.mimetype == "image/svg+xml"
    cut_svg = cut_resp.data.decode("utf-8")
    assert 'viewBox="0 0 210 297"' in cut_svg
    assert cut_svg.count("<rect ") == 33
    assert cut_svg.count("<line ") == 4


class _FakeConn:
    def __init__(self):
        self.texts: list[str] = []
        self.binaries: list[bytes] = []

    def send_text(self, text: str) -> bool:
        self.texts.append(text)
        return True

    def send_binary(self, data: bytes) -> bool:
        self.binaries.append(data)
        return True


def test_tunnel_hub_multiplexing_and_cleanup():
    hub = TunnelHub()
    code = "ApZ3E0"
    bridge = _FakeConn()
    c1 = _FakeConn()
    c2 = _FakeConn()

    hub.register_bridge(code, bridge)
    assert hub.is_online(code)

    id1 = hub.register_client(code, c1)
    assert json.loads(bridge.texts[-1]) == {"type": "list_printers"}

    snapshot = json.dumps({"type": "printers_snapshot", "printers": [{"id": "ff1", "name": "Dreamer"}]})
    hub.handle_bridge_text(code, snapshot)
    assert json.loads(c1.texts[-1])["type"] == "printers_snapshot"

    # Late-joining client receives cached snapshot immediately.
    id2 = hub.register_client(code, c2)
    assert json.loads(c2.texts[-1])["printers"][0]["id"] == "ff1"

    # Both clients open channel_id=1; hub assigns distinct bridge channel IDs.
    hub.handle_client_text(code, id1, json.dumps({"type": "open_channel", "channel_id": 1, "printer_id": "ff1", "purpose": "control"}))
    hub.handle_client_text(code, id2, json.dumps({"type": "open_channel", "channel_id": 1, "printer_id": "ff1", "purpose": "control"}))
    open1 = json.loads(bridge.texts[-2])
    open2 = json.loads(bridge.texts[-1])
    assert open1["channel_id"] != open2["channel_id"]

    # Binary frames route back to each client with its original channel_id=1.
    hub.handle_client_binary(code, id1, struct.pack("!H", 1) + b"~M115\r\n")
    assert bridge.binaries[-1] == struct.pack("!H", open1["channel_id"]) + b"~M115\r\n"

    hub.handle_bridge_binary(code, struct.pack("!H", open2["channel_id"]) + b"ok\r\n")
    assert c2.binaries[-1] == struct.pack("!H", 1) + b"ok\r\n"
    assert not c1.binaries

    # Client 1 disconnect sends close_channel for its bridge channel ID.
    hub.unregister_client(code, id1)
    assert json.loads(bridge.texts[-1]) == {"type": "close_channel", "channel_id": open1["channel_id"]}

    # Bridge disconnect notifies remaining client.
    hub.unregister_bridge(code, bridge)
    assert not hub.is_online(code)
    assert json.loads(c2.texts[-1]) == {"type": "error", "message": "GPrint bridge disconnected"}

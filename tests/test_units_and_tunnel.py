# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import re
import struct
from datetime import timedelta

from conftest import bearer, register
from gyard.models import GPrintUnit, UnitInvite, utcnow
from gyard.qr import SIZE, encode_v2_m_alphanumeric, qr_svg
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
    for forbidden in ("0", "1", "L", "O"):
        assert forbidden not in INVITE_ALPHABET
    assert len(INVITE_ALPHABET) == 32

    for _ in range(20):
        code = new_invite_code()
        assert len(code) == 16
        assert all(ch in INVITE_ALPHABET for ch in code)
        assert normalize_invite_code(code.lower()) == code

    assert normalize_invite_code(" inyd-vw7k pmrg a46z ") == "INYDVW7KPMRGA46Z"
    assert normalize_invite_code("01LO" * 4) is None
    assert normalize_invite_code("SHORT") is None


def test_qr_v2_m_alphanumeric_and_svg():
    url = "HTTPS://GOAT.COOP/I/23456789ABCDEFGH"
    m = encode_v2_m_alphanumeric(url)
    assert len(m) == SIZE == 25
    assert all(len(row) == 25 for row in m)
    # Dark module (row 17, col 8) and top-left finder center (3, 3) and alignment center (18, 18).
    assert m[17][8] is True
    assert m[3][3] is True
    assert m[18][18] is True
    # Separator around top-left finder is white.
    assert all(m[7][c] is False for c in range(8))

    svg = qr_svg(url, quiet=4, css_class="qr qr-large")
    assert 'viewBox="0 0 33 33"' in svg
    assert 'class="qr qr-large"' in svg
    assert '<path d="M' in svg


def test_redeem_unit_claim_and_invite_flows(app, client):
    from gyard import db as database

    register(client, "ada")
    register(client, "bob")

    unit_code = "23456789ABCDEFGH"
    with app.app_context():
        db = database.session()
        db.add(GPrintUnit(code=unit_code, secret_hash=hash_token("unit-secret"), name="Shop Box"))
        db.commit()

    # Unauthenticated scan redirects through registration (preserving uppercase code).
    anon = client.get(f"/i/{unit_code.lower()}")
    assert anon.status_code == 302
    assert anon.headers["Location"].endswith(f"/account/register?next=/I/{unit_code}")

    # Ada signs in and claims the unclaimed unit.
    _web_login(client, "ada")
    claim = client.get(f"/I/{unit_code}")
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
    assert inv["url"].endswith(f"/i/{inv['code'].lower()}")

    joined = client.get(f"/i/{inv['code'].lower()}")
    assert joined.status_code == 302
    assert f"ws/client/{unit_code}" in joined.headers["Location"]

    # A third user hits max_uses=1 -> 410 Gone.
    register(client, "carol")
    _web_login(client, "carol")
    exhausted = client.get(f"/I/{inv['code']}")
    assert exhausted.status_code == 410
    assert b"maximum" in exhausted.data

    # Expired and revoked invites also return 410.
    exp_code = "3456789ABCDEFGHJ"
    rev_code = "456789ABCDEFGHJK"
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
    assert client.get(f"/I/{exp_code}").status_code == 410
    assert client.get(f"/I/{rev_code}").status_code == 410
    assert client.get("/I/NOTVALID").status_code == 404


def test_provision_8_units_and_render_a4_sticker_sheet(client):
    register(client, "ada")
    _web_login(client, "ada")
    token = _csrf(client, "/account/")

    resp = client.post("/account/units/provision", data={"csrf": token})
    assert resp.status_code == 302
    sheet = client.get(resp.headers["Location"])
    assert sheet.status_code == 200
    html = sheet.data.decode("utf-8")

    cards = re.findall(r'data-unit-code="([A-Z0-9]{16})"', html)
    assert len(cards) == 8
    assert html.count('class="qr qr-small"') == 16  # 2 tiny case stickers per A7 card
    assert html.count('class="qr qr-med"') == 16    # 2 medium stickers per A7 card
    assert html.count('class="qr qr-large"') == 8   # 1 large sticker per A7 card
    assert f"https://goat.coop/i/{cards[0].lower()}" in html
    assert "gyard_" in html  # one-time device bridge secrets shown once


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
    code = "23456789ABCDEFGH"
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

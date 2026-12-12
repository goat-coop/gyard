# SPDX-License-Identifier: AGPL-3.0-or-later
from datetime import timedelta

from sqlalchemy import update

from conftest import bearer
from gyard.models import DevicePairing, utcnow


def start(client):
    resp = client.post("/auth/device-pair")
    assert resp.status_code == 200
    return resp.get_json()


def poll(client, device_code):
    return client.post("/auth/device-token", json={"device_code": device_code})


def test_full_pairing_flow(client, user):
    pair = start(client)
    assert pair["user_code"].startswith("GOAT-") and pair["expires_in"] == 300
    assert pair["verification_uri"] == "https://gslicer.test/pair"
    assert pair["verification_uri_complete"].endswith(pair["user_code"])

    pending = poll(client, pair["device_code"])
    assert pending.status_code == 400
    assert pending.get_json()["error"] == "authorization_pending"

    claim = client.post("/auth/device-claim", headers=user["headers"],
                        json={"user_code": pair["user_code"].lower().replace("-", " "), "label": "Shop Bench C6"})
    assert claim.status_code == 200
    assert claim.get_json()["label"] == "Shop Bench C6"

    got = poll(client, pair["device_code"])
    assert got.status_code == 200
    device_token = got.get_json()["token"]
    me = client.get("/auth/me", headers=bearer(device_token)).get_json()
    assert me["handle"] == "ada"

    tokens = client.get("/auth/tokens", headers=user["headers"]).get_json()
    device = next(t for t in tokens if t["kind"] == "device")
    assert device["label"] == "Shop Bench C6" and device["expires_at"] is None

    # A device code yields exactly one token.
    assert poll(client, pair["device_code"]).get_json()["error"] == "invalid_grant"


def test_fast_polling_gets_slow_down(client):
    pair = start(client)
    poll(client, pair["device_code"])
    assert poll(client, pair["device_code"]).get_json()["error"] == "slow_down"


def test_unknown_device_code(client):
    assert poll(client, "gyard_unknown").get_json()["error"] == "invalid_grant"


def test_expired_pairing(app, client, user):
    pair = start(client)
    with app.app_context():
        from gyard import db as database

        s = database.session()
        s.execute(update(DevicePairing).values(expires_at=utcnow() - timedelta(seconds=1)))
        s.commit()
    assert poll(client, pair["device_code"]).get_json()["error"] == "expired_token"
    claim = client.post("/auth/device-claim", headers=user["headers"], json={"user_code": pair["user_code"]})
    assert claim.status_code == 404


def test_claim_needs_sign_in(client):
    pair = start(client)
    assert client.post("/auth/device-claim", json={"user_code": pair["user_code"]}).status_code == 401


def test_wrong_codes_are_throttled(client, user):
    pair = start(client)
    wrong = "GOAT-0000" if pair["user_code"] != "GOAT-0000" else "GOAT-0001"
    for _ in range(10):
        resp = client.post("/auth/device-claim", headers=user["headers"], json={"user_code": wrong})
        assert resp.status_code == 404
    resp = client.post("/auth/device-claim", headers=user["headers"], json={"user_code": pair["user_code"]})
    assert resp.status_code == 429


def test_code_cannot_be_claimed_twice(client, user):
    pair = start(client)
    client.post("/auth/device-claim", headers=user["headers"], json={"user_code": pair["user_code"]})
    again = client.post("/auth/device-claim", headers=user["headers"], json={"user_code": pair["user_code"]})
    assert again.status_code == 404

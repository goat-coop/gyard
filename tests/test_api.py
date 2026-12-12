# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib

from sqlalchemy import select

from conftest import bearer, register
from gyard.models import Secret

CODE = "import goat\n\ndef on_layer(layer):\n    pass\n"


def test_script_lifecycle(client, user):
    h = user["headers"]
    assert client.get("/api/scripts", headers=h).get_json() == []

    created = client.put("/api/scripts/fuzzy_waves", headers=h,
                         json={"name": "Fuzzy Waves", "code": CODE, "values": {"amp": 0.4}})
    assert created.status_code == 201
    body = created.get_json()
    assert body["sha256"] == hashlib.sha256(CODE.encode()).hexdigest()
    assert body["enabled"] is True and body["version"] == "0.1.0"

    listing = client.get("/api/scripts", headers=h).get_json()
    assert [s["id"] for s in listing] == ["fuzzy_waves"]
    assert set(listing[0]) == {"id", "name", "version", "enabled", "updated_at", "sha256"}
    assert listing[0]["updated_at"].endswith("Z")

    # Partial update keeps the code and changes only what was sent.
    upd = client.put("/api/scripts/fuzzy_waves", headers=h, json={"enabled": False, "values": {"amp": 0.8}})
    assert upd.status_code == 200
    full = client.get("/api/scripts/fuzzy_waves", headers=h).get_json()
    assert full["code"] == CODE and full["enabled"] is False and full["values"] == {"amp": 0.8}

    assert client.delete("/api/scripts/fuzzy_waves", headers=h).status_code == 204
    assert client.get("/api/scripts/fuzzy_waves", headers=h).status_code == 404
    assert client.delete("/api/scripts/fuzzy_waves", headers=h).status_code == 404


def test_script_validation(client, user):
    h = user["headers"]
    assert client.put("/api/scripts/new", headers=h, json={"name": "x"}).get_json()["error"] == "missing_code"
    assert client.put("/api/scripts/bad%20id", headers=h, json={"code": ""}).status_code == 400
    assert client.put("/api/scripts/a", headers=h, json={"code": 5}).status_code == 400
    assert client.put("/api/scripts/a", headers=h, json={"code": "", "values": []}).status_code == 400
    assert client.put("/api/scripts/a", headers=h, json={"code": "", "enabled": "yes"}).status_code == 400


def test_scripts_are_private_per_user(client, user):
    client.put("/api/scripts/mine", headers=user["headers"], json={"code": CODE})
    bob = bearer(register(client, "bob")["token"])
    assert client.get("/api/scripts", headers=bob).get_json() == []
    assert client.get("/api/scripts/mine", headers=bob).status_code == 404
    # Bob can use the same id for his own script.
    assert client.put("/api/scripts/mine", headers=bob, json={"code": "x"}).status_code == 201


def test_api_requires_auth(client):
    for method, path in [("get", "/api/scripts"), ("get", "/api/devices"), ("get", "/api/secrets"),
                         ("put", "/api/scripts/x"), ("post", "/api/remote/x")]:
        assert getattr(client, method)(path).status_code == 401


def test_device_lifecycle(client, user):
    h = user["headers"]
    resp = client.put("/api/devices/bench", headers=h, json={
        "name": "Shop Bench C6", "ws_url": "ws://192.168.1.42/ws",
        "printer_model": "flashforge-adventurer-3-lite", "host": "192.168.1.50", "port": 8899})
    assert resp.status_code == 201
    devices = client.get("/api/devices", headers=h).get_json()
    assert devices[0]["ws_url"] == "ws://192.168.1.42/ws" and devices[0]["port"] == 8899

    client.put("/api/devices/bench", headers=h, json={"port": 8900})
    assert client.get("/api/devices/bench", headers=h).get_json()["name"] == "Shop Bench C6"

    assert client.put("/api/devices/bad", headers=h, json={"ws_url": "http://x"}).status_code == 400
    assert client.put("/api/devices/bad", headers=h, json={"port": 70000}).status_code == 400
    assert client.put("/api/devices/bad", headers=h, json={"port": True}).status_code == 400
    assert client.delete("/api/devices/bench", headers=h).status_code == 204
    assert client.get("/api/devices", headers=h).get_json() == []


def test_secrets_never_return_values(app, client, user):
    h = user["headers"]
    resp = client.put("/api/secrets/openai", headers=h,
                      json={"value": "sk-very-secret", "allowed_services": ["ai_mesh", "ai_mesh"]})
    assert resp.status_code == 201
    assert resp.get_json() == {"name": "openai", "allowed_services": ["ai_mesh"],
                               "updated_at": resp.get_json()["updated_at"]}
    listing = client.get("/api/secrets", headers=h)
    assert b"sk-very-secret" not in listing.data

    with app.app_context():
        from gyard import db as database

        row = database.session().execute(select(Secret)).scalar_one()
        assert b"sk-very-secret" not in bytes(row.ciphertext)

    # Changing only the scopes keeps the value.
    client.put("/api/secrets/openai", headers=h, json={"allowed_services": ["remote_math"]})
    assert client.get("/api/secrets", headers=h).get_json()[0]["allowed_services"] == ["remote_math"]

    assert client.put("/api/secrets/new", headers=h, json={}).get_json()["error"] == "missing_value"
    assert client.put("/api/secrets/x", headers=h, json={"value": "v", "allowed_services": "all"}).status_code == 400
    assert client.delete("/api/secrets/openai", headers=h).status_code == 204
    assert client.delete("/api/secrets/openai", headers=h).status_code == 404


def test_secrets_need_vault_key(app, client, user):
    app.extensions["gyard.vault"] = None
    resp = client.put("/api/secrets/k", headers=user["headers"], json={"value": "v"})
    assert resp.status_code == 503
    assert resp.get_json()["error"] == "vault_unconfigured"


def test_services(client, user):
    h = user["headers"]
    assert client.put("/api/services/ai_mesh", headers=h, json={}).get_json()["error"] == "missing_url"
    assert client.put("/api/services/ai_mesh", headers=h, json={"url": "ftp://x"}).status_code == 400
    resp = client.put("/api/services/ai_mesh", headers=h,
                      json={"url": "https://mesh.example/v1/run", "secret": "openai"})
    assert resp.status_code == 201
    svc = client.get("/api/services", headers=h).get_json()[0]
    assert svc["auth_header"] == "Authorization" and svc["auth_scheme"] == "Bearer" and svc["secret"] == "openai"
    client.put("/api/services/ai_mesh", headers=h, json={"secret": None, "auth_header": "x-api-key", "auth_scheme": ""})
    svc = client.get("/api/services", headers=h).get_json()[0]
    assert svc["secret"] is None and svc["auth_header"] == "x-api-key" and svc["url"].endswith("/v1/run")
    assert client.delete("/api/services/ai_mesh", headers=h).status_code == 204

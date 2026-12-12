# SPDX-License-Identifier: AGPL-3.0-or-later
from conftest import bearer, register


def test_register_login_me_logout(client):
    reg = register(client, "ada")
    assert reg["token"].startswith("gyard_") and reg["user_id"]

    resp = client.post("/auth/login", json={"email": "ADA@example.org", "password": "correct horse battery"})
    assert resp.status_code == 200
    token = resp.get_json()["token"]

    me = client.get("/auth/me", headers=bearer(token))
    assert me.get_json() == {"user_id": reg["user_id"], "handle": "ada"}

    assert client.post("/auth/logout", headers=bearer(token)).status_code == 204
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401
    # The registration token is a separate session and still works.
    assert client.get("/auth/me", headers=bearer(reg["token"])).status_code == 200


def test_login_with_handle(client):
    register(client, "ada")
    resp = client.post("/auth/login", json={"email": "ada", "password": "correct horse battery"})
    assert resp.status_code == 200


def test_register_rejects_duplicates_and_bad_input(client):
    register(client, "ada")
    dup = client.post("/auth/register", json={"email": "ada@example.org", "handle": "other", "password": "x" * 12})
    assert dup.status_code == 409
    assert client.post("/auth/register", json={"email": "b@example.org", "handle": "b", "password": "x" * 12}).status_code == 400
    assert client.post("/auth/register", json={"email": "c@example.org", "handle": "ccc", "password": "short"}).status_code == 400
    assert client.post("/auth/register", json={"email": "nope", "handle": "ddd", "password": "x" * 12}).status_code == 400


def test_registration_can_be_closed(app, client):
    app.config["GYARD_OPEN_REGISTRATION"] = False
    resp = client.post("/auth/register", json={"email": "a@example.org", "handle": "ada", "password": "x" * 12})
    assert resp.status_code == 403
    assert resp.get_json()["error"] == "registration_closed"


def test_missing_and_bad_tokens(client):
    resp = client.get("/auth/me")
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "Bearer"
    assert resp.get_json()["error"] == "unauthorized"
    assert client.get("/auth/me", headers=bearer("gyard_nope")).get_json()["error"] == "invalid_token"


def test_wrong_password_locks_after_ten_failures(client):
    register(client, "ada")
    for _ in range(10):
        resp = client.post("/auth/login", json={"email": "ada", "password": "wrong password!"})
        assert resp.status_code == 401
    resp = client.post("/auth/login", json={"email": "ada", "password": "correct horse battery"})
    assert resp.status_code == 429


def test_unknown_account_is_indistinguishable(client):
    resp = client.post("/auth/login", json={"email": "ghost@example.org", "password": "whatever123"})
    assert resp.status_code == 401
    assert resp.get_json()["error"] == "invalid_credentials"


def test_list_and_revoke_tokens(client, user):
    other = client.post("/auth/login", json={"email": "ada", "password": "correct horse battery", "label": "Phone"})
    other_token = other.get_json()["token"]

    tokens = client.get("/auth/tokens", headers=user["headers"]).get_json()
    assert len(tokens) == 2
    phone = next(t for t in tokens if t["label"] == "Phone")
    assert not phone["current"]

    assert client.delete(f"/auth/tokens/{phone['id']}", headers=user["headers"]).status_code == 204
    assert client.get("/auth/me", headers=bearer(other_token)).status_code == 401
    assert client.delete(f"/auth/tokens/{phone['id']}", headers=user["headers"]).status_code == 404
    assert client.delete("/auth/tokens/not-a-uuid", headers=user["headers"]).status_code == 404


def test_cannot_revoke_someone_elses_token(client, user):
    bob = register(client, "bob")
    bob_tokens = client.get("/auth/tokens", headers=bearer(bob["token"])).get_json()
    resp = client.delete(f"/auth/tokens/{bob_tokens[0]['id']}", headers=user["headers"])
    assert resp.status_code == 404


def test_cors_preflight_and_headers(client, user):
    pre = client.options("/api/scripts", headers={"Origin": "http://192.168.1.42",
                                                  "Access-Control-Request-Method": "PUT"})
    assert pre.status_code == 204
    assert pre.headers["Access-Control-Allow-Origin"] == "*"
    assert "Authorization" in pre.headers["Access-Control-Allow-Headers"]
    resp = client.get("/auth/me", headers=user["headers"])
    assert resp.headers["Access-Control-Allow-Origin"] == "*"
    assert resp.headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Credentials" not in resp.headers


def test_invalid_json_body(client):
    resp = client.post("/auth/login", data="nope", content_type="application/json")
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "invalid_json"


def test_healthz(client):
    assert client.get("/healthz").get_json() == {"ok": True}

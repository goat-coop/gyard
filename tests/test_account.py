# SPDX-License-Identifier: AGPL-3.0-or-later
import re

from conftest import register


def csrf(client, path):
    page = client.get(path)
    return re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()


def web_login(client, login="ada", password="correct horse battery", next_="/account/"):
    token = csrf(client, "/account/login")
    return client.post("/account/login", data={"csrf": token, "login": login, "password": password, "next": next_})


def test_register_page_signs_in(client):
    token = csrf(client, "/account/register")
    resp = client.post("/account/register", data={
        "csrf": token, "email": "ada@example.org", "handle": "ada",
        "password": "correct horse battery", "password2": "correct horse battery", "next": "/account/"})
    assert resp.status_code == 302
    home = client.get("/account/")
    assert b"ada@example.org" in home.data


def test_password_mismatch(client):
    token = csrf(client, "/account/register")
    resp = client.post("/account/register", data={
        "csrf": token, "email": "ada@example.org", "handle": "ada", "password": "a" * 12, "password2": "b" * 12})
    assert resp.status_code == 400
    assert b"do not match" in resp.data


def test_login_logout(client):
    register(client, "ada")
    assert client.get("/account/").status_code == 302
    assert web_login(client).headers["Location"] == "/account/"
    assert client.get("/account/").status_code == 200
    token = csrf(client, "/account/")
    client.post("/account/logout", data={"csrf": token})
    assert client.get("/account/").status_code == 302


def test_bad_login_shows_error(client):
    register(client, "ada")
    resp = web_login(client, password="wrong password")
    assert resp.status_code == 401
    assert b"Wrong email or password" in resp.data


def test_csrf_required(client):
    register(client, "ada")
    resp = client.post("/account/login", data={"login": "ada", "password": "correct horse battery"})
    assert resp.status_code == 400


def test_open_redirect_blocked(client):
    register(client, "ada")
    assert web_login(client, next_="//evil.example/").headers["Location"] == "/account/"


def test_pair_page_flow(client):
    register(client, "ada")
    pair = client.post("/auth/device-pair").get_json()
    # Following verification_uri_complete while signed out goes through sign-in.
    resp = client.get(f"/pair?code={pair['user_code']}")
    assert resp.status_code == 302 and "/account/login" in resp.headers["Location"]
    web_login(client, next_=f"/pair?code={pair['user_code']}")

    page = client.get(f"/pair?code={pair['user_code']}")
    assert pair["user_code"].encode() in page.data
    token = csrf(client, "/pair")
    resp = client.post("/pair", data={"csrf": token, "code": pair["user_code"], "label": "Kitchen phone"})
    assert resp.status_code == 302
    assert b"Paired Kitchen phone" in client.get("/account/").data

    got = client.post("/auth/device-token", json={"device_code": pair["device_code"]})
    assert got.status_code == 200
    assert b"Kitchen phone" in client.get("/account/").data


def test_revoke_from_account_page(client):
    reg = register(client, "ada")
    web_login(client)
    home = client.get("/account/").data
    ids = re.findall(rb"/account/tokens/([0-9a-f-]+)/revoke", home)
    assert len(ids) == 1  # the API session; the current browser has no button
    token = csrf(client, "/account/")
    client.post(f"/account/tokens/{ids[0].decode()}/revoke", data={"csrf": token})
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {reg['token']}"}).status_code == 401

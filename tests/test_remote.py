# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class Upstream(BaseHTTPRequestHandler):
    """Fake remote compute: returns one f32 triangle and echoes what it got."""

    seen: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Upstream.seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/")
            self.end_headers()
            return
        tri = struct.pack("<9f", 0, 0, 0, 1, 0, 0, 0, 1, 0)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(tri)))
        self.end_headers()
        self.wfile.write(tri)

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream():
    Upstream.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def setup_service(client, h, url, allowed=("ai_mesh",)):
    client.put("/api/secrets/meshkey", headers=h, json={"value": "sk-mesh", "allowed_services": list(allowed)})
    client.put("/api/services/ai_mesh", headers=h, json={"url": url, "secret": "meshkey"})


def test_forwards_with_server_side_key(app, client, user, upstream):
    app.config["GYARD_REMOTE_ALLOW_PRIVATE"] = True
    h = user["headers"]
    setup_service(client, h, upstream + "/mesh?fmt=f32")
    resp = client.post("/api/remote/ai_mesh", headers=h, data=json.dumps({"prompt": "goat"}),
                       content_type="application/json")
    assert resp.status_code == 200
    assert resp.content_type == "application/octet-stream"
    assert struct.unpack("<9f", resp.data)[3] == 1.0

    got = Upstream.seen[0]
    assert got["path"] == "/mesh?fmt=f32"
    assert got["headers"]["Authorization"] == "Bearer sk-mesh"
    assert got["headers"]["Content-Type"] == "application/json"
    assert json.loads(got["body"]) == {"prompt": "goat"}
    # The user's own gyard token never reaches the provider.
    assert user["token"] not in json.dumps(got["headers"])


def test_custom_auth_header(app, client, user, upstream):
    app.config["GYARD_REMOTE_ALLOW_PRIVATE"] = True
    h = user["headers"]
    setup_service(client, h, upstream)
    client.put("/api/services/ai_mesh", headers=h, json={"auth_header": "x-api-key", "auth_scheme": ""})
    client.post("/api/remote/ai_mesh", headers=h, data=b"\x00\x01")
    assert Upstream.seen[0]["headers"]["x-api-key"] == "sk-mesh"


def test_secret_must_allow_service(app, client, user, upstream):
    app.config["GYARD_REMOTE_ALLOW_PRIVATE"] = True
    h = user["headers"]
    setup_service(client, h, upstream, allowed=("remote_math",))
    resp = client.post("/api/remote/ai_mesh", headers=h, data=b"x")
    assert resp.status_code == 403
    assert resp.get_json()["error"] == "secret_not_allowed"
    assert Upstream.seen == []


def test_redirects_are_not_followed(app, client, user, upstream):
    app.config["GYARD_REMOTE_ALLOW_PRIVATE"] = True
    h = user["headers"]
    setup_service(client, h, upstream + "/redirect")
    resp = client.post("/api/remote/ai_mesh", headers=h, data=b"x")
    assert resp.status_code == 302
    assert len(Upstream.seen) == 1


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/",
    "https://169.254.169.254/computeMetadata/v1/",
    "https://[::1]/",
    "https://10.1.2.3:8443/",
])
def test_private_destinations_blocked(client, user, url):
    h = user["headers"]
    setup_service(client, h, url)
    resp = client.post("/api/remote/ai_mesh", headers=h, data=b"x")
    assert resp.status_code == 403
    assert resp.get_json()["error"] == "blocked_destination"


def test_plain_http_rejected_in_production(client, user, upstream):
    h = user["headers"]
    setup_service(client, h, upstream)
    resp = client.post("/api/remote/ai_mesh", headers=h, data=b"x")
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "insecure_url"


def test_unknown_service(client, user):
    resp = client.post("/api/remote/nothing", headers=user["headers"], data=b"x")
    assert resp.status_code == 404
    assert resp.get_json()["error"] == "unknown_service"


def test_unreachable_upstream(app, client, user):
    app.config["GYARD_REMOTE_ALLOW_PRIVATE"] = True
    h = user["headers"]
    setup_service(client, h, "http://127.0.0.1:9/")
    resp = client.post("/api/remote/ai_mesh", headers=h, data=b"x")
    assert resp.status_code == 502

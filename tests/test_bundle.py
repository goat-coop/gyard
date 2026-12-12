# SPDX-License-Identifier: AGPL-3.0-or-later
import gzip


def test_index_and_mime_types(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.content_type == "text/html; charset=utf-8"
    assert client.get("/gslicer.wasm").content_type == "application/wasm"
    assert client.get("/plugins/fuzzy_waves.py").content_type == "text/x-python; charset=utf-8"
    assert client.get("/manifest.json").content_type == "application/json"
    assert client.get("/assets/goat.svg").content_type == "image/svg+xml"


def test_gzip_when_accepted(client, web_dir):
    resp = client.get("/gslicer.wasm", headers={"Accept-Encoding": "gzip, br"})
    assert resp.headers["Content-Encoding"] == "gzip"
    assert gzip.decompress(resp.data) == (web_dir / "gslicer.wasm").read_bytes()
    assert "Accept-Encoding" in resp.headers["Vary"]
    plain = client.get("/gslicer.wasm")
    assert "Content-Encoding" not in plain.headers
    assert plain.data == (web_dir / "gslicer.wasm").read_bytes()
    assert plain.headers["ETag"] != resp.headers["ETag"]


def test_precompressed_file_is_used(client, web_dir):
    (web_dir / "boot.js.gz").write_bytes(gzip.compress(b"precompressed"))
    resp = client.get("/boot.js", headers={"Accept-Encoding": "gzip"})
    assert gzip.decompress(resp.data) == b"precompressed"
    assert client.get("/boot.js.gz").status_code == 404


def test_etag_revalidation(client):
    first = client.get("/boot.js")
    assert first.headers["Cache-Control"] == "no-cache"
    again = client.get("/boot.js", headers={"If-None-Match": first.headers["ETag"]})
    assert again.status_code == 304


def test_hashed_names_are_immutable(client):
    assert client.get("/boot.3f9a1c2b.js").headers["Cache-Control"] == "public, max-age=31536000, immutable"


def test_cors_only_on_cross_origin_assets(client):
    for path in ("/manifest.json", "/gslicer.wasm", "/plugins/fuzzy_waves.py"):
        assert client.get(path).headers["Access-Control-Allow-Origin"] == "*"
    assert "Access-Control-Allow-Origin" not in client.get("/index.html").headers


def test_missing_and_traversal(client):
    assert client.get("/nope.js").status_code == 404
    assert client.get("/../pyproject.toml").status_code == 404
    assert client.get("/plugins/../../conftest.py").status_code == 404


def test_landing_page_without_bundle(client, web_dir):
    (web_dir / "index.html").unlink()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"not installed" in resp.data
    assert b"/source" in resp.data
    # The logo still comes from the package.
    assert client.get("/assets/goat.svg").status_code == 200


def test_source_link_for_agpl(client):
    resp = client.get("/source")
    assert resp.status_code == 302
    assert resp.headers["Location"] == "https://github.com/goat-coop/gyard"

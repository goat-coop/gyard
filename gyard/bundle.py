# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serves the GSlicer browser bundle (``../gslicer/target/web``).

The rules come from WEBAPP_SPEC.md section 1:

- MIME types from the spec's table, including ``application/wasm``, which
  browsers require for ``WebAssembly.instantiateStreaming``.
- ``Content-Encoding: gzip`` for text and WASM when the client accepts it. A
  ``<file>.gz`` next to the file is used as is; otherwise the file is
  compressed once and kept in memory, since the bundle is a few megabytes.
- ``Cache-Control: public, max-age=31536000, immutable`` for content-hashed
  names (``boot.3f9a1c2b.js``); everything else is ``no-cache`` with an ETag,
  so browsers revalidate cheaply and never mix two builds of the lockstep
  WASM pair.
- ``Access-Control-Allow-Origin: *`` on the manifest, both WASM modules, the
  MicroPython loader and plugins, so a LAN proxy page (``GSLICER_CONFIG.assetBase``)
  can load them from this origin.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import threading
from dataclasses import dataclass
from pathlib import Path

from flask import Blueprint, Response, abort, current_app, render_template, request
from werkzeug.security import safe_join

bp = Blueprint("bundle", __name__)

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".wasm": "application/wasm",
    ".py": "text/x-python; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".webmanifest": "application/manifest+json",
}

COMPRESSIBLE = {".html", ".css", ".js", ".mjs", ".wasm", ".py", ".svg", ".json", ".webmanifest"}

CORS_FILES = {"manifest.json", "gslicer.wasm", "micropython.wasm", "micropython.mjs"}

#: ``name.<8+ hex digits>.ext`` marks a content-hashed, never-changing file.
HASHED_NAME = re.compile(r".+\.[0-9a-f]{8,}\.[A-Za-z0-9]+")

IMMUTABLE = "public, max-age=31536000, immutable"

PACKAGE_STATIC = Path(__file__).parent / "static"


def mime_type(path: str) -> str:
    """Content-Type for a bundle path.

    >>> mime_type("gslicer.wasm"), mime_type("plugins/fuzzy_waves.py")
    ('application/wasm', 'text/x-python; charset=utf-8')
    >>> mime_type("unknown.bin")
    'application/octet-stream'
    """
    return MIME_TYPES.get(Path(path).suffix.lower(), "application/octet-stream")


def wants_cors(path: str) -> bool:
    """True for files a different origin loads through ``assetBase``.

    >>> wants_cors("gslicer.wasm"), wants_cors("plugins/cmyk_gradient.py"), wants_cors("index.html")
    (True, True, False)
    """
    return path in CORS_FILES or path.startswith("plugins/")


def cache_control(path: str) -> str:
    """Cache policy by file name.

    >>> cache_control("boot.3f9a1c2b.js")
    'public, max-age=31536000, immutable'
    >>> cache_control("boot.js")
    'no-cache'
    """
    return IMMUTABLE if HASHED_NAME.fullmatch(Path(path).name) else "no-cache"


def accepts_gzip(header: str) -> bool:
    """Whether an ``Accept-Encoding`` header allows gzip.

    >>> accepts_gzip("gzip, deflate, br"), accepts_gzip("br;q=1, gzip;q=0"), accepts_gzip("")
    (True, False, False)
    """
    for part in header.split(","):
        name, _, params = part.strip().partition(";")
        if name.strip().lower() in ("gzip", "*"):
            q = params.strip()
            return not (q.startswith("q=") and float(q[2:] or 0) == 0)
    return False


@dataclass(frozen=True)
class Entry:
    raw: bytes
    gz: bytes | None
    etag: str


class BundleCache:
    """Raw and gzipped bytes per file, refreshed when size or mtime changes."""

    def __init__(self):
        self._lock = threading.Lock()
        self._entries: dict[Path, tuple[tuple[int, int], Entry]] = {}

    def get(self, path: Path) -> Entry:
        stat = path.stat()
        stamp = (stat.st_size, stat.st_mtime_ns)
        with self._lock:
            cached = self._entries.get(path)
        if cached and cached[0] == stamp:
            return cached[1]
        raw = path.read_bytes()
        gz = None
        if path.suffix.lower() in COMPRESSIBLE:
            pre = path.with_name(path.name + ".gz")
            if pre.is_file() and pre.stat().st_mtime_ns >= stat.st_mtime_ns:
                gz = pre.read_bytes()
            else:
                # mtime=0 keeps the output identical across instances.
                gz = gzip.compress(raw, compresslevel=9, mtime=0)
        entry = Entry(raw, gz, hashlib.sha256(raw).hexdigest()[:32])
        with self._lock:
            self._entries[path] = (stamp, entry)
        return entry


_cache = BundleCache()


def _resolve(rel: str) -> Path | None:
    web_dir: Path = current_app.config["GYARD_WEB_DIR"]
    joined = safe_join(str(web_dir), rel)
    if joined is not None and Path(joined).is_file():
        return Path(joined)
    # The account pages need the logo even before a bundle is installed.
    if rel == "assets/goat.svg":
        return PACKAGE_STATIC / "goat.svg"
    return None


def serve(rel: str) -> Response:
    path = _resolve(rel)
    if path is None or rel.endswith(".gz"):
        abort(404)
    entry = _cache.get(path)
    use_gz = entry.gz is not None and accepts_gzip(request.headers.get("Accept-Encoding", ""))
    # Each encoding is its own representation, so each gets its own ETag.
    etag = entry.etag + ("-gz" if use_gz else "")

    resp = Response(entry.gz if use_gz else entry.raw, content_type=mime_type(rel))
    resp.set_etag(etag)
    resp.headers["Cache-Control"] = cache_control(rel)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if entry.gz is not None:
        resp.vary.add("Accept-Encoding")
    if use_gz:
        resp.headers["Content-Encoding"] = "gzip"
    if wants_cors(rel):
        resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp.make_conditional(request)


@bp.get("/")
@bp.get("/index.html")
def index():
    if _resolve("index.html") is None:
        # No bundle installed yet (local development): show a landing page.
        return render_template("landing.html"), 200
    return serve("index.html")


@bp.get("/<path:rel>")
def asset(rel: str):
    return serve(rel)

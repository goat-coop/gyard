# SPDX-License-Identifier: AGPL-3.0-or-later
"""gyard: the GSlicer webapp and user-account service.

Implements ``docs/WEBAPP_SPEC.md`` from the gslicer repository: it hosts the
browser slicer bundle and stores each user's ``goat`` scripts, paired
proxies, and API keys.

Run locally with ``GYARD_DEV=1 flask --app gyard run``; production runs
``gunicorn 'gyard:create_app()'`` (see the Dockerfile).
"""

from __future__ import annotations

from datetime import timedelta

from flask import Flask, jsonify, request
from sqlalchemy import text
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db as database
from .config import load_config
from .util import error_response
from .vault import make_vault

#: JSON API prefixes. They authenticate with bearer tokens only, never
#: cookies, so allowing every origin cannot be used for cross-site request
#: forgery. The slicer page may come from a LAN proxy or another host and
#: still needs to reach these.
API_PREFIXES = ("/api/", "/auth/")

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
    "Access-Control-Max-Age": "86400",
}


def create_app(config: dict | None = None) -> Flask:
    """Build the app from the environment, with ``config`` overriding it."""
    app = Flask(__name__, static_url_path="/_gyard")
    app.config.update(load_config())
    if config:
        app.config.update(config)
    app.permanent_session_lifetime = timedelta(days=app.config["GYARD_SESSION_TTL_DAYS"])

    hops = app.config["GYARD_PROXY_HOPS"]
    if hops:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)

    database.init_app(app)
    app.extensions["gyard.vault"] = make_vault(app.config["GYARD_VAULT_KEYS"])

    from . import account, api, auth, bundle, remote, tunnel, units

    app.register_blueprint(auth.bp)
    app.register_blueprint(api.bp)
    app.register_blueprint(remote.bp)
    app.register_blueprint(account.bp)
    app.register_blueprint(units.bp)
    app.register_blueprint(tunnel.bp)
    # Last: its catch-all route serves whatever the others do not claim.
    app.register_blueprint(bundle.bp)

    @app.before_request
    def preflight():
        if request.method == "OPTIONS" and request.path.startswith(API_PREFIXES):
            return "", 204

    @app.after_request
    def api_headers(resp):
        if request.path.startswith(API_PREFIXES):
            resp.headers.update(CORS_HEADERS)
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        if request.path.startswith(API_PREFIXES):
            return error_response(exc)
        return exc

    @app.get("/healthz")
    def healthz():
        """Liveness and database check for Cloud Run and load balancers."""
        with database.engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return jsonify({"ok": True})

    return app

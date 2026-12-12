# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small helpers shared by the JSON blueprints."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

#: Names users choose for scripts, devices, secrets and services. They appear
#: in URLs, so they stay URL-safe and short.
IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def valid_ident(value: object) -> bool:
    """True when ``value`` is a usable script, device, secret or service name.

    >>> valid_ident("fuzzy_waves"), valid_ident("shop-bench.c6")
    (True, True)
    >>> valid_ident(""), valid_ident("../etc"), valid_ident("x" * 65), valid_ident(3)
    (False, False, False, False)
    """
    return isinstance(value, str) and IDENT_RE.fullmatch(value) is not None


def iso(dt: datetime | None) -> str | None:
    """Format a timestamp the way WEBAPP_SPEC.md shows it.

    >>> iso(datetime(2026, 12, 11, 12, 0, 0, 123456, tzinfo=timezone.utc))
    '2026-12-11T12:00:00Z'
    >>> iso(None) is None
    True
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ApiError(HTTPException):
    """An HTTP error with a stable machine-readable ``error`` code."""

    def __init__(self, status: int, error: str, message: str = ""):
        super().__init__(message or error)
        self.code = status
        self.error = error
        self.message = message


def fail(status: int, error: str, message: str = ""):
    """Abort the request with ``{"error": error, "message": message}``."""
    raise ApiError(status, error, message)


def error_response(exc: HTTPException):
    error = getattr(exc, "error", None) or (exc.name or "error").lower().replace(" ", "_")
    message = getattr(exc, "message", None) or exc.description or ""
    resp = jsonify({"error": error, "message": message})
    resp.status_code = exc.code or 500
    if resp.status_code == 401:
        resp.headers["WWW-Authenticate"] = "Bearer"
    return resp


def json_body() -> dict:
    """The request's JSON object, or a 400 when it is missing or not an object."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        fail(400, "invalid_json", "Request body must be a JSON object")
    return data


def optional_str(data: dict, key: str, max_len: int) -> str | None:
    """Read an optional string field, rejecting wrong types and long values."""
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > max_len:
        fail(400, "invalid_field", f"{key} must be a string of at most {max_len} characters")
    return value


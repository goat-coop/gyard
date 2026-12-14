# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runtime configuration read from environment variables.

Every setting comes from the environment so one container image runs
locally, in CI, on Cloud Run, and on a Compute Engine VM. On Google Cloud the
secret values (``GYARD_SECRET_KEY``, ``GYARD_VAULT_KEYS``, the database
password) come from Secret Manager mounted as environment variables.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

#: Used when ``DATABASE_URL`` is unset: a local Postgres database named ``gyard``
#: reached over the default Unix socket.
DEFAULT_DATABASE_URL = "postgresql+psycopg:///gyard"

#: Where AGPL section 13 users are sent to get the source of this server.
DEFAULT_SOURCE_URL = "https://github.com/goat-coop/gyard"

#: Default path to Hack-Regular.ttf used when rendering A4 PDF sticker sheets.
DEFAULT_HACK_FONT_PATH = "/usr/share/fonts/hack/Hack-Regular.ttf"


def normalize_database_url(url: str) -> str:
    """Point plain ``postgres://`` and ``postgresql://`` URLs at psycopg 3.

    Hosting panels and ``gcloud`` print URLs without a driver name, and
    SQLAlchemy would then look for psycopg2.

    >>> normalize_database_url("postgres://u:p@h/db")
    'postgresql+psycopg://u:p@h/db'
    >>> normalize_database_url("postgresql:///gyard?host=/cloudsql/p:r:i")
    'postgresql+psycopg:///gyard?host=/cloudsql/p:r:i'
    >>> normalize_database_url("sqlite://")
    'sqlite://'
    """
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def env_flag(value: str | None, default: bool = False) -> bool:
    """Read an on/off environment value.

    >>> env_flag("1"), env_flag("yes"), env_flag("off"), env_flag(None, True)
    (True, True, False, True)
    """
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_config(environ: dict[str, str] | None = None) -> dict:
    """Build the Flask config mapping from environment variables.

    ``GYARD_DEV=1`` allows a missing ``GYARD_SECRET_KEY`` by generating a
    per-process key. Production must set it: Cloud Run runs several instances,
    and each one has to accept session cookies signed by the others.

    >>> cfg = load_config({"GYARD_DEV": "1"})
    >>> cfg["DATABASE_URL"], cfg["SESSION_COOKIE_SECURE"]
    ('postgresql+psycopg:///gyard', False)
    >>> load_config({})
    Traceback (most recent call last):
    ...
    RuntimeError: GYARD_SECRET_KEY must be set (or GYARD_DEV=1 for local development)
    """
    env = os.environ if environ is None else environ
    dev = env_flag(env.get("GYARD_DEV"))

    secret_key = env.get("GYARD_SECRET_KEY")
    if not secret_key:
        if not dev:
            raise RuntimeError(
                "GYARD_SECRET_KEY must be set (or GYARD_DEV=1 for local development)"
            )
        secret_key = secrets.token_urlsafe(32)

    vault_keys = [k.strip() for k in env.get("GYARD_VAULT_KEYS", "").split(",") if k.strip()]

    return {
        "GYARD_DEV": dev,
        "SECRET_KEY": secret_key,
        "DATABASE_URL": normalize_database_url(env.get("DATABASE_URL", DEFAULT_DATABASE_URL)),
        # Fernet keys, newest first. Older keys stay readable for rotation.
        "GYARD_VAULT_KEYS": vault_keys,
        "GYARD_WEB_DIR": Path(env.get("GYARD_WEB_DIR", "web")).resolve(),
        "GYARD_SOURCE_URL": env.get("GYARD_SOURCE_URL", DEFAULT_SOURCE_URL),
        "GYARD_PUBLIC_URL": env.get("GYARD_PUBLIC_URL", "https://goat.coop").rstrip("/"),
        "GYARD_HACK_FONT_PATH": env.get("GYARD_HACK_FONT_PATH", DEFAULT_HACK_FONT_PATH),
        "GYARD_OPEN_REGISTRATION": env_flag(env.get("GYARD_OPEN_REGISTRATION"), True),
        "GYARD_SESSION_TTL_DAYS": int(env.get("GYARD_SESSION_TTL_DAYS", "30")),
        # Number of reverse proxies in front of gunicorn that append to
        # X-Forwarded-For. Cloud Run and a Google load balancer each add one.
        "GYARD_PROXY_HOPS": int(env.get("GYARD_PROXY_HOPS", "1")),
        # Remote forwarding may reach plain-http and private addresses only in
        # development; in production that would expose the VPC and metadata server.
        "GYARD_REMOTE_ALLOW_PRIVATE": env_flag(env.get("GYARD_REMOTE_ALLOW_PRIVATE"), dev),
        "GYARD_REMOTE_TIMEOUT": float(env.get("GYARD_REMOTE_TIMEOUT", "120")),
        "MAX_CONTENT_LENGTH": int(env.get("GYARD_MAX_REQUEST_BYTES", str(32 * 1024 * 1024))),
        "SESSION_COOKIE_SECURE": not dev,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Database engine and per-request SQLAlchemy sessions.

Each request gets one session, opened on first use and closed when the
app context ends. Handlers commit explicitly; anything left uncommitted is
rolled back on close.
"""

from __future__ import annotations

from flask import Flask, current_app, g
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool


def make_engine(url: str) -> Engine:
    """Create an engine for ``url``.

    In-memory SQLite (used by quick unit tests) needs one shared connection,
    or every session would see a different empty database.

    >>> make_engine("sqlite://").pool.__class__.__name__
    'StaticPool'
    """
    if url in ("sqlite://", "sqlite:///:memory:"):
        return create_engine(
            url, poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
    # pool_pre_ping drops connections Cloud SQL closed while the instance idled.
    return create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)


def init_app(app: Flask) -> None:
    engine = make_engine(app.config["DATABASE_URL"])
    app.extensions["gyard.engine"] = engine
    app.extensions["gyard.sessionmaker"] = sessionmaker(engine, expire_on_commit=False)
    app.teardown_appcontext(_close_session)


def engine() -> Engine:
    return current_app.extensions["gyard.engine"]


def session() -> Session:
    """Return this request's session, opening it on first use."""
    if "db" not in g:
        g.db = current_app.extensions["gyard.sessionmaker"]()
    return g.db


def _close_session(_exc: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()

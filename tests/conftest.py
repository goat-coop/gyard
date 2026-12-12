# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared fixtures.

Tests run against in-memory SQLite by default. Set ``GYARD_TEST_DATABASE_URL``
to a disposable Postgres database to run them the way production runs; the
schema then comes from the Alembic migrations, not ``create_all``. Every
table in that database is dropped first.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import MetaData, create_engine, text

from gyard import create_app
from gyard import db as database
from gyard.config import normalize_database_url
from gyard.models import Base
from gyard.vault import generate_key

ROOT = Path(__file__).resolve().parent.parent
PG_URL = os.environ.get("GYARD_TEST_DATABASE_URL")


def alembic_config(url: str) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.attributes["database_url"] = url
    cfg.attributes["configure_logger"] = False
    return cfg


@pytest.fixture(scope="session")
def database_url():
    if not PG_URL:
        yield "sqlite://"
        return
    url = normalize_database_url(PG_URL)
    engine = create_engine(url)
    meta = MetaData()
    meta.reflect(engine)
    meta.drop_all(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    engine.dispose()
    command.upgrade(alembic_config(url), "head")
    yield url


@pytest.fixture
def web_dir(tmp_path):
    """A small fake slicer bundle."""
    web = tmp_path / "web"
    (web / "plugins").mkdir(parents=True)
    (web / "index.html").write_text("<!DOCTYPE html><title>GSlicer</title>" + "x" * 2000)
    (web / "boot.js").write_text("console.log('boot');" * 50)
    (web / "boot.3f9a1c2b.js").write_text("console.log('hashed');")
    (web / "gslicer.wasm").write_bytes(b"\0asm\x01\0\0\0" + bytes(4096))
    (web / "manifest.json").write_text('{"abi_version": 1}')
    (web / "plugins" / "fuzzy_waves.py").write_text("import goat\n")
    return web


@pytest.fixture
def app(database_url, web_dir, monkeypatch):
    monkeypatch.setenv("GYARD_DEV", "1")
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "DATABASE_URL": database_url,
            "GYARD_WEB_DIR": web_dir,
            "GYARD_VAULT_KEYS": [generate_key()],
            "GYARD_PUBLIC_URL": "https://gslicer.test",
            "GYARD_REMOTE_ALLOW_PRIVATE": False,
        }
    )
    engine = app.extensions["gyard.engine"]
    if database_url.startswith("sqlite"):
        Base.metadata.create_all(engine)
    yield app
    with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())
    engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def db(app):
    with app.app_context():
        yield database.session()


def register(client, handle="ada", email=None, password="correct horse battery"):
    resp = client.post(
        "/auth/register",
        json={"email": email or f"{handle}@example.org", "handle": handle, "password": password},
    )
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def user(client):
    """A registered user's token response plus ready-made headers."""
    data = register(client)
    data["headers"] = bearer(data["token"])
    return data

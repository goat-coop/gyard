# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Alembic migrations must build exactly the schema in ``gyard.models``."""

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine

from conftest import PG_URL
from gyard.models import Base


@pytest.mark.skipif(not PG_URL, reason="needs GYARD_TEST_DATABASE_URL (Postgres)")
def test_models_match_migrations(database_url):
    engine = create_engine(database_url)
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    engine.dispose()
    assert diff == []

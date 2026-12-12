# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alembic environment: migrates the database named by ``DATABASE_URL``."""

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from gyard.config import DEFAULT_DATABASE_URL, normalize_database_url
from gyard.models import Base

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def database_url() -> str:
    # Tests pass a URL through attributes; everything else uses the environment.
    url = config.attributes.get("database_url") or os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL)
    return normalize_database_url(url)


def run_migrations_offline() -> None:
    context.configure(url=database_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(database_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

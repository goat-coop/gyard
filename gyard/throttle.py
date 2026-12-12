# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixed-window attempt limits stored in the database.

Used to slow password guessing, pairing-code guessing and anonymous pairing
floods. Rows live in Postgres so every server instance sees the same counts.
Cloud Armor or a load balancer can add per-IP limits in front of this.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from .models import Throttle, as_utc, utcnow


def _current(db: Session, key: str, window: timedelta, now: datetime) -> Throttle | None:
    row = db.execute(select(Throttle).where(Throttle.key == key).with_for_update()).scalar_one_or_none()
    if row is not None and as_utc(row.window_start) + window <= now:
        row.window_start, row.count = now, 0
    return row


def is_blocked(db: Session, key: str, limit: int, window: timedelta) -> bool:
    """True when ``key`` already used ``limit`` attempts in the current window."""
    row = _current(db, key, window, utcnow())
    return row is not None and row.count >= limit


def hit(db: Session, key: str, limit: int, window: timedelta) -> bool:
    """Record one attempt. Returns False when this attempt is over the limit.

    The caller commits; the row lock from ``with_for_update`` keeps concurrent
    attempts on Postgres from both reading the same count.
    """
    now = utcnow()
    row = _current(db, key, window, now)
    if row is None:
        # Two instances may create the same key at once; let one insert win
        # and then lock the row both of them see.
        dialect = postgresql if db.get_bind().dialect.name == "postgresql" else sqlite
        db.execute(
            dialect.insert(Throttle)
            .values(key=key, window_start=now, count=0)
            .on_conflict_do_nothing(index_elements=["key"])
        )
        row = _current(db, key, window, now)
    row.count += 1
    return row.count <= limit


def reset(db: Session, key: str) -> None:
    """Forget attempts for ``key``, as after a successful login."""
    row = db.get(Throttle, key)
    if row is not None:
        db.delete(row)

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Database tables.

Per-user rows (scripts, devices, secrets, services) use a composite primary
key of ``(user_id, <name>)`` because the API addresses them by the name the
user chose, such as ``/api/scripts/fuzzy_waves``.

Schema changes go through Alembic: edit this file, then add a revision under
``migrations/versions``. ``tests/test_migrations.py`` fails when the two
disagree.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

#: JSONB on Postgres, plain JSON elsewhere (SQLite unit tests).
JsonType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    """Current time as an aware UTC datetime.

    >>> utcnow().tzinfo is timezone.utc
    True
    """
    return datetime.now(timezone.utc)


def as_utc(dt: datetime) -> datetime:
    """Treat a naive datetime as UTC. SQLite drops the zone; Postgres keeps it.

    >>> as_utc(datetime(2026, 1, 1)).tzinfo is timezone.utc
    True
    """
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class Base(DeclarativeBase):
    type_annotation_map = {dict: JsonType, list: JsonType}


def user_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    handle: Mapped[str] = mapped_column(String(32), unique=True)
    #: Stored lowercased so lookups match however the user typed it.
    email: Mapped[str] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthToken(Base):
    """A bearer token. Only the SHA-256 of the token is stored.

    ``kind`` is ``session`` (from ``/auth/login``), ``web`` (account page
    cookie), or ``device`` (from device pairing). Device tokens have no
    expiry because headless proxies cannot sign in again; users revoke them
    from the account page.
    """

    __tablename__ = "auth_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16))
    label: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DevicePairing(Base):
    """One short-code pairing attempt (``/auth/device-pair``).

    The device keeps ``device_code`` secret and polls with it; the user types
    ``user_code`` into a signed-in browser. ``token_issued_at`` marks the
    pairing as used so the device code yields exactly one token.
    """

    __tablename__ = "device_pairings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    device_code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_code: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_polled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    label: Mapped[str | None] = mapped_column(String(128))
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    token_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Throttle(Base):
    """Fixed-window attempt counter shared by all server instances.

    Keys look like ``login:<user_id>`` or ``pair-ip:<address>``. Kept in
    Postgres so limits hold across Cloud Run instances without Redis.
    """

    __tablename__ = "throttles"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(Integer, default=0)


class Script(Base):
    """A ``goat`` plugin and its persisted ``goat.ui`` values."""

    __tablename__ = "scripts"

    user_id: Mapped[uuid.UUID] = user_fk()
    script_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    version: Mapped[str] = mapped_column(String(32), default="0.1.0")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    code: Mapped[str] = mapped_column(Text)
    values: Mapped[dict] = mapped_column(default=dict)
    #: SHA-256 of ``code`` so clients can skip downloading unchanged sources.
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Device(Base):
    """A saved ``gslicer-proxy`` endpoint or printer profile."""

    __tablename__ = "devices"

    user_id: Mapped[uuid.UUID] = user_fk()
    device_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    ws_url: Mapped[str | None] = mapped_column(String(512))
    printer_model: Mapped[str | None] = mapped_column(String(128))
    host: Mapped[str | None] = mapped_column(String(255))
    port: Mapped[int | None] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Secret(Base):
    """A third-party API key, Fernet-encrypted with ``GYARD_VAULT_KEYS``.

    ``allowed_services`` lists the remote service names that may attach this
    secret. A script that calls an unlisted service never gets it.
    """

    __tablename__ = "secrets"

    user_id: Mapped[uuid.UUID] = user_fk()
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    allowed_services: Mapped[list] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RemoteService(Base):
    """Where ``POST /api/remote/<name>`` forwards to, and which secret it attaches."""

    __tablename__ = "remote_services"

    user_id: Mapped[uuid.UUID] = user_fk()
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    url: Mapped[str] = mapped_column(String(2048))
    secret_name: Mapped[str | None] = mapped_column(String(64))
    auth_header: Mapped[str] = mapped_column(String(64), default="Authorization")
    #: Prefix before the secret, such as ``Bearer``. Empty sends the bare secret.
    auth_scheme: Mapped[str] = mapped_column(String(32), default="Bearer")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GPrintUnit(Base):
    """A physical GPrint bridge unit identified by its 6-char base64url QR sticker code."""

    __tablename__ = "gprint_units"

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(128))
    lan_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UnitMember(Base):
    """User access membership (owner or member) for a GPrint unit."""

    __tablename__ = "unit_members"

    unit_code: Mapped[str] = mapped_column(
        ForeignKey("gprint_units.code", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UnitInvite(Base):
    """A shareable invite code (QR sticker, Slack, or email link) for a GPrint unit."""

    __tablename__ = "unit_invites"

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    unit_code: Mapped[str] = mapped_column(
        ForeignKey("gprint_units.code", ondelete="CASCADE"), index=True
    )
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    max_uses: Mapped[int | None] = mapped_column(Integer, nullable=True)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

# SPDX-License-Identifier: AGPL-3.0-or-later
"""``/auth/*``: sign-in, bearer tokens and short-code device pairing.

Email and password is the first sign-in method; WEBAPP_SPEC.md also names
passkeys and OAuth, which can issue tokens through :func:`issue_token` later.

Device pairing follows the OAuth device grant (RFC 8628) closely so existing
client code and error names carry over:

1. ``POST /auth/device-pair`` gives the device a secret ``device_code`` and a
   short ``user_code`` such as ``GOAT-4821``.
2. A signed-in browser posts the ``user_code`` to ``/auth/device-claim``
   (or uses the ``/pair`` page).
3. The device polls ``/auth/device-token`` and receives its own bearer token.
"""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash, generate_password_hash

from . import db as database
from . import throttle
from .models import AuthToken, DevicePairing, User, as_utc, utcnow
from .tokens import hash_token, new_token, new_user_code, normalize_user_code
from .util import fail, iso, json_body, optional_str

bp = Blueprint("auth", __name__, url_prefix="/auth")

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
HANDLE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,31}")
MIN_PASSWORD = 10

#: A pairing code lives this long, matching the spec's ``expires_in: 300``.
PAIR_TTL = timedelta(seconds=300)
#: Devices should poll no faster than this (RFC 8628 ``interval``).
PAIR_INTERVAL = 5
#: How long a device may take to collect its token after the user claims it.
PAIR_REDEEM_TTL = timedelta(seconds=300)

LOGIN_FAILURES = (10, timedelta(minutes=15))
LOGIN_IP_ATTEMPTS = (100, timedelta(minutes=15))
CLAIM_FAILURES = (10, timedelta(minutes=10))
PAIR_IP_ATTEMPTS = (30, timedelta(minutes=10))

#: Checked when an account does not exist, so a wrong email costs the same
#: time as a wrong password and response timing does not reveal accounts.
_DUMMY_HASH = generate_password_hash("gyard-timing-equalizer")

#: Skip the ``last_used_at`` write when it was updated this recently.
_TOUCH_INTERVAL = timedelta(minutes=5)


# --- token helpers -----------------------------------------------------------


def issue_token(db: Session, user: User, kind: str, label: str | None = None) -> tuple[str, AuthToken]:
    """Create a bearer token for ``user``. Returns the raw token and its row.

    Session and web tokens expire after ``GYARD_SESSION_TTL_DAYS``. Device
    tokens do not expire; users revoke them from the account page.
    """
    raw = new_token()
    expires = None
    if kind != "device":
        expires = utcnow() + timedelta(days=current_app.config["GYARD_SESSION_TTL_DAYS"])
    row = AuthToken(user_id=user.id, token_hash=hash_token(raw), kind=kind, label=label, expires_at=expires)
    db.add(row)
    return raw, row


def lookup_token(db: Session, raw: str) -> AuthToken | None:
    """The live token row for ``raw``, or None when unknown, revoked or expired."""
    row = db.execute(select(AuthToken).where(AuthToken.token_hash == hash_token(raw))).scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        return None
    if row.expires_at is not None and as_utc(row.expires_at) <= utcnow():
        return None
    return row


def touch(db: Session, token: AuthToken) -> None:
    """Record use of ``token`` at most once per few minutes to spare the database."""
    now = utcnow()
    if token.last_used_at is None or as_utc(token.last_used_at) + _TOUCH_INTERVAL < now:
        token.last_used_at = now
        db.commit()


def bearer_from_request() -> str | None:
    header = request.headers.get("Authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def require_auth(view):
    """Require ``Authorization: Bearer <token>``; sets ``g.user`` and ``g.token``."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        raw = bearer_from_request()
        if raw is None:
            fail(401, "unauthorized", "Missing bearer token")
        db = database.session()
        token = lookup_token(db, raw)
        if token is None:
            fail(401, "invalid_token", "Token is unknown, revoked or expired")
        g.token = token
        g.user = db.get(User, token.user_id)
        touch(db, token)
        return view(*args, **kwargs)

    return wrapper


def client_ip() -> str:
    # ProxyFix in create_app already replaced remote_addr with the client
    # address from the trusted X-Forwarded-For hops.
    return request.remote_addr or "unknown"


# --- shared account logic (also used by the HTML account pages) ---------------


def register_user(db: Session, email: str, handle: str, password: str) -> User:
    if not current_app.config["GYARD_OPEN_REGISTRATION"]:
        fail(403, "registration_closed", "This server does not accept new accounts")
    email = email.strip().lower()
    handle = handle.strip().lower()
    if not EMAIL_RE.fullmatch(email) or len(email) > 320:
        fail(400, "invalid_email", "Enter a valid email address")
    if not HANDLE_RE.fullmatch(handle):
        fail(400, "invalid_handle", "Handles are 2-32 characters: a-z, 0-9, _ and -")
    if len(password) < MIN_PASSWORD:
        fail(400, "weak_password", f"Passwords need at least {MIN_PASSWORD} characters")
    taken = db.execute(
        select(func.count()).select_from(User).where((User.email == email) | (User.handle == handle))
    ).scalar_one()
    if taken:
        fail(409, "account_exists", "That email or handle is already registered")
    user = User(email=email, handle=handle, password_hash=generate_password_hash(password))
    db.add(user)
    db.flush()
    return user


def authenticate(db: Session, login: str, password: str) -> User:
    """Check an email-or-handle and password, with per-account and per-IP limits.

    Failures are committed before raising so the counts survive the error.
    """
    if not throttle.hit(db, f"login-ip:{client_ip()}", *LOGIN_IP_ATTEMPTS):
        db.commit()
        fail(429, "too_many_attempts", "Too many sign-in attempts; try again later")
    login = login.strip().lower()
    user = db.execute(select(User).where((User.email == login) | (User.handle == login))).scalar_one_or_none()
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        db.commit()
        fail(401, "invalid_credentials", "Wrong email or password")
    key = f"login:{user.id}"
    if throttle.is_blocked(db, key, *LOGIN_FAILURES):
        db.commit()
        fail(429, "too_many_attempts", "Too many failed sign-ins; try again later")
    if not check_password_hash(user.password_hash, password):
        throttle.hit(db, key, *LOGIN_FAILURES)
        db.commit()
        fail(401, "invalid_credentials", "Wrong email or password")
    throttle.reset(db, key)
    return user


def claim_pairing(db: Session, user: User, user_code: str, label: str | None) -> DevicePairing:
    """Attach a pending pairing to ``user``. Wrong codes count toward a limit."""
    key = f"claim:{user.id}"
    if throttle.is_blocked(db, key, *CLAIM_FAILURES):
        fail(429, "too_many_attempts", "Too many wrong codes; wait a few minutes")
    code = normalize_user_code(user_code)
    now = utcnow()
    pairing = None
    if code is not None:
        pairing = db.execute(
            select(DevicePairing)
            .where(DevicePairing.user_code == code, DevicePairing.expires_at > now, DevicePairing.claimed_at.is_(None))
            .with_for_update()
        ).scalars().first()
    if pairing is None:
        throttle.hit(db, key, *CLAIM_FAILURES)
        db.commit()
        fail(404, "unknown_code", "That code is unknown or expired")
    pairing.user_id = user.id
    pairing.label = (label or "").strip()[:128] or "Paired device"
    pairing.claimed_at = now
    pairing.expires_at = now + PAIR_REDEEM_TTL
    throttle.reset(db, key)
    return pairing


def public_base_url() -> str:
    return current_app.config["GYARD_PUBLIC_URL"] or request.host_url.rstrip("/")


# --- endpoints ----------------------------------------------------------------


def _token_response(raw: str, token: AuthToken, status: int = 200):
    resp = jsonify({"token": raw, "user_id": str(token.user_id), "expires_at": iso(token.expires_at)})
    resp.status_code = status
    return resp


@bp.post("/register")
def register():
    """Create an account and sign it in. Not in WEBAPP_SPEC.md; see README."""
    data = json_body()
    db = database.session()
    user = register_user(
        db,
        optional_str(data, "email", 320) or "",
        optional_str(data, "handle", 32) or "",
        optional_str(data, "password", 1024) or "",
    )
    raw, token = issue_token(db, user, "session", optional_str(data, "label", 128))
    db.commit()
    return _token_response(raw, token, 201)


@bp.post("/login")
def login():
    """Sign in with ``{"email", "password"}`` (``email`` may also be the handle)."""
    data = json_body()
    db = database.session()
    login_name = optional_str(data, "email", 320) or optional_str(data, "handle", 32) or ""
    user = authenticate(db, login_name, optional_str(data, "password", 1024) or "")
    raw, token = issue_token(db, user, "session", optional_str(data, "label", 128))
    db.commit()
    return _token_response(raw, token)


@bp.post("/logout")
@require_auth
def logout():
    g.token.revoked_at = utcnow()
    database.session().commit()
    return "", 204


@bp.get("/me")
@require_auth
def me():
    return jsonify({"user_id": str(g.user.id), "handle": g.user.handle})


def token_json(token: AuthToken, current: AuthToken | None = None) -> dict:
    return {
        "id": str(token.id),
        "kind": token.kind,
        "label": token.label,
        "created_at": iso(token.created_at),
        "last_used_at": iso(token.last_used_at),
        "expires_at": iso(token.expires_at),
        "current": current is not None and token.id == current.id,
    }


def live_tokens(db: Session, user: User) -> list[AuthToken]:
    now = utcnow()
    rows = db.execute(
        select(AuthToken)
        .where(AuthToken.user_id == user.id, AuthToken.revoked_at.is_(None))
        .order_by(AuthToken.created_at.desc())
    ).scalars()
    return [t for t in rows if t.expires_at is None or as_utc(t.expires_at) > now]


@bp.get("/tokens")
@require_auth
def list_tokens():
    """Signed-in browsers and paired devices, so a lost phone can be revoked."""
    return jsonify([token_json(t, g.token) for t in live_tokens(database.session(), g.user)])


def revoke_token(db: Session, user: User, token_id: str) -> None:
    try:
        tid = uuid.UUID(token_id)
    except ValueError:
        fail(404, "not_found", "No such token")
    token = db.get(AuthToken, tid)
    if token is None or token.user_id != user.id or token.revoked_at is not None:
        fail(404, "not_found", "No such token")
    token.revoked_at = utcnow()


@bp.delete("/tokens/<token_id>")
@require_auth
def delete_token(token_id: str):
    db = database.session()
    revoke_token(db, g.user, token_id)
    db.commit()
    return "", 204


@bp.post("/device-pair")
def device_pair():
    """Start pairing a headless proxy or phone. No sign-in needed."""
    db = database.session()
    if not throttle.hit(db, f"pair-ip:{client_ip()}", *PAIR_IP_ATTEMPTS):
        db.commit()
        fail(429, "too_many_attempts", "Too many pairing requests; try again later")
    now = utcnow()
    db.execute(delete(DevicePairing).where(DevicePairing.expires_at < now - timedelta(hours=1)))

    # Codes are short, so make sure no other pending pairing holds this one.
    for _ in range(20):
        code = new_user_code()
        clash = db.execute(
            select(func.count())
            .select_from(DevicePairing)
            .where(DevicePairing.user_code == code, DevicePairing.expires_at > now)
        ).scalar_one()
        if not clash:
            break
    else:
        fail(503, "busy", "No free pairing codes right now; try again shortly")

    device_code = new_token()
    db.add(DevicePairing(device_code_hash=hash_token(device_code), user_code=code, expires_at=now + PAIR_TTL))
    db.commit()
    base = public_base_url()
    return jsonify(
        {
            "device_code": device_code,
            "user_code": code,
            "expires_in": int(PAIR_TTL.total_seconds()),
            "interval": PAIR_INTERVAL,
            "verification_uri": f"{base}/pair",
            "verification_uri_complete": f"{base}/pair?code={code}",
        }
    )


@bp.post("/device-claim")
@require_auth
def device_claim():
    data = json_body()
    db = database.session()
    pairing = claim_pairing(db, g.user, optional_str(data, "user_code", 32) or "", optional_str(data, "label", 128))
    db.commit()
    return jsonify({"claimed": True, "user_code": pairing.user_code, "label": pairing.label})


@bp.post("/device-token")
def device_token():
    """Device polling. Errors use the RFC 8628 names with HTTP 400."""
    data = json_body()
    device_code = optional_str(data, "device_code", 128) or ""
    db = database.session()
    pairing = db.execute(
        select(DevicePairing).where(DevicePairing.device_code_hash == hash_token(device_code)).with_for_update()
    ).scalar_one_or_none()
    if pairing is None or pairing.token_issued_at is not None:
        fail(400, "invalid_grant", "Unknown or already used device code")
    now = utcnow()
    if as_utc(pairing.expires_at) <= now:
        fail(400, "expired_token", "The pairing code expired; start again")
    last = pairing.last_polled_at
    pairing.last_polled_at = now
    if pairing.claimed_at is None:
        too_fast = last is not None and as_utc(last) + timedelta(seconds=PAIR_INTERVAL - 1) > now
        db.commit()
        fail(400, "slow_down" if too_fast else "authorization_pending", "Waiting for the user to enter the code")
    user = db.get(User, pairing.user_id)
    raw, token = issue_token(db, user, "device", pairing.label)
    pairing.token_issued_at = now
    db.commit()
    return _token_response(raw, token)

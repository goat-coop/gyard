# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-rendered account pages: sign in, register, pair a device, revoke access.

These pages use a signed session cookie instead of a bearer token. The
cookie holds the id of a ``web`` row in ``auth_tokens``, so signing out or
revoking it from another device ends the session everywhere.

Every POST form carries a CSRF token from the session, because cookies are
sent automatically and the JSON API's bearer-only rule does not protect them.
"""

from __future__ import annotations

import hmac
import secrets
import uuid
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func, select

from . import db as database
from .auth import authenticate, claim_pairing, issue_token, live_tokens, register_user, revoke_token
from .models import AuthToken, Device, GPrintUnit, Script, Secret, UnitInvite, UnitMember, User, as_utc, utcnow
from .tokens import normalize_user_code
from .util import ApiError

bp = Blueprint("account", __name__)


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@bp.app_context_processor
def template_globals():
    return {
        "csrf_token": csrf_token,
        "source_url": url_for("account.source"),
        "web_user": web_user(),
    }


@bp.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        expected = session.get("csrf", "")
        # An empty expected value means no form was ever served to this
        # browser; two empty strings must not count as a match.
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Form expired; reload the page and try again")


def safe_next(target: str | None) -> str:
    """Only follow same-site paths after sign-in, never another host.

    >>> safe_next("/pair?code=GOAT-1234"), safe_next("//evil.example"), safe_next("https://x")
    ('/pair?code=GOAT-1234', '/account/', '/account/')
    """
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/account/"


def web_user() -> User | None:
    """The signed-in user for this cookie session, checked against the database."""
    if "web_user" in g:
        return g.web_user
    g.web_user = None
    tid = session.get("tid")
    if tid:
        db = database.session()
        token = db.get(AuthToken, uuid.UUID(tid))
        live = (
            token is not None
            and token.revoked_at is None
            and (token.expires_at is None or as_utc(token.expires_at) > utcnow())
        )
        if live:
            g.web_token = token
            g.web_user = db.get(User, token.user_id)
        else:
            session.pop("tid", None)
    return g.web_user


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if web_user() is None:
            return redirect(url_for("account.login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)

    return wrapper


def _start_session(user: User) -> None:
    db = database.session()
    _raw, token = issue_token(db, user, "web", request.user_agent.string[:128] or "Browser")
    db.commit()
    session.clear()
    session["tid"] = str(token.id)
    session.permanent = True


@bp.route("/account/login", methods=["GET", "POST"])
def login():
    nxt = safe_next(request.values.get("next"))
    if request.method == "GET":
        return render_template("login.html", next=nxt)
    db = database.session()
    try:
        user = authenticate(db, request.form.get("login", ""), request.form.get("password", ""))
    except ApiError as err:
        return render_template("login.html", next=nxt, error=err.message,
                               login=request.form.get("login", "")), err.code
    _start_session(user)
    return redirect(nxt)


@bp.route("/account/register", methods=["GET", "POST"])
def register():
    nxt = safe_next(request.values.get("next"))
    open_reg = current_app.config["GYARD_OPEN_REGISTRATION"]
    if request.method == "GET":
        return render_template("register.html", next=nxt, open_registration=open_reg)
    db = database.session()
    form = request.form
    try:
        if form.get("password", "") != form.get("password2", ""):
            raise ApiError(400, "password_mismatch", "The passwords do not match")
        user = register_user(db, form.get("email", ""), form.get("handle", ""), form.get("password", ""))
        db.commit()
    except ApiError as err:
        db.rollback()
        return render_template("register.html", next=nxt, open_registration=open_reg, error=err.message,
                               email=form.get("email", ""), handle=form.get("handle", "")), err.code
    _start_session(user)
    return redirect(nxt)


@bp.post("/account/logout")
def logout():
    if web_user() is not None:
        g.web_token.revoked_at = utcnow()
        database.session().commit()
    session.clear()
    return redirect(url_for("account.login"))


@bp.get("/account/")
@login_required
def home():
    from .tunnel import hub
    from .units import _gslicer_launch_url, _sticker_urls

    db = database.session()
    user = g.web_user

    def count(model):
        return db.execute(select(func.count()).select_from(model).where(model.user_id == user.id)).scalar_one()

    unit_rows = db.execute(
        select(GPrintUnit, UnitMember)
        .join(UnitMember, UnitMember.unit_code == GPrintUnit.code)
        .where(UnitMember.user_id == user.id)
        .order_by(GPrintUnit.created_at.desc())
    ).all()
    units = []
    unit_codes = [u.code for u, _ in unit_rows]
    invites_by_unit: dict[str, list[dict]] = {c: [] for c in unit_codes}
    if unit_codes:
        inv_rows = db.execute(
            select(UnitInvite)
            .where(UnitInvite.unit_code.in_(unit_codes), UnitInvite.revoked_at.is_(None))
            .order_by(UnitInvite.created_at.desc())
        ).scalars()
        for inv in inv_rows:
            _, display_url = _sticker_urls(inv.code)
            invites_by_unit[inv.unit_code].append(
                {
                    "code": inv.code,
                    "label": inv.label,
                    "uses": inv.uses,
                    "max_uses": inv.max_uses,
                    "url": display_url,
                }
            )

    for u, m in unit_rows:
        units.append(
            {
                "code": u.code,
                "name": u.name,
                "role": m.role,
                "online": hub.is_online(u.code),
                "lan_ip": u.lan_ip,
                "launch_url": _gslicer_launch_url(u.code),
                "invites": invites_by_unit.get(u.code, []),
            }
        )

    return render_template(
        "account.html",
        user=user,
        tokens=live_tokens(db, user),
        current_id=g.web_token.id,
        counts={"scripts": count(Script), "devices": count(Device), "secrets": count(Secret)},
        units=units,
        message=session.pop("flash", None),
    )


@bp.post("/account/tokens/<token_id>/revoke")
@login_required
def revoke(token_id: str):
    db = database.session()
    try:
        revoke_token(db, g.web_user, token_id)
        db.commit()
        session["flash"] = "Access revoked."
    except ApiError as err:
        session["flash"] = err.message
    return redirect(url_for("account.home"))


@bp.route("/pair", methods=["GET", "POST"])
@login_required
def pair():
    """Where a device's ``verification_uri`` points: enter or confirm its code."""
    code = normalize_user_code(request.values.get("code", "")) or request.values.get("code", "")
    if request.method == "GET":
        return render_template("pair.html", code=code)
    db = database.session()
    try:
        pairing = claim_pairing(db, g.web_user, request.form.get("code", ""), request.form.get("label"))
        db.commit()
    except ApiError as err:
        return render_template("pair.html", code=code, label=request.form.get("label", ""),
                               error=err.message), err.code
    session["flash"] = f"Paired {pairing.label}. The device will sign in within a few seconds."
    return redirect(url_for("account.home"))


@bp.get("/source")
def source():
    """AGPL-3.0 section 13: every user of this service can get its source."""
    return redirect(current_app.config["GYARD_SOURCE_URL"])

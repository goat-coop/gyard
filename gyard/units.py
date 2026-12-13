# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit onboarding (``/I/<CODE>``), team invites, A4/A7 sticker sheets, and ``/api/units``."""

from __future__ import annotations

import hmac
from datetime import timedelta
from urllib.parse import quote

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import select

from . import db as database
from .account import login_required, web_user
from .auth import require_auth
from .models import GPrintUnit, UnitInvite, UnitMember, as_utc, utcnow
from .qr import MAX_ALNUM_CHARS, qr_svg
from .tokens import hash_token, new_invite_code, new_token, normalize_invite_code
from .tunnel import hub
from .util import fail, iso, json_body, optional_str

bp = Blueprint("units", __name__)

DEFAULT_STICKER_HOST = "https://goat.coop"


def _public_base() -> str:
    return (current_app.config.get("GYARD_PUBLIC_URL") or request.host_url).rstrip("/")


def _ws_client_url(unit_code: str) -> str:
    base = _public_base()
    if base.startswith("https://"):
        ws_base = "wss://" + base[8:]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[7:]
    else:
        ws_base = base
    return f"{ws_base}/ws/client/{unit_code}"


def _gslicer_launch_url(unit_code: str) -> str:
    return "/?proxy=" + quote(_ws_client_url(unit_code), safe=":/")


def _sticker_urls(code: str) -> tuple[str, str]:
    """Return ``(qr_uppercase_url, display_lowercase_url)`` fitting V2-M QR."""
    base = _public_base()
    qr_candidate = f"{base.upper()}/I/{code}"
    if len(qr_candidate) > MAX_ALNUM_CHARS or any(ch.islower() for ch in qr_candidate):
        base = DEFAULT_STICKER_HOST
        qr_candidate = f"{base.upper()}/I/{code}"
    display_url = f"{base.lower()}/i/{code.lower()}"
    return qr_candidate, display_url


def _require_csrf() -> None:
    sent = request.form.get("csrf", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "Form expired; reload the page and try again")


def _invite_active(inv: UnitInvite) -> tuple[bool, str]:
    if inv.revoked_at is not None:
        return False, "This invite has been revoked."
    if inv.expires_at is not None and as_utc(inv.expires_at) <= utcnow():
        return False, "This invite has expired."
    if inv.max_uses is not None and inv.uses >= inv.max_uses:
        return False, "This invite has reached its maximum number of uses."
    return True, ""


@bp.get("/I/<raw_code>")
@bp.get("/i/<raw_code>")
def redeem_code(raw_code: str):
    """Claim an unclaimed GPrint unit or join a unit via a shareable invite."""
    code = normalize_invite_code(raw_code)
    if code is None:
        return (
            render_template("invite.html", title="Invalid code", message="That code is not valid."),
            404,
        )

    user = web_user()
    if user is None:
        return redirect(url_for("account.register", next=f"/I/{code}"))

    db = database.session()
    unit = db.get(GPrintUnit, code)
    if unit is not None:
        member = db.execute(
            select(UnitMember).where(UnitMember.unit_code == code, UnitMember.user_id == user.id)
        ).scalar_one_or_none()
        if unit.owner_id is None:
            now = utcnow()
            unit.owner_id = user.id
            unit.claimed_at = now
            if member is None:
                db.add(UnitMember(unit_code=code, user_id=user.id, role="owner"))
            db.commit()
            session["flash"] = f"Claimed unit {unit.name} ({code})."
            return redirect(_gslicer_launch_url(code))
        if member is not None:
            return redirect(_gslicer_launch_url(code))
        return (
            render_template(
                "invite.html",
                title="Unit already claimed",
                message="This GPrint unit belongs to another account. Ask its owner for an invite code.",
                code=code,
            ),
            403,
        )

    invite = db.get(UnitInvite, code)
    if invite is not None:
        active, reason = _invite_active(invite)
        if not active:
            return (
                render_template("invite.html", title="Invite unavailable", message=reason, code=code),
                410,
            )
        member = db.execute(
            select(UnitMember).where(
                UnitMember.unit_code == invite.unit_code, UnitMember.user_id == user.id
            )
        ).scalar_one_or_none()
        if member is None:
            db.add(UnitMember(unit_code=invite.unit_code, user_id=user.id, role="member"))
            invite.uses += 1
            db.commit()
        return redirect(_gslicer_launch_url(invite.unit_code))

    return (
        render_template(
            "invite.html",
            title="Code not found",
            message="No unit or invite matches that code.",
            code=code,
        ),
        404,
    )


@bp.post("/account/units/provision")
@login_required
def provision_units():
    """Provision 8 unclaimed GPrint unit codes + secrets for an A4 sticker sheet."""
    _require_csrf()
    db = database.session()
    provisioned = []
    codes = []
    for _ in range(8):
        code = new_invite_code()
        while db.get(GPrintUnit, code) is not None or db.get(UnitInvite, code) is not None:
            code = new_invite_code()
        secret = new_token()
        db.add(GPrintUnit(code=code, secret_hash=hash_token(secret), name=f"GPrint {code[:4]}"))
        provisioned.append({"code": code, "secret": secret})
        codes.append(code)
    db.commit()
    session["provisioned_units"] = provisioned
    return redirect(url_for("units.sticker_sheet", codes=",".join(codes)))


@bp.post("/account/units/<raw_code>/invite")
@login_required
def create_unit_invite(raw_code: str):
    """Create a shareable invite link + QR code for a unit you own."""
    _require_csrf()
    code = normalize_invite_code(raw_code)
    if code is None:
        abort(404)
    db = database.session()
    unit = db.get(GPrintUnit, code)
    if unit is None or unit.owner_id != g.web_user.id:
        abort(403)

    inv_code = new_invite_code()
    while db.get(GPrintUnit, inv_code) is not None or db.get(UnitInvite, inv_code) is not None:
        inv_code = new_invite_code()

    label = (request.form.get("label") or "").strip()[:128] or None
    max_uses_raw = (request.form.get("max_uses") or "").strip()
    max_uses = int(max_uses_raw) if max_uses_raw.isdigit() and int(max_uses_raw) > 0 else None
    db.add(
        UnitInvite(
            code=inv_code,
            unit_code=code,
            created_by=g.web_user.id,
            label=label,
            max_uses=max_uses,
        )
    )
    db.commit()
    _, display_url = _sticker_urls(inv_code)
    session["flash"] = f"Invite created: {display_url}"
    return redirect(url_for("account.home"))


@bp.post("/account/invites/<raw_code>/revoke")
@login_required
def revoke_invite(raw_code: str):
    """Revoke an invite for a unit you own."""
    _require_csrf()
    code = normalize_invite_code(raw_code)
    if code is None:
        abort(404)
    db = database.session()
    inv = db.get(UnitInvite, code)
    if inv is None:
        abort(404)
    unit = db.get(GPrintUnit, inv.unit_code)
    if unit is None or unit.owner_id != g.web_user.id:
        abort(403)
    inv.revoked_at = utcnow()
    db.commit()
    session["flash"] = f"Revoked invite {code}."
    return redirect(url_for("account.home"))


@bp.get("/account/stickers")
@login_required
def sticker_sheet():
    """Render a print-ready A4 sheet of 8 A7 sticker packs (2 tiny + 2 med + 1 large each)."""
    db = database.session()
    raw_codes = [c for c in (request.args.get("codes") or "").split(",") if c.strip()]
    codes: list[str] = []
    for raw in raw_codes:
        norm = normalize_invite_code(raw)
        if norm and norm not in codes:
            codes.append(norm)

    if not codes:
        owned = db.execute(
            select(GPrintUnit)
            .where(GPrintUnit.owner_id == g.web_user.id)
            .order_by(GPrintUnit.created_at.desc())
            .limit(8)
        ).scalars()
        codes = [u.code for u in owned]

    cards = []
    for code in codes[:8]:
        qr_url, display_url = _sticker_urls(code)
        cards.append(
            {
                "code": code,
                "code_lower": code.lower(),
                "qr_url": qr_url,
                "display_url": display_url,
                "short_url": display_url.removeprefix("https://").removeprefix("http://"),
                "svg_small": qr_svg(qr_url, quiet=2, css_class="qr qr-small"),
                "svg_med": qr_svg(qr_url, quiet=3, css_class="qr qr-med"),
                "svg_large": qr_svg(qr_url, quiet=4, css_class="qr qr-large"),
            }
        )

    provisioned = session.pop("provisioned_units", None)
    return render_template("stickers.html", cards=cards, provisioned=provisioned)


# --- JSON API -----------------------------------------------------------------


@bp.get("/api/units")
@require_auth
def api_list_units():
    db = database.session()
    rows = db.execute(
        select(GPrintUnit, UnitMember)
        .join(UnitMember, UnitMember.unit_code == GPrintUnit.code)
        .where(UnitMember.user_id == g.user.id)
        .order_by(GPrintUnit.name)
    ).all()
    return jsonify(
        [
            {
                "code": unit.code,
                "name": unit.name,
                "role": member.role,
                "online": hub.is_online(unit.code),
                "lan_ip": unit.lan_ip,
                "ws_url": _ws_client_url(unit.code),
                "last_seen_at": iso(unit.last_seen_at),
            }
            for unit, member in rows
        ]
    )


@bp.post("/api/units/<raw_code>/invites")
@require_auth
def api_create_invite(raw_code: str):
    code = normalize_invite_code(raw_code)
    if code is None:
        fail(404, "not_found", "No such unit")
    db = database.session()
    unit = db.get(GPrintUnit, code)
    if unit is None:
        fail(404, "not_found", "No such unit")
    if unit.owner_id != g.user.id:
        fail(403, "forbidden", "Only the unit owner can create invites")

    data = json_body()
    label = optional_str(data, "label", 128)
    max_uses = data.get("max_uses")
    if max_uses is not None and (not isinstance(max_uses, int) or max_uses < 1):
        fail(400, "invalid_field", "max_uses must be a positive integer")
    ttl_hours = data.get("expires_in_hours")
    expires_at = None
    if ttl_hours is not None:
        if not isinstance(ttl_hours, (int, float)) or ttl_hours <= 0:
            fail(400, "invalid_field", "expires_in_hours must be positive")
        expires_at = utcnow() + timedelta(hours=float(ttl_hours))

    inv_code = new_invite_code()
    while db.get(GPrintUnit, inv_code) is not None or db.get(UnitInvite, inv_code) is not None:
        inv_code = new_invite_code()

    inv = UnitInvite(
        code=inv_code,
        unit_code=code,
        created_by=g.user.id,
        label=label,
        max_uses=max_uses,
        expires_at=expires_at,
    )
    db.add(inv)
    db.commit()
    qr_url, display_url = _sticker_urls(inv_code)
    return (
        jsonify(
            {
                "code": inv_code,
                "unit_code": code,
                "url": display_url,
                "qr_url": qr_url,
                "label": inv.label,
                "max_uses": inv.max_uses,
                "expires_at": iso(inv.expires_at),
            }
        ),
        201,
    )

# SPDX-License-Identifier: AGPL-3.0-or-later
"""``/api/*``: per-user scripts, devices, secrets and remote services.

Every endpoint needs ``Authorization: Bearer <token>``. ``PUT`` creates or
updates and returns the stored object (201 when created). Fields left out of
a ``PUT`` keep their stored values.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from flask import Blueprint, g, jsonify
from sqlalchemy import func, select

from . import db as database
from . import vault
from .auth import require_auth
from .models import Device, RemoteService, Script, Secret, utcnow
from .tokens import sha256_hex
from .util import fail, iso, json_body, optional_str, valid_ident

bp = Blueprint("api", __name__, url_prefix="/api")

#: Per-account limits. They keep one account from filling the database; raise
#: them freely, nothing else depends on the numbers.
MAX_SCRIPTS = 500
MAX_DEVICES = 100
MAX_SECRETS = 100
MAX_SERVICES = 100
MAX_CODE_BYTES = 1024 * 1024
MAX_VALUES_BYTES = 256 * 1024
MAX_SECRET_BYTES = 8 * 1024


def _check_ident(value: str, what: str) -> None:
    if not valid_ident(value):
        fail(400, "invalid_id", f"{what} must be 1-64 characters: letters, digits, '_', '.', '-'")


def _check_quota(model, limit: int, what: str) -> None:
    count = database.session().execute(
        select(func.count()).select_from(model).where(model.user_id == g.user.id)
    ).scalar_one()
    if count >= limit:
        fail(409, "quota_exceeded", f"An account can hold at most {limit} {what}")


def _created(body: dict, created: bool):
    resp = jsonify(body)
    resp.status_code = 201 if created else 200
    return resp


# --- scripts --------------------------------------------------------------------


def script_summary(s: Script) -> dict:
    return {
        "id": s.script_id,
        "name": s.name,
        "version": s.version,
        "enabled": s.enabled,
        "updated_at": iso(s.updated_at),
        "sha256": s.sha256,
    }


def script_full(s: Script) -> dict:
    return script_summary(s) | {"code": s.code, "values": s.values}


def _get_script(script_id: str) -> Script:
    s = database.session().get(Script, (g.user.id, script_id))
    if s is None:
        fail(404, "not_found", "No such script")
    return s


@bp.get("/scripts")
@require_auth
def list_scripts():
    rows = database.session().execute(
        select(Script).where(Script.user_id == g.user.id).order_by(Script.script_id)
    ).scalars()
    return jsonify([script_summary(s) for s in rows])


@bp.get("/scripts/<script_id>")
@require_auth
def get_script(script_id: str):
    return jsonify(script_full(_get_script(script_id)))


@bp.put("/scripts/<script_id>")
@require_auth
def put_script(script_id: str):
    _check_ident(script_id, "Script id")
    data = json_body()
    db = database.session()
    script = db.get(Script, (g.user.id, script_id))
    created = script is None

    code = data.get("code")
    if code is not None and (not isinstance(code, str) or len(code.encode("utf-8")) > MAX_CODE_BYTES):
        fail(400, "invalid_field", f"code must be a string of at most {MAX_CODE_BYTES} bytes")
    values = data.get("values")
    if values is not None:
        if not isinstance(values, dict) or len(json.dumps(values)) > MAX_VALUES_BYTES:
            fail(400, "invalid_field", f"values must be a JSON object under {MAX_VALUES_BYTES} bytes")
    enabled = data.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        fail(400, "invalid_field", "enabled must be true or false")
    name = optional_str(data, "name", 128)
    version = optional_str(data, "version", 32)

    if created:
        if code is None:
            fail(400, "missing_code", "A new script needs code")
        _check_quota(Script, MAX_SCRIPTS, "scripts")
        script = Script(user_id=g.user.id, script_id=script_id, name=name or script_id, code=code,
                        sha256=sha256_hex(code), values={}, enabled=True, version="0.1.0")
        db.add(script)
    if code is not None:
        script.code, script.sha256 = code, sha256_hex(code)
    if values is not None:
        script.values = values
    if enabled is not None:
        script.enabled = enabled
    if name is not None:
        script.name = name
    if version is not None:
        script.version = version
    script.updated_at = utcnow()
    db.commit()
    return _created(script_full(script), created)


@bp.delete("/scripts/<script_id>")
@require_auth
def delete_script(script_id: str):
    db = database.session()
    db.delete(_get_script(script_id))
    db.commit()
    return "", 204


# --- devices --------------------------------------------------------------------


def device_json(d: Device) -> dict:
    return {
        "id": d.device_id,
        "name": d.name,
        "ws_url": d.ws_url,
        "printer_model": d.printer_model,
        "host": d.host,
        "port": d.port,
        "updated_at": iso(d.updated_at),
    }


def _get_device(device_id: str) -> Device:
    d = database.session().get(Device, (g.user.id, device_id))
    if d is None:
        fail(404, "not_found", "No such device")
    return d


@bp.get("/devices")
@require_auth
def list_devices():
    rows = database.session().execute(
        select(Device).where(Device.user_id == g.user.id).order_by(Device.device_id)
    ).scalars()
    return jsonify([device_json(d) for d in rows])


@bp.get("/devices/<device_id>")
@require_auth
def get_device(device_id: str):
    return jsonify(device_json(_get_device(device_id)))


@bp.put("/devices/<device_id>")
@require_auth
def put_device(device_id: str):
    """Save a proxy or printer. ``ws_url`` must be ``ws://`` or ``wss://``.

    Plain ``ws://`` is allowed because LAN proxies such as the ESP32-C6
    have no TLS certificate.
    """
    _check_ident(device_id, "Device id")
    data = json_body()
    db = database.session()
    device = db.get(Device, (g.user.id, device_id))
    created = device is None

    ws_url = optional_str(data, "ws_url", 512)
    if ws_url is not None and urlsplit(ws_url).scheme not in ("ws", "wss"):
        fail(400, "invalid_field", "ws_url must start with ws:// or wss://")
    port = data.get("port")
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536):
        fail(400, "invalid_field", "port must be an integer from 1 to 65535")
    fields = {
        "name": optional_str(data, "name", 128),
        "ws_url": ws_url,
        "printer_model": optional_str(data, "printer_model", 128),
        "host": optional_str(data, "host", 255),
        "port": port,
    }
    if created:
        _check_quota(Device, MAX_DEVICES, "devices")
        device = Device(user_id=g.user.id, device_id=device_id, name=fields["name"] or device_id)
        db.add(device)
    for key, value in fields.items():
        if value is not None:
            setattr(device, key, value)
    device.updated_at = utcnow()
    db.commit()
    return _created(device_json(device), created)


@bp.delete("/devices/<device_id>")
@require_auth
def delete_device(device_id: str):
    db = database.session()
    db.delete(_get_device(device_id))
    db.commit()
    return "", 204


# --- secrets --------------------------------------------------------------------


def secret_json(s: Secret) -> dict:
    """Name and scopes only: raw values never leave the server."""
    return {"name": s.name, "allowed_services": list(s.allowed_services), "updated_at": iso(s.updated_at)}


def _service_list(value) -> list[str]:
    if not isinstance(value, list) or not all(valid_ident(v) for v in value):
        fail(400, "invalid_field", "allowed_services must be a list of service names")
    return sorted(set(value))


@bp.get("/secrets")
@require_auth
def list_secrets():
    rows = database.session().execute(
        select(Secret).where(Secret.user_id == g.user.id).order_by(Secret.name)
    ).scalars()
    return jsonify([secret_json(s) for s in rows])


@bp.put("/secrets/<name>")
@require_auth
def put_secret(name: str):
    """Store or rotate a secret. Leaving out ``value`` changes only the scopes."""
    _check_ident(name, "Secret name")
    data = json_body()
    db = database.session()
    secret = db.get(Secret, (g.user.id, name))
    created = secret is None

    value = optional_str(data, "value", MAX_SECRET_BYTES)
    services = _service_list(data["allowed_services"]) if "allowed_services" in data else None
    if created:
        if not value:
            fail(400, "missing_value", "A new secret needs a value")
        _check_quota(Secret, MAX_SECRETS, "secrets")
        secret = Secret(user_id=g.user.id, name=name, allowed_services=services or [])
        db.add(secret)
    if value:
        secret.ciphertext = vault.encrypt(value)
    if services is not None:
        secret.allowed_services = services
    secret.updated_at = utcnow()
    db.commit()
    return _created(secret_json(secret), created)


@bp.delete("/secrets/<name>")
@require_auth
def delete_secret(name: str):
    db = database.session()
    secret = db.get(Secret, (g.user.id, name))
    if secret is None:
        fail(404, "not_found", "No such secret")
    db.delete(secret)
    db.commit()
    return "", 204


# --- remote services (extension; see README) ---------------------------------------


def service_json(s: RemoteService) -> dict:
    return {
        "name": s.name,
        "url": s.url,
        "secret": s.secret_name,
        "auth_header": s.auth_header,
        "auth_scheme": s.auth_scheme,
        "updated_at": iso(s.updated_at),
    }


@bp.get("/services")
@require_auth
def list_services():
    rows = database.session().execute(
        select(RemoteService).where(RemoteService.user_id == g.user.id).order_by(RemoteService.name)
    ).scalars()
    return jsonify([service_json(s) for s in rows])


@bp.put("/services/<name>")
@require_auth
def put_service(name: str):
    """Configure where ``/api/remote/<name>`` forwards and which secret it sends.

    The URL is checked again on every call (see ``remote.py``), because DNS
    can change after it is saved.
    """
    _check_ident(name, "Service name")
    data = json_body()
    db = database.session()
    service = db.get(RemoteService, (g.user.id, name))
    created = service is None

    url = optional_str(data, "url", 2048)
    if url is not None and urlsplit(url).scheme not in ("https", "http"):
        fail(400, "invalid_field", "url must be an https:// URL")
    secret_name = data.get("secret", ...)
    if secret_name is not ... and secret_name is not None and not valid_ident(secret_name):
        fail(400, "invalid_field", "secret must be a secret name or null")
    auth_header = optional_str(data, "auth_header", 64)
    if auth_header is not None and not valid_ident(auth_header):
        fail(400, "invalid_field", "auth_header must be an HTTP header name")
    auth_scheme = optional_str(data, "auth_scheme", 32)

    if created:
        if url is None:
            fail(400, "missing_url", "A new service needs a url")
        _check_quota(RemoteService, MAX_SERVICES, "services")
        service = RemoteService(user_id=g.user.id, name=name, url=url,
                                auth_header="Authorization", auth_scheme="Bearer")
        db.add(service)
    if url is not None:
        service.url = url
    if secret_name is not ...:
        service.secret_name = secret_name
    if auth_header is not None:
        service.auth_header = auth_header
    if auth_scheme is not None:
        service.auth_scheme = auth_scheme
    service.updated_at = utcnow()
    db.commit()
    return _created(service_json(service), created)


@bp.delete("/services/<name>")
@require_auth
def delete_service(name: str):
    db = database.session()
    service = db.get(RemoteService, (g.user.id, name))
    if service is None:
        fail(404, "not_found", "No such service")
    db.delete(service)
    db.commit()
    return "", 204

# SPDX-License-Identifier: AGPL-3.0-or-later
"""``POST /api/remote/<service>``: the ``goat.net`` forwarding contract.

Scripts never see API keys. They name a service; this server looks up the
user's URL and secret for it, attaches the provider's auth header, forwards
the body, and streams the provider's reply back unchanged (``f32`` triangle
buffers, ``model/stl`` or layer JSON, see WEBAPP_SPEC.md section 4).

A secret is attached only when its ``allowed_services`` lists the service, so
a script that can call ``remote_math`` cannot point another service at the
key meant for ``ai_mesh``.

Because users choose the URL, the server must not become a way into its own
network. On Google Cloud the metadata server (169.254.169.254) hands out the
service account's credentials. So every call:

- resolves the host and rejects it unless every address is public,
- connects to the checked address itself, so a second DNS answer cannot
  swap in a private one (DNS rebinding), while TLS still verifies the
  certificate against the hostname,
- never follows redirects, which could point anywhere.

``GYARD_REMOTE_ALLOW_PRIVATE=1`` lifts the address and ``https`` rules for
local development only.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import urllib3
from flask import Blueprint, Response, current_app, g, request, stream_with_context

from . import db as database
from . import vault
from .auth import require_auth
from .models import RemoteService, Secret
from .util import fail, valid_ident

bp = Blueprint("remote", __name__, url_prefix="/api/remote")

CONNECT_TIMEOUT = 10.0
CHUNK = 64 * 1024


def is_public_address(text: str) -> bool:
    """True when ``text`` is a globally routable IP address.

    IPv4-mapped IPv6 addresses are judged by the IPv4 address inside them.

    >>> is_public_address("8.8.8.8"), is_public_address("2606:4700::1111")
    (True, True)
    >>> [is_public_address(a) for a in ("127.0.0.1", "10.0.0.5", "169.254.169.254",
    ...                                 "100.64.0.1", "::1", "::ffff:169.254.169.254", "fd00::1")]
    [False, False, False, False, False, False, False]
    """
    ip = ipaddress.ip_address(text.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve_destination(host: str, port: int, allow_private: bool) -> str:
    """Resolve ``host`` and return one address to connect to.

    Every address the name resolves to must be public, not just the first:
    otherwise a host with one public and one private record could reach the
    private one on a later call.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        fail(502, "upstream_unreachable", f"Cannot resolve {host}")
    addresses = [info[4][0] for info in infos]
    if not allow_private and not all(is_public_address(a) for a in addresses):
        fail(403, "blocked_destination", "Remote services must be on the public internet")
    return addresses[0]


def build_auth_header(scheme: str, value: str) -> str:
    """The provider auth header value.

    >>> build_auth_header("Bearer", "sk-1"), build_auth_header("", "sk-1")
    ('Bearer sk-1', 'sk-1')
    """
    return f"{scheme} {value}" if scheme else value


def _secret_value(service: RemoteService) -> str | None:
    if not service.secret_name:
        return None
    secret = database.session().get(Secret, (g.user.id, service.secret_name))
    if secret is None or service.name not in secret.allowed_services:
        fail(403, "secret_not_allowed", f"Secret {service.secret_name!r} is not allowed for {service.name!r}")
    return vault.decrypt(secret.ciphertext)


@bp.post("/<service_name>")
@require_auth
def forward(service_name: str):
    if not valid_ident(service_name):
        fail(404, "unknown_service", "No such service")
    service = database.session().get(RemoteService, (g.user.id, service_name))
    if service is None:
        fail(404, "unknown_service", f"Configure /api/services/{service_name} first")
    secret = _secret_value(service)
    # Release the database connection before a call that may take minutes.
    database.session().close()

    allow_private = current_app.config["GYARD_REMOTE_ALLOW_PRIVATE"]
    url = urlsplit(service.url)
    if url.scheme != "https" and not (allow_private and url.scheme == "http"):
        fail(400, "insecure_url", "Remote services must use https")
    if not url.hostname:
        fail(400, "invalid_url", "Service URL has no host")
    https = url.scheme == "https"
    port = url.port or (443 if https else 80)
    address = resolve_destination(url.hostname, port, allow_private)

    timeout = urllib3.Timeout(connect=CONNECT_TIMEOUT, read=current_app.config["GYARD_REMOTE_TIMEOUT"])
    if https:
        pool = urllib3.HTTPSConnectionPool(
            address, port, timeout=timeout, maxsize=1, retries=False,
            server_hostname=url.hostname, assert_hostname=url.hostname, cert_reqs="CERT_REQUIRED",
        )
    else:
        pool = urllib3.HTTPConnectionPool(address, port, timeout=timeout, maxsize=1, retries=False)

    headers = {
        "Host": url.netloc.rpartition("@")[2],
        "Content-Type": request.content_type or "application/octet-stream",
        "Accept": request.headers.get("Accept", "*/*"),
        "User-Agent": "gyard-remote/1",
    }
    if secret is not None:
        headers[service.auth_header] = build_auth_header(service.auth_scheme, secret)
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")

    try:
        upstream = pool.urlopen(
            "POST", path, body=request.get_data(), headers=headers,
            redirect=False, retries=False, preload_content=False, assert_same_host=False,
        )
    except urllib3.exceptions.HTTPError as exc:
        pool.close()
        fail(502, "upstream_unreachable", f"Remote service failed: {exc.__class__.__name__}")

    def body():
        try:
            yield from upstream.stream(CHUNK)
        finally:
            upstream.release_conn()
            pool.close()

    # Only Content-Type is passed on: the body is decoded while streaming,
    # so upstream length and encoding headers would be wrong.
    return Response(
        stream_with_context(body()),
        status=upstream.status,
        content_type=upstream.headers.get("Content-Type", "application/octet-stream"),
    )

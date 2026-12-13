# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure-Python RFC 6455 WebSocket tunnel relay between GPrint units and browsers.

A paired GPrint bridge holds one outbound ``wss://`` connection to
``/ws/bridge/<unit_code>`` over port 443. Authorized browsers and phones connect
to ``/ws/client/<unit_code>`` using their GSlicer session cookie or bearer
token. ``TunnelHub`` broadcasts live printer status to all connected clients
and remaps 2-byte big-endian ``channel_id`` headers so multiple clients never
collide.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import threading
from dataclasses import dataclass, field

from flask import Blueprint, Response, abort, request
from sqlalchemy import select

from . import db as database
from .account import web_user
from .auth import bearer_from_request, lookup_token
from .models import GPrintUnit, UnitMember, User, utcnow
from .tokens import hash_token, normalize_invite_code

bp = Blueprint("tunnel", __name__)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

MAX_WS_PAYLOAD = 16 * 1024 * 1024


def accept_key(sec_key: str) -> str:
    """Compute the RFC 6455 ``Sec-WebSocket-Accept`` header value.

    >>> accept_key("dGhlIHNhbXBsZSBub25jZQ==")
    's3pPLMBiTxaQ9kYGzzhZRbK+xOo='
    """
    digest = hashlib.sha1((sec_key.strip() + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_frame(opcode: int, payload: bytes, mask: bytes | None = None) -> bytes:
    """Encode a single FIN=1 RFC 6455 WebSocket frame.

    >>> frame = encode_frame(OP_TEXT, b"hello")
    >>> decode_frame(frame)[:3]
    (1, True, b'hello')
    >>> masked = encode_frame(OP_BINARY, b"\\x00\\x01hi", mask=b"\\x12\\x34\\x56\\x78")
    >>> decode_frame(masked)[:3]
    (2, True, b'\\x00\\x01hi')
    """
    n = len(payload)
    mask_bit = 0x80 if mask is not None else 0
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        header.append(mask_bit | n)
    elif n < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", n))
    if mask is not None:
        if len(mask) != 4:
            raise ValueError("WebSocket mask must be 4 bytes")
        header.extend(mask)
        body = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        return bytes(header) + body
    return bytes(header) + payload


def decode_frame(
    buf: bytes | bytearray, max_payload: int = MAX_WS_PAYLOAD
) -> tuple[int, bool, bytes, int] | None:
    """Decode one RFC 6455 frame from ``buf``.

    Returns ``(opcode, fin, payload, bytes_consumed)`` or ``None`` if incomplete.
    """
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    pos = 2

    if length == 126:
        if len(buf) < pos + 2:
            return None
        (length,) = struct.unpack("!H", buf[pos:pos + 2])
        pos += 2
    elif length == 127:
        if len(buf) < pos + 8:
            return None
        (length,) = struct.unpack("!Q", buf[pos:pos + 8])
        pos += 8

    if length > max_payload:
        raise ValueError(f"WebSocket payload {length} exceeds limit {max_payload}")

    mask_key = None
    if masked:
        if len(buf) < pos + 4:
            return None
        mask_key = bytes(buf[pos:pos + 4])
        pos += 4

    if len(buf) < pos + length:
        return None

    raw = bytes(buf[pos:pos + length])
    if mask_key is not None:
        raw = bytes(b ^ mask_key[i & 3] for i, b in enumerate(raw))
    return opcode, fin, raw, pos + length


class WsConnection:
    """Thread-safe RFC 6455 WebSocket wrapper around a raw TCP socket."""

    def __init__(self, sock) -> None:
        self.sock = sock
        self._buf = bytearray()
        self._send_lock = threading.Lock()
        self._closed = False

    def _send_raw(self, data: bytes) -> bool:
        with self._send_lock:
            if self._closed:
                return False
            try:
                self.sock.sendall(data)
                return True
            except OSError:
                self._closed = True
                return False

    def send_text(self, text: str) -> bool:
        return self._send_raw(encode_frame(OP_TEXT, text.encode("utf-8")))

    def send_binary(self, data: bytes) -> bool:
        return self._send_raw(encode_frame(OP_BINARY, data))

    def send_pong(self, data: bytes = b"") -> bool:
        return self._send_raw(encode_frame(OP_PONG, data))

    def close(self, code: int = 1000, reason: str = "") -> None:
        with self._send_lock:
            if self._closed:
                return
            self._closed = True
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
            try:
                self.sock.sendall(encode_frame(OP_CLOSE, payload))
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass

    def recv_frame(self) -> tuple[int, bytes] | None:
        """Read the next complete TEXT or BINARY message, handling PING/CLOSE."""
        frag_op: int | None = None
        frag_buf = bytearray()

        while True:
            decoded = decode_frame(self._buf)
            if decoded is not None:
                opcode, fin, payload, consumed = decoded
                del self._buf[:consumed]

                if opcode == OP_PING:
                    self.send_pong(payload)
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode == OP_CLOSE:
                    self.close()
                    return None

                if opcode in (OP_TEXT, OP_BINARY):
                    if fin:
                        return opcode, payload
                    frag_op = opcode
                    frag_buf = bytearray(payload)
                    continue

                if opcode == OP_CONT and frag_op is not None:
                    if len(frag_buf) + len(payload) > MAX_WS_PAYLOAD:
                        raise ValueError("Fragmented WebSocket message too large")
                    frag_buf.extend(payload)
                    if fin:
                        op = frag_op
                        data = bytes(frag_buf)
                        frag_op = None
                        frag_buf.clear()
                        return op, data
                    continue
                continue

            try:
                chunk = self.sock.recv(65536)
            except OSError:
                return None
            if not chunk:
                return None
            self._buf.extend(chunk)


@dataclass
class _UnitTunnel:
    bridge: object | None = None
    snapshot: dict | None = None
    clients: dict[int, object] = field(default_factory=dict)
    client_to_bridge: dict[tuple[int, int], int] = field(default_factory=dict)
    bridge_to_client: dict[int, tuple[int, int]] = field(default_factory=dict)
    next_bridge_cid: int = 1

    def alloc_bridge_cid(self) -> int | None:
        for _ in range(65535):
            cid = self.next_bridge_cid
            self.next_bridge_cid = (cid % 65535) + 1
            if cid not in self.bridge_to_client:
                return cid
        return None


class TunnelHub:
    """In-memory router multiplexing browser clients over per-unit bridge sockets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._units: dict[str, _UnitTunnel] = {}
        self._next_client_id = 1

    def _unit(self, code: str) -> _UnitTunnel:
        u = self._units.get(code)
        if u is None:
            u = _UnitTunnel()
            self._units[code] = u
        return u

    def is_online(self, code: str) -> bool:
        with self._lock:
            u = self._units.get(code)
            return u is not None and u.bridge is not None

    def register_bridge(self, code: str, conn) -> object | None:
        with self._lock:
            u = self._unit(code)
            prev = u.bridge
            u.bridge = conn
            u.client_to_bridge.clear()
            u.bridge_to_client.clear()
            u.snapshot = None
            return prev

    def unregister_bridge(self, code: str, conn) -> None:
        with self._lock:
            u = self._units.get(code)
            if u is None or u.bridge is not conn:
                return
            u.bridge = None
            u.client_to_bridge.clear()
            u.bridge_to_client.clear()
            u.snapshot = None
            clients = list(u.clients.values())
            if not clients:
                self._units.pop(code, None)

        msg = json.dumps({"type": "error", "message": "GPrint bridge disconnected"})
        for c in clients:
            c.send_text(msg)

    def register_client(self, code: str, conn) -> int:
        with self._lock:
            cid = self._next_client_id
            self._next_client_id += 1
            u = self._unit(code)
            u.clients[cid] = conn
            bridge = u.bridge
            snapshot = u.snapshot

        if bridge is None:
            conn.send_text(json.dumps({"type": "printers_snapshot", "printers": []}))
            conn.send_text(json.dumps({"type": "error", "message": "GPrint bridge is offline"}))
        elif snapshot is not None:
            conn.send_text(json.dumps(snapshot))
        else:
            bridge.send_text(json.dumps({"type": "list_printers"}))
        return cid

    def unregister_client(self, code: str, client_id: int) -> None:
        to_close: list[int] = []
        bridge = None
        with self._lock:
            u = self._units.get(code)
            if u is None:
                return
            u.clients.pop(client_id, None)
            bridge = u.bridge
            keys = [k for k in u.client_to_bridge if k[0] == client_id]
            for key in keys:
                bridge_cid = u.client_to_bridge.pop(key)
                u.bridge_to_client.pop(bridge_cid, None)
                to_close.append(bridge_cid)
            if u.bridge is None and not u.clients:
                self._units.pop(code, None)

        if bridge is not None:
            for bridge_cid in to_close:
                bridge.send_text(json.dumps({"type": "close_channel", "channel_id": bridge_cid}))

    def handle_bridge_text(self, code: str, text: str) -> None:
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(msg, dict):
            return

        mtype = msg.get("type")
        target_conn = None
        broadcast_conns: list[object] = []

        with self._lock:
            u = self._units.get(code)
            if u is None:
                return

            if mtype == "printers_snapshot":
                u.snapshot = msg
                broadcast_conns = list(u.clients.values())
            elif mtype == "printer_status":
                printer = msg.get("printer")
                if isinstance(printer, dict) and u.snapshot is not None:
                    printers = u.snapshot.setdefault("printers", [])
                    pid = printer.get("id")
                    for idx, cur in enumerate(printers):
                        if isinstance(cur, dict) and cur.get("id") == pid:
                            printers[idx] = printer
                            break
                    else:
                        printers.append(printer)
                broadcast_conns = list(u.clients.values())
            elif mtype in ("channel_opened", "channel_closed", "channel_error"):
                bridge_cid = msg.get("channel_id")
                if not isinstance(bridge_cid, int):
                    return
                if mtype in ("channel_closed", "channel_error"):
                    pair = u.bridge_to_client.pop(bridge_cid, None)
                    if pair is not None:
                        u.client_to_bridge.pop(pair, None)
                else:
                    pair = u.bridge_to_client.get(bridge_cid)
                if pair is None:
                    return
                client_id, client_cid = pair
                target_conn = u.clients.get(client_id)
                if target_conn is None:
                    return
                msg = dict(msg)
                msg["channel_id"] = client_cid
            else:
                broadcast_conns = list(u.clients.values())

        out = json.dumps(msg)
        if target_conn is not None:
            target_conn.send_text(out)
        else:
            for c in broadcast_conns:
                c.send_text(out)

    def handle_bridge_binary(self, code: str, data: bytes) -> None:
        if len(data) < 2:
            return
        (bridge_cid,) = struct.unpack("!H", data[:2])
        with self._lock:
            u = self._units.get(code)
            if u is None:
                return
            pair = u.bridge_to_client.get(bridge_cid)
            if pair is None:
                return
            client_id, client_cid = pair
            conn = u.clients.get(client_id)
        if conn is not None:
            conn.send_binary(struct.pack("!H", client_cid) + data[2:])

    def handle_client_text(self, code: str, client_id: int, text: str) -> None:
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(msg, dict):
            return

        mtype = msg.get("type")
        bridge = None
        client_conn = None
        out_msg = msg
        error_msg: str | None = None

        with self._lock:
            u = self._units.get(code)
            if u is None:
                return
            bridge = u.bridge
            client_conn = u.clients.get(client_id)
            if bridge is None:
                if client_conn is not None:
                    error_msg = json.dumps({"type": "error", "message": "GPrint bridge is offline"})
            elif mtype == "open_channel":
                client_cid = msg.get("channel_id")
                if not isinstance(client_cid, int) or not (0 <= client_cid <= 65535):
                    return
                key = (client_id, client_cid)
                if key in u.client_to_bridge:
                    bridge_cid = u.client_to_bridge[key]
                else:
                    bridge_cid = u.alloc_bridge_cid()
                    if bridge_cid is None:
                        if client_conn is not None:
                            error_msg = json.dumps({
                                "type": "channel_error",
                                "channel_id": client_cid,
                                "message": "Too many open channels on bridge",
                            })
                        bridge_cid = None
                    else:
                        u.client_to_bridge[key] = bridge_cid
                        u.bridge_to_client[bridge_cid] = key
                if bridge_cid is not None:
                    out_msg = dict(msg)
                    out_msg["channel_id"] = bridge_cid
            elif mtype == "close_channel":
                client_cid = msg.get("channel_id")
                if not isinstance(client_cid, int):
                    return
                bridge_cid = u.client_to_bridge.get((client_id, client_cid))
                if bridge_cid is None:
                    return
                out_msg = dict(msg)
                out_msg["channel_id"] = bridge_cid

        if error_msg is not None and client_conn is not None:
            client_conn.send_text(error_msg)
            return
        if bridge is not None:
            bridge.send_text(json.dumps(out_msg))

    def handle_client_binary(self, code: str, client_id: int, data: bytes) -> None:
        if len(data) < 2:
            return
        (client_cid,) = struct.unpack("!H", data[:2])
        with self._lock:
            u = self._units.get(code)
            if u is None or u.bridge is None:
                return
            bridge_cid = u.client_to_bridge.get((client_id, client_cid))
            if bridge_cid is None:
                return
            bridge = u.bridge
        bridge.send_binary(struct.pack("!H", bridge_cid) + data[2:])


hub = TunnelHub()


class _HijackedResponse(Response):
    """Empty WSGI iterable after the raw socket was taken over for WebSocket."""

    def __call__(self, environ, start_response):
        target = getattr(start_response, "__self__", None)
        if target is not None and hasattr(target, "headers_sent"):
            target.status = "101 Switching Protocols"
            target.headers_sent = True
            target.must_close = True
        return []


def _raw_socket():
    sock = request.environ.get("gunicorn.socket") or request.environ.get("werkzeug.socket")
    if sock is None:
        raw_input = request.environ.get("wsgi.input")
        sock = getattr(raw_input, "_sock", None) or getattr(getattr(raw_input, "raw", None), "_sock", None)
    return sock


def _upgrade_websocket() -> WsConnection:
    upgrade = request.headers.get("Upgrade", "")
    sec_key = request.headers.get("Sec-WebSocket-Key", "").strip()
    if upgrade.lower() != "websocket" or not sec_key:
        abort(400, "Expected WebSocket upgrade")
    sock = _raw_socket()
    if sock is None:
        abort(501, "Raw socket unavailable for WebSocket upgrade")
    sock.settimeout(None)
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_key(sec_key)}\r\n\r\n"
    ).encode("ascii")
    sock.sendall(resp)
    return WsConnection(sock)


@bp.get("/ws/bridge/<raw_code>")
def bridge_ws(raw_code: str):
    code = normalize_invite_code(raw_code)
    if code is None:
        abort(404)
    secret = bearer_from_request() or request.args.get("secret", "").strip()
    if not secret:
        abort(401)

    db = database.session()
    unit = db.get(GPrintUnit, code)
    if unit is None or not unit.secret_hash:
        abort(403)
    if not hmac.compare_digest(unit.secret_hash, hash_token(secret)):
        abort(403)

    conn = _upgrade_websocket()
    lan_ip = (request.args.get("lan_ip") or request.headers.get("X-Lan-Ip") or "").strip()[:64]
    unit.last_seen_at = utcnow()
    if lan_ip:
        unit.lan_ip = lan_ip
    db.commit()

    prev = hub.register_bridge(code, conn)
    if prev is not None and prev is not conn:
        prev.close(1000, "Replaced by new bridge connection")

    try:
        while True:
            frame = conn.recv_frame()
            if frame is None:
                break
            opcode, payload = frame
            if opcode == OP_TEXT:
                hub.handle_bridge_text(code, payload.decode("utf-8", errors="replace"))
            elif opcode == OP_BINARY:
                hub.handle_bridge_binary(code, payload)
    finally:
        conn.close()
        hub.unregister_bridge(code, conn)

    return _HijackedResponse()


@bp.get("/ws/client/<raw_code>")
def client_ws(raw_code: str):
    code = normalize_invite_code(raw_code)
    if code is None:
        abort(404)

    db = database.session()
    user = web_user()
    if user is None:
        raw_token = bearer_from_request() or request.args.get("token", "").strip()
        if not raw_token:
            abort(401)
        tok = lookup_token(db, raw_token)
        if tok is None:
            abort(401)
        user = db.get(User, tok.user_id)
    if user is None:
        abort(401)

    member = db.execute(
        select(UnitMember).where(UnitMember.unit_code == code, UnitMember.user_id == user.id)
    ).scalar_one_or_none()
    if member is None:
        abort(403)

    conn = _upgrade_websocket()
    client_id = hub.register_client(code, conn)
    try:
        while True:
            frame = conn.recv_frame()
            if frame is None:
                break
            opcode, payload = frame
            if opcode == OP_TEXT:
                hub.handle_client_text(code, client_id, payload.decode("utf-8", errors="replace"))
            elif opcode == OP_BINARY:
                hub.handle_client_binary(code, client_id, payload)
    finally:
        conn.close()
        hub.unregister_client(code, client_id)

    return _HijackedResponse()

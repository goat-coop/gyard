# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bearer tokens, device codes and short user codes.

Raw tokens are shown to the client once and never stored: the database keeps
only their SHA-256, so a leaked database dump cannot be replayed as logins.
"""

from __future__ import annotations

import hashlib
import re
import secrets

#: Prefix on every bearer token so secret scanners and humans can spot them.
TOKEN_PREFIX = "gyard_"

#: Base32 Crockford-like alphabet excluding 0, 1, L, O (32 characters, 5 bits each).
INVITE_ALPHABET = "23456789ABCDEFGHIJKMNPQRSTUVWXYZ"
INVITE_CODE_LEN = 16
_INVITE_SET = frozenset(INVITE_ALPHABET)

_USER_CODE_RE = re.compile(r"(?:GOAT)?[\s-]*(\d{4})")


def new_token() -> str:
    """A fresh bearer token with 256 bits of randomness.

    >>> t = new_token()
    >>> t.startswith("gyard_"), len(t) > 40
    (True, True)
    """
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """The value stored in ``auth_tokens.token_hash`` and ``device_code_hash``.

    >>> hash_token("abc")
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_user_code() -> str:
    """A short code in the ``GOAT-4821`` form from WEBAPP_SPEC.md.

    Four digits are easy to read off a proxy's display, so the code alone is
    guessable. Pairing stays safe because codes live five minutes, claiming
    needs a signed-in account, and claim failures are throttled per user.

    >>> import re; bool(re.fullmatch(r"GOAT-\\d{4}", new_user_code()))
    True
    """
    return f"GOAT-{secrets.randbelow(10000):04d}"


def normalize_user_code(text: str) -> str | None:
    """Accept what people type: ``goat 4821``, ``GOAT-4821`` or ``4821``.

    >>> normalize_user_code(" goat 4821 "), normalize_user_code("4821")
    ('GOAT-4821', 'GOAT-4821')
    >>> normalize_user_code("GOAT-48") is None
    True
    """
    match = _USER_CODE_RE.fullmatch(text.strip().upper())
    return f"GOAT-{match.group(1)}" if match else None


def sha256_hex(data: str) -> str:
    """SHA-256 of a script's source as reported in ``GET /api/scripts``.

    >>> sha256_hex("")[:12]
    'e3b0c44298fc'
    """
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def new_invite_code() -> str:
    """Generate a 16-character unit/invite code (80 bits of entropy).

    >>> c = new_invite_code()
    >>> len(c), all(ch in INVITE_ALPHABET for ch in c)
    (16, True)
    """
    return "".join(secrets.choice(INVITE_ALPHABET) for _ in range(INVITE_CODE_LEN))


def normalize_invite_code(text: str) -> str | None:
    """Normalize a case-insensitive 16-character unit/invite code.

    >>> normalize_invite_code(" inyd-vw7k-pmrg-a46z ")
    'INYDVW7KPMRGA46Z'
    >>> normalize_invite_code("00001111LLLLOOOO") is None
    True
    >>> normalize_invite_code("SHORT") is None
    True
    """
    cleaned = text.strip().replace("-", "").replace(" ", "").upper()
    if len(cleaned) != INVITE_CODE_LEN or not all(ch in _INVITE_SET for ch in cleaned):
        return None
    return cleaned

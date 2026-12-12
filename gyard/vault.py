# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encryption for stored third-party API keys.

Secrets are Fernet-encrypted (AES-128-CBC + HMAC-SHA256) with keys from
``GYARD_VAULT_KEYS``, a comma-separated list, newest first. New secrets use
the first key; every listed key can still decrypt, so a key is rotated by
putting a new one in front, re-saving or letting users rotate secrets, then
dropping the old key.

The keys never live in the database, so a database dump alone does not
reveal user secrets. On Google Cloud keep them in Secret Manager.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import current_app

from .util import fail


def generate_key() -> str:
    """A new key for ``GYARD_VAULT_KEYS``.

    >>> len(generate_key())
    44
    """
    return Fernet.generate_key().decode("ascii")


def make_vault(keys: list[str]) -> MultiFernet | None:
    """Build the cipher from configured keys, or None when none are set.

    >>> v = make_vault([generate_key()])
    >>> v.decrypt(v.encrypt(b"sk-test"))
    b'sk-test'
    >>> make_vault([]) is None
    True
    """
    if not keys:
        return None
    return MultiFernet([Fernet(k.encode("ascii")) for k in keys])


def _vault() -> MultiFernet:
    vault = current_app.extensions.get("gyard.vault")
    if vault is None:
        fail(503, "vault_unconfigured", "GYARD_VAULT_KEYS is not set on this server")
    return vault


def encrypt(value: str) -> bytes:
    return _vault().encrypt(value.encode("utf-8"))


def decrypt(ciphertext: bytes) -> str:
    try:
        return _vault().decrypt(bytes(ciphertext)).decode("utf-8")
    except InvalidToken:
        fail(500, "vault_key_mismatch", "Stored secret does not match any configured vault key")

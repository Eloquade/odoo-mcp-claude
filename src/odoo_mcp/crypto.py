"""Key derivation and sealing. One master key -> purpose-bound sub-keys (HKDF-SHA256)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Keyring:
    def __init__(self, master: str) -> None:
        raw = master.encode()
        if len(raw) < 32:
            raise ValueError("ODOO_MCP_MASTER_KEY must be at least 32 characters (use: odoo-mcp gen-key).")
        self._master = raw

    def _derive(self, purpose: str) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"odoo-mcp/v1", info=purpose.encode()).derive(self._master)

    def fernet(self, purpose: str) -> Fernet:
        return Fernet(base64.urlsafe_b64encode(self._derive(purpose)))

    def raw(self, purpose: str) -> bytes:
        """32-byte purpose-bound key for components that take raw key bytes (e.g. MCP request-state sealing)."""
        return self._derive("raw:" + purpose)

    def mac(self, purpose: str, data: bytes) -> str:
        return hmac.new(self._derive("mac:" + purpose), data, hashlib.sha256).hexdigest()


def seal(f: Fernet, payload: bytes) -> str:
    return f.encrypt(payload).decode()


def unseal(f: Fernet, token: str, ttl: int | None = None) -> bytes | None:
    try:
        return f.decrypt(token.encode(), ttl=ttl)
    except (InvalidToken, ValueError):
        return None


def new_secret(prefix: str, nbytes: int = 32) -> str:
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def gen_master_key() -> str:
    return secrets.token_urlsafe(48)

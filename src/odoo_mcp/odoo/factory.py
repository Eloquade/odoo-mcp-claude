"""Chooses the Odoo backend. This is the only place that knows both exist."""

from __future__ import annotations

from typing import Any, Literal

import httpx

from .base import Credential, OdooBackend
from .json2_backend import Json2Backend
from .xmlrpc_backend import XmlRpcBackend

BackendName = Literal["xmlrpc", "json2"]


class BackendFactory:
    """Holds one pooled ``httpx`` client; hands out cheap per-credential backends."""

    def __init__(
        self,
        *,
        backend: BackendName,
        base_url: str,
        db: str,
        context: dict[str, Any] | None = None,
        timeout_s: float = 20.0,
        verify_tls: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if backend not in ("xmlrpc", "json2"):
            raise ValueError(f"Unknown Odoo backend {backend!r}")
        self.backend_name: BackendName = backend
        self._base_url = base_url
        self._db = db
        self._context = context or {"lang": "en_US"}
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_s, connect=5.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            verify=verify_tls,
            follow_redirects=False,  # a redirect on an RPC endpoint is a misconfiguration, never follow it
            transport=transport,
        )

    def for_credential(self, credential: Credential) -> OdooBackend:
        cls = XmlRpcBackend if self.backend_name == "xmlrpc" else Json2Backend
        return cls(self._client, self._base_url, self._db, credential, context=self._context)

    async def aclose(self) -> None:
        await self._client.aclose()

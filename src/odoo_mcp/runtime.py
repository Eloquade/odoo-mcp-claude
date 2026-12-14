"""Per-call plumbing shared by every tool: identity, rate limit, Odoo handle, errors, audit."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .auth.principal import Principal, SlidingWindowLimiter
from .auth.provider import OdooOAuthProvider
from .config import Settings
from .crypto import Keyring
from .odoo import BackendFactory, OdooAuthError, OdooBackend, OdooError
from .sanitize import redact_for_audit
from .store import AsyncStore


@dataclass
class Runtime:
    settings: Settings
    keyring: Keyring
    store: AsyncStore
    provider: OdooOAuthProvider
    factory: BackendFactory
    limiter: SlidingWindowLimiter = field(init=False)

    def __post_init__(self) -> None:
        self.limiter = SlidingWindowLimiter(self.settings.rate_per_minute, 60.0)

    async def principal(self) -> Principal:
        at = get_access_token()
        if at is None:
            raise ToolError("Not authenticated. Reconnect the connector.")
        p = await self.provider.resolve_principal(at)
        if p is None:
            raise ToolError("Your connection is no longer valid. Reconnect the connector.")
        return p

    @asynccontextmanager
    async def call(self, tool: str, args: dict[str, Any], *, write: bool = False) -> AsyncIterator["CallCtx"]:
        started = time.monotonic()
        principal = await self.principal()
        who = principal.audit_id
        if not self.limiter.allow(who):
            await self.store.audit("tool_call", principal=who, tool=tool, status="rate_limited", detail={"args": redact_for_audit(args)})
            raise ToolError("Rate limit reached. Wait a moment and retry.")
        backend = self.factory.for_credential(principal.credential)
        cc = CallCtx(principal=principal, backend=backend, settings=self.settings, store=self.store)
        status, extra = "ok", {}
        try:
            yield cc
        except ToolError:
            status = "tool_error"
            raise
        except OdooError as exc:
            status = exc.code
            extra = {"odoo_detail": exc.detail}
            if isinstance(exc, OdooAuthError) and principal.grant_id:
                # The stored Odoo key was revoked/expired: drop the grant so the next request is a 401 and
                # Claude restarts sign-in (this is the key-rotation path).
                await self.store.revoke_grant(principal.grant_id)
                extra["grant_revoked"] = principal.grant_id
            raise ToolError(exc.public_message) from exc
        except Exception as exc:  # noqa: BLE001 - audited, then reduced to a generic error by the SDK
            status = "internal_error"
            extra = {"error": type(exc).__name__}
            raise
        finally:
            await backend.aclose()
            await self.store.audit(
                "tool_call", principal=who, tool=tool, status=status, duration_ms=int((time.monotonic() - started) * 1000),
                detail={"args": redact_for_audit(args), "write": write, **cc.audit, **extra},
            )


@dataclass
class CallCtx:
    principal: Principal
    backend: OdooBackend
    settings: Settings
    store: AsyncStore
    audit: dict[str, Any] = field(default_factory=dict)  # tools add row counts, record ids, etc.


class RpcAuditMiddleware:
    """Audits EVERY MCP request (discover, tools/list, tools/call, malformed, unknown), not only tool bodies."""

    def __init__(self, store: AsyncStore) -> None:
        self.store = store

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        started = time.monotonic()
        at = get_access_token()
        who = None
        if at is not None:
            kind = (at.claims or {}).get("kind", "oauth")
            who = f"{kind}:{at.subject}"
        status = "ok"
        try:
            return await call_next(ctx)
        except BaseException as exc:
            status = f"error:{type(exc).__name__}"
            raise
        finally:
            params = ctx.params or {}
            await self.store.audit(
                "rpc", principal=who, tool=params.get("name") if ctx.method == "tools/call" else None, status=status,
                duration_ms=int((time.monotonic() - started) * 1000),
                detail={"method": ctx.method, "protocol": ctx.protocol_version},
            )

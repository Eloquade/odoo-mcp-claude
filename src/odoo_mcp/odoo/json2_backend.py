"""Odoo 19+ backend over ``POST /json/2/<model>/<method>``.

Contract (Odoo 19 docs, "External JSON-2 API"): ``Authorization: bearer <key>``,
optional ``X-Odoo-Database``, JSON body carrying ``ids`` (for recordset methods),
``context`` and the method's *named* parameters. Errors are a 4xx/5xx with a JSON
object ``{name, message, arguments, context, debug}``. ``debug`` is a traceback
and is NEVER forwarded.

The mapping from exception ``name`` to our typed errors is keyed on the
qualified Python exception name, not on the HTTP status, because the docs do not
promise a status mapping and ``Json2Dispatcher.handle_error`` derives it from
``exc.http_status`` for UserError subclasses (odoo/http.py, 19.0).

Parameter names below follow the 19.0 ORM signatures. Anything marked VERIFY is
exercised by ``tests/integration/test_adapter_contract.py`` against a real
Odoo 19 container (see docs/05-verification.md).
"""

from __future__ import annotations

from typing import Any, Literal

import httpx

from .base import (
    Credential,
    Domain,
    OdooAccessError,
    OdooAuthError,
    OdooBackend,
    OdooConnectionError,
    OdooIdentity,
    OdooServerError,
    OdooUserError,
    Record,
    ServerVersion,
    assert_method_allowed,
    clean_text,
)

MAX_RESPONSE_BYTES = 8 * 1024 * 1024

_USER_ERRORS = {
    "odoo.exceptions.UserError",
    "odoo.exceptions.ValidationError",
    "odoo.exceptions.MissingError",
    "odoo.exceptions.RedirectWarning",
}


class Json2Backend(OdooBackend):
    flavor: Literal["xmlrpc", "json2"] = "json2"

    def __init__(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        db: str,
        credential: Credential,
        *,
        context: dict[str, Any] | None = None,
    ) -> None:
        self._http = client
        self._base = base_url.rstrip("/")
        self._db = db
        self._cred = credential
        self._context: dict[str, Any] = dict(context or {})
        self._uid: int | None = None

    # ------------------------------------------------------------------ transport
    async def _call(self, model: str, method: str, body: dict[str, Any]) -> Any:
        assert_method_allowed(method)
        payload = {**body, "context": {**self._context}}  # server-owned context always wins
        headers = {
            "Authorization": f"bearer {self._cred.api_key}",
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "odoo-mcp/0.1",
        }
        if self._db:
            headers["X-Odoo-Database"] = self._db
        try:
            async with self._http.stream(
                "POST", f"{self._base}/json/2/{model}/{method}", json=payload, headers=headers
            ) as resp:
                chunks: list[bytes] = []
                size = 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise OdooServerError("Odoo response too large.")
                    chunks.append(chunk)
                status = resp.status_code
        except httpx.TimeoutException as exc:
            raise OdooConnectionError("Odoo did not answer in time.", detail=repr(exc)) from exc
        except httpx.HTTPError as exc:
            raise OdooConnectionError("Odoo is unreachable.", detail=repr(exc)) from exc

        raw = b"".join(chunks)
        import json

        try:
            data = json.loads(raw) if raw else None
        except ValueError as exc:
            raise OdooServerError(f"Unexpected response from Odoo (HTTP {status}).", detail=clean_text(raw[:200].decode("utf-8", "replace"))) from exc

        if status < 400:
            return data
        raise self._map_error(status, data)

    @staticmethod
    def _map_error(status: int, data: Any) -> Exception:
        name = str(data.get("name", "")) if isinstance(data, dict) else ""
        message = str(data.get("message", "")) if isinstance(data, dict) else ""
        detail = clean_text(f"{status} {name}: {message}")
        if status == 401 or name in {"werkzeug.exceptions.Unauthorized", "odoo.exceptions.AccessDenied"}:
            return OdooAuthError("Odoo rejected the credentials (bad, expired or revoked API key).", detail=detail)
        if name == "odoo.exceptions.AccessError":
            return OdooAccessError("Odoo denied this operation for your user.", detail=detail)
        if name in _USER_ERRORS:
            return OdooUserError(clean_text(message, 500), detail=detail)
        return OdooServerError("Odoo reported an internal error.", detail=detail)

    # ------------------------------------------------------------------ identity
    async def server_version(self) -> ServerVersion:
        """``GET /web/version`` (unauthenticated, verified on Odoo 19.0): ``{"version_info": [19,0,0,"final",0,""], "version": "19.0-2026…"}``."""
        try:
            resp = await self._http.get(f"{self._base}/web/version", headers={"User-Agent": "odoo-mcp/0.1"})
            info = resp.json()["version_info"]
            major, minor = int(info[0]), int(info[1])
            return ServerVersion(major, minor, f"{major}.{minor}", str(resp.json().get("version", f"{major}.{minor}")))
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            return ServerVersion(0, 0, "unknown", "unknown")

    async def identify(self) -> OdooIdentity:
        """Who does Odoo say this KEY belongs to?

        JSON-2 has no ``authenticate()`` and the key alone selects the user, so the typed login is NOT trusted. We ask
        Odoo: ``res.users.context_get`` returns ``{"lang","tz","uid"}`` for the authenticated user (verified on 19.0), then read
        that user's own record. A key that belongs to someone else therefore yields THAT person's identity, which enrollment
        compares with the login the person claimed (found by testing: looking the uid up by claimed login mis-attributed).
        """
        ctx = await self._call("res.users", "context_get", {})
        try:
            uid = int(ctx["uid"])
        except (KeyError, TypeError, ValueError):
            raise OdooAuthError("Authenticated user could not be resolved.", detail="context_get returned no uid") from None
        rows = await self._call("res.users", "read", {"ids": [uid], "fields": ["login", "name", "company_id", "company_ids", "lang"]})
        if not rows:
            raise OdooAuthError("Authenticated user could not be resolved.")
        r = rows[0]
        self._uid = uid
        company = r.get("company_id")
        return OdooIdentity(
            uid=uid,
            login=str(r["login"]),
            name=str(r["name"]),
            company_id=company[0] if isinstance(company, (list, tuple)) and company else None,
            company_ids=tuple(r.get("company_ids") or ()),
            lang=r.get("lang") or None,
        )

    async def user_has_group(self, xmlid: str) -> bool:
        if self._uid is None:
            await self.identify()
        return bool(await self._call("res.users", "has_group", {"ids": [self._uid], "group_ext_id": xmlid}))

    # ------------------------------------------------------------------ reads
    async def search_read(
        self, model: str, domain: Domain, fields: list[str], *, limit: int, offset: int = 0, order: str | None = None
    ) -> list[Record]:
        body: dict[str, Any] = {"domain": domain, "fields": fields, "limit": limit, "offset": offset}
        if order:
            body["order"] = order
        return await self._call(model, "search_read", body)

    async def search_count(self, model: str, domain: Domain) -> int:
        return int(await self._call(model, "search_count", {"domain": domain}))

    async def read(self, model: str, ids: list[int], fields: list[str]) -> list[Record]:
        if not ids:
            return []
        return await self._call(model, "read", {"ids": ids, "fields": fields})

    async def aggregate(
        self, model: str, domain: Domain, groupby: list[str], measures: list[str], *, limit: int
    ) -> list[Record]:
        # VERIFY: 19.0 formatted_read_group(domain, groupby, aggregates, having, offset, limit, order)
        aggregates = ["__count", *measures]
        rows = await self._call(
            model, "formatted_read_group", {"domain": domain, "groupby": groupby, "aggregates": aggregates, "limit": limit}
        )
        out: list[Record] = []
        for row in rows:
            norm = {k: v for k, v in row.items() if k not in ("__extra_domain", "__domain", "__range")}
            # 19 keys aggregates as "field:agg"; present them like 18 ("field") so callers are backend-agnostic.
            for spec in measures:
                fname = spec.split(":", 1)[0]
                if spec in norm and fname not in norm:
                    norm[fname] = norm.pop(spec)
            out.append(norm)
        return out

    async def fields_get(self, model: str, attributes: list[str] | None = None) -> dict[str, dict[str, Any]]:
        body: dict[str, Any] = {}
        if attributes:
            body["attributes"] = attributes
        return await self._call(model, "fields_get", body)

    async def can(self, model: str, operation: Literal["read", "write", "create", "unlink"]) -> bool:
        # VERIFY: 19 removed check_access_rights; has_access(operation) on an empty recordset is the replacement.
        return bool(await self._call(model, "has_access", {"ids": [], "operation": operation}))

    # ------------------------------------------------------------------ writes
    async def create(self, model: str, values: dict[str, Any]) -> int:
        res = await self._call(model, "create", {"vals_list": [values]})
        return int(res[0] if isinstance(res, list) else res)

    async def create_many(self, model: str, values_list: list[dict[str, Any]]) -> list[int]:
        res = await self._call(model, "create", {"vals_list": values_list})
        return [int(x) for x in res]

    async def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool:
        return bool(await self._call(model, "write", {"ids": ids, "vals": values}))

    async def call_method(
        self, model: str, method: str, ids: list[int], args: list[Any] | None = None, kwargs: dict[str, Any] | None = None
    ) -> Any:
        if args:
            # JSON-2 takes *named* parameters only. Callers must pass kwargs; positional args are a bug.
            raise OdooServerError("Json2Backend.call_method takes keyword arguments only.")
        return await self._call(model, method, {"ids": ids, **(kwargs or {})})

    async def aclose(self) -> None:
        return None

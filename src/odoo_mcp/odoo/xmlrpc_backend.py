"""Odoo 18 backend over ``/xmlrpc/2`` (``common`` + ``object`` services).

Fault codes come from ``odoo/addons/base/controllers/rpc.py`` (18.0):
``1`` application error (faultString is a full traceback, never forwarded),
``2`` UserError/Warning, ``3`` AccessDenied, ``4`` AccessError.
"""

from __future__ import annotations

import re
import xmlrpc.client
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
_FAULT_APP, _FAULT_WARNING, _FAULT_DENIED, _FAULT_ACCESS = 1, 2, 3, 4


def parse_series(version_info: list[Any] | tuple[Any, ...], raw: str) -> ServerVersion:
    major = int(version_info[0]) if version_info else 0
    minor = int(version_info[1]) if len(version_info) > 1 and str(version_info[1]).isdigit() else 0
    return ServerVersion(major=major, minor=minor, series=raw, raw=raw)


class XmlRpcBackend(OdooBackend):
    flavor: Literal["xmlrpc", "json2"] = "xmlrpc"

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
        self._uid: int | None = credential.uid
        # Fixed by the server; tool input can never influence it.
        self._context: dict[str, Any] = dict(context or {})

    # ------------------------------------------------------------------ transport
    async def _post(self, service: str, method: str, params: tuple[Any, ...]) -> Any:
        body = xmlrpc.client.dumps(params, methodname=method, allow_none=True).encode()
        try:
            async with self._http.stream(
                "POST",
                f"{self._base}/xmlrpc/2/{service}",
                content=body,
                headers={"Content-Type": "text/xml; charset=utf-8", "User-Agent": "odoo-mcp/0.1"},
            ) as resp:
                chunks: list[bytes] = []
                size = 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise OdooServerError("Odoo response too large.", detail=f">{MAX_RESPONSE_BYTES} bytes")
                    chunks.append(chunk)
                status = resp.status_code
        except httpx.TimeoutException as exc:
            raise OdooConnectionError("Odoo did not answer in time.", detail=repr(exc)) from exc
        except httpx.HTTPError as exc:
            raise OdooConnectionError("Odoo is unreachable.", detail=repr(exc)) from exc

        payload = b"".join(chunks)
        try:
            params, _method = xmlrpc.client.loads(payload, use_datetime=False)
            return params[0] if params else None
        except xmlrpc.client.Fault as fault:
            raise self._map_fault(fault) from None
        except Exception as exc:  # malformed XML, HTML error page, proxy 502, ...
            raise OdooServerError(
                f"Unexpected response from Odoo (HTTP {status}).", detail=clean_text(payload[:200].decode("utf-8", "replace"))
            ) from exc

    @staticmethod
    def _map_fault(fault: xmlrpc.client.Fault) -> Exception:
        code = fault.faultCode
        text = str(fault.faultString)
        if code == _FAULT_ACCESS:
            return OdooAccessError("Odoo denied this operation for your user.", detail=clean_text(text))
        if code == _FAULT_DENIED:
            return OdooAuthError("Odoo rejected the credentials.", detail=clean_text(text))
        if code == _FAULT_WARNING:
            # UserError / ValidationError / MissingError: meant for end users, but still length-capped.
            return OdooUserError(clean_text(text, 500), detail=clean_text(text, 500))
        return OdooServerError("Odoo reported an internal error.", detail=clean_text(text))

    async def _ensure_uid(self) -> int:
        if self._uid is None:
            uid = await self._post(
                "common", "authenticate", (self._db, self._cred.login, self._cred.api_key, {})
            )
            if not uid:
                raise OdooAuthError("Odoo rejected the credentials (bad, expired or revoked API key).")
            self._uid = int(uid)
        return self._uid

    async def _execute(self, model: str, method: str, args: list[Any], kwargs: dict[str, Any] | None = None) -> Any:
        assert_method_allowed(method)
        uid = await self._ensure_uid()
        kw = dict(kwargs or {})
        kw["context"] = {**self._context}  # server-owned; overrides anything a caller smuggled in
        return await self._post(
            "object", "execute_kw", (self._db, uid, self._cred.api_key, model, method, args, kw)
        )

    # ------------------------------------------------------------------ identity
    async def server_version(self) -> ServerVersion:
        info = await self._post("common", "version", ())
        return parse_series(info.get("server_version_info", []), str(info.get("server_version", "")))

    async def identify(self) -> OdooIdentity:
        uid = await self._ensure_uid()
        rows = await self._execute(
            "res.users", "read", [[uid], ["login", "name", "company_id", "company_ids", "lang"]]
        )
        if not rows:
            raise OdooAuthError("Authenticated user could not be read.")
        r = rows[0]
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
        uid = await self._ensure_uid()
        return bool(await self._execute("res.users", "has_group", [[uid], xmlid]))

    # ------------------------------------------------------------------ reads
    async def search_read(
        self, model: str, domain: Domain, fields: list[str], *, limit: int, offset: int = 0, order: str | None = None
    ) -> list[Record]:
        kw: dict[str, Any] = {"fields": fields, "limit": limit, "offset": offset}
        if order:
            kw["order"] = order
        return await self._execute(model, "search_read", [domain], kw)

    async def search_count(self, model: str, domain: Domain) -> int:
        return int(await self._execute(model, "search_count", [domain]))

    async def read(self, model: str, ids: list[int], fields: list[str]) -> list[Record]:
        if not ids:
            return []
        return await self._execute(model, "read", [ids, fields])

    async def aggregate(
        self, model: str, domain: Domain, groupby: list[str], measures: list[str], *, limit: int
    ) -> list[Record]:
        # Odoo 18: read_group is the public RPC entry point (_read_group is private).
        rows = await self._execute(
            model, "read_group", [domain, measures, groupby], {"lazy": False, "limit": limit}
        )
        for row in rows:
            row.pop("__domain", None)
            row.pop("__range", None)
        return rows

    async def fields_get(self, model: str, attributes: list[str] | None = None) -> dict[str, dict[str, Any]]:
        kw = {"attributes": attributes} if attributes else {}
        return await self._execute(model, "fields_get", [], kw)

    async def can(self, model: str, operation: Literal["read", "write", "create", "unlink"]) -> bool:
        # 18.0: check_access_rights is deprecated but is the public, RPC-callable probe.
        return bool(await self._execute(model, "check_access_rights", [operation], {"raise_exception": False}))

    # ------------------------------------------------------------------ writes
    async def create(self, model: str, values: dict[str, Any]) -> int:
        res = await self._execute(model, "create", [values])
        return int(res[0] if isinstance(res, list) else res)

    async def create_many(self, model: str, values_list: list[dict[str, Any]]) -> list[int]:
        res = await self._execute(model, "create", [values_list])
        return [int(x) for x in res]

    async def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool:
        return bool(await self._execute(model, "write", [ids, values]))

    async def call_method(
        self, model: str, method: str, ids: list[int], args: list[Any] | None = None, kwargs: dict[str, Any] | None = None
    ) -> Any:
        return await self._execute(model, method, [ids, *(args or [])], kwargs)

    async def aclose(self) -> None:  # the shared httpx client is owned by the factory
        return None


_SAFE_MODEL = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")


def is_valid_model_name(name: str) -> bool:
    return bool(_SAFE_MODEL.match(name))

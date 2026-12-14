"""OAuth 2.1 authorization server + token verifier for the MCP endpoint.

Flow (MCP 2026-07-28 authorization + Claude connector requirements):

  Claude --401 + WWW-Authenticate(resource_metadata)--> discovers this server as its own AS
  Claude --DCR (public client, PKCE S256, resource=<mcp url>)--> /register   (redirects allowlisted)
  Claude --browser--> /authorize --> /login  (user proves they own a dedicated Odoo user by API key)
         --> redirect to claude.ai/api/mcp/auth_callback?code=..&state=..&iss=..   (RFC 9207)
  Claude --code+verifier+resource--> /token --> opaque access (1h) + rotating refresh (30d)

The user's Odoo API key is stored encrypted and never leaves this server; Claude only ever
holds opaque tokens that this server can revoke independently of Odoo.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from ..config import Settings
from ..crypto import Keyring, new_secret, seal, sha256_hex, unseal
from ..odoo.base import Credential
from ..store import AsyncStore
from .principal import ALL_SCOPES, SCOPE_READ, Principal

STATIC_PREFIX = "omk_"
ACCESS_PREFIX = "omt_"
REFRESH_PREFIX = "omr_"
TICKET_TTL = 600


def _norm(url: str) -> str:
    return url.rstrip("/")


class OdooOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, settings: Settings, keyring: Keyring, store: AsyncStore) -> None:
        self.s = settings
        self.store = store
        self._key_f = keyring.fernet("grant-key")
        self._ticket_f = keyring.fernet("login-ticket")
        self._redirects = [re.compile(p) for p in settings.allowed_redirects]

    # ------------------------------------------------------------------ clients (DCR)
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = await self.store.get_client(client_id)
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            if not any(p.fullmatch(str(uri)) for p in self._redirects):
                # The login page accepts an Odoo API key; only documented Claude callbacks may receive codes.
                raise RegistrationError("invalid_redirect_uri", "redirect_uri is not on this server's allowlist")
        # The scope on a DCR client is not the authorisation decision (the user makes that on the login page:
        # read always, write only if they tick it). Registering the full supported set keeps clients that omit
        # or under-declare `scope` working instead of failing /authorize with invalid_scope.
        client_info.scope = " ".join(ALL_SCOPES)
        await self.store.put_client(client_info.client_id or "", client_info.model_dump(mode="json"), self.s.max_clients)

    # ------------------------------------------------------------------ authorize -> /login
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and _norm(params.resource) != _norm(self.s.resource_url):
            raise AuthorizeError("invalid_target", "resource must be this MCP server's URL")
        scopes = list(params.scopes or [SCOPE_READ])
        unknown = [x for x in scopes if x not in ALL_SCOPES]
        if unknown:
            raise AuthorizeError("invalid_scope", "unsupported scope")
        if SCOPE_READ not in scopes:
            scopes.insert(0, SCOPE_READ)
        ticket = {
            "client_id": client.client_id,
            "client_name": (client.client_name or "an MCP client")[:80],
            "redirect_uri": str(params.redirect_uri),
            "explicit": params.redirect_uri_provided_explicitly,
            "state": params.state,
            "scopes": scopes,
            "challenge": params.code_challenge,
            "resource": _norm(self.s.resource_url),
            "csrf": new_secret("", 24),
            "exp": time.time() + TICKET_TTL,
        }
        return f"{self.s.public_url}/login?ticket={seal(self._ticket_f, json.dumps(ticket).encode())}"

    def open_ticket(self, token: str) -> dict[str, Any] | None:
        raw = unseal(self._ticket_f, token, ttl=TICKET_TTL)
        if raw is None:
            return None
        data = json.loads(raw)
        return data if data.get("exp", 0) > time.time() else None

    # ------------------------------------------------------------------ login completion
    async def complete_login(self, ticket: dict[str, Any], login: str, uid: int, api_key: str, granted: list[str]) -> str:
        """Persist the grant (API key encrypted) + a one-time code; return the client redirect URL."""
        from urllib.parse import urlencode

        gid = new_secret("g_", 18)
        await self.store.put_grant(gid, login, uid, seal(self._key_f, api_key.encode()), granted, ticket["client_id"])
        code = new_secret("omc_", 32)
        await self.store.put_code(
            sha256_hex(code), gid, ticket["client_id"], ticket["redirect_uri"], bool(ticket["explicit"]),
            ticket["challenge"], granted, ticket["resource"], time.time() + self.s.auth_code_ttl,
        )
        q = {"code": code, "iss": self.s.public_url}
        if ticket.get("state"):
            q["state"] = ticket["state"]
        sep = "&" if "?" in ticket["redirect_uri"] else "?"
        return ticket["redirect_uri"] + sep + urlencode(q)

    # ------------------------------------------------------------------ authorization code
    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        row = await self.store.peek_code(sha256_hex(authorization_code))
        if not row or row["client_id"] != client.client_id or row["expires"] < time.time():
            return None
        return AuthorizationCode(
            code=authorization_code, scopes=row["scopes"].split(), expires_at=row["expires"], client_id=row["client_id"],
            code_challenge=row["challenge"], redirect_uri=row["redirect_uri"],
            redirect_uri_provided_explicitly=bool(row["redirect_explicit"]), resource=row["resource"], subject=row["grant_id"],
        )

    async def _issue(self, grant_id: str, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        access, refresh = new_secret(ACCESS_PREFIX), new_secret(REFRESH_PREFIX)
        now = time.time()
        resource = resource or _norm(self.s.resource_url)
        await self.store.put_token(sha256_hex(access), "access", grant_id, client_id, scopes, resource, now + self.s.access_token_ttl)
        await self.store.put_token(sha256_hex(refresh), "refresh", grant_id, client_id, scopes, resource, now + self.s.refresh_token_ttl)
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=self.s.access_token_ttl, scope=" ".join(scopes), refresh_token=refresh)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        row = await self.store.pop_code(sha256_hex(authorization_code.code))  # atomic: one redemption only
        if not row:
            raise TokenError("invalid_grant", "authorization code already used or expired")
        await self.store.purge_expired()
        return await self._issue(row["grant_id"], row["client_id"], row["scopes"].split(), row["resource"])

    # ------------------------------------------------------------------ refresh (rotating, reuse-detecting)
    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        h = sha256_hex(refresh_token)
        row = await self.store.get_token(h, "refresh")
        if not row or row["client_id"] != client.client_id:
            return None
        if row["used"]:
            # A rotated refresh token was presented again: assume theft, kill the whole grant.
            await self.store.revoke_grant(row["grant_id"])
            await self.store.audit("refresh_reuse_detected", principal=None, status="revoked", detail={"grant": row["grant_id"]})
            return None
        if row["expires"] < time.time() or not await self.store.get_grant(row["grant_id"]):
            return None
        return RefreshToken(token=refresh_token, client_id=row["client_id"], scopes=row["scopes"].split(),
                            expires_at=int(row["expires"]), resource=row["resource"], subject=row["grant_id"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        granted = refresh_token.scopes
        if scopes and not set(scopes) <= set(granted):
            raise TokenError("invalid_scope", "cannot widen scope on refresh")
        await self.store.mark_token_used(sha256_hex(refresh_token.token))
        return await self._issue(refresh_token.subject or "", client.client_id or "", scopes or granted, refresh_token.resource)

    # ------------------------------------------------------------------ access tokens
    async def load_access_token(self, token: str) -> AccessToken | None:
        if token.startswith(STATIC_PREFIX):
            if not self.s.static_keys_enabled:
                return None
            row = await self.store.get_static_key(sha256_hex(token))
            if not row:
                return None
            return AccessToken(
                token=token, client_id="static-key", scopes=row["scopes"].split(),
                expires_at=int(row["expires"]) if row["expires"] else None, resource=_norm(self.s.resource_url),
                subject=row["login"], claims={"iss": self.s.public_url, "kind": "static", "key_hash": row["hash"], "label": row["label"]},
            )
        row = await self.store.get_token(sha256_hex(token), "access")
        if not row or row["expires"] < time.time():
            return None
        grant = await self.store.get_grant(row["grant_id"])
        if not grant:
            return None
        return AccessToken(
            token=token, client_id=row["client_id"], scopes=row["scopes"].split(), expires_at=int(row["expires"]),
            resource=row["resource"], subject=grant["login"],
            claims={"iss": self.s.public_url, "kind": "oauth", "grant_id": row["grant_id"]},
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        gid = (token.claims or {}).get("grant_id") if isinstance(token, AccessToken) else token.subject
        if gid:
            await self.store.revoke_grant(gid)  # also deletes the stored (encrypted) Odoo API key reference

    # ------------------------------------------------------------------ request-time resolution
    async def resolve_principal(self, at: AccessToken) -> Principal | None:
        """Map a verified bearer token to the Odoo credential that acts for it."""
        claims = at.claims or {}
        kf = self._key_f
        if claims.get("kind") == "static":
            row = await self.store.get_static_key(claims["key_hash"])
            if not row:
                return None
            raw = unseal(kf, row["enc_key"])
            if raw is None:
                return None
            return Principal(login=row["login"], uid=row["uid"], kind="static", scopes=frozenset(row["scopes"].split()),
                             credential=Credential(row["login"], raw.decode(), uid=row["uid"]), key_label=row["label"])
        grant = await self.store.get_grant(claims.get("grant_id", ""))
        if not grant:
            return None
        raw = unseal(kf, grant["enc_key"])
        if raw is None:
            return None
        return Principal(login=grant["login"], uid=grant["uid"], kind="oauth", scopes=frozenset(at.scopes),
                         credential=Credential(grant["login"], raw.decode(), uid=grant["uid"]), grant_id=grant["id"])

    # ------------------------------------------------------------------ admin (CLI)
    def encrypt_key(self, api_key: str) -> str:
        return seal(self._key_f, api_key.encode())

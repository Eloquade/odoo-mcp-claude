"""The browser step of the OAuth flow: the user proves they hold a dedicated Odoo user's API key.

This is the only page that ever receives an Odoo API key. Hardening:
* CSRF: double-submit - the sealed ticket carries a nonce that must equal a SameSite=Strict cookie,
* no caching, no referrer, no framing, no inline script (CSP ``default-src 'none'``),
* per-IP and per-login attempt limits (the page must not become an API-key oracle for Odoo),
* the key is never logged or echoed back; failures show one generic message,
* the redirect target was allowlisted at registration (see provider.register_client).
"""

from __future__ import annotations

import hmac
from urllib.parse import urlparse

from jinja2 import Environment, select_autoescape
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from ..config import Settings
from ..odoo import BackendFactory
from ..store import AsyncStore
from .enroll import EnrollmentRefused, preflight
from .principal import SCOPE_READ, SCOPE_WRITE, SlidingWindowLimiter
from .provider import OdooOAuthProvider

_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect Odoo</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#1f2328}
input[type=text],input[type=password]{width:100%;padding:.55rem;margin:.25rem 0 1rem;box-sizing:border-box;font:inherit}
button{padding:.6rem 1.2rem;font:inherit;cursor:pointer}.err{background:#ffebe9;border:1px solid #ff8182;padding:.6rem;border-radius:6px}
.box{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:.75rem;margin:1rem 0;font-size:.92rem}code{background:#eee;padding:0 .25rem}</style></head>
<body><h1>Connect Odoo to {{ client_name }}</h1>
<div class="box">After you sign in, <strong>{{ client_name }}</strong> will be sent back to
<code>{{ redirect_host }}</code>. It receives an access token, <em>never your Odoo API key</em>.</div>
{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}
<form method="post" action="/login" autocomplete="off">
<input type="hidden" name="ticket" value="{{ ticket }}">
<label>Odoo login of your dedicated MCP user<input type="text" name="login" required autocomplete="username" value="{{ login }}"></label>
<label>Odoo API key for that user<input type="password" name="api_key" required autocomplete="off"></label>
{% if wants_write %}<label><input type="checkbox" name="allow_write" value="1"> Allow changes (create/update records, with approval each time).
Leave unticked for read-only.</label>{% endif %}
<p><button type="submit">Connect</button></p></form>
<p class="box">Create the key in Odoo: your avatar &rsaquo; <em>My Profile</em> &rsaquo; <em>Account Security</em> &rsaquo; <em>New API Key</em>.
Odoo limits key lifetime (maximum 90 days by default), so you will reconnect when it expires.</p></body></html>"""

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_tmpl = _env.from_string(_PAGE)


def _headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    }


class LoginRoutes:
    def __init__(self, settings: Settings, provider: OdooOAuthProvider, factory: BackendFactory, store: AsyncStore) -> None:
        self.s, self.provider, self.factory, self.store = settings, provider, factory, store
        self.ip_limit = SlidingWindowLimiter(settings.login_attempts_per_ip, 300)
        self.login_limit = SlidingWindowLimiter(settings.login_attempts_per_login, 300)

    def _render(self, ticket_token: str, ticket: dict, *, error: str | None = None, login: str = "", status: int = 200) -> Response:
        html = _tmpl.render(
            client_name=ticket["client_name"], redirect_host=urlparse(ticket["redirect_uri"]).netloc, error=error,
            ticket=ticket_token, login=login, wants_write=True,
        )
        resp = HTMLResponse(html, status_code=status, headers=_headers())
        resp.set_cookie("omcp_csrf", ticket["csrf"], max_age=600, httponly=True, samesite="strict",
                        secure=self.s.public_url.startswith("https://"), path="/login")
        return resp

    async def get(self, request: Request) -> Response:
        token = request.query_params.get("ticket", "")
        ticket = self.provider.open_ticket(token)
        if not ticket:
            return HTMLResponse("This sign-in link expired. Start again from Claude.", status_code=400, headers=_headers())
        return self._render(token, ticket)

    async def post(self, request: Request) -> Response:
        form = await request.form()
        token = str(form.get("ticket", ""))
        ticket = self.provider.open_ticket(token)
        if not ticket:
            return HTMLResponse("This sign-in link expired. Start again from Claude.", status_code=400, headers=_headers())
        cookie = request.cookies.get("omcp_csrf", "")
        if not cookie or not hmac.compare_digest(cookie, ticket["csrf"]):
            await self.store.audit("login_csrf_failed", status="denied")
            return HTMLResponse("Request could not be verified. Start again from Claude.", status_code=400, headers=_headers())

        login = str(form.get("login", "")).strip()[:128]
        api_key = str(form.get("api_key", ""))
        ip = request.client.host if request.client else "?"
        if not (self.ip_limit.allow(ip) and self.login_limit.allow(login.lower())):
            await self.store.audit("login_rate_limited", principal=login or None, status="denied", detail={"ip": ip})
            return self._render(token, ticket, error="Too many attempts. Wait a few minutes.", login=login, status=429)

        try:
            enrolled = await preflight(self.s, self.factory, login, api_key)
        except EnrollmentRefused as exc:
            await self.store.audit("login_refused", principal=login or None, status="denied", detail={"ip": ip, "reason": exc.reason})
            return self._render(token, ticket, error=exc.reason, login=login, status=400)

        # Read is always granted; write is the user's explicit choice on this page (never inferred from the client's request).
        granted = [SCOPE_READ] + ([SCOPE_WRITE] if form.get("allow_write") else [])
        url = await self.provider.complete_login(ticket, enrolled.identity.login, enrolled.identity.uid, api_key, granted)
        await self.store.audit("login_ok", principal=f"oauth:{enrolled.identity.login}", status="ok",
                               detail={"ip": ip, "client": ticket["client_name"], "scopes": granted})
        resp = RedirectResponse(url, status_code=302, headers=_headers())
        resp.delete_cookie("omcp_csrf", path="/login")
        return resp

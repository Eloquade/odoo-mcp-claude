"""Shared integration harness: live server, OAuth driver, MCP client, DB snapshots."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import json
import re
import secrets
import socket
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import mcp_types as types
import uvicorn
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

import httpx2

from odoo_mcp.config import Settings
from odoo_mcp.server import build_app
from odoo_mcp.store import Store

ROOT = Path(__file__).resolve().parent.parent

# One switch selects the target: ODOO_TEST_SERIES=18 (XML-RPC, default) or 19 (JSON-2). Everything else derives from it.
SERIES = int(os.environ.get("ODOO_TEST_SERIES", "18"))
ODOO_PORT = {18: 18069, 19: 19069}[SERIES]
DBNAME = f"mcp{SERIES}"
BACKEND = {18: "xmlrpc", 19: "json2"}[SERIES]
STATE = ROOT / "testbed" / ".state"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class LiveServer:
    base: str
    settings: Settings
    store: Store
    thread: threading.Thread
    server: uvicorn.Server
    rt: Any

    @property
    def mcp_url(self) -> str:
        return f"{self.base}/mcp"

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def start_server(*, odoo_port: int = ODOO_PORT, db: str = DBNAME, backend: str = BACKEND, write_mode: str = "elicit", **over: Any) -> LiveServer:
    port = free_port()
    data = Path(tempfile.mkdtemp(prefix="odoomcp-test-"))
    over = {"register_per_hour": 100_000, **over}   # one test IP registers many clients; the limit has its own test
    settings = Settings(
        odoo_url=f"http://127.0.0.1:{odoo_port}", odoo_db=db, odoo_backend=backend, public_url=f"http://127.0.0.1:{port}",
        master_key="testbed-master-key-testbed-master-key-0000", data_dir=data, write_mode=write_mode, **over,
    )
    app, rt = build_app(settings)
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False, lifespan="on")
    server = uvicorn.Server(cfg)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("server did not start")
    return LiveServer(f"http://127.0.0.1:{port}", settings, Store(data / "state.db"), th, server, rt)


# --------------------------------------------------------------------------- OAuth driver (what Claude does)
def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


@dataclass
class Tokens:
    access: str
    refresh: str
    client_id: str
    raw: dict[str, Any] = field(default_factory=dict)


class OAuthFlow:
    def __init__(self, srv: LiveServer) -> None:
        self.srv = srv
        self.http = httpx.Client(base_url=srv.base, follow_redirects=False, timeout=20)

    def register(self, redirect: str = CLAUDE_CALLBACK) -> httpx.Response:
        return self.http.post("/register", json={
            "client_name": "Claude", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "token_endpoint_auth_method": "none"})

    def authorize_url(self, client_id: str, challenge: str, *, redirect: str = CLAUDE_CALLBACK, state: str = "st4te", resource: str | None = None, scope: str = "odoo.read odoo.write") -> str:
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect, "state": state, "code_challenge": challenge,
             "code_challenge_method": "S256", "scope": scope, "resource": resource or self.srv.mcp_url}
        r = self.http.get("/authorize?" + urlencode(q))
        assert r.status_code in (302, 307), (r.status_code, r.text)
        return r.headers["location"]

    def login_page(self, authorize_redirect: str) -> httpx.Response:
        return self.http.get(authorize_redirect)

    def submit_login(self, ticket: str, login: str, api_key: str, *, allow_write: bool = True, csrf: str | None = "auto") -> httpx.Response:
        data = {"ticket": ticket, "login": login, "api_key": api_key}
        if allow_write:
            data["allow_write"] = "1"
        cookies = {}
        if csrf == "auto":
            cookies = {"omcp_csrf": self.http.cookies.get("omcp_csrf") or ""}
        elif csrf:
            cookies = {"omcp_csrf": csrf}
        return self.http.post("/login", data=data, cookies=cookies)

    def token(self, **form: str) -> httpx.Response:
        return self.http.post("/token", data=form)

    def full(self, login: str, api_key: str, *, allow_write: bool = True, resource: str | None = None) -> Tokens:
        reg = self.register()
        assert reg.status_code in (200, 201), reg.text
        cid = reg.json()["client_id"]
        verifier, challenge = pkce()
        loc = self.authorize_url(cid, challenge, resource=resource)
        page = self.login_page(loc)
        assert page.status_code == 200, page.text
        ticket = parse_qs(urlparse(loc).query)["ticket"][0]
        resp = self.submit_login(ticket, login, api_key, allow_write=allow_write)
        assert resp.status_code == 302, resp.text[:300]
        q = parse_qs(urlparse(resp.headers["location"]).query)
        assert q["iss"] == [self.srv.settings.public_url] and q["state"] == ["st4te"]
        tr = self.token(grant_type="authorization_code", code=q["code"][0], redirect_uri=CLAUDE_CALLBACK, client_id=cid,
                        code_verifier=verifier, resource=self.srv.mcp_url)
        assert tr.status_code == 200, tr.text
        j = tr.json()
        return Tokens(j["access_token"], j["refresh_token"], cid, j)


# --------------------------------------------------------------------------- MCP client
ElicitHandler = Callable[[types.ElicitRequestParams], Awaitable[types.ElicitResult]]


@contextlib.asynccontextmanager
async def mcp_client(srv_or_url: LiveServer | str, access_token: str | None, *, elicit: ElicitHandler | None = None, mode: str = "auto", extra_headers: dict[str, str] | None = None):
    url = srv_or_url.mcp_url if isinstance(srv_or_url, LiveServer) else srv_or_url
    headers = dict(extra_headers or {})
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    async with httpx2.AsyncClient(headers=headers, timeout=60) as hc:
        cb = None
        if elicit is not None:
            async def cb(ctx, params):  # noqa: ANN001
                return await elicit(params)
        async with Client(streamable_http_client(url, http_client=hc), elicitation_callback=cb, mode=mode) as c:
            yield c


# --------------------------------------------------------------------------- DB snapshots (zero-write assertions)
TABLES = ["res_partner", "crm_lead", "sale_order", "sale_order_line", "product_template", "product_product", "account_move",
          "account_move_line", "mail_message", "res_users", "res_users_apikeys", "ir_attachment", "stock_move", "stock_quant", "project_task", "project_project", "account_analytic_line", "hr_employee"]


def db_connect(db: str = DBNAME, port: int = 15439):
    import psycopg

    return psycopg.connect(host="127.0.0.1", port=port, dbname=db, user="odoo", password="odoo-test-only", autocommit=True)


def snapshot(db: str = DBNAME, port: int = 15439) -> dict[str, str]:
    """Order-independent digest per table of (id, write_date or create_date) plus the row count."""
    out: dict[str, str] = {}
    with db_connect(db, port) as cn, cn.cursor() as cur:
        for t in TABLES:
            cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name=%s", (t,))
            cols = {r[0] for r in cur.fetchall()}
            if not cols:
                continue
            stamp = "write_date" if "write_date" in cols else ("create_date" if "create_date" in cols else "id")
            cur.execute(f"SELECT count(*), coalesce(md5(string_agg(id::text||':'||coalesce({stamp}::text,''), ',' ORDER BY id)),'') FROM {t}")
            n, h = cur.fetchone()
            out[t] = f"{n}:{h}"
    return out


def diff_snapshots(a: dict[str, str], b: dict[str, str]) -> list[str]:
    return sorted(t for t in a if a[t] != b.get(t))


def sql_value(query: str, params: tuple = (), db: str = DBNAME, port: int = 15439) -> Any:
    with db_connect(db, port) as cn, cn.cursor() as cur:
        cur.execute(query, params)
        row = cur.fetchone()
        return row[0] if row else None


def seed_state(series: int | None = None) -> dict[str, Any] | None:
    p = STATE / f"odoo{series or SERIES}.json"
    return json.loads(p.read_text()) if p.exists() else None


def tool_text(result: types.CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def tool_json(result: types.CallToolResult) -> Any:
    if result.structured_content is not None:
        return result.structured_content
    return json.loads(tool_text(result))

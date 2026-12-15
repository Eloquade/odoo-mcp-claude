import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from tests.harness import CLAUDE_CALLBACK, OAuthFlow, pkce

pytestmark = [pytest.mark.odoo]


def _login_ticket(f: OAuthFlow, client_id: str, challenge: str, **kw) -> str:
    loc = f.authorize_url(client_id, challenge, **kw)
    assert f.login_page(loc).status_code == 200
    return parse_qs(urlparse(loc).query)["ticket"][0]


def test_full_flow_issues_audience_bound_tokens(server, seed):
    t = OAuthFlow(server).full("mcp.sales", seed["keys"]["mcp.sales"])
    assert t.raw["token_type"].lower() == "bearer" and t.raw["expires_in"] == 3600
    assert "odoo.read" in t.raw["scope"] and "odoo.write" in t.raw["scope"]
    # opaque, and only hashes are stored
    assert t.access.startswith("omt_")
    rows = server.store._all("SELECT hash FROM tokens")
    assert t.access not in {r["hash"] for r in rows}


def test_registration_rejects_foreign_redirect(server):
    r = OAuthFlow(server).register("https://evil.example/cb")
    assert r.status_code == 400, r.text
    assert "redirect" in r.text


def test_registration_allows_loopback_for_claude_code(server):
    assert OAuthFlow(server).register("http://127.0.0.1:53211/callback").status_code in (200, 201)


def test_authorize_rejects_wrong_resource(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    _, ch = pkce()
    from urllib.parse import urlencode
    q = {"response_type": "code", "client_id": cid, "redirect_uri": CLAUDE_CALLBACK, "state": "s", "code_challenge": ch,
         "code_challenge_method": "S256", "resource": "https://other.example/mcp"}
    r = f.http.get("/authorize?" + urlencode(q))
    assert r.status_code in (302, 400)
    assert "invalid_target" in (r.headers.get("location", "") + r.text)


def test_pkce_required_and_verified(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    verifier, ch = pkce()
    ticket = _login_ticket(f, cid, ch)
    resp = f.submit_login(ticket, "mcp.sales", seed["keys"]["mcp.sales"])
    code = parse_qs(urlparse(resp.headers["location"]).query)["code"][0]
    bad = f.token(grant_type="authorization_code", code=code, redirect_uri=CLAUDE_CALLBACK, client_id=cid, code_verifier="x" * 50, resource=server.mcp_url)
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"


def test_code_is_single_use(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    verifier, ch = pkce()
    ticket = _login_ticket(f, cid, ch)
    resp = f.submit_login(ticket, "mcp.sales", seed["keys"]["mcp.sales"])
    code = parse_qs(urlparse(resp.headers["location"]).query)["code"][0]
    form = dict(grant_type="authorization_code", code=code, redirect_uri=CLAUDE_CALLBACK, client_id=cid, code_verifier=verifier, resource=server.mcp_url)
    assert f.token(**form).status_code == 200
    assert f.token(**form).status_code == 400


@pytest.mark.parametrize("login,key,why", [
    ("mcp.admin", "mcp.admin", "administrator"),
    ("joe.regular", "joe.regular", "dedicated"),
    ("mcp.sales", "mcp.noaccess", "login"),          # valid key, but for a different user
    ("mcp.sales", "mcp.sales:expired", ""),           # expired key
])
def test_login_refusals(server, seed, login, key, why):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    _, ch = pkce()
    ticket = _login_ticket(f, cid, ch)
    r = f.submit_login(ticket, login, seed["keys"][key])
    assert r.status_code == 400 and "role=\"alert\"" in r.text, r.text[:400]
    assert "location" not in r.headers
    assert seed["keys"][key] not in r.text  # never echoed back
    if why:
        assert why in r.text.lower()


def test_login_refused_for_garbage_key(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    _, ch = pkce()
    r = f.submit_login(_login_ticket(f, cid, ch), "mcp.sales", "0" * 40)
    assert r.status_code == 400


def test_csrf_cookie_required(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    _, ch = pkce()
    ticket = _login_ticket(f, cid, ch)
    f.http.cookies.clear()
    r = f.submit_login(ticket, "mcp.sales", seed["keys"]["mcp.sales"], csrf=None)
    assert r.status_code == 400


def test_forged_ticket_rejected(server):
    f = OAuthFlow(server)
    assert f.http.get("/login?ticket=garbage").status_code == 400


def test_login_page_headers_are_hardened(server, seed):
    f = OAuthFlow(server)
    cid = f.register().json()["client_id"]
    _, ch = pkce()
    loc = f.authorize_url(cid, ch)
    r = f.login_page(loc)
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "claude.ai" in r.text  # shows where the user is being sent


def test_refresh_rotates_and_reuse_revokes_grant(server, seed):
    f = OAuthFlow(server)
    t = f.full("mcp.sales", seed["keys"]["mcp.sales"])
    r1 = f.token(grant_type="refresh_token", refresh_token=t.refresh, client_id=t.client_id)
    assert r1.status_code == 200 and r1.json()["refresh_token"] != t.refresh
    # replaying the OLD refresh token = theft signal: it fails AND kills the grant
    assert f.token(grant_type="refresh_token", refresh_token=t.refresh, client_id=t.client_id).status_code == 400
    r3 = f.token(grant_type="refresh_token", refresh_token=r1.json()["refresh_token"], client_id=t.client_id)
    assert r3.status_code == 400
    ev = [r["event"] for r in server.store.audit_rows(20)]
    assert "refresh_reuse_detected" in ev


def test_refresh_cannot_widen_scope(server, seed):
    f = OAuthFlow(server)
    t = f.full("mcp.sales", seed["keys"]["mcp.sales"], allow_write=False)
    assert "odoo.write" not in t.raw["scope"]
    r = f.token(grant_type="refresh_token", refresh_token=t.refresh, client_id=t.client_id, scope="odoo.read odoo.write")
    assert r.status_code == 400


def test_client_registration_is_rate_limited_per_ip(seed, caplog):
    from tests.harness import start_server
    srv = start_server(register_per_hour=3)
    try:
        f = OAuthFlow(srv)
        codes = [f.register().status_code for _ in range(5)]
        assert codes[:3] == [201, 201, 201] or codes[:3] == [200, 200, 200], codes
        assert codes[3:] == [429, 429], codes
        assert any(r["event"] == "register_rate_limited" for r in srv.store.audit_rows(20))
    finally:
        srv.stop()


def test_token_only_mode_warns_loudly(caplog):
    import logging
    from tests.harness import start_server
    caplog.set_level(logging.WARNING, logger="odoo_mcp")
    srv = start_server(write_mode="token_only")
    try:
        assert any("token_only" in r.getMessage() and "WITHOUT a human approval" in r.getMessage() for r in caplog.records)
    finally:
        srv.stop()


def test_login_is_rate_limited(seed):
    from tests.harness import start_server
    srv = start_server(login_attempts_per_login=3, login_attempts_per_ip=50)
    try:
        f = OAuthFlow(srv)
        cid = f.register().json()["client_id"]
        _, ch = pkce()
        ticket = _login_ticket(f, cid, ch)
        codes = [f.submit_login(ticket, "mcp.sales", "0" * 40).status_code for _ in range(5)]
        assert codes[:3] == [400, 400, 400] and codes[3:] == [429, 429]
        # and even the CORRECT key is refused while locked out: the limiter must not become an oracle
        assert f.submit_login(ticket, "mcp.sales", seed["keys"]["mcp.sales"]).status_code == 429
    finally:
        srv.stop()


async def test_key_revoked_in_odoo_mid_session_kills_the_grant(server, seed):
    """Key rotation / revocation path. Odoo stops accepting the stored key (simulated by replacing the stored credential
    with one Odoo rejects: Odoo's reply is identical for revoked, expired and unknown keys, see the json2/xmlrpc probes).
    Expected: the in-flight call fails with a clean message, the grant is revoked, the NEXT request is a 401 so Claude
    restarts sign-in, and the refresh token cannot resurrect it."""
    from tests.harness import mcp_client, tool_text
    from odoo_mcp.crypto import Keyring, seal

    f = OAuthFlow(server)
    t = f.full("mcp.sales", seed["keys"]["mcp.sales"])
    async with mcp_client(server, t.access) as c:
        assert "mcp.sales" in tool_text(await c.call_tool("odoo_whoami", {}))

    # this test's own grant = the newest one (earlier tests in the module leave other unrevoked grants for the same login)
    gid = server.store._one("SELECT id FROM grants WHERE login=? AND revoked=0 ORDER BY created_at DESC", ("mcp.sales",))["id"]
    bogus = seal(Keyring(server.settings.master_key).fernet("grant-key"), b"0" * 40)
    server.store._exec("UPDATE grants SET enc_key=? WHERE id=?", (bogus, gid))

    async with mcp_client(server, t.access) as c:
        r = await c.call_tool("odoo_whoami", {})
    assert r.is_error and "credentials" in tool_text(r).lower()
    assert "0000" not in tool_text(r)                                            # the key never echoes back
    assert server.store._one("SELECT revoked FROM grants WHERE id=?", (gid,))["revoked"] == 1

    http = httpx.Client(base_url=server.base, timeout=20)
    resp = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Authorization": f"Bearer {t.access}", "Accept": "application/json, text/event-stream"})
    assert resp.status_code == 401 and "resource_metadata" in resp.headers.get("www-authenticate", "")
    assert f.token(grant_type="refresh_token", refresh_token=t.refresh, client_id=t.client_id).status_code == 400
    ev = [r["event"] for r in server.store.audit_rows()]
    assert "tool_call" in ev
    assert any(r["status"] == "odoo_auth_failed" or "auth" in str(r["status"]) for r in server.store.audit_rows() if r["event"] == "tool_call")


async def test_no_secret_ever_reaches_the_audit_log_or_logger(server, seed, caplog):
    """The Odoo API key, access/refresh tokens and a mistyped key must not appear in any audit row or log line."""
    import logging
    from tests.harness import mcp_client

    caplog.set_level(logging.DEBUG)
    good = seed["keys"]["mcp.sales"]
    typo = "deadbeef" * 5
    f = OAuthFlow(server)
    reg = f.register().json()
    verifier, challenge = pkce()
    page = f.login_page(f.authorize_url(reg["client_id"], challenge))
    assert page.status_code == 200
    # a wrong key on the login page (must be refused and must not be logged)
    bad = OAuthFlow(server)
    try:
        bad.full("mcp.sales", typo)
    except AssertionError:
        pass
    t = OAuthFlow(server).full("mcp.sales", good)
    async with mcp_client(server, t.access) as c:
        await c.call_tool("odoo_whoami", {})
        await c.call_tool("find_partners", {"query": "x" * 300, "limit": 2})
        await c.call_tool("odoo_query", {"model": "res.partner", "domain": [["password", "=", good]]})   # secret-looking arg, rejected
    # server-side output only: the test's own MCP/HTTP client libraries log what *they* send, which is not the server's doing
    server_logs = [r for r in caplog.records if not r.name.startswith(("mcp.client", "httpx", "httpcore", "asyncio"))]
    dump = json.dumps(server.store.audit_rows(500), default=str) + "\n".join(r.getMessage() for r in server_logs)
    for name, secret in (("odoo key", good), ("typo key", typo), ("access token", t.access), ("refresh token", t.refresh)):
        if secret in dump:
            rows = [(r["event"], r["tool"]) for r in server.store.audit_rows(500) if secret in json.dumps(r, default=str)]
            logs = [f"{r.name}: {r.getMessage()[:200].replace(secret, '<SECRET>')}" for r in server_logs if secret in r.getMessage()]
            pytest.fail(f"{name} leaked. audit rows: {rows}; log lines: {logs[:5]}")
    # nothing in the database at rest either: the key is only present encrypted, tokens only hashed
    tables = server.store._all("SELECT name FROM sqlite_master WHERE type='table'")
    blob = ""
    for tbl in tables:
        for row in server.store._all(f"SELECT * FROM {tbl['name']}"):
            blob += json.dumps([str(v) for v in dict(row).values()])
    for secret in (good, t.access, t.refresh):
        assert secret not in blob, "secret stored in clear text"

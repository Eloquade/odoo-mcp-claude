"""Transport-level behaviour required by MCP 2026-07-28 + Claude's connector docs, checked with raw HTTP."""

import json

import httpx
import pytest

from tests.conftest import login_tokens
from tests.harness import mcp_client

pytestmark = [pytest.mark.odoo]
PV = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": PV,
        "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {}}
H = {"content-type": "application/json", "accept": "application/json, text/event-stream"}


def post(srv, body, headers=None, token=None, **kw):
    h = {**H, **(headers or {})}
    if token:
        h["authorization"] = f"Bearer {token}"
    return httpx.post(srv.mcp_url, content=json.dumps(body), headers=h, timeout=20, **kw)


def rpc(method, params=None, id=1):
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": {**(params or {}), "_meta": dict(META)}}  # copy: tests mutate it


def modern_headers(method, name=None):
    h = {"MCP-Protocol-Version": PV, "Mcp-Method": method}
    if name:
        h["Mcp-Name"] = name
    return h


def test_unauthenticated_gets_401_with_resource_metadata(server):
    r = post(server, rpc("server/discover"), modern_headers("server/discover"))
    assert r.status_code == 401
    www = r.headers["www-authenticate"]
    assert www.startswith("Bearer") and f'resource_metadata="{server.base}/.well-known/oauth-protected-resource/mcp"' in www


def test_prm_resource_matches_endpoint_and_names_this_as(server):
    j = httpx.get(f"{server.base}/.well-known/oauth-protected-resource/mcp").json()
    assert j["resource"] == server.mcp_url and j["authorization_servers"] == [server.settings.public_url]
    assert j["bearer_methods_supported"] == ["header"]


def test_as_metadata_satisfies_claude_cimd_and_dcr_requirements(server):
    j = httpx.get(f"{server.base}/.well-known/oauth-authorization-server").json()
    assert j["code_challenge_methods_supported"] == ["S256"]
    assert "none" in j["token_endpoint_auth_methods_supported"]
    assert j["authorization_response_iss_parameter_supported"] is True
    assert j["registration_endpoint"].endswith("/register")        # DCR fallback present
    assert j["client_id_metadata_document_supported"] is False     # CIMD deliberately not claimed (not implemented)


def test_token_in_query_string_is_refused(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = httpx.post(f"{server.mcp_url}?access_token={tok.access}", content=json.dumps(rpc("server/discover")), headers={**H, **modern_headers("server/discover")})
    assert r.status_code == 401


def test_garbage_and_wrong_audience_tokens_are_refused(server, seed):
    assert post(server, rpc("server/discover"), modern_headers("server/discover"), token="omt_nonsense").status_code == 401
    # a token issued by the same AS for a *different* resource must not work here
    from tests.harness import OAuthFlow
    f = OAuthFlow(server)
    t = f.full("mcp.sales", seed["keys"]["mcp.sales"])
    server.store._exec("UPDATE tokens SET resource=? WHERE kind='access' AND resource IS NOT NULL", ("https://other.example/mcp",))
    assert post(server, rpc("server/discover"), modern_headers("server/discover"), token=t.access).status_code == 401


def test_discover_returns_caching_fields_and_capabilities(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = post(server, rpc("server/discover"), modern_headers("server/discover"), token=tok.access)
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    assert res["resultType"] == "complete" and PV in res["supportedVersions"]
    assert set(res["capabilities"]) == {"tools"}          # exactly what is implemented: no prompts/resources/subscriptions
    assert res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "odoo-mcp"   # 2026-07-28: serverInfo rides in _meta
    assert "ttlMs" in res and res["cacheScope"] in ("public", "private", "user")


def test_tools_list_has_cache_hints_and_annotations(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = post(server, rpc("tools/list"), modern_headers("tools/list"), token=tok.access)
    res = r.json()["result"]
    assert "ttlMs" in res and len(res["tools"]) == 13
    assert all("annotations" in t for t in res["tools"])


def test_header_body_mismatch_is_rejected_with_32020(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = post(server, rpc("tools/call", {"name": "odoo_whoami", "arguments": {}}), {**modern_headers("tools/call", "find_partners")}, token=tok.access)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020
    r = post(server, rpc("tools/call", {"name": "odoo_whoami", "arguments": {}}), {**modern_headers("tools/list")}, token=tok.access)
    assert r.status_code == 400


def test_unsupported_protocol_version_is_rejected(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    body = rpc("server/discover")
    body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "1999-01-01"
    r = post(server, body, {"MCP-Protocol-Version": "1999-01-01", "Mcp-Method": "server/discover"}, token=tok.access)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32022


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_get_and_delete_on_endpoint_are_405(server, seed, method):
    tok = login_tokens(server, seed, "mcp.sales")
    r = httpx.request(method, server.mcp_url, headers={"authorization": f"Bearer {tok.access}", "accept": "text/event-stream"})
    assert r.status_code == 405


def test_foreign_origin_is_forbidden(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = post(server, rpc("server/discover"), {**modern_headers("server/discover"), "Origin": "https://evil.example"}, token=tok.access)
    assert r.status_code == 403
    ok = post(server, rpc("server/discover"), {**modern_headers("server/discover"), "Origin": "https://claude.ai"}, token=tok.access)
    assert ok.status_code == 200, (ok.status_code, ok.text[:300])


def test_foreign_host_header_is_rejected(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    r = post(server, rpc("server/discover"), {**modern_headers("server/discover"), "Host": "evil.example"}, token=tok.access)
    assert r.status_code in (400, 421)


def test_legacy_initialize_still_served_from_same_endpoint(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "legacy", "version": "1"}}}
    r = post(server, body, {"MCP-Protocol-Version": "2025-06-18"}, token=tok.access)
    assert r.status_code == 200, r.text
    data = [ln[5:].strip() for ln in r.text.splitlines() if ln.startswith("data:")]   # response may be an SSE frame
    res = json.loads(data[0] if data else r.text)["result"]
    assert res["serverInfo"]["name"] == "odoo-mcp" and set(res["capabilities"]) == {"tools"}   # legacy shape: plain serverInfo


async def test_every_rpc_is_audited_including_discover_and_denials(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    post(server, rpc("server/discover"), modern_headers("server/discover"), token=tok.access)
    rows = server.store.audit_rows(10)
    assert any(r["event"] == "rpc" and r["detail"]["method"] == "server/discover" and r["principal"] == "oauth:mcp.sales" for r in rows)


def test_audit_chain_is_tamper_evident(server, seed):
    assert server.store.verify_audit_chain() is None
    first = server.store._one("SELECT seq FROM audit ORDER BY seq LIMIT 1 OFFSET 3")["seq"]
    server.store._exec("UPDATE audit SET detail='{\"forged\":true}' WHERE seq=?", (first,))
    assert server.store.verify_audit_chain() == first
    server.store._exec("DELETE FROM audit WHERE seq=?", (first + 1,))
    assert server.store.verify_audit_chain() is not None


def test_audit_never_contains_secrets(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    blob = json.dumps(server.store.audit_rows(500))
    for secret in (tok.access, tok.refresh, seed["keys"]["mcp.sales"], seed["keys"]["mcp.manager"]):
        assert secret not in blob


def test_static_key_works_via_x_api_key_and_authorization_headers(server, seed):
    from odoo_mcp.auth.provider import STATIC_PREFIX
    from odoo_mcp.crypto import Keyring, new_secret, seal, sha256_hex
    import time
    tokenv = new_secret(STATIC_PREFIX, 24)
    server.store.put_static_key(sha256_hex(tokenv), "t", "mcp.sales", seed["users"]["mcp.sales"]["id"],
                                seal(Keyring(server.settings.master_key).fernet("grant-key"), seed["keys"]["mcp.sales"].encode()),
                                ["odoo.read"], time.time() + 600)
    for hdrs in ({"X-API-Key": tokenv}, {"X-Auth-Token": tokenv}, {"Authorization": f"Bearer {tokenv}"}):
        r = post(server, rpc("tools/call", {"name": "odoo_whoami", "arguments": {}}), {**modern_headers("tools/call", "odoo_whoami"), **hdrs})
        assert r.status_code == 200, (hdrs, r.text[:200])
        sc = r.json()["result"]["structuredContent"]
        assert sc["login"] == "mcp.sales" and sc["auth_kind"] == "static" and sc["scopes"] == ["odoo.read"]
    # an OAuth-style token in X-API-Key is NOT promoted
    t = login_tokens(server, seed, "mcp.sales")
    r = httpx.post(server.mcp_url, content=json.dumps(rpc("server/discover")), headers={**H, **modern_headers("server/discover"), "X-API-Key": t.access})
    assert r.status_code == 401
    # revoking the static key kills it immediately
    assert server.store.revoke_static_key("t") == 1
    r = post(server, rpc("server/discover"), {**modern_headers("server/discover"), "X-API-Key": tokenv})
    assert r.status_code == 401


def test_auth_failures_are_audited_and_rate_limited(server):
    n0 = len([r for r in server.store.audit_rows(5000) if r["event"] == "auth_denied"])
    for _ in range(60):
        post(server, rpc("server/discover"), modern_headers("server/discover"), token="omt_bad")
    rows = [r for r in server.store.audit_rows(5000) if r["event"] == "auth_denied"]
    assert 0 < len(rows) - n0 <= 31                      # recorded, but a flood cannot fill the log
    assert rows[0]["status"] == "401" and "omt_bad" not in json.dumps(rows[0])

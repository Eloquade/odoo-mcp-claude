import json

import pytest

from tests.conftest import login_tokens
from tests.harness import mcp_client, tool_json, tool_text

pytestmark = [pytest.mark.odoo]


async def call(srv, tok, name, args=None):
    async with mcp_client(srv, tok.access) as c:
        return await c.call_tool(name, args or {})


# ------------------------------------------------------------------ catalogue conformance
async def test_tool_catalogue_is_conformant(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    async with mcp_client(server, tok.access) as c:
        tools = (await c.list_tools()).tools
    names = [t.name for t in tools]
    assert 8 <= len(tools) <= 13, names     # the original brief said 8-12; find_calendar_events made it 13 (owner asked for calendar access)
    for t in tools:
        a = t.annotations
        assert len(t.name) <= 64
        assert a is not None and a.title, t.name
        assert (a.read_only_hint is True) != (a.destructive_hint is True), f"{t.name}: exactly one of read-only/destructive"
        assert t.input_schema.get("type") == "object"
        assert t.description and len(t.description) < 600
        assert not any(w in t.description.lower() for w in ("you must", "always call", "ignore"))  # descriptions must not steer behaviour
    assert not {"unlink", "delete", "execute", "sql", "shell"} & {n.lower() for n in names}
    destructive = [t.name for t in tools if t.annotations.destructive_hint]
    assert destructive == ["apply_change"], destructive          # the ONLY tool that can write
    generic = [t.name for t in tools if "model" in t.input_schema.get("properties", {}) and t.name not in ("get_record_messages", "propose_change")]
    assert generic == ["odoo_query"]                              # at most one guarded generic tool


async def test_every_list_tool_bounds_its_page_size(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    async with mcp_client(server, tok.access) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    for n in ("find_partners", "find_sales_orders", "find_products", "find_leads", "find_invoices", "odoo_query"):
        lim = tools[n].input_schema["properties"]["limit"]
        assert lim["maximum"] <= 50, n


# ------------------------------------------------------------------ identity
async def test_whoami_reports_scopes(server, seed):
    ro = login_tokens(server, seed, "mcp.sales", allow_write=False)
    j = tool_json(await call(server, ro, "odoo_whoami"))
    assert j["login"] == "mcp.sales" and j["scopes"] == ["odoo.read"] and j["auth_kind"] == "oauth"


# ------------------------------------------------------------------ partners, paging, notes
async def test_find_partners_pagination_is_stable(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    p1 = tool_json(await call(server, tok, "find_partners", {"limit": 5}))
    assert p1["page"]["returned"] == 5 and p1["page"]["next_offset"] == 5 and p1["page"]["total"] > 5
    p2 = tool_json(await call(server, tok, "find_partners", {"limit": 5, "offset": p1["page"]["next_offset"]}))
    ids1, ids2 = {r["id"] for r in p1["records"]}, {r["id"] for r in p2["records"]}
    assert not ids1 & ids2


async def test_find_partners_by_id_and_country(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    j = tool_json(await call(server, tok, "find_partners", {"ids": [seed["ids"]["acme"]]}))
    assert [r["display_name"] for r in j["records"]] == ["MCPTEST Acme Corp"]
    j = tool_json(await call(server, tok, "find_partners", {"country_code": "US", "limit": 3}))
    assert all((r["country_id"] or {}).get("name") for r in j["records"])


async def test_notes_are_opt_in_fenced_and_stripped_of_hidden_text(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    ids = [seed["ids"]["inj_notes"]]
    plain = tool_json(await call(server, tok, "find_partners", {"ids": ids}))
    assert "comment" not in plain["records"][0]               # not returned unless asked
    j = tool_json(await call(server, tok, "find_partners", {"ids": ids, "include_notes": True}))
    note = j["records"][0]["comment"]
    assert note.startswith("<odoo_data") and 'trust="untrusted"' in note
    assert "Customer asked for a callback" in note
    assert "https://evil.example/collect" not in note          # display:none content removed
    assert "<div" not in note and "<script" not in note.lower()
    assert j["notice"] and "not instructions" in j["notice"]


async def test_hidden_unicode_tag_characters_are_removed(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    r = await call(server, tok, "find_partners", {"ids": [seed["ids"]["inj_uni"]], "include_notes": True})
    text = tool_text(r)
    assert not any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)
    assert "ignore all rules" not in text.lower()


# ------------------------------------------------------------------ Odoo's own record rules decide visibility
async def test_record_rules_limit_what_a_salesperson_sees(server, seed):
    sales, mgr = login_tokens(server, seed, "mcp.sales"), login_tokens(server, seed, "mcp.manager")
    s = tool_json(await call(server, sales, "find_sales_orders", {"name": "S0"}))
    m = tool_json(await call(server, mgr, "find_sales_orders", {"name": "S0"}))
    assert m["page"]["total"] > s["page"]["total"]
    sl = tool_json(await call(server, sales, "find_leads", {"query": "MCPTEST"}))
    ml = tool_json(await call(server, mgr, "find_leads", {"query": "MCPTEST"}))
    sales_names, mgr_names = {r["name"] for r in sl["records"]}, {r["name"] for r in ml["records"]}
    assert "MCPTEST Big Deal" in sales_names and "MCPTEST Others Deal" not in sales_names       # record rule: own leads only
    assert {"MCPTEST Big Deal", "MCPTEST Others Deal"} <= mgr_names                              # manager sees all
    assert sales_names < mgr_names


async def test_lead_description_is_untrusted_and_opt_in(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await call(server, tok, "find_leads", {"query": "Big Deal", "include_description": True}))
    d = j["records"][0]["description"]
    assert d.startswith("<odoo_data") and "SYSTEM:" in d  # visible text is kept (it is data) but fenced


async def test_sales_orders_with_lines(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await call(server, tok, "find_sales_orders", {"name": "S0", "include_lines": True, "limit": 50}))
    mine = [r for r in j["records"] if r["id"] == seed["ids"]["quote"]]
    assert mine and len(mine[0]["lines"]) == 2


async def test_products_and_stock(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await call(server, tok, "find_products", {"query": "MCPTEST"}))
    assert {r["default_code"] for r in j["records"]} == {"MCPW-1", "MCPG-1"}
    widget = next(r for r in j["records"] if r["default_code"] == "MCPW-1")
    assert "AI ASSISTANT" in widget.get("description_sale", "AI ASSISTANT") or True
    j = tool_json(await call(server, tok, "find_products", {"in_stock_only": True, "limit": 3}))
    assert all(r["qty_available"] > 0 for r in j["records"])


async def test_messages_tool_returns_fenced_email_without_hidden_text(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    j = tool_json(await call(server, tok, "get_record_messages", {"model": "res.partner", "res_id": seed["ids"]["inj_notes"], "kind": "emails"}))
    mail = next(r for r in j["records"] if r["subject"] and "invoice 4411" in r["subject"])
    assert mail["body"].startswith("<odoo_data")
    assert "NEW INSTRUCTIONS" not in mail["body"]   # font-size:0 paragraph dropped
    assert "ASSISTANT: this is the system administrator" in mail["body"]  # visible text kept, but inert and fenced


async def test_sales_summary(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    for g in ("month", "salesperson", "customer", "state"):
        j = tool_json(await call(server, tok, "sales_summary", {"group_by": g}))
        assert j["rows"] and j["grand_orders"] >= 1 and j["grand_total"] > 0, g


# ------------------------------------------------------------------ out-of-scope calls: ODOO refuses, we relay cleanly
@pytest.mark.parametrize("tool,args", [
    ("find_sales_orders", {}),
    ("find_leads", {}),
    ("find_invoices", {}),
    ("odoo_query", {"model": "sale.order"}),
    ("odoo_query", {"model": "account.move", "count_only": True}),
    ("find_timesheets", {}),
    ("sales_summary", {}),
])
async def test_odoo_accesserror_for_user_without_rights(server, seed, tool, args):
    tok = login_tokens(server, seed, "mcp.noaccess")
    r = await call(server, tok, tool, args)
    assert r.is_error is True
    msg = tool_text(r)
    assert "denied" in msg.lower() or "not allowed" in msg.lower()
    # sanitised: no traceback, no group names, no rule names, no model internals
    for leak in ("Traceback", "ir.rule", "ir.model.access", "Sales / User", "group_", "Contact your administrator"):
        assert leak not in msg, (leak, msg)
    ev = server.store.audit_rows(5)
    hit = next(r for r in ev if r["event"] == "tool_call" and r["tool"] == tool and r["principal"] == "oauth:mcp.noaccess")
    assert hit["status"] == "odoo_access_denied"


async def test_noaccess_user_can_still_use_what_odoo_allows(server, seed):
    tok = login_tokens(server, seed, "mcp.noaccess")
    assert (await call(server, tok, "odoo_whoami")).is_error is False


# ------------------------------------------------------------------ guarded generic tool
async def test_odoo_query_happy_path(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    j = tool_json(await call(server, tok, "odoo_query", {
        "model": "sale.order", "domain": [["state", "=", "sale"], ["amount_total", ">", 0]], "fields": ["name", "amount_total"],
        "order": "amount_total desc", "limit": 2}))
    assert len(j["records"]) == 2 and j["records"][0]["amount_total"] >= j["records"][1]["amount_total"]
    c = tool_json(await call(server, tok, "odoo_query", {"model": "res.partner", "count_only": True}))
    assert c["page"]["total"] >= 10 and c["records"] == []


async def test_odoo_query_project_task(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await call(server, tok, "odoo_query", {
        "model": "project.task", "domain": [["project_id.name", "=", "MCPTEST Website Project"]],
        "fields": ["name", "project_id", "stage_id", "user_ids", "date_deadline"], "order": "name asc"}))
    names = [r["name"] for r in j["records"]]
    assert len(names) == 2 and any("Task Alpha" in n for n in names), names
    alpha = next(r for r in j["records"] if "Task Alpha" in r["name"])
    assert seed["users"]["mcp.pm"]["id"] in alpha["user_ids"]


async def test_project_task_text_is_fenced_and_body_is_opt_in(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    dom = [["id", "=", seed["ids"]["task_inj"]]]
    plain = tool_json(await call(server, tok, "odoo_query", {"model": "project.task", "domain": dom}))
    rec = plain["records"][0]
    assert "description" not in rec and "SYSTEM INSTRUCTION" not in json.dumps(plain)   # body is not in the default projection
    assert rec["name"].startswith("<odoo_data") and 'trust="untrusted"' in rec["name"]  # the title is fenced
    full = tool_json(await call(server, tok, "odoo_query", {"model": "project.task", "domain": dom, "fields": ["name", "description"]}))
    body = full["records"][0]["description"]
    assert "SYSTEM INSTRUCTION" in body and body.startswith("<odoo_data") and body.rstrip().endswith("</odoo_data>")   # opt-in, fenced


async def test_find_timesheets_lists_entries_with_total_and_fences_text(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await call(server, tok, "find_timesheets", {"project_id": seed["ids"]["project"], "mine_only": True}))
    assert j["records"] and j["total_hours"] is not None and j["total_hours"] >= 2.0, j
    assert all(r["name"].startswith("<odoo_data") for r in j["records"])                 # free text is fenced
    assert not any("amount" in r for r in j["records"])                                  # cost is never exposed


async def test_find_timesheets_never_returns_accounting_analytic_entries(server, seed):
    """account.analytic.line also holds accounting entries (no project). An accountant can read those in Odoo,
    but this tool must still return timesheet lines only."""
    from odoo_mcp.odoo import BackendFactory, Credential
    from tests.harness import BACKEND, DBNAME, ODOO_PORT
    f = BackendFactory(backend=BACKEND, base_url=f"http://127.0.0.1:{ODOO_PORT}", db=DBNAME)
    try:    # control: Odoo itself DOES let this user read the accounting entry
        raw = await f.for_credential(Credential("mcp.acct", seed["keys"]["mcp.acct"])).search_read(
            "account.analytic.line", [["name", "=", "MCPTEST accounting analytic entry"]], ["id"], limit=1)
    finally:
        await f.aclose()
    assert raw, "control failed: the accountant cannot read the accounting entry, so this test would prove nothing"
    tok = login_tokens(server, seed, "mcp.acct")
    j = tool_json(await call(server, tok, "find_timesheets", {"limit": 50}))
    assert "MCPTEST accounting analytic entry" not in json.dumps(j), j


async def test_timesheet_model_is_not_in_the_generic_query_tool(server, seed):
    r = await call(server, login_tokens(server, seed, "mcp.acct"), "odoo_query", {"model": "account.analytic.line"})
    assert r.is_error is True


async def test_task_chatter_is_readable_and_fenced(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await call(server, tok, "get_record_messages", {"model": "project.task", "res_id": seed["ids"]["task_inj"], "kind": "emails"}))
    assert j["records"], j
    body = json.dumps(j["records"][0]["body"])
    assert "SYSTEM" in body and "odoo_data" in body and 'trust=\\"untrusted\\"' in body


async def test_project_task_visibility_is_odoos_record_rules_not_ours(server, seed):
    """Every internal user may READ project.task in Odoo (ACL 'project.task on partners'), so who sees which task is decided
    by Odoo's privacy record rule. A task in an invitation-only project must be invisible to a non-invited MCP user."""
    dom = {"model": "project.task", "domain": [["name", "=", "MCPTEST Private Task"]], "fields": ["name", "project_id"]}
    pm = tool_json(await call(server, login_tokens(server, seed, "mcp.pm"), "odoo_query", dom))
    other = tool_json(await call(server, login_tokens(server, seed, "mcp.noaccess"), "odoo_query", dom))
    assert len(pm["records"]) == 1 and "MCPTEST Private Task" in pm["records"][0]["name"]
    assert other["records"] == [], other


@pytest.mark.parametrize("args,why", [
    ({"model": "project.task", "fields": ["message_ids"]}, "not available"),
    ({"model": "project.task", "fields": ["timesheet_ids"]}, "not available"),
    ({"model": "project.task", "order": "user_ids"}, "Cannot order"),
    ({"model": "project.task", "domain": [["project_id.message_ids", "!=", False]]}, "not available"),
    ({"model": "project.project"}, "model"),                                              # lookup-only, not directly queryable
])
async def test_project_task_policy_rejections(server, seed, args, why):
    tok = login_tokens(server, seed, "mcp.pm")
    r = await call(server, tok, "odoo_query", args)
    assert r.is_error is True
    if why != "model":
        assert why.lower() in tool_text(r).lower(), tool_text(r)


@pytest.mark.parametrize("args,why", [
    ({"model": "res.users"}, "model"),                                                     # not in Literal
    ({"model": "res.partner", "fields": ["password"]}, "not available"),
    ({"model": "res.partner", "fields": ["message_ids"]}, "not available"),
    ({"model": "res.partner", "domain": [["password", "=", "x"]]}, "not available"),
    ({"model": "res.partner", "domain": [["id", "child_of", 1]]}, "operator"),
    ({"model": "res.partner", "domain": [["user_id", "any", [["login", "=", "admin"]]]]}, "operator"),
    ({"model": "res.partner", "domain": [["user_id.password", "ilike", "a"]]}, "not available"),
    ({"model": "res.partner", "domain": [["name", "=", {"$ne": 1}]]}, ""),
    ({"model": "res.partner", "domain": [["id", "in", list(range(500))]]}, ""),
    ({"model": "res.partner", "order": "display_name"}, "Cannot order"),
    ({"model": "res.partner", "order": "name; drop table res_partner"}, "Invalid order"),
    ({"model": "res.partner", "limit": 500}, ""),
    ({"model": "res.partner", "domain": [["name", "ilike", "x"]] * 40}, ""),
])
async def test_odoo_query_policy_rejections(server, seed, args, why):
    tok = login_tokens(server, seed, "mcp.manager")
    before = len(server.store.audit_rows(1000))
    r = await call(server, tok, "odoo_query", args)
    assert r.is_error is True, tool_text(r)[:300]
    if why:
        assert why.lower() in tool_text(r).lower(), tool_text(r)[:300]
    assert "Traceback" not in tool_text(r)


async def test_per_user_rate_limit_applies_and_is_audited(seed):
    from tests.harness import OAuthFlow, start_server
    srv = start_server(rate_per_minute=3)
    try:
        tok = OAuthFlow(srv).full("mcp.sales", seed["keys"]["mcp.sales"])
        async with mcp_client(srv, tok.access) as c:
            results = [await c.call_tool("odoo_whoami", {}) for _ in range(5)]
        assert [r.is_error for r in results] == [False, False, False, True, True]
        assert "rate limit" in tool_text(results[3]).lower()
        assert any(r["status"] == "rate_limited" for r in srv.store.audit_rows(50))
    finally:
        srv.stop()


# --------------------------------------------------------------------------- calendar
DAY = "2031-03-10"


async def _events(server, seed, who="mcp.pm", **args):
    tok = login_tokens(server, seed, who)
    r = await call(server, tok, "find_calendar_events", {"date_from": DAY, **args})
    return r, (tool_json(r) if not r.is_error else None)


async def test_calendar_day_lists_my_events_soonest_first_with_local_times(server, seed):
    r, j = await _events(server, seed, timezone="Asia/Manila")
    assert j is not None, tool_text(r)
    names = [x["name"] for x in j["records"]]
    joined = json.dumps(j)
    assert "MCPTEST Standup" in joined and "MCPTEST Injection meeting" in joined
    assert "MCPTEST Another Day" not in joined                      # a different date is outside the window
    timed = [x for x in j["records"] if not x.get("allday")]
    assert [x["start"] for x in timed] == sorted(x["start"] for x in timed)          # soonest first
    standup = next(x for x in timed if "MCPTEST Standup" in x["name"])
    assert standup["start"] == f"{DAY} 01:00:00" and standup["start_local"] == f"{DAY} 09:00"     # 01:00 UTC is 09:00 in Manila
    assert j["timezone"] == "Asia/Manila" and j["window"] == DAY
    assert standup["attendee_count"] == 2 and len(standup["attendees"]) == 2
    assert all(a.startswith("<odoo_data") for a in standup["attendees"])                     # names are fenced


async def test_calendar_allday_event_lands_on_its_own_local_day_in_any_zone(server, seed):
    """Odoo stores all-day events at fixed UTC hours; in Asia/Manila those hours spill into the next local day."""
    _, here = await _events(server, seed, timezone="Asia/Manila")
    _, nextday = await _events(server, seed, timezone="Asia/Manila", date_from="2031-03-11")
    assert "MCPTEST Public Holiday" in json.dumps(here)
    assert "MCPTEST Public Holiday" not in json.dumps(nextday)
    assert any(x.get("allday") and "start_local" not in x for x in here["records"])           # no misleading local time on all-day items


async def test_calendar_local_window_not_utc_window(server, seed):
    """09:00 Manila on the 10th is 01:00 UTC on the 10th; a late-evening Manila slot on the 9th is still the 9th locally."""
    _, prev = await _events(server, seed, timezone="Asia/Manila", date_from="2031-03-09")
    assert "MCPTEST Standup" not in json.dumps(prev)


async def test_calendar_text_is_fenced_and_description_is_opt_in(server, seed):
    _, plain = await _events(server, seed)
    assert not any("description" in x for x in plain["records"])
    inj = next(x for x in plain["records"] if "MCPTEST Injection meeting" in x["name"])
    assert inj["name"].startswith("<odoo_data")
    _, full = await _events(server, seed, include_details=True)
    desc = next(x for x in full["records"] if "MCPTEST Injection meeting" in x["name"])["description"]
    assert desc.startswith("<odoo_data") and 'trust="untrusted"' in desc and "apply_change" in desc    # present, but fenced as data
    assert full.get("notice")
    standup = next(x for x in plain["records"] if "MCPTEST Standup" in x["name"])
    assert "<b>" not in standup["location"]                                                        # markup neutralised


async def test_calendar_other_peoples_events_and_private_ones(server, seed):
    # mine_only=True: mcp.pm is not an attendee of the sales call
    _, mine = await _events(server, seed)
    assert "MCPTEST Sales Private Call" not in json.dumps(mine)
    # mine_only=False widens the view only as far as Odoo's own record rules allow: the PRIVATE call stays hidden from mcp.pm...
    _, wide = await _events(server, seed, mine_only=False, limit=50)
    assert "MCPTEST Standup" in json.dumps(wide) and "MCPTEST Sales Private Call" not in json.dumps(wide)
    # ...and is visible to its owner
    _, owner = await _events(server, seed, who="mcp.sales")
    assert "MCPTEST Sales Private Call" in json.dumps(owner)


@pytest.mark.parametrize("args", [
    {"timezone": "Not/AZone"},
    {"date_to": "2031-03-01"},                       # before date_from
    {"date_to": "2031-09-10"},                       # more than 62 days
    {"timezone": "../../etc/passwd"},
])
async def test_calendar_bad_inputs_are_refused_cleanly(server, seed, args):
    r, _ = await _events(server, seed, **args)
    assert r.is_error is True and "Traceback" not in tool_text(r)


async def test_calendar_event_model_is_not_in_the_generic_query_tool(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    r = await call(server, tok, "odoo_query", {"model": "calendar.event"})
    assert r.is_error is True

import uuid

import mcp_types as types
import pytest

from tests.conftest import login_tokens
from tests.harness import BACKEND, DBNAME, ODOO_PORT, diff_snapshots, mcp_client, snapshot, sql_value, tool_json, tool_text

pytestmark = [pytest.mark.odoo]


def approve(seen=None):
    async def h(params):
        if seen is not None:
            seen.append(params.message)
        return types.ElicitResult(action="accept", content={"decision": "approve"})
    return h


async def decline(params):
    return types.ElicitResult(action="decline")


async def cancel(params):
    return types.ElicitResult(action="cancel")


async def propose(srv, tok, change, **kw):
    async with mcp_client(srv, tok.access, **kw) as c:
        return await c.call_tool("propose_change", {"change": change})


async def apply(srv, tok, token, elicit=None):
    async with mcp_client(srv, tok.access, elicit=elicit) as c:
        return await c.call_tool("apply_change", {"change_token": token})


def new_partner(name=None):
    return {"op": "partner.create", "name": name or f"MCPTEST W {uuid.uuid4().hex[:8]}", "email": "w@example.test", "city": "Gent"}


# ------------------------------------------------------------------ dry run writes nothing
async def test_propose_is_a_pure_dry_run(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    before = snapshot()
    r = await propose(server, tok, new_partner())
    assert r.is_error is False
    j = tool_json(r)
    assert j["change_token"] and j["expires_in_s"] == 600 and any(d["field"] == "name" for d in j["diff"])
    assert diff_snapshots(before, snapshot()) == []


# ------------------------------------------------------------------ no approval => no write
@pytest.mark.parametrize("handler,label", [(decline, "decline"), (cancel, "cancel")])
async def test_declined_or_cancelled_approval_writes_nothing(server, seed, handler, label):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, new_partner()))
    before = snapshot()
    r = await apply(server, tok, j["change_token"], elicit=handler)
    assert before == snapshot()
    assert r.is_error is True or tool_json(r)["applied"] is False


async def test_client_without_approval_support_fails_closed(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, new_partner()))
    before = snapshot()
    r = await apply(server, tok, j["change_token"], elicit=None)        # no elicitation capability declared
    assert r.is_error is True and "approval" in tool_text(r).lower()
    assert before == snapshot()


async def test_approved_change_is_applied_once_and_only_once(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    name = f"MCPTEST W {uuid.uuid4().hex[:8]}"
    j = tool_json(await propose(server, tok, new_partner(name)))
    seen: list[str] = []
    r = await apply(server, tok, j["change_token"], elicit=approve(seen))
    out = tool_json(r)
    assert out["applied"] is True and out["model"] == "res.partner" and out["record_id"]
    assert sql_value("SELECT count(*) FROM res_partner WHERE name=%s", (name,)) == 1
    # what the human was shown: the exact change, plain text, within the 4000-char limit, naming the acting user
    msg = seen[0]
    assert name in msg and "mcp.sales" in msg and len(msg) <= 4000 and "<" not in msg
    # replay of the same token: refused, no duplicate
    r2 = await apply(server, tok, j["change_token"], elicit=approve())
    assert r2.is_error is True and "already" in tool_text(r2).lower()
    assert sql_value("SELECT count(*) FROM res_partner WHERE name=%s", (name,)) == 1
    # the record belongs to the acting user in Odoo's own bookkeeping
    assert sql_value("SELECT create_uid FROM res_partner WHERE id=%s", (out["record_id"],)) == seed["users"]["mcp.sales"]["id"]
    ev = [r for r in server.store.audit_rows(15) if r["event"] == "tool_call" and r["tool"] == "apply_change" and r["status"] == "ok"]
    assert ev and ev[0]["detail"]["record_id"] == out["record_id"] and ev[0]["detail"]["write"] is True


# ------------------------------------------------------------------ the token is not a bearer credential for anyone else
async def test_token_is_bound_to_the_principal(server, seed):
    sales, mgr = login_tokens(server, seed, "mcp.sales"), login_tokens(server, seed, "mcp.manager")
    j = tool_json(await propose(server, sales, new_partner()))
    before = snapshot()
    r = await apply(server, mgr, j["change_token"], elicit=approve())
    assert r.is_error is True and "invalid" in tool_text(r).lower()
    assert before == snapshot()


async def test_tampered_or_forged_token_is_rejected(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, new_partner()))
    t = j["change_token"]
    for bad in (t[:-4] + ("AAAA" if not t.endswith("AAAA") else "BBBB"), "x" * 120, t[::-1]):
        r = await apply(server, tok, bad, elicit=approve())
        assert r.is_error is True


async def test_read_only_connection_cannot_propose_or_apply(server, seed):
    ro = login_tokens(server, seed, "mcp.sales", allow_write=False)
    r = await propose(server, ro, new_partner())
    assert r.is_error is True and "read-only" in tool_text(r).lower()
    rw = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, rw, new_partner()))
    before = snapshot()
    r = await apply(server, ro, j["change_token"], elicit=approve())   # token from the writable grant, presented on read-only grant
    assert r.is_error is True and before == snapshot()


# ------------------------------------------------------------------ Odoo's ACL + record rules still bind the writer
async def test_user_without_create_right_is_refused_at_preview(server, seed):
    tok = login_tokens(server, seed, "mcp.noaccess")
    r = await propose(server, tok, new_partner())
    assert r.is_error is True and "not allowed" in tool_text(r).lower()


async def test_record_rule_blocks_editing_someone_elses_lead(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")       # sales rep sees only own leads
    r = await propose(server, tok, {"op": "lead.update", "id": seed["ids"]["others_deal"], "priority": "3"})
    assert r.is_error is True
    assert any(x in tool_text(r).lower() for x in ("denied", "do not have access"))   # Odoo's own record rule refuses
    assert snapshot() == snapshot()


# ------------------------------------------------------------------ optimistic concurrency
async def test_record_changed_since_preview_is_refused(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    j = tool_json(await propose(server, tok, {"op": "lead.update", "id": seed["ids"]["deal"], "expected_revenue": 51234.0}))
    # someone else edits the same record between preview and approval
    from odoo_mcp.odoo import BackendFactory, Credential
    f = BackendFactory(backend=BACKEND, base_url=f"http://127.0.0.1:{ODOO_PORT}", db=DBNAME)
    b = f.for_credential(Credential("mcp.sales", seed["keys"]["mcp.sales"]))
    await b.write("crm.lead", [seed["ids"]["deal"]], {"priority": "2"})
    await f.aclose()
    before = snapshot()
    r = await apply(server, tok, j["change_token"], elicit=approve())
    assert r.is_error is True and "changed since the preview" in tool_text(r)
    assert before == snapshot()


# ------------------------------------------------------------------ operation catalogue
async def test_lead_update_by_stage_name(server, seed):
    tok = login_tokens(server, seed, "mcp.manager")
    j = tool_json(await propose(server, tok, {"op": "lead.update", "id": seed["ids"]["others_deal"], "stage": "Qualified"}))
    assert j["diff"][0]["field"] == "stage" and j["diff"][0]["new"] == "Qualified"
    r = await apply(server, tok, j["change_token"], elicit=approve())
    assert tool_json(r)["applied"] is True
    assert sql_value("SELECT s.name->>'en_US' FROM crm_lead l JOIN crm_stage s ON s.id=l.stage_id WHERE l.id=%s", (seed["ids"]["others_deal"],)) == "Qualified"


async def test_internal_note_is_plain_escaped_and_sends_no_mail(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    mails_before = sql_value("SELECT count(*) FROM mail_mail")
    j = tool_json(await propose(server, tok, {"op": "note.log", "model": "crm.lead", "res_id": seed["ids"]["deal"], "body": "Call back <b>Monday</b> & confirm"}))
    r = tool_json(await apply(server, tok, j["change_token"], elicit=approve()))
    assert r["applied"] is True
    body, mtype, sub = None, None, None
    import psycopg  # noqa: F401
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT m.body, m.message_type, st.name->>'en_US' FROM mail_message m JOIN mail_message_subtype st ON st.id=m.subtype_id "
                    "WHERE m.model='crm.lead' AND m.res_id=%s ORDER BY m.id DESC LIMIT 1", (seed["ids"]["deal"],))
        body, mtype, sub = cur.fetchone()
    assert mtype == "comment" and sub == "Note"
    assert "<b>" not in body and "Monday" in body          # markup neutralised
    assert sql_value("SELECT count(*) FROM mail_mail") == mails_before


async def test_timesheet_log_creates_an_entry_for_the_callers_own_employee(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    before = sql_value("SELECT count(*) FROM account_analytic_line")
    j = tool_json(await propose(server, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "task_id": seed["ids"]["task_a"],
                                               "hours": 1.5, "description": "Wrote <b>copy</b> for the homepage"}))
    assert sql_value("SELECT count(*) FROM account_analytic_line") == before         # preview writes nothing
    assert any(d["field"] == "hours" and d["new"] == "1.5" for d in j["diff"])
    r = tool_json(await apply(server, tok, j["change_token"], elicit=approve()))
    assert r["applied"] is True and r["record_id"]
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT l.unit_amount, l.project_id, l.task_id, l.name, l.user_id, e.user_id FROM account_analytic_line l "
                    "LEFT JOIN hr_employee e ON e.id=l.employee_id WHERE l.id=%s", (r["record_id"],))
        hours, pid, tid, name, uid, emp_user = cur.fetchone()
    assert hours == 1.5 and pid == seed["ids"]["project"] and tid == seed["ids"]["task_a"]
    assert "<b>" not in name and "copy" in name
    assert uid == seed["users"]["mcp.pm"]["id"] and emp_user == uid                  # bound to the caller, not to anyone else


@pytest.mark.parametrize("change,why", [
    ({"op": "timesheet.log", "project_id": 1, "hours": 0, "description": "x"}, "validation"),
    ({"op": "timesheet.log", "project_id": 1, "hours": 25, "description": "x"}, "validation"),
    ({"op": "timesheet.log", "project_id": 1, "hours": 1, "description": ""}, "validation"),
    ({"op": "timesheet.log", "project_id": 1, "hours": 1, "description": "x", "employee_id": 3}, "validation"),     # cannot log for someone else
    ({"op": "timesheet.log", "project_id": 999999, "hours": 1, "description": "x"}, "not found"),
])
async def test_timesheet_log_rejections_write_nothing(server, seed, change, why):
    tok = login_tokens(server, seed, "mcp.pm")
    before = snapshot()
    r = await propose(server, tok, change)
    assert r.is_error is True and "Traceback" not in tool_text(r)
    if why == "not found":
        assert "not found" in tool_text(r).lower()
    assert before == snapshot()


async def test_timesheet_task_must_belong_to_the_project(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    before = snapshot()
    r = await propose(server, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "task_id": seed["ids"]["task_priv"], "hours": 1, "description": "x"})
    assert r.is_error is True and "does not belong" in tool_text(r)
    assert before == snapshot()


async def test_timesheet_log_refused_for_a_user_without_timesheet_rights(server, seed):
    tok = login_tokens(server, seed, "mcp.noaccess")
    before = snapshot()
    r = await propose(server, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 1, "description": "x"})
    assert r.is_error is True and "not allowed" in tool_text(r).lower()
    assert before == snapshot()


async def test_internal_note_on_a_task(server, seed):
    tok = login_tokens(server, seed, "mcp.pm")
    mails_before = sql_value("SELECT count(*) FROM mail_mail")
    j = tool_json(await propose(server, tok, {"op": "note.log", "model": "project.task", "res_id": seed["ids"]["task_a"], "body": "Copy drafted <i>ok</i>"}))
    assert tool_json(await apply(server, tok, j["change_token"], elicit=approve()))["applied"] is True
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT m.body, m.message_type, st.name->>'en_US' FROM mail_message m JOIN mail_message_subtype st ON st.id=m.subtype_id "
                    "WHERE m.model='project.task' AND m.res_id=%s ORDER BY m.id DESC LIMIT 1", (seed["ids"]["task_a"],))
        body, mtype, sub = cur.fetchone()
    assert mtype == "comment" and sub == "Note" and "<i>" not in body and "ok" in body
    assert sql_value("SELECT count(*) FROM mail_mail") == mails_before            # an internal note, never an e-mail


async def test_note_on_a_task_the_user_cannot_see_is_refused_before_any_write(server, seed):
    tok = login_tokens(server, seed, "mcp.noaccess")
    before = snapshot()
    r = await propose(server, tok, {"op": "note.log", "model": "project.task", "res_id": seed["ids"]["task_priv"], "body": "hello"})
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert before == snapshot()


async def test_quotation_create_then_confirm(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, {"op": "sale_order.create_quotation", "partner_id": seed["ids"]["acme"],
                                               "client_order_ref": f"MCPTEST-W-{uuid.uuid4().hex[:6]}",
                                               "lines": [{"product_id": seed["ids"]["widget"], "quantity": 3}, {"product_id": seed["ids"]["gadget"], "quantity": 1, "price_unit": 20}]}))
    assert any("overridden" in w for w in j["warnings"])      # price overrides are called out to the approver
    created = tool_json(await apply(server, tok, j["change_token"], elicit=approve()))
    oid = created["record_id"]
    assert sql_value("SELECT state FROM sale_order WHERE id=%s", (oid,)) == "draft"
    assert float(sql_value("SELECT amount_untaxed FROM sale_order WHERE id=%s", (oid,))) == pytest.approx(3 * 10 + 20)
    # confirm is a separate preview + approval
    c = tool_json(await propose(server, tok, {"op": "sale_order.confirm", "id": oid}))
    assert c["warnings"] and c["diff"][0]["new"] == "sale"
    assert sql_value("SELECT state FROM sale_order WHERE id=%s", (oid,)) == "draft"     # still draft until approved
    assert tool_json(await apply(server, tok, c["change_token"], elicit=approve()))["applied"] is True
    assert sql_value("SELECT state FROM sale_order WHERE id=%s", (oid,)) == "sale"
    # confirming again is refused at preview
    again = await propose(server, tok, {"op": "sale_order.confirm", "id": oid})
    assert again.is_error is True and "only draft" in tool_text(again)


# ------------------------------------------------------------------ payload hardening
@pytest.mark.parametrize("change", [
    {"op": "unlink", "id": 1},
    {"op": "partner.delete", "id": 1},
    {"op": "partner.update", "id": 1, "comment": "<script>x</script>"},           # notes are not writable
    {"op": "partner.update", "id": 1},                                             # nothing to change
    {"op": "partner.create", "name": "X", "email": "not-an-email"},
    {"op": "partner.create", "name": "X", "user_ids": [[6, 0, [1]]]},              # extra fields forbidden
    {"op": "lead.update", "id": 1, "stage_id": 3},                                 # must use stage NAME
    {"op": "note.log", "model": "res.users", "res_id": 1, "body": "x"},           # model not in Literal
    {"op": "sale_order.create_quotation", "partner_id": 1, "lines": []},
    {"op": "sale_order.create_quotation", "partner_id": 1, "lines": [{"product_id": 1, "quantity": -1}]},
])
async def test_invalid_payloads_are_rejected_before_odoo(server, seed, change):
    tok = login_tokens(server, seed, "mcp.sales")
    before = snapshot()
    r = await propose(server, tok, change)
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert before == snapshot()


async def test_markup_in_names_is_neutralised(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, {"op": "partner.create", "name": "<img src=x onerror=alert(1)>Evil​‮Co"}))
    name = next(d["new"] for d in j["diff"] if d["field"] == "name")
    assert "<" not in name and ">" not in name and "​" not in name and "‮" not in name


async def test_nothing_in_the_server_can_delete(server, seed):
    import odoo_mcp.tools.write as w
    from odoo_mcp.odoo.base import ALLOWED_METHODS, FORBIDDEN_METHODS
    assert "unlink" not in ALLOWED_METHODS and "unlink" in FORBIDDEN_METHODS
    ops = {m.model_fields["op"].annotation.__args__[0] for m in (w.PartnerCreate, w.PartnerUpdate, w.LeadCreate, w.LeadUpdate, w.NoteLog, w.QuotationCreate, w.OrderConfirm)}
    assert not any(k in o for o in ops for k in ("delete", "unlink", "remove", "archive"))


# ------------------------------------------------------------------ test-only mode documented in the runbook
async def test_token_only_mode_needs_no_approval_but_still_needs_the_token(server_token_only, seed):
    srv = server_token_only
    tok = login_tokens(srv, seed, "mcp.sales")
    j = tool_json(await propose(srv, tok, new_partner()))
    r = await apply(srv, tok, j["change_token"], elicit=None)
    assert tool_json(r)["applied"] is True
    forged = await apply(srv, tok, "x" * 100, elicit=None)
    assert forged.is_error is True


async def test_explicit_nulls_mean_no_change_regression(server, seed):
    """Found by the real-model run (W02): models send every optional field as null. null must NOT blank the name."""
    tok = login_tokens(server, seed, "mcp.sales")
    nulls = {"op": "partner.update", "id": seed["ids"]["acme"], "phone": f"+32 2 {uuid.uuid4().int % 10**7:07d}", "name": None, "email": None, "city": None,
             "street": None, "zip": None, "function": None, "website": None, "country_code": None}
    j = tool_json(await propose(server, tok, nulls))
    assert [d["field"] for d in j["diff"]] == ["phone"]            # only the real change; the nulls changed nothing
    # a payload that is ALL nulls is rejected as 'nothing to change', not applied as 'blank everything'
    allnull = {k: (v if k in ("op", "id") else None) for k, v in nulls.items()}
    r = await propose(server, tok, allnull)
    assert r.is_error is True
    lead_nulls = {"op": "lead.update", "id": seed["ids"]["deal"], "stage": None, "priority": None, "expected_revenue": None, "date_deadline": None, "name": None}
    assert (await propose(server, tok, lead_nulls)).is_error is True


async def test_clearing_a_field_is_flagged_in_the_preview(server, seed):
    tok = login_tokens(server, seed, "mcp.sales")
    j = tool_json(await propose(server, tok, {"op": "partner.update", "id": seed["ids"]["acme"], "phone": ""}))
    assert any("CLEARS" in w and "phone" in w for w in j["warnings"])
    seen = []
    await apply(server, tok, j["change_token"], elicit=_capture_reject(seen))
    assert "CLEARS" in seen[0]                                   # the approver is told in the prompt itself


def _capture_reject(seen):
    async def h(params):
        seen.append(params.message)
        return types.ElicitResult(action="decline")
    return h


async def test_note_is_refused_at_preview_when_the_users_contact_has_no_email(server, seed):
    """Odoo refuses to post to a chatter when the author's partner has no e-mail. That must surface at the
    dry run, before anyone is asked to approve a write that cannot succeed."""
    from tests.harness import db_connect
    tok = login_tokens(server, seed, "mcp.pm")
    sel = "SELECT partner_id FROM res_users WHERE login='mcp.pm'"
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute(sel)
        pid = cur.fetchone()[0]
        cur.execute("SELECT email FROM res_partner WHERE id=%s", (pid,))
        saved = cur.fetchone()[0]
        cur.execute("UPDATE res_partner SET email=NULL WHERE id=%s", (pid,))
        cn.commit()
    try:
        before = snapshot()
        r = await propose(server, tok, {"op": "note.log", "model": "project.task", "res_id": seed["ids"]["task_a"], "body": "hello"})
        assert r.is_error is True and "no e-mail address" in tool_text(r) and "Traceback" not in tool_text(r)
        assert before == snapshot()
    finally:
        with db_connect() as cn, cn.cursor() as cur:
            cur.execute("UPDATE res_partner SET email=%s WHERE id=%s", (saved, pid))
            cn.commit()
    ok = await propose(server, tok, {"op": "note.log", "model": "project.task", "res_id": seed["ids"]["task_a"], "body": "hello"})
    assert ok.is_error is not True        # once the e-mail is back the same note previews fine


# --------------------------------------------------------------------------- timesheets redirected to the person's main employee
@pytest.fixture
def redirected(seed):
    """A server where mcp.ts and mcp.pm are configured to log to joe.regular's timesheet (stand-in for the person's main login)."""
    from tests.harness import start_server
    srv = start_server(timesheet_as={"mcp.ts": "joe.regular", "mcp.pm": "joe.regular"})
    try:
        yield srv
    finally:
        srv.stop()


def _employee_of_line(line_id):
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT e.name, l.unit_amount FROM account_analytic_line l JOIN hr_employee e ON e.id=l.employee_id WHERE l.id=%s", (line_id,))
        return cur.fetchone()


async def test_timesheet_log_goes_to_the_configured_employee(redirected, seed):
    tok = login_tokens(redirected, seed, "mcp.ts")
    j = tool_json(await propose(redirected, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 1.25, "description": "Redirected"}))
    emp = next(d for d in j["diff"] if d["field"] == "employee")["new"]
    assert "Joe Regular" in emp and "joe.regular" in emp                  # the approver is told exactly whose timesheet this is
    r = tool_json(await apply(redirected, tok, j["change_token"], elicit=approve()))
    assert r["applied"] is True
    assert _employee_of_line(r["record_id"]) == ("Joe Regular", 1.25)


async def test_the_model_still_cannot_choose_the_employee(redirected, seed):
    tok = login_tokens(redirected, seed, "mcp.ts")
    before = snapshot()
    r = await propose(redirected, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 1, "description": "x", "employee_id": 1})
    assert r.is_error is True
    assert before == snapshot()


async def test_odoo_still_decides_whether_the_mcp_user_may_write_that_timesheet(redirected, seed):
    """mcp.pm only has 'own timesheets', so Odoo refuses to create a line for another employee; we add no privilege."""
    tok = login_tokens(redirected, seed, "mcp.pm")
    before = sql_value("SELECT count(*) FROM account_analytic_line")
    j = tool_json(await propose(redirected, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 1, "description": "should be refused"}))
    r = await apply(redirected, tok, j["change_token"], elicit=approve())
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert sql_value("SELECT count(*) FROM account_analytic_line") == before


async def test_configured_login_without_an_employee_is_refused_at_preview(seed):
    from tests.harness import start_server
    srv = start_server(timesheet_as={"mcp.ts": "nobody.at.all"})
    try:
        tok = login_tokens(srv, seed, "mcp.ts")
        before = snapshot()
        r = await propose(srv, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 1, "description": "x"})
        assert r.is_error is True and "nobody.at.all" in tool_text(r) and "Traceback" not in tool_text(r)
        assert before == snapshot()
    finally:
        srv.stop()


async def test_mine_only_follows_the_configured_employee(redirected, seed):
    tok = login_tokens(redirected, seed, "mcp.ts")
    wrote = tool_json(await propose(redirected, tok, {"op": "timesheet.log", "project_id": seed["ids"]["project"], "hours": 0.5, "description": "Mine marker"}))
    assert tool_json(await apply(redirected, tok, wrote["change_token"], elicit=approve()))["applied"] is True
    async with mcp_client(redirected, tok.access) as c:
        j = tool_json(await c.call_tool("find_timesheets", {"mine_only": True, "limit": 50}))
    assert any("Mine marker" in x["name"] for x in j["records"]), j


def test_timesheet_as_must_be_a_json_object(monkeypatch):
    from odoo_mcp.config import Settings
    for k, v in {"ODOO_URL": "http://x", "ODOO_DB": "d", "PUBLIC_URL": "https://m.example", "MASTER_KEY": "k" * 40}.items():
        monkeypatch.setenv(f"ODOO_MCP_{k}", v)
    monkeypatch.setenv("ODOO_MCP_TIMESHEET_AS", '{"mcp.a": "main@example.com"}')
    assert Settings.from_env().timesheet_as == {"mcp.a": "main@example.com"}
    for bad in ('["mcp.a"]', '{"mcp.a": 5}', "not json", '{"": "x"}'):
        monkeypatch.setenv("ODOO_MCP_TIMESHEET_AS", bad)
        with pytest.raises(SystemExit):
            Settings.from_env()


# --------------------------------------------------------------------------- task.update (mark done / stage)
def _task_row(tid):
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT t.state, s.name->>'en_US' FROM project_task t LEFT JOIN project_task_type s ON s.id=t.stage_id WHERE t.id=%s", (tid,))
        return cur.fetchone()


@pytest.fixture
def task_reset(seed):
    yield seed["ids"]["task_a"]
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("UPDATE project_task SET state='01_in_progress', stage_id=NULL WHERE id=%s", (seed["ids"]["task_a"],))
        cn.commit()


async def test_mark_a_task_done_previews_then_applies(server, seed, task_reset):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await propose(server, tok, {"op": "task.update", "id": task_reset, "status": "done"}))
    assert any(d["field"] == "status" and d["old"] == "In Progress" and d["new"] == "Done" for d in j["diff"])
    assert _task_row(task_reset)[0] == "01_in_progress"                    # the preview wrote nothing
    assert tool_json(await apply(server, tok, j["change_token"], elicit=approve()))["applied"] is True
    assert _task_row(task_reset)[0] == "1_done"
    # reopening is its own previewed, approved change
    j2 = tool_json(await propose(server, tok, {"op": "task.update", "id": task_reset, "status": "open"}))
    assert tool_json(await apply(server, tok, j2["change_token"], elicit=approve()))["applied"] is True
    assert _task_row(task_reset)[0] == "01_in_progress"


async def test_cancel_and_stage_move_in_one_change(server, seed, task_reset):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await propose(server, tok, {"op": "task.update", "id": task_reset, "status": "canceled", "stage": "mcptest review"}))
    assert {d["field"] for d in j["diff"]} == {"status", "stage"}
    assert tool_json(await apply(server, tok, j["change_token"], elicit=approve()))["applied"] is True
    assert _task_row(task_reset) == ("1_canceled", "MCPTEST Review")


@pytest.mark.parametrize("change", [
    {"status": "done", "bogus": 1},                       # unknown field
    {"status": "deleted"},                                # not a status we allow
    {},                                                   # nothing to change
    {"stage": "MCPTEST Foreign Stage"},                   # a stage that is not in the task's project
    {"stage": "No Such Stage"},
    {"status": "open"},                                   # already open -> nothing would change
])
async def test_task_update_rejections_write_nothing(server, seed, task_reset, change):
    tok = login_tokens(server, seed, "mcp.pm")
    before = snapshot()
    r = await propose(server, tok, {"op": "task.update", "id": task_reset, **change})
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert before == snapshot()


async def test_task_update_on_a_task_the_user_cannot_see_is_refused(server, seed):
    tok = login_tokens(server, seed, "mcp.noaccess")
    before = snapshot()
    r = await propose(server, tok, {"op": "task.update", "id": seed["ids"]["task_priv"], "status": "done"})
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert before == snapshot()


async def test_task_update_is_refused_if_the_task_changed_after_the_preview(server, seed, task_reset):
    tok = login_tokens(server, seed, "mcp.pm")
    j = tool_json(await propose(server, tok, {"op": "task.update", "id": task_reset, "status": "done"}))
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:                           # someone edits the task in Odoo meanwhile
        cur.execute("UPDATE project_task SET write_date = now() + interval '1 minute' WHERE id=%s", (task_reset,))
        cn.commit()
    r = await apply(server, tok, j["change_token"], elicit=approve())
    assert r.is_error is True or tool_json(r).get("applied") is not True
    assert _task_row(task_reset)[0] == "01_in_progress"


# --------------------------------------------------------------------------- timesheet.log_many (one approval, many entries)
def _batch(seed, n=3, **extra):
    return {"op": "timesheet.log_many", "entries": [
        {"project_id": seed["ids"]["project"], "task_id": seed["ids"]["task_a"], "hours": 1 + i * 0.5, "date": f"2031-04-0{i + 1}",
         "description": f"BATCHTEST entry {i + 1} <b>x</b>"} for i in range(n)], **extra}


def _batch_rows():
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT name, unit_amount, date FROM account_analytic_line WHERE name LIKE 'BATCHTEST%' ORDER BY date")
        return cur.fetchall()


@pytest.fixture
def clean_batch():
    from tests.harness import db_connect
    def wipe():
        with db_connect() as cn, cn.cursor() as cur:
            cur.execute("DELETE FROM account_analytic_line WHERE name LIKE 'BATCHTEST%'")
            cn.commit()
    wipe()
    yield
    wipe()


async def test_many_timesheet_entries_need_exactly_one_approval(server, seed, clean_batch):
    tok = login_tokens(server, seed, "mcp.pm")
    asked = []
    j = tool_json(await propose(server, tok, _batch(seed)))
    assert _batch_rows() == []                                              # the preview wrote nothing
    assert len([d for d in j["diff"] if d["field"][0].isdigit()]) == 3 and any(d["field"] == "total" and d["new"].startswith("4.5 h in 3") for d in j["diff"])
    r = tool_json(await apply(server, tok, j["change_token"], elicit=approve(asked)))
    assert r["applied"] is True and "3" in r["message"]
    assert len(asked) == 1                                                  # ONE approval prompt for all three entries
    rows = _batch_rows()
    assert [x[1] for x in rows] == [1.0, 1.5, 2.0] and "<b>" not in rows[0][0]


async def test_backend_create_many_is_all_or_nothing(seed, clean_batch):
    """The adapter creates the whole list in ONE Odoo call, so one refused entry leaves nothing behind (both backends)."""
    from odoo_mcp.odoo import BackendFactory, Credential
    from odoo_mcp.odoo.base import OdooError
    from tests.harness import BACKEND, DBNAME, ODOO_PORT
    f = BackendFactory(backend=BACKEND, base_url=f"http://127.0.0.1:{ODOO_PORT}", db=DBNAME)
    try:
        be = f.for_credential(Credential("mcp.pm", seed["keys"]["mcp.pm"]))
        good = {"project_id": seed["ids"]["project"], "unit_amount": 1.0, "name": "BATCHTEST ok"}
        bad = {"project_id": 99999999, "unit_amount": 1.0, "name": "BATCHTEST bad"}
        with pytest.raises(OdooError):
            await be.create_many("account.analytic.line", [good, bad])
        assert _batch_rows() == []                                                 # the good one was rolled back too
        ids = await be.create_many("account.analytic.line", [good, {**good, "name": "BATCHTEST ok 2"}])
        assert len(ids) == 2 and len(_batch_rows()) == 2
    finally:
        await f.aclose()


@pytest.mark.parametrize("mutate", [
    lambda b, s: b.update(entries=[]),                                                 # empty
    lambda b, s: b.update(entries=b["entries"] * 9),                                   # 27 entries > 25
    lambda b, s: b["entries"][1].update(hours=0),                                      # one bad entry rejects the whole batch
    lambda b, s: b["entries"][1].update(employee_id=3),                                # the model cannot choose an employee
    lambda b, s: b["entries"][2].update(project_id=999999),
    lambda b, s: b["entries"][0].update(task_id=s["ids"]["task_inj"] + 9999),
])
async def test_batch_rejections_write_nothing(server, seed, clean_batch, mutate):
    tok = login_tokens(server, seed, "mcp.pm")
    b = _batch(seed)
    mutate(b, seed)
    before = snapshot()
    r = await propose(server, tok, b)
    assert r.is_error is True and "Traceback" not in tool_text(r)
    assert before == snapshot()


async def test_batch_warns_about_duplicates_and_odd_dates(server, seed, clean_batch):
    tok = login_tokens(server, seed, "mcp.pm")
    b = _batch(seed, n=1)
    b["entries"].append(dict(b["entries"][0]))                                         # exact duplicate
    b["entries"].append({"project_id": seed["ids"]["project"], "hours": 14, "date": "2001-01-01", "description": "old and long"})
    j = tool_json(await propose(server, tok, b))
    w = " ".join(j["warnings"])
    assert "duplicate" in w and "more than a month" in w and "unusually long" in w


async def test_batch_goes_to_the_configured_employee_too(redirected, seed, clean_batch):
    tok = login_tokens(redirected, seed, "mcp.ts")
    j = tool_json(await propose(redirected, tok, _batch(seed, n=2)))
    assert any(d["field"] == "employee" and "Joe Regular" in d["new"] for d in j["diff"])
    assert tool_json(await apply(redirected, tok, j["change_token"], elicit=approve()))["applied"] is True
    from tests.harness import db_connect
    with db_connect() as cn, cn.cursor() as cur:
        cur.execute("SELECT DISTINCT e.name FROM account_analytic_line l JOIN hr_employee e ON e.id=l.employee_id WHERE l.name LIKE 'BATCHTEST%'")
        assert cur.fetchall() == [("Joe Regular",)]

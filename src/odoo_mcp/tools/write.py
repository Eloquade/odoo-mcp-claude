"""Write path: ``propose_change`` (dry-run, no writes) then ``apply_change`` (human-approved).

Why two tools, and why the model alone can never complete a write:

* ``propose_change`` validates the payload, proves every referenced record is visible to the caller,
  asks Odoo (ACL probe) whether the caller may perform the operation, computes a diff against current
  values and returns a *sealed* change token. It writes nothing.
* ``apply_change`` takes only that token. The token binds (principal, operation, payload, preview text,
  record ``write_date`` snapshot, single-use nonce, expiry). Before executing, a *human* must approve the
  exact preview via MCP elicitation. Prompt-injected text can make the model call the tool; it cannot
  answer the approval form. If the client cannot show the form, the write is refused (fail closed).
* There is no delete operation anywhere, and the adapter refuses ``unlink`` regardless.
"""


import json
import re
import time
from datetime import date as date_type
from typing import Annotated, Any, Literal, Union

from mcp.server.elicitation import AcceptedElicitation, DeclinedElicitation, CancelledElicitation, ElicitationResult
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit, Resolve
from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..auth.principal import SCOPE_WRITE, Principal, SlidingWindowLimiter
from ..crypto import new_secret, seal, unseal
from ..odoo.base import OdooAccessError, OdooConnectionError, OdooError, OdooPolicyError, OdooUserError
from ..runtime import Runtime
from ..sanitize import clean_text, strip_invisible
from ._timesheet import configured_employee

_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[^@\s<>\"']{1,190}\.[A-Za-z]{2,}$")
_STR = dict(max_length=200)


def _s(v: str | None, limit: int = 200) -> str | None:
    if v is None:
        return None
    out = strip_invisible(v).strip()
    if "<" in out or ">" in out:  # no markup in structured text fields
        out = out.replace("<", "(").replace(">", ")")
    return out[:limit]


class _Op(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- operation catalogue
class PartnerCreate(_Op):
    op: Literal["partner.create"]
    name: Annotated[str, Field(min_length=1, max_length=120)]
    is_company: bool = False
    email: Annotated[str | None, Field(max_length=254)] = None
    phone: Annotated[str | None, Field(max_length=40)] = None
    street: Annotated[str | None, Field(max_length=120)] = None
    city: Annotated[str | None, Field(max_length=80)] = None
    zip: Annotated[str | None, Field(max_length=20)] = None
    country_code: Annotated[str | None, Field(pattern=r"^[A-Za-z]{2}$")] = None
    parent_id: Annotated[int | None, Field(ge=1, description="Company this person works for.")] = None
    function: Annotated[str | None, Field(max_length=80, description="Job title.")] = None
    website: Annotated[str | None, Field(max_length=200)] = None

    @field_validator("name", "phone", "street", "city", "zip", "function", "website")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        if v is not None and not _EMAIL.match(v.strip()):
            raise ValueError("not a valid e-mail address")
        return v.strip() if v else v


class PartnerUpdate(_Op):
    op: Literal["partner.update"]
    id: Annotated[int, Field(ge=1)]
    name: Annotated[str | None, Field(min_length=1, max_length=120)] = None
    email: Annotated[str | None, Field(max_length=254)] = None
    phone: Annotated[str | None, Field(max_length=40)] = None
    street: Annotated[str | None, Field(max_length=120)] = None
    city: Annotated[str | None, Field(max_length=80)] = None
    zip: Annotated[str | None, Field(max_length=20)] = None
    country_code: Annotated[str | None, Field(pattern=r"^[A-Za-z]{2}$")] = None
    function: Annotated[str | None, Field(max_length=80)] = None
    website: Annotated[str | None, Field(max_length=200)] = None

    @field_validator("name", "phone", "street", "city", "zip", "function", "website")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        if v is not None and not _EMAIL.match(v.strip()):
            raise ValueError("not a valid e-mail address")
        return v.strip() if v else v

    @model_validator(mode="after")
    def _something(self) -> "PartnerUpdate":
        # An explicit null means "no change" (models often send every optional field); only real values count.
        if all(getattr(self, k) is None for k in self.__class__.model_fields if k not in ("op", "id")):
            raise ValueError("specify at least one field to change")
        return self


class LeadCreate(_Op):
    op: Literal["lead.create"]
    name: Annotated[str, Field(min_length=1, max_length=150)]
    type: Literal["lead", "opportunity"] = "opportunity"
    partner_id: Annotated[int | None, Field(ge=1)] = None
    email_from: Annotated[str | None, Field(max_length=254)] = None
    phone: Annotated[str | None, Field(max_length=40)] = None
    expected_revenue: Annotated[float | None, Field(ge=0, le=1e12)] = None
    priority: Literal["0", "1", "2", "3"] = "0"
    description: Annotated[str | None, Field(max_length=2000, description="Plain text.")] = None

    @field_validator("name", "phone")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v, 150)

    @field_validator("description")
    @classmethod
    def _desc(cls, v: str | None) -> str | None:
        return clean_text(v, 2000) if v else v

    @field_validator("email_from")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        if v is not None and not _EMAIL.match(v.strip()):
            raise ValueError("not a valid e-mail address")
        return v.strip() if v else v


class LeadUpdate(_Op):
    op: Literal["lead.update"]
    id: Annotated[int, Field(ge=1)]
    stage: Annotated[str | None, Field(max_length=60, description="Stage name; must match exactly one stage.")] = None
    priority: Literal["0", "1", "2", "3"] | None = None
    expected_revenue: Annotated[float | None, Field(ge=0, le=1e12)] = None
    date_deadline: Annotated[str | None, Field(pattern=r"^\d{4}-\d{2}-\d{2}$", description="YYYY-MM-DD")] = None
    name: Annotated[str | None, Field(min_length=1, max_length=150)] = None

    @field_validator("name", "stage")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v, 150)

    @model_validator(mode="after")
    def _something(self) -> "LeadUpdate":
        if all(getattr(self, k) is None for k in self.__class__.model_fields if k not in ("op", "id")):
            raise ValueError("specify at least one field to change")
        return self


class TaskUpdate(_Op):
    op: Literal["task.update"]
    id: Annotated[int, Field(ge=1)]
    status: Literal["done", "canceled", "open"] | None = Field(default=None, description="done = mark complete, canceled = mark cancelled, open = reopen (In Progress).")
    stage: Annotated[str | None, Field(max_length=60, description="Stage name within the task's own project; must match exactly one stage.")] = None

    @field_validator("stage")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v, 60)

    @model_validator(mode="after")
    def _something(self) -> "TaskUpdate":
        if self.status is None and self.stage is None:
            raise ValueError("specify a status and/or a stage")
        return self


_TASK_STATE = {"done": "1_done", "canceled": "1_canceled", "open": "01_in_progress"}
_TASK_STATE_LABEL = {"1_done": "Done", "1_canceled": "Cancelled", "01_in_progress": "In Progress", "02_changes_requested": "Changes Requested",
                     "03_approved": "Approved", "04_waiting_normal": "Waiting"}


class NoteLog(_Op):
    op: Literal["note.log"]
    model: Literal["res.partner", "crm.lead", "sale.order", "project.task"]
    res_id: Annotated[int, Field(ge=1)]
    body: Annotated[str, Field(min_length=1, max_length=2000, description="Plain text; logged as an internal note (no e-mail is sent).")]

    @field_validator("body")
    @classmethod
    def _body(cls, v: str) -> str:
        return clean_text(v, 2000)


class TimesheetEntry(_Op):
    project_id: Annotated[int, Field(ge=1)]
    task_id: Annotated[int | None, Field(ge=1, description="Optional; must belong to the project.")] = None
    hours: Annotated[float, Field(gt=0, le=24, description="Hours worked, e.g. 1.5 for ninety minutes.")]
    date: Annotated[date_type | None, Field(description="Day worked (YYYY-MM-DD). Omit for today.")] = None
    description: Annotated[str, Field(min_length=1, max_length=500, description="What was done. Plain text.")]

    @field_validator("description")
    @classmethod
    def _description(cls, v: str) -> str:
        return _s(clean_text(v, 500), 500) or ""          # structured text field: no markup


class TimesheetLog(TimesheetEntry):
    op: Literal["timesheet.log"]


class TimesheetBatch(_Op):
    """Several timesheet entries behind ONE preview and ONE approval; Odoo creates them in a single transaction (all or none)."""

    op: Literal["timesheet.log_many"]
    entries: Annotated[list[TimesheetEntry], Field(min_length=1, max_length=25, description="1-25 entries.")]


class QuoteLine(_Op):
    product_id: Annotated[int, Field(ge=1)]
    quantity: Annotated[float, Field(gt=0, le=100000)]
    price_unit: Annotated[float | None, Field(ge=0, le=1e9, description="Override unit price; omit to use the Odoo price.")] = None


class QuotationCreate(_Op):
    op: Literal["sale_order.create_quotation"]
    partner_id: Annotated[int, Field(ge=1)]
    lines: Annotated[list[QuoteLine], Field(min_length=1, max_length=30)]
    client_order_ref: Annotated[str | None, Field(max_length=60, description="Customer's reference.")] = None

    @field_validator("client_order_ref")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _s(v, 60)


class OrderConfirm(_Op):
    op: Literal["sale_order.confirm"]
    id: Annotated[int, Field(ge=1, description="A draft or sent quotation.")]


Change = Annotated[
    Union[PartnerCreate, PartnerUpdate, LeadCreate, LeadUpdate, TaskUpdate, NoteLog, TimesheetLog, TimesheetBatch, QuotationCreate, OrderConfirm],
    Field(discriminator="op"),
]
_ADAPTER = None  # built lazily (TypeAdapter import cost)


def _parse_change(raw: dict[str, Any]) -> Any:
    global _ADAPTER
    if _ADAPTER is None:
        from pydantic import TypeAdapter

        _ADAPTER = TypeAdapter(Change)
    return _ADAPTER.validate_python(raw)


# --------------------------------------------------------------------------- results
class DiffLine(BaseModel):
    field: str
    old: Any = None
    new: Any = None


class ChangePreview(BaseModel):
    operation: str
    target: str = Field(description="What would be changed, e.g. 'res.partner #42 (Acme)'.")
    summary: str
    diff: list[DiffLine]
    warnings: list[str] = []
    change_token: str = Field(description="Pass to apply_change. Single use; bound to you; expires.")
    expires_in_s: int
    next_step: str = "Show the user this preview. To commit, call apply_change with change_token; Odoo will ask the user to approve."


class Approve(BaseModel):
    decision: Literal["approve", "reject"] = Field(description="approve = write this change to Odoo now.")


class ApplyResult(BaseModel):
    applied: bool
    outcome: str
    operation: str | None = None
    model: str | None = None
    record_id: int | None = None
    message: str | None = None


class _Plan(BaseModel):
    """Result of dry-run planning: everything apply needs, nothing else."""

    kind: Literal["create", "create_many", "write", "call", "post"]
    model: str
    ids: list[int] = []
    values: dict[str, Any] = {}
    values_list: list[dict[str, Any]] = []
    method: str | None = None
    kwargs: dict[str, Any] = {}
    target: str
    summary: str
    diff: list[DiffLine]
    warnings: list[str] = []
    write_dates: dict[str, str] = {}


# --------------------------------------------------------------------------- registration
def register_write_tools(mcp: MCPServer, rt: Runtime) -> None:
    s = rt.settings
    change_f = rt.keyring.fernet("change-token")
    write_limiter = SlidingWindowLimiter(20, 3600.0)

    async def _visible(cc: Any, model: str, rid: int, label: str) -> dict:
        rows = await cc.backend.read(model, [rid], ["id", "display_name"])
        if not rows:
            raise ToolError(f"{label} #{rid} was not found or you do not have access to it.")
        return rows[0]

    async def _country_id(cc: Any, code: str) -> int:
        rows = await cc.backend.search_read("res.country", [["code", "=", code.upper()]], ["id"], limit=1)
        if not rows:
            raise ToolError(f"Unknown country code {code!r}.")
        return rows[0]["id"]

    async def _require_acl(cc: Any, model: str, op: Literal["create", "write"]) -> None:
        if not await cc.backend.can(model, op):
            raise ToolError(f"Your Odoo user is not allowed to {op} {model} records.")

    async def _require_sender_email(cc: Any) -> None:
        """Odoo refuses to post to a chatter when the author's partner has no e-mail address
        ("Unable to send message, please configure the sender's email address"). Check at preview
        time so the person is not asked to approve a write that is certain to fail."""
        users = await cc.backend.read("res.users", [cc.principal.uid], ["partner_id"])
        partner = users[0].get("partner_id") if users else None
        pid = partner[0] if isinstance(partner, (list, tuple)) and partner else partner
        rows = await cc.backend.read("res.partner", [pid], ["email"]) if isinstance(pid, int) else []
        if not rows or not str(rows[0].get("email") or "").strip():
            raise ToolError("Your Odoo user's contact has no e-mail address, and Odoo will not post to a chatter without one. "
                            "Ask an Odoo administrator to set the e-mail on this user's contact (Settings > Users > the user > Email), then try again.")

    # -------------------------------------------------------------- planning (dry run; reads only)
    async def plan(cc: Any, ch: Any) -> _Plan:
        b = cc.backend
        if isinstance(ch, PartnerCreate):
            await _require_acl(cc, "res.partner", "create")
            vals: dict[str, Any] = {k: v for k, v in ch.model_dump(exclude={"op", "country_code", "parent_id"}).items() if v not in (None, "")}
            if ch.country_code:
                vals["country_id"] = await _country_id(cc, ch.country_code)
            if ch.parent_id:
                await _visible(cc, "res.partner", ch.parent_id, "Company")
                vals["parent_id"] = ch.parent_id
            dup = await b.search_read("res.partner", [["name", "=ilike", ch.name]], ["id", "display_name"], limit=3)
            warn = [f"A contact with this name already exists: #{d['id']}" for d in dup]
            return _Plan(kind="create", model="res.partner", values=vals, target="new contact", summary=f"Create contact '{ch.name}'",
                         diff=[DiffLine(field=k, new=v) for k, v in vals.items()], warnings=warn)

        if isinstance(ch, PartnerUpdate):
            await _require_acl(cc, "res.partner", "write")
            cur = (await b.read("res.partner", [ch.id], ["id", "display_name", "write_date", "name", "email", "phone", "street", "city", "zip", "function", "website", "country_id"]))
            if not cur:
                raise ToolError(f"Contact #{ch.id} was not found or you do not have access to it.")
            cur = cur[0]
            vals = {k: getattr(ch, k) for k in ("name", "email", "phone", "street", "city", "zip", "function", "website") if getattr(ch, k) is not None}
            if ch.country_code:
                vals["country_id"] = await _country_id(cc, ch.country_code)
            diff = [DiffLine(field=k, old=_show(cur.get(k)), new=v) for k, v in vals.items() if _show(cur.get(k)) != v]
            if not diff:
                raise ToolError("Nothing would change: the record already has these values.")
            # Defence in depth: erasing data must be impossible to miss in the approval prompt.
            clears = [f"This CLEARS '{d.field}' (currently '{_short(d.old, 60)}')." for d in diff if d.new in ("", None) and d.old not in (None, "")]
            return _Plan(kind="write", model="res.partner", ids=[ch.id], values=vals, target=f"res.partner #{ch.id} ({cur['display_name']})",
                         summary=f"Update contact '{cur['display_name']}'", diff=diff, warnings=clears, write_dates={str(ch.id): str(cur["write_date"])})

        if isinstance(ch, LeadCreate):
            await _require_acl(cc, "crm.lead", "create")
            vals = {k: v for k, v in ch.model_dump(exclude={"op", "description"}).items() if v not in (None, "")}
            if ch.partner_id:
                await _visible(cc, "res.partner", ch.partner_id, "Contact")
            if ch.description:
                vals["description"] = "<p>" + _esc(ch.description).replace("\n", "<br/>") + "</p>"
            return _Plan(kind="create", model="crm.lead", values=vals, target="new lead/opportunity", summary=f"Create {ch.type} '{ch.name}'",
                         diff=[DiffLine(field=k, new=(ch.description if k == "description" else v)) for k, v in vals.items()])

        if isinstance(ch, LeadUpdate):
            await _require_acl(cc, "crm.lead", "write")
            rows = await b.read("crm.lead", [ch.id], ["id", "display_name", "write_date", "stage_id", "priority", "expected_revenue", "date_deadline", "name", "active"])
            if not rows:
                raise ToolError(f"Lead #{ch.id} was not found or you do not have access to it.")
            cur = rows[0]
            vals = {}
            if ch.stage:
                st = await b.search_read("crm.stage", [["name", "=ilike", ch.stage]], ["id", "name"], limit=3)
                if len(st) != 1:
                    raise ToolError(f"Stage name {ch.stage!r} must match exactly one stage (found {len(st)}).")
                vals["stage_id"] = st[0]["id"]
            for k in ("priority", "expected_revenue", "date_deadline", "name"):
                if getattr(ch, k) is not None:
                    vals[k] = getattr(ch, k)
            diff = []
            for k, v in vals.items():
                old = cur.get(k)
                if k == "stage_id":
                    diff.append(DiffLine(field="stage", old=_show(old), new=ch.stage))
                elif _show(old) != v:
                    diff.append(DiffLine(field=k, old=_show(old), new=v))
            if not diff:
                raise ToolError("Nothing would change: the record already has these values.")
            return _Plan(kind="write", model="crm.lead", ids=[ch.id], values=vals, target=f"crm.lead #{ch.id} ({cur['display_name']})",
                         summary=f"Update opportunity '{cur['display_name']}'", diff=diff, write_dates={str(ch.id): str(cur["write_date"])})

        if isinstance(ch, TaskUpdate):
            await _require_acl(cc, "project.task", "write")
            rows = await b.read("project.task", [ch.id], ["id", "display_name", "write_date", "state", "stage_id", "project_id", "is_closed"])
            if not rows:
                raise ToolError(f"Task #{ch.id} was not found or you do not have access to it.")
            cur = rows[0]
            vals: dict[str, Any] = {}
            diff: list[DiffLine] = []
            if ch.stage:
                if not cur.get("project_id"):
                    raise ToolError("This task has no project, so there is no stage to move it to.")
                st = await b.search_read("project.task.type", [["name", "=ilike", ch.stage], ["project_ids", "in", [cur["project_id"][0]]]], ["id", "name"], limit=3)
                if len(st) != 1:
                    raise ToolError(f"Stage name {ch.stage!r} must match exactly one stage of project '{cur['project_id'][1]}' (found {len(st)}).")
                if not cur.get("stage_id") or cur["stage_id"][0] != st[0]["id"]:
                    vals["stage_id"] = st[0]["id"]
                    diff.append(DiffLine(field="stage", old=_show(cur.get("stage_id")), new=st[0]["name"]))
            if ch.status:
                new_state = _TASK_STATE[ch.status]
                if cur.get("state") != new_state:
                    vals["state"] = new_state
                    diff.append(DiffLine(field="status", old=_TASK_STATE_LABEL.get(cur.get("state"), str(cur.get("state"))), new=_TASK_STATE_LABEL[new_state]))
            if not diff:
                raise ToolError("Nothing would change: the task already has this status and stage.")
            return _Plan(kind="write", model="project.task", ids=[ch.id], values=vals, target=f"project.task #{ch.id} ({cur['display_name']})",
                         summary=f"Update task '{cur['display_name']}'", diff=diff, write_dates={str(ch.id): str(cur["write_date"])})

        if isinstance(ch, NoteLog):
            await _require_acl(cc, ch.model, "write")  # posting needs write access on the record's model
            rec = await _visible(cc, ch.model, ch.res_id, "Record")
            await _require_sender_email(cc)
            return _Plan(kind="post", model=ch.model, ids=[ch.res_id], method="message_post",
                         kwargs={"body": ch.body, "message_type": "comment", "subtype_xmlid": "mail.mt_note"},
                         target=f"{ch.model} #{ch.res_id} ({rec['display_name']})", summary="Log an internal note (no e-mail is sent)",
                         diff=[DiffLine(field="internal note", new=ch.body)])

        if isinstance(ch, (TimesheetLog, TimesheetBatch)):
            await _require_acl(cc, "account.analytic.line", "create")
            emp = await configured_employee(cc)
            batch = isinstance(ch, TimesheetBatch)
            entries = ch.entries if batch else [ch]
            projects: dict[int, dict] = {}
            tasks: dict[int, dict] = {}
            today = date_type.today()
            all_vals: list[dict[str, Any]] = []
            diff: list[DiffLine] = []
            warn: list[str] = []
            seen: set[tuple] = set()
            for n, e in enumerate(entries, 1):
                tag = f"Entry {n}: " if batch else ""
                if e.project_id not in projects:
                    try:
                        projects[e.project_id] = (await b.read("project.project", [e.project_id], ["id", "display_name", "allow_timesheets"]) or [None])[0]
                    except OdooError:
                        raise ToolError("Timesheets do not appear to be enabled in this Odoo (the Timesheets app is missing).") from None
                prj = projects[e.project_id]
                if not prj:
                    raise ToolError(f"{tag}Project #{e.project_id} was not found or you do not have access to it.")
                if not prj.get("allow_timesheets"):
                    raise ToolError(f"{tag}Project '{prj['display_name']}' does not allow timesheets.")
                vals: dict[str, Any] = {"project_id": e.project_id, "unit_amount": e.hours, "name": e.description}
                if emp:
                    vals["employee_id"] = emp["id"]
                tsk = None
                if e.task_id:
                    if e.task_id not in tasks:
                        tasks[e.task_id] = (await b.read("project.task", [e.task_id], ["id", "display_name", "project_id"]) or [None])[0]
                    tsk = tasks[e.task_id]
                    if not tsk:
                        raise ToolError(f"{tag}Task #{e.task_id} was not found or you do not have access to it.")
                    if not tsk.get("project_id") or tsk["project_id"][0] != e.project_id:
                        raise ToolError(f"{tag}Task '{tsk['display_name']}' does not belong to project '{prj['display_name']}'.")
                    vals["task_id"] = e.task_id
                if e.date:
                    vals["date"] = str(e.date)
                    if (today - e.date).days > 31:
                        warn.append(f"{tag}The date {e.date} is more than a month in the past.")
                    if e.date > today:
                        warn.append(f"{tag}The date {e.date} is in the future.")
                if e.hours > 12:
                    warn.append(f"{tag}{e.hours:g} hours in one entry is unusually long.")
                key = (e.project_id, e.task_id, str(e.date), e.description)
                if key in seen:
                    warn.append(f"{tag}Looks like a duplicate of an earlier entry in this batch.")
                seen.add(key)
                all_vals.append(vals)
                day = str(e.date) if e.date else "today"
                if batch:
                    where = prj["display_name"] + (f" / {tsk['display_name']}" if tsk else "")
                    diff.append(DiffLine(field=f"{n}. {day}", new=f"{e.hours:g} h on {where}: {e.description}"))
                else:
                    diff = [DiffLine(field="project", new=prj["display_name"])]
                    if tsk:
                        diff.append(DiffLine(field="task", new=tsk["display_name"]))
                    diff += [DiffLine(field="date", new=day), DiffLine(field="hours", new=f"{e.hours:g}"), DiffLine(field="description", new=e.description)]
            who = (f"{emp['name']} (this connection logs to {emp['login']}'s timesheet)" if emp else "you (Odoo uses your own employee record)")
            diff.append(DiffLine(field="employee", new=who))
            if not batch:
                prj = projects[ch.project_id]
                return _Plan(kind="create", model="account.analytic.line", values=all_vals[0], target=f"new timesheet entry on '{prj['display_name']}'",
                             summary=f"Log {ch.hours:g} h on '{prj['display_name']}'", diff=diff, warnings=warn)
            total = sum(e.hours for e in entries)
            diff.append(DiffLine(field="total", new=f"{total:g} h in {len(entries)} entries"))
            return _Plan(kind="create_many", model="account.analytic.line", values_list=all_vals, target=f"{len(entries)} new timesheet entries",
                         summary=f"Log {total:g} h across {len(entries)} timesheet entries (one approval)", diff=diff, warnings=warn)

        if isinstance(ch, QuotationCreate):
            await _require_acl(cc, "sale.order", "create")
            partner = await _visible(cc, "res.partner", ch.partner_id, "Customer")
            prods = {p["id"]: p for p in await b.read("product.product", list({ln.product_id for ln in ch.lines}), ["id", "display_name", "list_price", "sale_ok"])}
            lines, diff, total, warn = [], [], 0.0, []
            for i, ln in enumerate(ch.lines, 1):
                p = prods.get(ln.product_id)
                if not p:
                    raise ToolError(f"Product #{ln.product_id} was not found or you do not have access to it.")
                if not p.get("sale_ok"):
                    raise ToolError(f"Product '{p['display_name']}' cannot be sold.")
                price = ln.price_unit if ln.price_unit is not None else p["list_price"]
                if ln.price_unit is not None and ln.price_unit != p["list_price"]:
                    warn.append(f"Line {i}: unit price overridden ({p['list_price']} -> {ln.price_unit}).")
                total += price * ln.quantity
                v: dict[str, Any] = {"product_id": ln.product_id, "product_uom_qty": ln.quantity}
                if ln.price_unit is not None:
                    v["price_unit"] = ln.price_unit
                lines.append([0, 0, v])
                diff.append(DiffLine(field=f"line {i}", new=f"{ln.quantity:g} x {p['display_name']} @ {price:g}"))
            vals = {"partner_id": ch.partner_id, "order_line": lines}
            if ch.client_order_ref:
                vals["client_order_ref"] = ch.client_order_ref
            diff.insert(0, DiffLine(field="customer", new=partner["display_name"]))
            diff.append(DiffLine(field="estimated untaxed total", new=f"{total:.2f} (Odoo computes taxes and pricelists)"))
            return _Plan(kind="create", model="sale.order", values=vals, target="new quotation", summary=f"Create a draft quotation for '{partner['display_name']}'", diff=diff, warnings=warn)

        if isinstance(ch, OrderConfirm):
            await _require_acl(cc, "sale.order", "write")
            rows = await b.read("sale.order", [ch.id], ["id", "name", "state", "partner_id", "amount_total", "write_date", "currency_id"])
            if not rows:
                raise ToolError(f"Order #{ch.id} was not found or you do not have access to it.")
            o = rows[0]
            if o["state"] not in ("draft", "sent"):
                raise ToolError(f"Order {o['name']} is in state '{o['state']}', only draft/sent quotations can be confirmed.")
            who = o["partner_id"][1] if o.get("partner_id") else "?"
            return _Plan(kind="call", model="sale.order", ids=[ch.id], method="action_confirm", target=f"sale.order #{ch.id} ({o['name']})",
                         summary=f"Confirm quotation {o['name']} for '{who}' (total {o['amount_total']:.2f})",
                         diff=[DiffLine(field="state", old=o["state"], new="sale")],
                         warnings=["Confirming creates a sales order and may trigger deliveries, e-mails or invoicing automation."],
                         write_dates={str(ch.id): str(o["write_date"])})
        raise ToolError("Unsupported operation.")

    # -------------------------------------------------------------- change token
    def _approval_text(op: str, pl: _Plan, principal_login: str) -> str:
        lines = [f"Approve this change in Odoo as {principal_login}?", "", pl.summary, f"Target: {pl.target}", ""]
        for d in pl.diff[:25]:
            old = f"{_short(d.old)} -> " if d.old is not None else ""
            lines.append(f"- {d.field}: {old}{_short(d.new)}")
        if len(pl.diff) > 25:
            lines.append(f"... and {len(pl.diff) - 25} more")
        for w in pl.warnings:
            lines.append(f"! {w}")
        return clean_text("\n".join(lines), 3500)

    def _seal(p: Principal, op: str, raw: dict, pl: _Plan) -> tuple[str, str]:
        nonce = new_secret("", 18)
        text = _approval_text(op, pl, p.login)
        blob = {"v": 1, "who": p.audit_id, "uid": p.uid, "op": op, "change": raw, "plan": pl.model_dump(), "text": text,
                "nonce": nonce, "exp": time.time() + s.change_ttl}
        return seal(change_f, json.dumps(blob).encode()), nonce

    def _open(p: Principal, token: str) -> dict[str, Any]:
        raw = unseal(change_f, token, ttl=s.change_ttl + 5)
        if raw is None:
            raise ToolError("This change token is invalid or expired. Call propose_change again.")
        blob = json.loads(raw)
        if blob.get("v") != 1 or blob["who"] != p.audit_id or blob["uid"] != p.uid or blob["exp"] < time.time():
            raise ToolError("This change token is invalid or expired. Call propose_change again.")
        return blob

    # -------------------------------------------------------------- tools
    @mcp.tool(name="propose_change", title="Preview a change to Odoo (dry run)",
              annotations=ToolAnnotations(title="Preview a change to Odoo (dry run)", readOnlyHint=True, destructiveHint=False,
                                          idempotentHint=True, openWorldHint=False),
              description="Dry run. Validate a proposed create/update (contact, opportunity, internal note, quotation, quotation confirmation), "
                          "check it against your Odoo permissions and return a preview with a change_token. Nothing is written.")
    async def propose_change(ctx: Context, change: Change) -> ChangePreview:
        raw = change.model_dump(mode="json")
        async with rt.call("propose_change", raw) as cc:
            if s.write_mode == "off":
                raise ToolError("Changes are disabled on this server (read-only deployment).")
            if SCOPE_WRITE not in cc.principal.scopes:
                raise ToolError("This connection is read-only. Reconnect and tick 'Allow changes' to enable writes.")
            pl = await plan(cc, change)
            token, nonce = _seal(cc.principal, change.op, raw, pl)
            cc.audit.update(op=change.op, target=pl.target, nonce=nonce[:8])
            return ChangePreview(operation=change.op, target=pl.target, summary=pl.summary, diff=pl.diff, warnings=pl.warnings,
                                 change_token=token, expires_in_s=s.change_ttl)

    async def approval(change_token: str, ctx: Context) -> Any:
        """Resolver: runs BEFORE apply_change's body. Question text is derived only from the sealed token (deterministic)."""
        p = await rt.principal()
        if s.write_mode == "off":
            raise ToolError("Changes are disabled on this server (read-only deployment).")
        if SCOPE_WRITE not in p.scopes:
            raise ToolError("This connection is read-only.")
        blob = _open(p, change_token)
        if s.write_mode == "token_only":  # TEST/HEADLESS ONLY: the token is the sole gate. Logged loudly at startup.
            return Approve(decision="approve")
        caps = ctx.client_capabilities
        if caps is None or getattr(caps, "elicitation", None) is None:
            raise ToolError("Your Claude client did not offer an approval prompt, so nothing was written. "
                            "Use a client that supports approvals (claude.ai or Claude Desktop).")
        return Elicit(blob["text"], Approve)

    @mcp.tool(name="apply_change", title="Apply a previewed change to Odoo",
              annotations=ToolAnnotations(title="Apply a previewed change to Odoo", readOnlyHint=False, destructiveHint=True,
                                          idempotentHint=False, openWorldHint=False),
              description="Commit a change previewed by propose_change. The user is asked to approve the exact preview first; "
                          "without approval nothing is written.")
    async def apply_change(
        ctx: Context,
        change_token: Annotated[str, Field(min_length=20, max_length=20000, description="From propose_change.")],
        approval_result: Annotated[ElicitationResult[Approve], Resolve(approval)],
    ) -> ApplyResult:
        async with rt.call("apply_change", {"change_token": change_token[:12] + "…"}, write=True) as cc:
            blob = _open(cc.principal, change_token)
            op = blob["op"]
            cc.audit.update(op=op, nonce=blob["nonce"][:8], mode=s.write_mode)
            if not isinstance(approval_result, AcceptedElicitation) or approval_result.data.decision != "approve":
                cc.audit["approval"] = "declined"
                return ApplyResult(applied=False, outcome="not_approved", operation=op, message="The change was not approved. Nothing was written.")
            if not write_limiter.allow(cc.principal.audit_id):
                raise ToolError("Too many changes this hour. Try again later.")
            if not await rt.store.consume_change(blob["nonce"]):
                raise ToolError("This change was already applied (or is being applied). Nothing more was written.")
            pl = _Plan.model_validate(blob["plan"])
            # re-validate the original payload, then re-plan: the world may have moved since the preview
            change = _parse_change(blob["change"])
            try:
                fresh = await plan(cc, change)
                for rid, wd in pl.write_dates.items():
                    if fresh.write_dates.get(rid) != wd:
                        raise ToolError("The record changed since the preview. Nothing was written; propose the change again.")
                if fresh.kind == "create":
                    new_id = await cc.backend.create(fresh.model, fresh.values)
                    rec_id, msg = new_id, f"Created {fresh.model} #{new_id}."
                elif fresh.kind == "create_many":
                    ids = await cc.backend.create_many(fresh.model, fresh.values_list)
                    rec_id, msg = ids[0], f"Created {len(ids)} {fresh.model} records ({', '.join('#' + str(i) for i in ids)})."
                    cc.audit["record_ids"] = ids
                elif fresh.kind == "write":
                    await cc.backend.write(fresh.model, fresh.ids, fresh.values)
                    rec_id, msg = fresh.ids[0], f"Updated {fresh.target}."
                elif fresh.kind == "post":
                    mid = await cc.backend.call_method(fresh.model, "message_post", fresh.ids, kwargs=fresh.kwargs)
                    rec_id, msg = fresh.ids[0], f"Logged internal note (message #{mid})."
                else:
                    await cc.backend.call_method(fresh.model, fresh.method or "", fresh.ids)
                    rec_id, msg = fresh.ids[0], f"{fresh.summary}: done."
            except ToolError:
                await rt.store.release_change(blob["nonce"])
                raise
            except (OdooAccessError, OdooUserError, OdooPolicyError):
                await rt.store.release_change(blob["nonce"])  # definite refusal: nothing was written, allow a retry
                raise
            except OdooConnectionError as exc:
                # Ambiguous: the write may or may not have happened. Keep the nonce consumed so it cannot double-apply.
                raise ToolError("Odoo did not answer. The change may or may not have been applied; check the record before retrying.") from exc
            cc.audit.update(model=fresh.model, record_id=rec_id, target=fresh.target)
            return ApplyResult(applied=True, outcome="applied", operation=op, model=fresh.model, record_id=rec_id, message=msg)


def _esc(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _show(v: Any) -> Any:
    if v is False or v is None:
        return None
    if isinstance(v, (list, tuple)) and len(v) == 2 and isinstance(v[0], int):
        return v[1]
    return v


def _short(v: Any, n: int = 200) -> str:
    t = "(empty)" if v in (None, "") else str(v)
    return t if len(t) <= n else t[: n - 1] + "…"

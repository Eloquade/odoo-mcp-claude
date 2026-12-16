"""What this server will ever read from Odoo: models, fields, domains, ordering.

This is *server-side* narrowing on top of Odoo's own access control. It is not a
substitute for it: Odoo (``ir.model.access`` + ``ir.rule``) remains the
authority on whether the authenticated user may touch a record. Two layers on
purpose: a bug here must not widen Odoo's rights, and a mis-granted Odoo group
must not expose fields this server never returns.

The lists below were derived from ``fields_get`` on an Odoo 18.0 database.
``tests/integration/test_policy_vs_fields_get.py`` re-checks every field name,
type and relation against a live database, and ``scripts/dump_fields_get.py``
regenerates candidates from YOUR database. Run it before trusting these lists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .odoo.base import Domain, OdooPolicyError


@dataclass(frozen=True)
class ModelPolicy:
    model: str
    label: str
    #: fields that may be returned AND used in domains / ordering
    fields: frozenset[str]
    #: many2one field -> target model (must itself be registered). Bounds dotted domain paths.
    relations: dict[str, str] = field(default_factory=dict)
    #: free-text fields (plain Text/Char written by third parties). Returned fenced.
    untrusted_text: frozenset[str] = frozenset()
    #: HTML fields (converted to text, then fenced)
    untrusted_html: frozenset[str] = frozenset()
    #: returnable but not ORDER BY-able / not searchable in Odoo 18 (non-stored computes, x2many). Verified against fields_get.
    no_sort: frozenset[str] = frozenset({"display_name"})
    no_search: frozenset[str] = frozenset()
    #: default projection for list views
    summary_fields: tuple[str, ...] = ("id", "display_name")
    default_order: str = "id desc"
    max_text: int = 1500


def _fs(*names: str) -> frozenset[str]:
    return frozenset(names)


REGISTRY: dict[str, ModelPolicy] = {
    "res.partner": ModelPolicy(
        model="res.partner",
        label="Contact",
        fields=_fs(
            "id", "display_name", "name", "is_company", "company_type", "parent_id", "email", "phone", "street", "street2",
            "city", "zip", "state_id", "country_id", "vat", "function", "website", "user_id", "category_id",
            "customer_rank", "supplier_rank", "active", "comment", "lang", "create_date", "write_date",
        ),
        relations={"parent_id": "res.partner", "user_id": "res.users", "country_id": "res.country", "state_id": "res.country.state"},
        untrusted_html=_fs("comment"),  # Html in 18.0 (checked against fields_get)
        no_sort=_fs("display_name", "category_id", "company_type"),
        no_search=_fs("company_type"),
        summary_fields=("id", "display_name", "email", "phone", "city", "country_id", "is_company", "parent_id"),
        default_order="name asc",
    ),
    "res.users": ModelPolicy(
        model="res.users",
        label="User",
        fields=_fs("id", "display_name", "name", "login"),
        summary_fields=("id", "display_name"),
        default_order="name asc",
    ),
    "res.country": ModelPolicy(model="res.country", label="Country", fields=_fs("id", "display_name", "name", "code")),
    "res.country.state": ModelPolicy(
        model="res.country.state", label="State", fields=_fs("id", "display_name", "name", "code", "country_id"),
        relations={"country_id": "res.country"},
    ),
    "crm.stage": ModelPolicy(
        model="crm.stage", label="Pipeline stage", fields=_fs("id", "display_name", "name", "sequence", "is_won"),
        summary_fields=("id", "name", "sequence", "is_won"), default_order="sequence asc",
    ),
    "crm.lead": ModelPolicy(
        model="crm.lead",
        label="Lead/Opportunity",
        fields=_fs(
            "id", "display_name", "name", "type", "partner_id", "partner_name", "contact_name", "email_from", "phone",
            "stage_id", "user_id", "team_id", "priority", "expected_revenue", "probability", "date_deadline",
            "description", "active", "create_date", "write_date", "company_id",
        ),
        relations={"partner_id": "res.partner", "stage_id": "crm.stage", "user_id": "res.users"},
        untrusted_html=_fs("description"),
        summary_fields=("id", "name", "type", "partner_id", "stage_id", "expected_revenue", "probability", "priority", "user_id", "date_deadline"),
        default_order="create_date desc",
    ),
    "product.product": ModelPolicy(
        model="product.product",
        label="Product",
        fields=_fs(
            "id", "display_name", "name", "default_code", "barcode", "list_price", "qty_available", "virtual_available",
            "type", "categ_id", "uom_id", "sale_ok", "purchase_ok", "active", "description_sale",
        ),
        relations={"categ_id": "product.category"},
        untrusted_text=_fs("description_sale"),
        no_sort=_fs("display_name", "qty_available", "virtual_available"),
        summary_fields=("id", "display_name", "default_code", "list_price", "qty_available", "type", "categ_id"),
        default_order="name asc",
    ),
    "product.category": ModelPolicy(
        model="product.category", label="Product category", fields=_fs("id", "display_name", "name", "complete_name"),
    ),
    "sale.order": ModelPolicy(
        model="sale.order",
        label="Sales order / quotation",
        fields=_fs(
            "id", "display_name", "name", "partner_id", "state", "date_order", "validity_date", "amount_untaxed",
            "amount_tax", "amount_total", "currency_id", "user_id", "team_id", "invoice_status", "client_order_ref",
            "note", "order_line", "create_date", "write_date", "company_id",
        ),
        relations={"partner_id": "res.partner", "user_id": "res.users"},
        untrusted_text=_fs("client_order_ref"),
        untrusted_html=_fs("note"),  # Html in 18.0 (checked against fields_get)
        no_sort=_fs("display_name", "order_line"),
        summary_fields=("id", "name", "partner_id", "state", "date_order", "amount_total", "currency_id", "user_id", "invoice_status"),
        default_order="date_order desc",
    ),
    "sale.order.line": ModelPolicy(
        model="sale.order.line",
        label="Sales order line",
        fields=_fs(
            "id", "display_name", "order_id", "product_id", "name", "product_uom_qty", "price_unit", "discount",
            "price_subtotal", "price_total", "qty_delivered", "qty_invoiced", "state",
        ),
        relations={"order_id": "sale.order", "product_id": "product.product"},
        untrusted_text=_fs("name"),
        summary_fields=("id", "order_id", "product_id", "name", "product_uom_qty", "price_unit", "discount", "price_subtotal"),
        default_order="id asc",
    ),
    "account.move": ModelPolicy(
        model="account.move",
        label="Invoice / bill",
        fields=_fs(
            "id", "display_name", "name", "partner_id", "move_type", "state", "payment_state", "invoice_date",
            "invoice_date_due", "amount_untaxed", "amount_total", "amount_residual", "currency_id", "ref",
            "invoice_origin", "create_date", "company_id",
        ),
        relations={"partner_id": "res.partner"},
        untrusted_text=_fs("ref", "invoice_origin"),
        summary_fields=("id", "name", "partner_id", "move_type", "state", "payment_state", "invoice_date_due", "amount_total", "amount_residual"),
        default_order="invoice_date desc",
    ),
    "project.project": ModelPolicy(
        model="project.project",
        label="Project",
        fields=_fs("id", "display_name", "name", "partner_id", "user_id", "active", "date_start", "date"),
        relations={"partner_id": "res.partner", "user_id": "res.users"},
        untrusted_text=_fs("name"),
        summary_fields=("id", "name", "partner_id", "user_id", "date_start", "date"),
        default_order="name asc",
    ),
    "project.task.type": ModelPolicy(
        model="project.task.type", label="Task stage", fields=_fs("id", "display_name", "name", "sequence", "fold"),
        summary_fields=("id", "name", "sequence", "fold"), default_order="sequence asc",
    ),
    "project.task": ModelPolicy(
        model="project.task",
        label="Project task",
        fields=_fs(
            "id", "display_name", "name", "project_id", "stage_id", "user_ids", "partner_id", "parent_id", "priority",
            "state", "is_closed", "date_deadline", "allocated_hours", "description", "active", "create_date", "write_date",
        ),
        relations={"project_id": "project.project", "stage_id": "project.task.type", "partner_id": "res.partner", "parent_id": "project.task"},
        # Tasks are created from inbound e-mail and by portal users: the title and body are third-party text.
        untrusted_text=_fs("name"),
        untrusted_html=_fs("description"),
        no_sort=_fs("display_name", "user_ids", "is_closed"),  # m2m / non-stored computes (checked against fields_get, 18 and 19)
        summary_fields=("id", "name", "project_id", "stage_id", "user_ids", "priority", "state", "date_deadline"),
        default_order="write_date desc",
    ),
    # Not in GENERIC_QUERY_MODELS: account.analytic.line also holds accounting analytic entries, so the only way in is
    # find_timesheets, which always adds project_id != False. Cost fields (amount) and the analytic account are not exposed.
    "account.analytic.line": ModelPolicy(
        model="account.analytic.line",
        label="Timesheet entry",
        fields=_fs("id", "display_name", "name", "date", "unit_amount", "project_id", "task_id", "employee_id", "user_id", "create_date", "write_date"),
        relations={"project_id": "project.project", "task_id": "project.task", "user_id": "res.users"},
        untrusted_text=_fs("name"),
        summary_fields=("id", "date", "project_id", "task_id", "employee_id", "unit_amount", "name"),
        default_order="date desc",
    ),
    # Not in GENERIC_QUERY_MODELS: the only way in is find_calendar_events (time-zone aware, attendee names resolved).
    # Odoo's own record rules decide which events (and which private ones) the caller may see.
    "calendar.event": ModelPolicy(
        model="calendar.event",
        label="Calendar event",
        no_sort=_fs("display_name", "partner_ids"),
        fields=_fs("id", "display_name", "name", "start", "stop", "start_date", "stop_date", "allday", "duration", "location", "videocall_location", "description",
                   "privacy", "show_as", "user_id", "partner_ids", "active", "write_date"),
        relations={"user_id": "res.users"},
        untrusted_text=_fs("name", "location", "videocall_location"),
        untrusted_html=_fs("description"),
        summary_fields=("id", "name", "start", "stop", "allday", "location", "videocall_location", "privacy", "show_as", "user_id", "partner_ids"),
        default_order="start asc",
    ),
    "mail.message": ModelPolicy(
        model="mail.message",
        label="Chatter message",
        no_sort=_fs("record_name"),    # not sortable/searchable on Odoo 19 (found by running the suite there); harmless on 18
        no_search=_fs("record_name"),
        fields=_fs(
            "id", "model", "res_id", "message_type", "subtype_id", "author_id", "date", "subject", "body",
            "email_from", "record_name",
        ),
        relations={"author_id": "res.partner"},
        untrusted_text=_fs("subject", "record_name"),
        untrusted_html=_fs("body"),
        summary_fields=("id", "model", "res_id", "message_type", "author_id", "date", "subject", "body"),
        default_order="date desc",
        max_text=3000,
    ),
}

# Models the single generic read tool may query. Deliberately smaller than REGISTRY:
# mail.message has its own purpose-built tool, and lookup-only models stay internal.
GENERIC_QUERY_MODELS: frozenset[str] = frozenset(
    {"res.partner", "crm.lead", "product.product", "sale.order", "sale.order.line", "account.move", "project.task"}
)

ALLOWED_OPERATORS: frozenset[str] = frozenset(
    {"=", "!=", "<", "<=", ">", ">=", "in", "not in", "like", "not like", "ilike", "not ilike", "=like", "=ilike"}
)
_LOGIC = {"&", "|", "!"}
MAX_LEAVES = 20
MAX_STR = 200
MAX_LIST = 100
_ORDER_RE = re.compile(r"^[a-z_][a-z0-9_]*(\s+(asc|desc))?$", re.I)
_SAFE_SCALAR = (str, int, float, bool, type(None))


def get_policy(model: str) -> ModelPolicy:
    try:
        return REGISTRY[model]
    except KeyError:
        raise OdooPolicyError(f"Model '{model}' is not available through this server.") from None


def check_fields(model: str, requested: list[str] | None) -> list[str]:
    """Intersect a requested projection with the allowlist; unknown names are an error, not ignored."""
    pol = get_policy(model)
    if not requested:
        return list(pol.summary_fields)
    bad = [f for f in requested if f not in pol.fields]
    if bad:
        raise OdooPolicyError(f"Field(s) not available on {model}: {', '.join(sorted(bad))}.")
    out = list(dict.fromkeys(requested))
    if "id" not in out:
        out.insert(0, "id")
    return out


def validate_order(model: str, order: str | None) -> str | None:
    if not order:
        return None
    pol = get_policy(model)
    parts = [p.strip() for p in order.split(",")]
    if len(parts) > 3:
        raise OdooPolicyError("At most 3 order terms are allowed.")
    for part in parts:
        if not _ORDER_RE.match(part):
            raise OdooPolicyError(f"Invalid order term: {part[:40]!r}.")
        col = part.split()[0]
        if col not in pol.fields or col in pol.no_sort:
            raise OdooPolicyError(f"Cannot order {model} by '{col}'.")
    return ", ".join(parts)


def _validate_value(op: str, value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        if op not in ("in", "not in"):
            raise OdooPolicyError(f"Operator '{op}' needs a single value.")
        if len(value) > MAX_LIST:
            raise OdooPolicyError(f"At most {MAX_LIST} values in a list.")
        for v in value:
            if not isinstance(v, _SAFE_SCALAR) or isinstance(v, (list, dict)):
                raise OdooPolicyError("List values must be strings, numbers, booleans or null.")
            if isinstance(v, str) and len(v) > MAX_STR:
                raise OdooPolicyError(f"String values are limited to {MAX_STR} characters.")
        return list(value)
    if op in ("in", "not in"):
        raise OdooPolicyError(f"Operator '{op}' needs a list.")
    if not isinstance(value, _SAFE_SCALAR):
        raise OdooPolicyError("Domain values must be strings, numbers, booleans or null.")
    if isinstance(value, str) and len(value) > MAX_STR:
        raise OdooPolicyError(f"String values are limited to {MAX_STR} characters.")
    return value


def _resolve_path(model: str, path: str) -> None:
    """``a.b.c``: every hop but the last must be an allowlisted many2one to a registered model."""
    hops = path.split(".")
    if len(hops) > 3:
        raise OdooPolicyError("Domain paths are limited to 3 levels.")
    current = model
    for i, hop in enumerate(hops):
        pol = get_policy(current)
        if hop not in pol.fields or (i == len(hops) - 1 and hop in pol.no_search):
            raise OdooPolicyError(f"Field '{hop}' is not available on {current}.")
        if i < len(hops) - 1:
            target = pol.relations.get(hop)
            if not target:
                raise OdooPolicyError(f"'{hop}' on {current} cannot be traversed.")
            current = target


def validate_domain(model: str, domain: Domain | None) -> Domain:
    """Allow only: logic ops, allowlisted operators, allowlisted (possibly dotted) field paths, scalar values."""
    get_policy(model)
    if not domain:
        return []
    if not isinstance(domain, list):
        raise OdooPolicyError("domain must be a list.")
    leaves = 0
    out: Domain = []
    for item in domain:
        if isinstance(item, str):
            if item not in _LOGIC:
                raise OdooPolicyError(f"Unknown domain operator {item!r}.")
            out.append(item)
            continue
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            raise OdooPolicyError("Each domain term must be [field, operator, value].")
        left, op, value = item
        if not isinstance(left, str) or not isinstance(op, str):
            raise OdooPolicyError("Domain field and operator must be strings.")
        op = op.lower()
        if op not in ALLOWED_OPERATORS:
            raise OdooPolicyError(f"Operator {op!r} is not allowed.")
        _resolve_path(model, left)
        out.append([left, op, _validate_value(op, value)])
        leaves += 1
        if leaves > MAX_LEAVES:
            raise OdooPolicyError(f"At most {MAX_LEAVES} conditions are allowed.")
    return out


def odoo_fields_for(model: str, requested: list[str]) -> list[str]:
    """Fields to actually ask Odoo for (always includes what we need to render)."""
    return list(dict.fromkeys(requested))

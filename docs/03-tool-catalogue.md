# 3. Tool catalogue

Eleven tools. Eight read tools, one guarded generic read tool, and a two-step write path. The authoritative schemas are
generated from the running server: **[tools.schema.json](tools.schema.json)** is the exact `tools/list` payload
(regenerate with `PYTHONPATH=. uv run python scripts/dump_tool_schemas.py`). The table below is generated from it.

<!-- tools:begin -->
| Tool | Kind | Parameters (* = required) |
|---|---|---|
| `odoo_whoami` | read-only | — |
| `find_partners` | read-only | `query` (string or null; default None), `ids` (array or null; default None), `is_company` (boolean or null; default None), `country_code` (string or null; default None), `customers_only` (boolean; default False), `include_notes` (boolean; default False), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `find_sales_orders` | read-only | `partner_id` (integer or null; default None), `name` (string or null; default None), `state` (string or null; default None), `date_from` (string or null; default None), `date_to` (string or null; default None), `min_total` (number or null; default None), `include_lines` (boolean; default False), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `find_products` | read-only | `query` (string or null; default None), `in_stock_only` (boolean; default False), `sellable_only` (boolean; default True), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `find_leads` | read-only | `query` (string or null; default None), `stage` (string or null; default None), `type` (string or null; default None), `min_expected_revenue` (number or null; default None), `mine_only` (boolean; default False), `include_description` (boolean; default False), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `find_invoices` | read-only | `partner_id` (integer or null; default None), `kind` (string or null; default None), `state` (string or null; default None), `payment_state` (string or null; default None), `overdue_only` (boolean; default False), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `get_record_messages` | read-only | `model`* (string; one of res.partner/crm.lead/sale.order/project.task), `res_id`* (integer), `kind` (string; one of emails/notes/all, default 'all'), `limit` (integer; ≤20, default 10), `offset` (integer; ≤10000, default 0) |
| `sales_summary` | read-only | `group_by` (string; one of month/salesperson/customer/state, default 'month'), `date_from` (string or null; default None), `date_to` (string or null; default None), `limit` (integer; ≤50, default 24) |
| `find_timesheets` | read-only | `project_id` (integer or null; default None), `task_id` (integer or null; default None), `mine_only` (boolean; default False), `date_from` (string or null; default None), `date_to` (string or null; default None), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `find_calendar_events` | read-only | `date_from` (string or null; default None), `date_to` (string or null; default None), `mine_only` (boolean; default True), `include_details` (boolean; default False), `timezone` (string or null; default None), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `odoo_query` | read-only | `model`* (string; one of account.move/crm.lead/product.product/project.task/res.partner/sale.order/sale.order.line), `domain` (array; default []), `fields` (array or null; default None), `order` (string or null; default None), `count_only` (boolean; default False), `limit` (integer; ≤50, default 20), `offset` (integer; ≤10000, default 0) |
| `propose_change` | read-only | `change`* (object) |
| `apply_change` | write (destructive-hint) | `change_token`* (string; len≤20000) |
<!-- tools:end -->

Design rules, each enforced in code and covered by tests (`tests/integration/test_tools_read.py`, `test_write.py`):

* **Task-level, not table-level.** Claude asks "find overdue invoices for Acme", not "search_read account.move with this
  domain". Each tool owns its domain, fields and ordering.
* **Field allowlist per model** (`src/odoo_mcp/policy.py`). Anything not listed is never requested from Odoo and cannot
  be named in a filter or sort. `tests/integration/test_policy_vs_fields_get.py` checks every allowlisted field against
  the live `fields_get` of the test database (exists, readable, and whether Odoo can sort/search on it).
* **Pagination everywhere.** `limit` ≤ 50 (≤ 20 for messages), `offset` ≤ 10 000. Every list result carries
  `page.total`, `page.returned`, `page.next_offset`.
* **Output caps.** Per-field text is truncated (200 chars, 1 500 for notes, 3 000 for message bodies) and each tool result
  has a 60 000 character budget, well under claude.ai's ~150 000 character tool-result ceiling. Rows beyond the budget are
  dropped and reported as `truncated` / `omitted`, never silently.
* **Every Odoo-sourced string is untrusted.** Free-text fields are HTML-stripped, hidden-content-stripped (zero-width,
  bidi controls, CSS-hidden spans, comments) and wrapped in `<odoo_data trust="untrusted" src="model#id.field">`.
  The server instructions tell the model that text inside the fence is data. This is a mitigation, not a boundary
  (see threat model 1.x); the boundary is that none of these tools can write.
* **Annotations are honest.** Read tools are `readOnlyHint=true`. `propose_change` is read-only as well (it computes a
  preview and writes nothing). `apply_change` is the only tool with `readOnlyHint=false`, and it says
  `destructiveHint=true` because it can overwrite existing values.
* **No `unlink`, anywhere.** Not as a tool, not as an operation, and not in the adapter: `unlink` is on a forbidden
  list that raises before any request is made, on both backends.

## 3.1 Field allowlists

| Model | Fields Claude can see or filter on | Untrusted free text |
|---|---|---|
| `res.partner` | id, name, display_name, email, phone, street, street2, city, zip, state_id, country_id, vat, website, function, lang, is_company, company_type, parent_id, user_id, category_id, customer_rank, supplier_rank, active, create_date, write_date, comment | `comment` (HTML, only with `include_notes=true`) |
| `crm.lead` | id, name, type, partner_id, partner_name, contact_name, email_from, phone, stage_id, expected_revenue, probability, priority, user_id, team_id, company_id, date_deadline, active, create_date, write_date, description | `description` (HTML, only with `include_description=true`) |
| `crm.stage` | id, name, sequence, is_won | |
| `product.product` | id, name, display_name, default_code, barcode, list_price, type, categ_id, uom_id, sale_ok, purchase_ok, active, qty_available, virtual_available, description_sale | `description_sale` |
| `sale.order` | id, name, partner_id, user_id, team_id, company_id, state, date_order, validity_date, amount_untaxed, amount_tax, amount_total, currency_id, invoice_status, client_order_ref, order_line, note, create_date, write_date | `client_order_ref`, `note` (HTML) |
| `sale.order.line` | id, order_id, product_id, name, product_uom_qty, qty_delivered, qty_invoiced, price_unit, discount, price_subtotal, price_total, state | `name` |
| `account.move` | id, name, partner_id, move_type, state, payment_state, invoice_date, invoice_date_due, invoice_origin, ref, amount_untaxed, amount_total, amount_residual, currency_id, company_id, create_date | `ref`, `invoice_origin` |
| `project.task` | id, name, display_name, project_id, stage_id, user_ids, partner_id, parent_id, priority, state, is_closed, date_deadline, allocated_hours, active, create_date, write_date, description | `name`, `description` (HTML, only when requested in `fields`) |
| `account.analytic.line` (timesheets) | id, name, display_name, date, unit_amount, project_id, task_id, employee_id, user_id, create_date, write_date. Cost (`amount`) and the analytic account are never returned. Only reachable through `find_timesheets`, which always adds `project_id != false` so accounting analytic entries are excluded | `name` |
| `calendar.event` | id, name, display_name, start, stop, start_date, stop_date, allday, duration, location, videocall_location, description, privacy, show_as, user_id, partner_ids, active, write_date. Only reachable through `find_calendar_events` (time-zone aware; defaults to the caller's own events; attendee names are resolved and fenced). Odoo's own record rules decide visibility, including other people's private events | `name`, `location`, `videocall_location`, `description` |
| `mail.message` | id, model, res_id, message_type, subtype_id, author_id, email_from, date, subject, record_name, body | `subject`, `record_name`, `body` (HTML) |
| `project.project`, `project.task.type` | lookups for task relations only (not directly queryable): id, name, display_name (+ partner_id, user_id, dates / sequence, fold) | project `name` |
| `res.users`, `res.country`, `res.country.state`, `product.category` | id, display_name (+ code / complete_name) | |

Deliberately absent: banking details, salary and HR fields, passwords, API keys, attachments, `message_ids`, `activity_ids`,
anything on `ir.*`, `res.users` beyond id and name, and every model not listed above.

## 3.2 The guarded generic tool: `odoo_query`

One generic tool exists because task tools never cover everything, and it is the most dangerous read surface, so it is
boxed in:

* **Models**: only `account.move`, `crm.lead`, `product.product`, `res.partner`, `sale.order`, `sale.order.line`.
* **Fields and order**: only from the allowlist above (and `order` is validated field by field against the sortable set).
* **Domain**: a parsed structure, not a string. Operators limited to `= != < <= > >= in not in like not like ilike not ilike =like =ilike`;
  at most 20 leaves, 100 list items, 200 characters per value; dotted paths walk only allowlisted relations, at most three
  hops, and each hop is checked against the policy of the model it lands on. No `child_of`, `parent_of`, `any`, `none`
  or other server-side operators.
* **Read-only.** It calls `search_read` / `search_count` and nothing else.

## 3.3 The write path

```
 propose_change(change)  --->  preview (dry run, nothing written)  --->  change_token (sealed, 10 min, single use)
 apply_change(change_token) --->  human approval prompt (elicitation)  --->  write  --->  audit
```

`propose_change` takes a discriminated union on `op`:

| `op` | What it does | Odoo method |
|---|---|---|
| `partner.create` | New contact | `create` |
| `partner.update` | Change allowlisted contact fields (null = no change, empty string = clear it, and the preview says "CLEARS") | `write` |
| `lead.create` / `lead.update` | New or changed lead / opportunity | `create` / `write` |
| `task.update` | Mark a task done / cancelled / reopened, and/or move it to another stage of its own project. Nothing else on a task can be changed (no reassigning, renaming or deleting); the change is refused if the task was edited after the preview | `write` |
| `note.log` | Internal note on a partner, lead, sale order or project task (never an e-mail) | `message_post` with `message_type=comment`, internal subtype |
| `timesheet.log` | One timesheet entry (project, optional task, hours ≤ 24, date, description) for the caller's own employee record; Odoo picks the employee, it cannot be set | `create` |
| `timesheet.log_many` | 1–25 timesheet entries behind ONE preview and ONE approval. Odoo creates them in a single call, so they all succeed or none are written. Same per-entry checks and warnings (duplicates, old/future dates, > 12 h) and the same employee rule as `timesheet.log` | `create` |

By default hours go to the MCP user's own employee. If the person's main Odoo login is a different user, an operator can set `ODOO_MCP_TIMESHEET_AS='{"mcp.lawrence": "main.login"}'`: `timesheet.log` then logs to that login's employee (the preview names the employee) and `find_timesheets(mine_only)` reads it. The model cannot choose the employee, and Odoo still decides whether the MCP user may write that employee's timesheets, so the MCP user needs the **Timesheets: User: all timesheets** group (not an administrator group).
| `sale_order.create_quotation` | Draft quotation with lines | `create` |
| `sale_order.confirm` | Confirm a draft quotation | `action_confirm` |

The token is a Fernet-sealed blob that binds: the principal, the operation, the exact payload, the **preview text that the
human will be shown**, a snapshot of each target's `write_date`, a random nonce and an expiry. So:

* the model cannot apply something other than what was previewed (the payload is inside the seal);
* a token cannot be used by another person, replayed, or used after ten minutes;
* if the record changed between preview and apply (`write_date` differs) the apply is refused and the user is told to re-preview;
* the approver sees the server's rendering of the change, not the model's description of it.

`apply_change` then asks the *human* through MCP elicitation: "Approve this change in Odoo as mcp.sales? …". It **fails
closed**: a client without elicitation support, a declined or cancelled prompt, or an error all produce "not approved" and
no write. Limits: 20 applied writes per hour per person. Odoo's own ACLs and record rules still decide whether the write
is allowed, because the call is made with that person's key.

Write modes (`ODOO_MCP_WRITE_MODE`): `elicit` (default, production), `off` (refuse all writes), `token_only` (no human
prompt; **for the automated test suites only**, never for production, and the server logs a warning when it starts in it).

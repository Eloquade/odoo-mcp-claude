"""Turn raw Odoo rows into bounded, sanitised output.

Output caps (all enforced here, in one place):

* per-field text caps (policy ``max_text``; 200 for ordinary strings),
* a total character budget per tool result (``RESULT_CHAR_BUDGET``), well under
  claude.ai's ~150,000-character tool-result ceiling (Claude connector docs,
  "Design within the size and timeout limits"). Rows beyond the budget are
  dropped and reported via ``truncated`` + ``omitted``.
"""

from __future__ import annotations

import json
from typing import Any

from .policy import ModelPolicy, get_policy
from .sanitize import clean_html_field, clean_text, fence

RESULT_CHAR_BUDGET = 60_000
SHORT_TEXT = 200


def _m2o(value: Any) -> dict[str, Any] | None:
    if isinstance(value, (list, tuple)) and len(value) == 2:
        return {"id": value[0], "name": clean_text(value[1], 120)}
    return None


def render_value(pol: ModelPolicy, fname: str, value: Any, rec_id: Any) -> Any:
    if value is False or value is None:
        # Odoo returns False for empty non-boolean fields; keep real booleans.
        return False if (fname in {"active", "is_company", "sale_ok", "purchase_ok", "is_won"} and value is False) else None
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and isinstance(value[0], int) and isinstance(value[1], str):
            return _m2o(value)
        return [v for v in value][:200]  # x2many id lists
    if isinstance(value, str):
        src = f"{pol.model}#{rec_id}.{fname}"
        if fname in pol.untrusted_html:
            return fence(src, clean_html_field(value, pol.max_text)) or None
        if fname in pol.untrusted_text:
            return fence(src, clean_text(value, pol.max_text)) or None
        return clean_text(value, SHORT_TEXT)
    return value


def render_row(model: str, row: dict[str, Any]) -> dict[str, Any]:
    pol = get_policy(model)
    rid = row.get("id")
    return {k: render_value(pol, k, v, rid) for k, v in row.items() if k in pol.fields}


def render_rows(model: str, rows: list[dict[str, Any]], *, budget: int = RESULT_CHAR_BUDGET) -> tuple[list[dict[str, Any]], int]:
    """Render rows until the char budget is hit. Returns (rows, omitted_count)."""
    out: list[dict[str, Any]] = []
    used = 0
    for i, row in enumerate(rows):
        rendered = render_row(model, row)
        size = len(json.dumps(rendered, default=str, ensure_ascii=False))
        if used + size > budget and out:
            return out, len(rows) - i
        used += size
        out.append(rendered)
    return out, 0

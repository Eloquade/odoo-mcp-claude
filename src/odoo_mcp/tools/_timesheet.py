"""Which employee do timesheets belong to for this connection?

Normally the MCP user's own employee (Odoo decides). An operator may redirect a dedicated MCP user to the employee of
the person's main Odoo login with ``ODOO_MCP_TIMESHEET_AS``. This is server configuration only: the model cannot choose
an employee, and Odoo's own record rules still decide whether the MCP user may write that employee's timesheets.
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from ..sanitize import clean_text


async def configured_employee(cc: Any) -> dict[str, Any] | None:
    target = cc.settings.timesheet_as.get(cc.principal.login)
    if not target:
        return None
    rows = await cc.backend.search_read("hr.employee", [["user_id.login", "=", target]], ["id", "name"], limit=2)
    if len(rows) != 1:
        raise ToolError(f"This connection is set to use the timesheet of Odoo login '{target}', but "
                        + ("no employee record is linked to that login." if not rows else "several employee records are linked to it.")
                        + " Ask an Odoo administrator to fix the employee's Related User.")
    return {"id": rows[0]["id"], "name": clean_text(rows[0].get("name") or "", 80), "login": target}

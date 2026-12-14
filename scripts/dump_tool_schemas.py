#!/usr/bin/env python3
"""Write docs/tools.schema.json (exact tools/list payload) and docs/03-tool-catalogue.md (inline table) from the LIVE server, so the
catalogue doc cannot drift from the code.   PYTHONPATH=. uv run python scripts/dump_tool_schemas.py"""
import asyncio
import json
from pathlib import Path

from tests.harness import OAuthFlow, mcp_client, seed_state, start_server

DOCS = Path(__file__).resolve().parent.parent / "docs"


def params(schema: dict) -> str:
    req = set(schema.get("required", []))
    out = []
    for k, v in (schema.get("properties") or {}).items():
        t = v.get("type") or (" or ".join(x.get("type", "?") for x in v.get("anyOf", [])) or "object")
        extra = []
        if "maximum" in v: extra.append(f"≤{v['maximum']}")
        if "maxLength" in v: extra.append(f"len≤{v['maxLength']}")
        if "enum" in v: extra.append("one of " + "/".join(map(str, v["enum"])))
        if "default" in v: extra.append(f"default {v['default']!r}")
        out.append(f"`{k}`{'*' if k in req else ''} ({t}{'; ' + ', '.join(extra) if extra else ''})")
    return ", ".join(out) or "—"


async def main() -> None:
    srv = start_server(rate_per_minute=100000, login_attempts_per_login=500, login_attempts_per_ip=500)
    try:
        tok = OAuthFlow(srv).full("mcp.manager", seed_state()["keys"]["mcp.manager"])
        async with mcp_client(srv, tok.access) as c:
            tools = (await c.list_tools()).tools
    finally:
        srv.stop()
    payload = [t.model_dump(mode="json", exclude_none=True, by_alias=True) for t in tools]
    (DOCS / "tools.schema.json").write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n")
    rows = ["| Tool | Kind | Parameters (* = required) |", "|---|---|---|"]
    for t in payload:
        a = t.get("annotations", {})
        kind = "read-only" if a.get("readOnlyHint") else ("write (guarded)" if not a.get("destructiveHint") else "write (destructive-hint)")
        rows.append(f"| `{t['name']}` | {kind} | {params(t['inputSchema'])} |")
    doc = DOCS / "03-tool-catalogue.md"
    text = doc.read_text()
    a, b = text.index("<!-- tools:begin -->"), text.index("<!-- tools:end -->")
    doc.write_text(text[: a + len("<!-- tools:begin -->")] + "\n" + "\n".join(rows) + "\n" + text[b:])
    print(len(payload), "tools")
    for t in payload:
        print(t["name"], json.dumps(t.get("annotations", {})), len(json.dumps(t)))


asyncio.run(main())

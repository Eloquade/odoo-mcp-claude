#!/usr/bin/env python3
"""Per-tool-call latency through the real MCP server against the test bed. Dev tool, not part of the product.

    ODOO_TEST_SERIES=18 PYTHONPATH=. uv run python scripts/bench_latency.py
"""
import asyncio
import statistics
import time

from tests.harness import SERIES, BACKEND, OAuthFlow, mcp_client, seed_state, start_server


async def main(n: int = 40) -> None:
    srv = start_server(rate_per_minute=100000, login_attempts_per_login=500, login_attempts_per_ip=500)
    try:
        seed = seed_state()
        tok = OAuthFlow(srv).full("mcp.manager", seed["keys"]["mcp.manager"])
        async with mcp_client(srv, tok.access) as c:
            for name, args in (("odoo_whoami", {}), ("find_partners", {"query": "MCPTEST", "limit": 5}), ("find_sales_orders", {"limit": 10, "include_lines": True})):
                await c.call_tool(name, args)          # warm-up
                ts = []
                for _ in range(n):
                    t = time.perf_counter()
                    r = await c.call_tool(name, args)
                    assert not r.is_error
                    ts.append((time.perf_counter() - t) * 1000)
                ts.sort()
                print(f"Odoo {SERIES} ({BACKEND:6}) {name:18} p50={statistics.median(ts):6.1f} ms  p95={ts[int(n * .95) - 1]:6.1f} ms  max={ts[-1]:6.1f} ms")
    finally:
        srv.stop()


asyncio.run(main())

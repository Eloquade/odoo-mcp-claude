# odoo-mcp

A remote **MCP server that connects Claude to Odoo 18 (and 19)** (claude.ai custom connector, Claude Desktop, Claude Code).

* Each person signs in as **their own dedicated, least-privilege Odoo user** (OAuth 2.1 + PKCE; Odoo API key checked once,
  stored encrypted, never sent to Claude). Odoo's own ACLs and record rules decide what is visible.
* **11 task-level tools**: 8 read tools, 1 guarded generic read tool, and a 2-step write path
  (`propose_change` dry-run → `apply_change` with **human approval**). No delete exists.
* Text from Odoo is treated as **untrusted**: fenced, hidden carriers stripped, writes need a human.
* Speaks MCP **2026-07-28** (stateless Streamable HTTP, `server/discover`) and still answers the legacy `initialize` flow.
* One adapter interface to Odoo: XML-RPC today (Odoo 18), JSON-2 for Odoo 19+.

| Doc | What |
|---|---|
| [docs/01-threat-model.md](docs/01-threat-model.md) | Threats, named mitigations, proof |
| [docs/02-architecture-decision.md](docs/02-architecture-decision.md) | External server vs module; SaaS / Odoo.sh / on-prem |
| [docs/03-tool-catalogue.md](docs/03-tool-catalogue.md) | The 13 tools, schemas, limits |
| [docs/04-auth.md](docs/04-auth.md) | OAuth design, static-key fallback, audit log |
| [docs/05-verification.md](docs/05-verification.md) | What was run, results, **what is not verified** |
| [docs/06-reference-module-review.md](docs/06-reference-module-review.md) | `dev_odoo_mcp_server`: keep / reject |
| [docs/07-runbook.md](docs/07-runbook.md) | Deploy (Cloudflare Tunnel / Caddy), add the connector, rotate keys |

## Quick start (development)

```bash
uv sync
docker compose -f testbed/docker-compose.yml up -d            # disposable Odoo 18 + Postgres, demo data
testbed/seed.sh 18                                            # dedicated users, API keys, poisoned fixtures
uv run pytest                                                 # ~165 tests against the live test bed
ODOO_TEST_SERIES=19 uv run pytest                             # same suite, Odoo 19 + JSON-2 adapter (--profile odoo19; testbed/seed.sh 19)
uv run pytest -m claude tests/business tests/redteam          # 25 business tasks + red team through headless Claude Code (uses your Claude plan)
```

Production: see the runbook. Required settings are `ODOO_MCP_ODOO_URL`, `_ODOO_DB`, `_PUBLIC_URL`, `_MASTER_KEY`.

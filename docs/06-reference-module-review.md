# 6. Reference module review: keep / reject

The brief named `dev_odoo_mcp_server` (18.0) "only as a reference: read its actual code and list what to keep and what
to reject". Its code was read; **nothing from it was copied into this repository**, and it was never run.

## 6.1 What was actually reviewed (and what was not verified)

* **Identity is not confirmed.** The Odoo Apps store page returned HTTP 403 to automated fetches, and a search for the
  exact name `dev_odoo_mcp_server` found no module of that name. The closest public match, and the one reviewed, is the
  GitHub repository **`woodwosj/OdooDevMCP`**. Treat the conclusions below as being about *that code*; if your
  `dev_odoo_mcp_server` is a different or later fork, re-run this review on it.
* **Version is inconsistent in the source itself.** Its `__manifest__.py` says `19.0.1.0.0` ("Requires Odoo 19.0"),
  its README says 18.0, its GitHub description says Odoo 19. We therefore did **not** assume it targets 18.
  (`auth='bearer'`, which it uses, exists in Odoo 18 too, so that is not evidence either way.)
* The review was static. Third-party code was kept in a scratch directory, read, never executed.

## 6.2 What it is

An Odoo **module that runs inside the Odoo process** and exposes 13 MCP tools. By its own README and code these include:
shell command execution (`subprocess` with `shell=True`), "read-only" SQL (`cr.execute`), write SQL, a Python `exec`
shell, file read/write, systemd service control, module install/upgrade, and `.sudo()` on `ir.module.module`. It
authenticates with an API key from system parameters that **defaults to empty**, and writes a plaintext audit file with
values truncated to 100 characters. It also contains a phone-home registration call.

That is a *developer remote-administration* tool, not a business-data connector. Pointing a model that reads customer
e-mails at it would give any prompt injection root-equivalent reach over the Odoo host.

## 6.3 Reject (and why)

| Reject | Why | What we do instead |
|---|---|---|
| Shell exec, Python exec, systemd, file read/write, module install | Remote code execution by design; a single injected sentence is enough | Not present. 14-method allowlist; no delete |
| Raw SQL tools ("read-only" = a substring check that appends `LIMIT`) | `cr.execute` has no real read-only enforcement; bypasses `ir.rule` entirely | No SQL anywhere. Odoo's ORM rules apply through RPC |
| `.sudo()` | Escapes every access rule | Impossible over RPC; per-user keys |
| Runs *in-process* in Odoo | A bug here is a bug in Odoo's worker, with its DB cursor and filesystem | External service (doc 02) |
| Empty API key by default, single shared key | "Unconfigured = open" and no per-person identity | OAuth per person; static key only if explicitly minted |
| Errors returned as **HTTP 200** | Breaks clients' and proxies' ability to see failures; masks auth problems | Proper 401/403/405/400 + MCP `isError` |
| Plaintext audit with truncated values | Can't reconstruct what happened; secrets can land in it | Hash-chained audit, secrets masked, args preserved (capped) |
| Phone-home registration | Unacceptable for a server touching customer data | None; no telemetry |
| No prompt-injection handling | Free text from Odoo goes straight to the model | Fencing, hidden-text stripping, human-approved writes (doc 01) |

## 6.4 Keep (ideas, re-implemented)

| Idea | Where it ended up |
|---|---|
| Audit **every** call, including failures | `runtime.py` (`tool_call`), `RpcAuditMiddleware` (every MCP request), `_AuthEdge` (401/403) |
| Per-category rate limiting | Per-user sliding window (`SlidingWindowLimiter`) + per-IP/login on the sign-in page |
| Secret masking in logs | `sanitize.redact_for_audit` |
| A health endpoint | `/healthz` (liveness only; makes no Odoo call and returns no data) |
| A structured error envelope | Typed `OdooError` hierarchy with a public message and a server-only `detail` |
| Making configuration explicit | `ODOO_MCP_*` variables, `*_FILE` for secrets, refuse to start on missing required settings |

## 6.5 Net

Nothing was lifted. The module is useful mainly as a catalogue of what **not** to expose to an LLM that reads untrusted
business text.

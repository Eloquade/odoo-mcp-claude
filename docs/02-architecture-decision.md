# 2. Architecture decision: external server vs. module inside Odoo

**Decision: an external Python service that talks to Odoo through one adapter interface.** Not an Odoo module.

Your hosting type was left as `[SaaS / Odoo.sh / on-prem]` in the brief, so this document gives the decision for each
and says which parts depend on facts only you can confirm.

## 2.1 The two options

| | **A. External server (chosen)** | **B. In-Odoo module** (what `dev_odoo_mcp_server` does) |
|---|---|---|
| Runs where | A small service next to, or away from, Odoo | Inside the Odoo worker process |
| Talks to Odoo via | `/xmlrpc/2` (Odoo 18) or `/json/2` (19+) with the user's API key | Direct ORM calls in-process |
| Who enforces permissions | **Odoo**, because every call authenticates as the real user. We cannot `sudo` over RPC | Whatever the module does. Easy to run as superuser by accident (the reference does `.sudo()`) |
| Blast radius of a bug here | One service account's worth of *the user's own* rights | The whole Odoo process, database cursor and filesystem |
| Works on Odoo Online (SaaS) | **Yes** | **No**: you cannot install custom modules |
| Works on Odoo.sh | Yes | Yes, via a custom module in your repo (but ties releases to Odoo's) |
| Works on-prem | Yes | Yes |
| Upgrade path to 19/22 | Swap the adapter (`xmlrpc` → `json2`); one file | Rewrite against a new ORM, per version |
| Latency | +1 HTTP hop to Odoo (~10–40 ms on the same host; see 5.x) | None |
| Deploy/rollback independent of Odoo | Yes | No |
| Odoo licence implication | Needs an *internal user* per person for per-user identity | Same |

**Why A.** The decisive property is that Odoo's own access control keeps deciding what each person may see and change.
With B the module sits *inside* the trust boundary and any shortcut (a `sudo()`, a raw SQL helper) silently widens
every user's rights. A also works for all three hosting types, which matters because the brief did not say which one
applies, and XML-RPC is scheduled for removal (Odoo Online 21.1 / Odoo 22), so the adapter seam is worth having now.

The cost of A is the extra hop and having an extra service to run. Both are small here.

## 2.2 By hosting type

### Odoo Online (SaaS)
* **Option B is impossible.** A is the only choice.
* **Confirm your plan includes external API access.** Odoo's own documentation says external API access is "only
  available on Custom Odoo pricing plans… not available on One App Free or Standard plans". If you are on a plan
  without it, XML-RPC returns an error and *nothing in this repository can fix that*. Check before investing further.
* You cannot change `--db-filter` or server config. Our client sends `db` explicitly, so multi-database hosts work.
* API keys: users create them in *My Profile → Account Security → New API Key*. Non-admin keys **must expire**
  (maximum = their group's `api_key_duration`; default 90 days in Odoo 18). Plan the rotation (runbook §6).
* Odoo Online upgrades on Odoo's schedule. The server has an adapter contract test suite (doc 05) so you can see a
  breaking change quickly; XML-RPC disappears in Online 21.1.

### Odoo.sh
* A and B are both possible. Prefer A for the same reasons; B would couple your MCP release to Odoo.sh branch builds.
* The same key rules apply. Staging branches are separate databases: create separate users/keys, and point a
  staging connector at staging only.
* Outbound HTTPS from the MCP host to `https://<project>.odoo.com` must be allowed; there is no inbound requirement.

### On-premises
* A and B are both possible; A still preferred. Run the service on the same host or VLAN as Odoo and talk to it over
  `http://127.0.0.1:8069` (or the internal name) so the RPC hop never leaves the box.
* You control `db_filter`, `list_db`, workers and `proxy_mode`. Set `proxy_mode = True` only if Odoo is behind a proxy.
* If you can, put Odoo in a network segment that does **not** accept connections from the internet and let only the
  MCP service reach it. The MCP service is the only thing that needs to be public (443).

### Your Proxmox host (the brief's hosting statement)
Whatever Odoo type you run, the MCP service itself runs on your Proxmox host as an LXC container or VM:
* One unprivileged LXC (Debian 12, 512 MB RAM, 1 vCPU is plenty), `deploy/compose.yaml` inside it.
* **Public HTTPS on 443** is provided by Cloudflare Tunnel (no inbound port at all) or Caddy (Let's Encrypt). Both are
  in the runbook; Tunnel is recommended because it needs no open port and hides your IP.
* The only inbound path is `https://mcp.<yourdomain>/…`; the service listens on `127.0.0.1:8080` behind the proxy.
* Persist `/data` (SQLite: grants, tokens, audit). Back it up; losing it forces everyone to reconnect (no data loss in
  Odoo).

## 2.3 The adapter seam (XML-RPC today, JSON-2 later)

All Odoo access goes through `odoo/base.py::OdooBackend` (13 methods, **none of them delete**). Two implementations exist:

| | `XmlRpcBackend` (Odoo 18) | `Json2Backend` (Odoo 19+) |
|---|---|---|
| Transport | `/xmlrpc/2/{common,object}` | `POST /json/2/<model>/<method>` |
| Auth | uid via `common.authenticate` with the API key | `Authorization: bearer <key>` |
| Errors | `faultCode` 1/2/3/4 → typed errors | JSON `name` of the exception → typed errors |
| Aggregation | `read_group(lazy=False)` | `formatted_read_group` |
| Status | **Verified** against a live Odoo 18 (all tests) | **Verified** against Odoo 19 (doc 05 §Odoo 19) |

Switching is `ODOO_MCP_ODOO_BACKEND=json2`; nothing above the adapter changes. Tools never see backend-specific shapes.

## 2.4 Why not the alternatives

* **FastMCP over stdio + a local bridge:** claude.ai custom connectors need a remote URL; stdio is for local clients.
* **Stateful sessions (`Mcp-Session-Id`):** MCP 2026-07-28 removed them. The server is stateless per request, which
  also lets you run more than one replica later (state is in SQLite today, so *one* replica; move it to Postgres to scale).
* **Letting Claude hold the Odoo key (static header only):** in Team/Enterprise every member of the org would send the
  *same* key, so Odoo could not tell people apart and the audit would be meaningless. OAuth is the primary path;
  the header is a fallback for single-user and automation.

## 2.5 Facts you must confirm (I cannot, from here)

1. Which hosting type applies, and for SaaS, that your **plan allows external API**.
2. That you will create **one dedicated internal Odoo user per person** (licence cost) rather than reuse real accounts.
3. That your Claude plan allows custom connectors and which static-header/OAuth mode your org uses.

# 7. Deployment runbook

Target: your Proxmox host, public HTTPS on 443, one container. Everything here is written from the files in `deploy/`;
the compose files were validated with `docker compose config` and the image was built and run (non-root, read-only root
filesystem, healthy, 401 without a token). **The Cloudflare Tunnel / Caddy ingress and the real claude.ai connector were not
exercised**: they need your domain, your Cloudflare account and your claude.ai organisation (see doc 05, "Not verified").

## 7.0 Before you start: three things only you can confirm

1. **Hosting type** (your brief left it open). SaaS (Odoo Online), Odoo.sh and on-prem all work, because the server runs
   *outside* Odoo (doc 02). For **SaaS** confirm your plan includes external API access: Odoo's documentation says the
   external API is only available on the Custom plan for Online. If it is not, the server cannot connect at all.
2. **Odoo version.** 18 uses `ODOO_MCP_ODOO_BACKEND=xmlrpc`; 19 uses `json2`. XML-RPC is removed in Odoo 22 / Online 21.1.
3. **Run `scripts/dump_fields_get.py` against your database** (7.8). The field allowlists were checked against a fresh Odoo 18
   and 19 test database with demo data. A database with Studio fields, localisation modules or customised models can differ.

## 7.1 Odoo side: one dedicated user per person

For each person who will use Claude:

1. *Settings → Users → New*: login **`mcp.<name>`** (must match `ODOO_MCP_LOGIN_REGEX`), a normal **internal user**.
2. Give only the groups needed, e.g. *Sales: Own Documents Only* (or *All Documents*), *Invoicing: Read-only*.
   **Never** *Administration: Settings* or *Access Rights* — the login page refuses those users.
3. Sign in as that user → *Preferences → Account Security → New API Key*. Name it `claude`. Choose the shortest duration
   you are willing to rotate (non-admin keys are limited, 90 days by default in Odoo 18). Copy the key once.

## 7.2 Server side: configure and start

On the Proxmox VM/LXC (Docker with the compose plugin):

```bash
git clone <your copy> odoo-mcp && cd odoo-mcp
cp deploy/.env.example deploy/.env && chmod 600 deploy/.env
docker compose -f deploy/compose.yaml run --rm odoo-mcp odoo-mcp gen-key     # paste into ODOO_MCP_MASTER_KEY
$EDITOR deploy/.env     # ODOO_URL, ODOO_DB, BACKEND, PUBLIC_URL, MASTER_KEY, WRITE_MODE=elicit
```

* `ODOO_MCP_PUBLIC_URL` must be exactly the public HTTPS origin (`https://mcp.example.com`, no path, no trailing slash). It is
  the OAuth issuer and the audience tokens are bound to; a mismatch makes sign-in fail.
* **Never set `ODOO_MCP_WRITE_MODE=token_only` in production.** It removes the human approval step and exists only so the
  automated tests can run without a person. `off` makes the server read-only.
* Keep `ODOO_MCP_STATIC_KEYS=false` unless you need the header fallback (doc 04, shared-key caveat).
* Store the master key somewhere other than the server (password manager). If it is lost, all stored grants are
  unreadable and everyone must sign in again; if it leaks, rotate it (7.7).

Check the Odoo connection before exposing anything:

```bash
docker compose -f deploy/compose.yaml run --rm odoo-mcp python - <<'PY'
import asyncio, os
from odoo_mcp.config import Settings
from odoo_mcp.odoo import BackendFactory, Credential
s = Settings.from_env(); f = BackendFactory(backend=s.odoo_backend, base_url=s.odoo_url, db=s.odoo_db)
async def main():
    b = f.for_credential(Credential(os.environ["L"], os.environ["K"]))
    print(await b.server_version()); print(await b.identify()); await f.aclose()
asyncio.run(main())
PY
```

(run with `-e L=mcp.alice -e K=<her key>`). Expect the version and her identity; an auth error means a wrong DB name,
login or key.

## 7.3 Ingress option A: Cloudflare Tunnel (recommended, no inbound port)

1. Cloudflare Zero Trust → Networks → Tunnels → create a tunnel, copy the token into `CLOUDFLARE_TUNNEL_TOKEN`.
2. Public hostname `mcp.example.com` → service `http://odoo-mcp:8080`.
3. `docker compose -f deploy/compose.yaml --env-file deploy/.env --profile tunnel up -d --build`
4. In Cloudflare, do **not** put a WAF "bot fight" or challenge rule on this hostname: Claude's servers are not browsers
   and a challenge page looks like an authentication failure.

**Timeout caveat.** Cloudflare's proxy ends a request that gets no response within 125 seconds (HTTP 524; older pages still
say 100 s; longer needs Enterprise) ([Cloudflare: connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/), [error 524](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/error-524/)). Claude allows tool calls up to 240 s. Normal tool calls
here take tens of milliseconds, so this only matters while a human is deciding on a write approval: with a client that
uses the stateless 2026-07-28 flow the approval is a separate round trip (the server returns immediately and the client
re-sends the answer), so nothing is held open; with a client on the older flow the request is held open while the person
decides. Approvals that take longer than ~2 minutes may fail on the tunnel path: re-propose and apply. **Not tested through
Cloudflare.**

## 7.4 Ingress option B: Caddy on 443

Port-forward 443 (and 80 for the certificate challenge) to the host, point DNS at it, then:

```bash
docker compose -f deploy/compose.yaml --env-file deploy/.env --profile caddy up -d --build
```

`deploy/Caddyfile` exposes only `/mcp`, `/authorize`, `/token`, `/register`, `/revoke`, `/login`, `/healthz` and
`/.well-known/*`, disables response buffering, allows 240 s for the upstream and caps bodies at 1 MB. Everything else is a 404.
If you prefer your own reverse proxy, keep those properties and make sure it sets `X-Forwarded-Proto` and does **not** buffer.

## 7.5 Verify from outside before touching claude.ai

```bash
curl -si https://mcp.example.com/mcp -X POST -H 'content-type: application/json' -d '{}' | head -5     # 401 + WWW-Authenticate: Bearer resource_metadata=…
curl -s https://mcp.example.com/.well-known/oauth-protected-resource/mcp | jq .          # resource == https://mcp.example.com/mcp
curl -s https://mcp.example.com/.well-known/oauth-authorization-server | jq '.issuer, .code_challenge_methods_supported'
```

You should get a 401 with `resource_metadata`, the resource equal to your URL plus `/mcp`, and `["S256"]`.

## 7.6 Add the custom connector in claude.ai

From Anthropic's [custom connector documentation](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) (checked on the day this was written; menu names change, follow what the dialog shows):

* **Team / Enterprise:** an Owner (or an Enterprise role with library management) goes to *Organization settings → Connectors →
  Add → Custom → Web*. **Individual plans:** the same flow from *Customize → Connectors* (not tested here).
* **URL:** `https://mcp.example.com/mcp` — your `ODOO_MCP_PUBLIC_URL` plus `/mcp`, exactly.
* **Authentication: OAuth.** If asked how Claude identifies itself, choose automatic registration (**DCR**). This server does
  not implement Client ID Metadata Documents. Do **not** choose an API-key/static-header option for a multi-person team: that
  header is shared by the whole organisation (doc 04).
* Each person then opens *Customize → Connectors*, finds the connector and clicks **Connect**. A page from *your* server
  appears: they enter their `mcp.<name>` login and their Odoo API key and tick "allow changes" only if they want Claude to be
  able to propose changes. They are sent back to Claude.
* First test, read-only: "Who am I in Odoo?" must show their `mcp.` login and scopes. Then "Find contacts matching Acme".
* Write test: "Add an internal note on <a test partner> saying hello". Claude previews the change, then asks you to approve.
  **Whether claude.ai renders the approval form is not verified here.** In every headless test the write was refused for lack
  of a human, which is the intended fail-closed behaviour. If your client cannot show the form, writes will not happen (the
  tool says so); read access is unaffected.

## 7.7 Rotation and revocation

| Event | Do |
|---|---|
| Person leaves, or a key leaks | `docker compose -f deploy/compose.yaml exec odoo-mcp odoo-mcp grants revoke-login --login mcp.alice`, then **delete the key in Odoo** (Preferences → Account Security) and archive the Odoo user. Tokens stop working at the next request. |
| Scheduled key rotation (at most every 90 days; Odoo enforces the expiry anyway) | Person creates a new Odoo key → you run `grants revoke-login` (or let the old key expire; the next call revokes the grant by itself and returns a 401) → person clicks Connect again and enters the new key → delete the old key in Odoo. |
| Static key | `keys list`, `keys revoke --label …`, `keys create …` (doc 04). Default lifetime 60 days. |
| Master key leak or planned rotation | Generate a new one, stop the service, replace it in `.env`, delete `/data/state.db` **after** backing it up for audit purposes, start again. All grants and tokens are invalidated and every person signs in again. (In-place re-encryption is not implemented.) |
| Suspected abuse | `odoo-mcp audit tail -n 200`; `odoo-mcp audit verify` checks the hash chain. Failed auth, refused logins and denied calls are all in the log. |
| Switch to read-only immediately | set `ODOO_MCP_WRITE_MODE=off`, `docker compose … up -d` |

## 7.8 Check your own database's fields

```bash
ODOO_URL=… ODOO_DB=… ODOO_LOGIN=mcp.alice ODOO_KEY=… ODOO_BACKEND=xmlrpc uv run python scripts/dump_fields_get.py
```

It compares every allowlisted field with your database's `fields_get` (exists, readable, sortable, searchable) and lists
differences. A missing field means the tool that uses it will error for that model until `src/odoo_mcp/policy.py` is adjusted.

## 7.9 Backups, logs, upgrades

* **Back up the `odoo-mcp_mcp-data` volume** (SQLite: grants with encrypted keys, hashed tokens, the audit chain) and the master
  key separately:
  `docker run --rm -v odoo-mcp_mcp-data:/data -v "$PWD":/b alpine tar czf /b/mcp-data-$(date +%F).tgz -C /data .`
  Single replica only: SQLite is not shared between containers.
* **Ship logs off the host.** The `odoo_mcp.audit` logger writes JSON lines to the container's stdout (rotated at 10 × 20 MB).
  Forward them to storage the server cannot modify; the hash chain alone does not protect against someone with host access (doc 04).
* **Upgrading Odoo 18 → 19:** set `ODOO_MCP_ODOO_BACKEND=json2`, restart, have everyone reconnect, run `scripts/dump_fields_get.py`.
  The same contract tests pass on both (doc 05).
* **Claude Code users:** Claude Code remembers "needs authentication" per server *name*; if sign-in fails once, remove and
  re-add the server under a new name.
* Update: `git pull && docker compose -f deploy/compose.yaml --env-file deploy/.env --profile <tunnel|caddy> up -d --build`.

## 7.10 Troubleshooting

| Symptom | Cause |
|---|---|
| Claude says the connector failed to connect, no login page | `PUBLIC_URL` differs from the URL typed into Claude; proxy strips `X-Forwarded-Proto`; a Cloudflare challenge rule |
| Login page: "Odoo rejected that login/API key." | Wrong DB name, expired key, key belongs to another user, or Odoo Online plan without external API |
| Login page: "does not look like…" / refused | Login not `mcp.…`, or the user is in an administrator group |
| Tools return "Odoo user is not allowed…" | Working as designed: that Odoo user lacks the access. Fix the groups in Odoo, not here |
| Every call returns 401 after some weeks | The person's Odoo key expired; rotate (7.7) |
| Writes always "not approved" | Client has no approval prompt (headless/API clients) or the user declined |

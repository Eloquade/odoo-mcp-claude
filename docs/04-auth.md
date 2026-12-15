# 4. Authentication, authorisation and audit

Goal: every call reaches Odoo **as the person who asked**, so Odoo's own access rights decide what happens. The server
never holds an administrator credential and has no code path that bypasses an Odoo ACL.

## 4.1 The model in one paragraph

Each person gets a **dedicated Odoo user** (login must match `^mcp[._-].+`, e.g. `mcp.alice`) with only the groups that
person needs, and an **Odoo API key** created by that user. The user signs in to this server once, from Claude, through
OAuth 2.1. The server checks the key against Odoo, stores it encrypted, and hands Claude an opaque token that is only
good for this server. Claude never sees the Odoo key. Every later request is mapped from the token to that person's
key, and the call to Odoo is made with it.

## 4.2 OAuth flow (what is implemented, what was verified)

```
claude.ai ──GET /mcp (no token)──────────────────────────────▶ 401, WWW-Authenticate: Bearer resource_metadata=…
          ──GET /.well-known/oauth-protected-resource/mcp──▶ { resource, authorization_servers:[this server] }   (RFC 9728)
          ──GET /.well-known/oauth-authorization-server───▶ endpoints, S256, iss parameter, auth methods incl. none (RFC 8414)
          ──POST /register (DCR)──────────────────────────▶ client_id (redirect must be on the allowlist)
          ──GET /authorize?…&code_challenge=…&resource=…──▶ 302 /login?ticket=<sealed>
 browser  ──/login: Odoo login + API key [+ write tick]───▶ Odoo check (identify, group check) ─▶ 302 callback?code=…&iss=…
          ──POST /token (code + PKCE verifier + resource)─▶ access (1 h) + refresh (30 d, rotating)
          ──POST /mcp  Authorization: Bearer omt_…────────▶ tools
```

| Property | How | Test |
|---|---|---|
| PKCE S256 mandatory | SDK provider + our code store | `test_oauth_flow.py` |
| Audience binding (RFC 8707 `resource`) | `/authorize` rejects a foreign `resource`; token is bound to the MCP URL | `test_authorize_rejects_wrong_resource` |
| Issuer in the redirect (RFC 9207) | advertised as supported, always sent | `test_oauth_flow.py` |
| Redirect allowlist | `https://claude.ai/api/mcp/auth_callback` (hosted Claude), and loopback `http://localhost:<port>/callback` / `http://127.0.0.1:<port>/callback` (Claude Code); anything else is refused at registration. Extend with `ODOO_MCP_ALLOWED_REDIRECTS` if Anthropic documents another callback | `test_registration_rejects_foreign_redirect` |
| Tokens opaque, stored hashed | only SHA-256 digests are in the database | `test_full_flow_issues_audience_bound_tokens` |
| Refresh rotation + reuse detection | replaying an old refresh token fails **and revokes the whole grant** | `test_refresh_rotates_and_reuse_revokes_grant` |
| Refresh cannot widen scope | | `test_refresh_cannot_widen_scope` |
| Tokens never in the query string | Bearer header only (spec) | `test_protocol.py` |
| Odoo key revoked/expired later | the next call fails cleanly, the grant is revoked, the following request is a 401, and Claude restarts sign-in | `test_key_revoked_in_odoo_mid_session_kills_the_grant` |

**Dynamic Client Registration vs CIMD.** Claude falls back to DCR unless the authorization server advertises Client ID
Metadata Documents and the `none` auth method. This server uses DCR and advertises `client_id_metadata_document_supported=false`.
CIMD is **not implemented**. It is a candidate improvement because it would remove the open `/register` endpoint; the
mitigations today are the redirect allowlist (a registered client can only ever send a user back to Claude) and a cap of
500 stored clients (`Settings.max_clients`; the oldest are evicted, because Claude registers a client per fresh connection).
`/register` is limited to 20 registrations per client IP per hour (`ODOO_MCP_REGISTER_PER_HOUR`; excess gets HTTP 429 and an audit row `register_rate_limited`). Behind a proxy the IP is taken from `X-Forwarded-For`, so keep `--trusted-proxies` and the published port restricted to your proxy; a second limit at the proxy is still sensible.

**Scopes.** `odoo.read` and `odoo.write`. DCR clients are registered with both so that Claude's scope request always
validates; the *real* grant decision is the checkbox on the login page: read is always granted, write only if ticked.
Write tools check the granted scope on every call.

## 4.3 The login page and what it refuses

The page is served by this server over HTTPS (not by Anthropic). It asks for the Odoo login and API key. On submit the
server:

1. checks the CSRF double-submit cookie and the sealed ticket (expires after 10 min; it carries only the pending authorisation request, not a credential);
2. applies rate limits: 6 attempts per login and 10 per IP per 5 minutes (configurable), then 429;
3. calls Odoo with that key and **asks Odoo who the key belongs to** (`authenticate` + `read` on Odoo 18, `context_get` + `read` on 19);
4. **refuses** if the login does not match `^mcp[._-].+`, if the key's owner is not the typed login, or if the user is in
   `base.group_system` or `base.group_erp_manager` (a connector must never run as an administrator);
5. stores the key encrypted (Fernet, purpose-bound HKDF subkey of `ODOO_MCP_MASTER_KEY`) and issues the authorisation code.

Check 4's "key belongs to the typed login" was found to be unreliable on the JSON-2 backend (Odoo 19 selects the user by
key alone, so looking the user up by login mis-attributed a mismatched pair); `Json2Backend.identify()` now asks Odoo which
user the key authenticates (`res.users.context_get().uid`) and the contract tests run against both backends.

The page sends `Cache-Control: no-store`, `X-Frame-Options: DENY`, a strict CSP, `Referrer-Policy: no-referrer`; the key field
is `type=password autocomplete=off`. A wrong login and a wrong key give the same message ("Odoo rejected that login/API key."), so the page does not reveal which
logins exist. The more specific refusals ("does not belong to that login", the administrator-group refusal) are only
shown after Odoo has accepted the key, i.e. to someone who already holds a valid credential.

## 4.4 API-key header fallback (static key)

For clients that cannot do OAuth (or for Claude's "static header" connector option) an operator can mint a key:

```
odoo-mcp keys create --login mcp.alice --label alice-laptop --odoo-api-key-file /run/secrets/alice_odoo_key --expires-days 30 [--read-only]
```

This prints an `omk_…` token **once** (only its hash is stored). It is accepted as `X-API-Key`, `X-Auth-Token`
(Claude's supported static header names), or `Authorization: Bearer`. It maps to the same per-user Odoo key and goes
through the same policy, rate limits and audit. `keys list` shows labels and expiry (never the token); `keys revoke --label …` kills one;
`grants revoke-login --login mcp.alice` kills every OAuth grant and static key for that person at once. Default expiry: 60 days.

> **Important caveat for Team and Enterprise plans.** Claude's static-header option sends **the same header value for
> every member of the organisation**. A static key therefore means "everyone in the org acts as this one Odoo user".
> Use OAuth for anything multi-user. Static keys are for single-user setups, Claude Code, and the automated test suites.

## 4.5 Least privilege on the Odoo side (what to configure)

* One Odoo user per person, named `mcp.<person>`, **not** the person's normal login, so access can be cut independently.
* Groups: only what the person needs (for example *Sales / User: Own Documents Only*). Because calls run as that user,
  Odoo record rules (own documents, multi-company) apply with no extra code. This is demonstrated in
  `test_record_rules_limit_what_a_salesperson_sees` and the out-of-scope AccessError tests (doc 05).
* API keys: Odoo caps non-admin key lifetimes (default maximum 90 days in Odoo 18) so keys expire by design; the runbook
  schedules rotation.
* Never put these users in *Settings* (`base.group_system`) or *Access Rights* (`base.group_erp_manager`); the login
  page refuses them.

## 4.6 Audit log

Every MCP request is audited, including refusals. One row per event in SQLite (`/data/state.db`), mirrored as a JSON
line on the `odoo_mcp.audit` logger (stdout in the container) so it can be shipped off the host.

| Event | When |
|---|---|
| `rpc` | any MCP method (`initialize`, `server/discover`, `tools/list`, …), with protocol version |
| `tool_call` | each tool call: principal, tool, redacted arguments, duration, status, Odoo error class |
| `tool_call` for `propose_change` / `apply_change` | additionally records `op`, `target` (model and record), the first 8 characters of the change nonce, `write_mode`, and `approval: declined` when the human said no |
| `login_ok`, `login_refused`, `login_csrf_failed`, `login_rate_limited` | the login page |
| `static_key_created`, `grant` / `revoked`, `refresh_reuse_detected` | key and grant lifecycle |
| `auth_denied` | any 401/403 at the MCP edge (rate-limited to 30/min/IP so it cannot be used to fill the disk) |
| `rate_limited`, `denied` | per-person call limits, scope refusals |

Arguments are shrunk and masked before storage: strings over 200 characters are cut, any key whose name looks like a
secret (`key`, `token`, `password`, `secret`, …) becomes `***`, and Odoo API keys never reach the log (tested). Rows
form a hash chain (`hash = SHA-256(ts, prev_hash, event, principal, tool, status, duration, detail)`).
`odoo-mcp audit verify` re-computes it and reports the first broken row.

**What the chain does and does not give you.** It detects accidental corruption and casual edits or deletions in the middle
of the log. It is *not* keyed, so someone with write access to the database file can recompute it. For evidence that
survives a compromised host, ship the JSON lines to storage the server cannot write to (the runbook covers this).

## 4.7 What is deliberately not here

* No admin or "service" credential: there is no configuration that makes the server call Odoo as anyone but the signed-in person.
* No token passthrough: the Odoo key is never sent to Claude or logged; Claude's token is never sent to Odoo.
* No session state: the server follows the stateless 2026-07-28 transport, so a restart loses nothing except in-flight calls
  (grants, tokens and nonces are in SQLite).

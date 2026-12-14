"""Operator CLI: ``odoo-mcp serve | gen-key | keys ... | grants ... | audit ...``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
import time
from pathlib import Path

from .auth.enroll import EnrollmentRefused, preflight
from .auth.principal import ALL_SCOPES, SCOPE_READ
from .auth.provider import STATIC_PREFIX, OdooOAuthProvider
from .config import Settings
from .crypto import Keyring, gen_master_key, new_secret, sha256_hex
from .odoo import BackendFactory
from .store import AsyncStore, Store


def _boot(settings: Settings) -> tuple[Store, OdooOAuthProvider, BackendFactory]:
    store = Store(Path(settings.data_dir) / "state.db")
    provider = OdooOAuthProvider(settings, Keyring(settings.master_key), AsyncStore(store))
    factory = BackendFactory(backend=settings.odoo_backend, base_url=settings.odoo_url, db=settings.odoo_db,  # type: ignore[arg-type]
                             context={"lang": settings.odoo_lang}, timeout_s=settings.odoo_timeout_s, verify_tls=settings.odoo_verify_tls)
    return store, provider, factory


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from .server import build_app

    settings = Settings.from_env()
    app, _ = build_app(settings)
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=True, forwarded_allow_ips=args.trusted_proxies,
                log_level="info", server_header=False, access_log=False)


def cmd_keys_create(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    store, provider, factory = _boot(settings)
    odoo_key = Path(args.odoo_api_key_file).read_text().strip() if args.odoo_api_key_file else getpass.getpass("Odoo API key for that user: ")

    async def go() -> str:
        try:
            enrolled = await preflight(settings, factory, args.login, odoo_key)
        except EnrollmentRefused as exc:
            raise SystemExit(f"Refused: {exc.reason}") from None
        finally:
            await factory.aclose()
        token = new_secret(STATIC_PREFIX, 32)
        scopes = [SCOPE_READ] + ([] if args.read_only else ["odoo.write"])
        expires = time.time() + args.expires_days * 86400
        store.put_static_key(sha256_hex(token), args.label, enrolled.identity.login, enrolled.identity.uid,
                             provider.encrypt_key(odoo_key), scopes, expires)
        store.audit("static_key_created", principal=f"static:{enrolled.identity.login}", status="ok",
                    detail={"label": args.label, "scopes": scopes, "expires_days": args.expires_days})
        return token

    token = asyncio.run(go())
    print("Static key created. It is shown ONCE; put it in the connector's request header (X-API-Key):\n")
    print(f"  {token}\n")


def cmd_main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="odoo-mcp")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the MCP server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--trusted-proxies", default="127.0.0.1", help="comma list of proxy IPs whose X-Forwarded-* are trusted")
    s.set_defaults(fn=cmd_serve)

    g = sub.add_parser("gen-key", help="print a new master key")
    g.set_defaults(fn=lambda a: print(gen_master_key()))

    k = sub.add_parser("keys", help="static API-key fallback (header auth)").add_subparsers(dest="sub", required=True)
    kc = k.add_parser("create")
    kc.add_argument("--login", required=True, help="dedicated Odoo login (e.g. mcp.alice)")
    kc.add_argument("--label", required=True)
    kc.add_argument("--odoo-api-key-file", help="file holding the user's Odoo API key (else prompt)")
    kc.add_argument("--expires-days", type=int, default=60)
    kc.add_argument("--read-only", action="store_true")
    kc.set_defaults(fn=cmd_keys_create)
    kl = k.add_parser("list")
    kl.set_defaults(fn=lambda a: print(json.dumps(_boot(Settings.from_env())[0].list_static_keys(), indent=2, default=str)))
    kr = k.add_parser("revoke")
    kr.add_argument("--label", required=True)
    kr.set_defaults(fn=lambda a: print("revoked:", _boot(Settings.from_env())[0].revoke_static_key(a.label)))

    gr = sub.add_parser("grants", help="OAuth grants").add_subparsers(dest="sub", required=True)
    gr.add_parser("list").set_defaults(fn=lambda a: print(json.dumps(_boot(Settings.from_env())[0].list_grants(), indent=2, default=str)))
    gv = gr.add_parser("revoke-login", help="revoke every grant and static key of an Odoo login (use after rotating its API key)")
    gv.add_argument("--login", required=True)
    gv.set_defaults(fn=lambda a: print("revoked:", _boot(Settings.from_env())[0].revoke_grants_for_login(a.login)))

    au = sub.add_parser("audit", help="audit log").add_subparsers(dest="sub", required=True)
    at = au.add_parser("tail")
    at.add_argument("-n", type=int, default=30)
    at.set_defaults(fn=lambda a: [print(json.dumps(r, default=str)) for r in reversed(_boot(Settings.from_env())[0].audit_rows(a.n))])
    av = au.add_parser("verify")

    def _verify(_: argparse.Namespace) -> None:
        bad = _boot(Settings.from_env())[0].verify_audit_chain()
        print("audit chain intact" if bad is None else f"AUDIT CHAIN BROKEN at seq {bad}")
        sys.exit(0 if bad is None else 2)

    av.set_defaults(fn=_verify)

    args = p.parse_args(argv)
    args.fn(args)


def main() -> None:
    cmd_main()


if __name__ == "__main__":
    main()

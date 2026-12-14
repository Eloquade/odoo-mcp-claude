#!/usr/bin/env python3
"""Compare this server's field allowlist with YOUR Odoo database's `fields_get` (run before first use, and after upgrades).

    ODOO_URL=https://x.odoo.com ODOO_DB=x ODOO_LOGIN=mcp.reader ODOO_KEY=... uv run python scripts/dump_fields_get.py [--write out.json]

Reports: allowlisted fields that do not exist in your database (custom edition / different version), type or relation
mismatches, and fields that are not sortable/searchable. It never writes to Odoo. Use a dedicated read-only user.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from odoo_mcp.odoo import BackendFactory, Credential
from odoo_mcp.policy import REGISTRY


async def main(write: str | None) -> int:
    url, db, login, key = (os.environ.get(k) for k in ("ODOO_URL", "ODOO_DB", "ODOO_LOGIN", "ODOO_KEY"))
    if not all((url, db, login, key)):
        sys.exit("set ODOO_URL, ODOO_DB, ODOO_LOGIN, ODOO_KEY")
    backend_name = os.environ.get("ODOO_BACKEND", "xmlrpc")
    f = BackendFactory(backend=backend_name, base_url=url.rstrip("/"), db=db)  # type: ignore[arg-type]
    b = f.for_credential(Credential(login, key))
    problems, dump = 0, {}
    try:
        ver = await b.server_version()
        print(f"Odoo {ver.raw} (series {ver.series}) via {backend_name}")
        for model, pol in sorted(REGISTRY.items()):
            try:
                fg = await b.fields_get(model, ["type", "relation", "sortable", "searchable", "store", "string"])
            except Exception as exc:  # noqa: BLE001
                print(f"  {model}: cannot read fields_get ({type(exc).__name__}); module not installed or no access")
                problems += 1
                continue
            dump[model] = fg
            for fld in sorted(pol.fields):
                if fld not in fg:
                    print(f"  MISSING   {model}.{fld}")
                    problems += 1
                    continue
                if fld in pol.relations and (fg[fld]["type"] != "many2one" or fg[fld].get("relation") != pol.relations[fld]):
                    print(f"  RELATION  {model}.{fld}: expected many2one->{pol.relations[fld]}, got {fg[fld]['type']}->{fg[fld].get('relation')}")
                    problems += 1
                if fld in pol.untrusted_html and fg[fld]["type"] != "html":
                    print(f"  TYPE      {model}.{fld} is {fg[fld]['type']}, policy treats it as html")
                    problems += 1
                if fld in pol.untrusted_text and fg[fld]["type"] not in ("char", "text"):
                    print(f"  TYPE      {model}.{fld} is {fg[fld]['type']}, policy treats it as text")
                    problems += 1
                if not fg[fld].get("sortable") and fld not in pol.no_sort:
                    print(f"  SORT      {model}.{fld} is not sortable in your Odoo (add to no_sort)")
                    problems += 1
                if not fg[fld].get("searchable") and fld not in pol.no_search:
                    print(f"  SEARCH    {model}.{fld} is not searchable in your Odoo (add to no_search)")
                    problems += 1
            # free-text-looking fields that the policy does NOT treat as untrusted (candidates to review)
            for fld, meta in sorted(fg.items()):
                if fld in pol.fields and meta["type"] in ("html", "text") and fld not in pol.untrusted_html | pol.untrusted_text:
                    print(f"  REVIEW    {model}.{fld} is {meta['type']} but not fenced as untrusted")
                    problems += 1
    finally:
        await f.aclose()
    if write:
        with open(write, "w") as fh:
            json.dump(dump, fh, indent=1, sort_keys=True)
        print(f"fields_get written to {write}")
    print("OK: policy matches your database" if not problems else f"{problems} problem(s) to review before go-live")
    return 1 if problems else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--write")
    sys.exit(asyncio.run(main(ap.parse_args().write)))

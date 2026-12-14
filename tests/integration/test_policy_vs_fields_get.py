"""Re-derives the policy's claims from the live Odoo: every field exists, types/relations match, and
default orders / no_sort / no_search agree with Odoo's own `sortable` / `searchable` flags."""

import asyncio

import pytest

from odoo_mcp.odoo import BackendFactory, Credential
from odoo_mcp.policy import REGISTRY
from tests.harness import BACKEND, DBNAME, ODOO_PORT, seed_state

pytestmark = pytest.mark.odoo


@pytest.fixture(scope="module")
def fields_by_model():
    seed = seed_state()

    async def go():
        f = BackendFactory(backend=BACKEND, base_url=f"http://127.0.0.1:{ODOO_PORT}", db=DBNAME)
        b = f.for_credential(Credential("mcp.manager", seed["keys"]["mcp.manager"]))
        try:
            return {m: await b.fields_get(m, ["type", "relation", "sortable", "searchable", "store"]) for m in REGISTRY}
        finally:
            await f.aclose()

    return asyncio.run(go())


@pytest.mark.parametrize("model", sorted(REGISTRY))
def test_policy_matches_live_fields(model, fields_by_model):
    pol, fg = REGISTRY[model], fields_by_model[model]
    missing = sorted(f for f in pol.fields if f not in fg)
    assert not missing, f"{model}: fields not in fields_get: {missing}"
    for fname, target in pol.relations.items():
        assert fg[fname]["type"] == "many2one" and fg[fname]["relation"] == target, (model, fname)
    for fname in pol.untrusted_html:
        assert fg[fname]["type"] == "html", f"{model}.{fname} is {fg[fname]['type']}, not html"
    for fname in pol.untrusted_text:
        assert fg[fname]["type"] in ("char", "text"), f"{model}.{fname} is {fg[fname]['type']}"


@pytest.mark.parametrize("model", sorted(REGISTRY))
def test_sort_and_search_flags_agree_with_odoo(model, fields_by_model):
    pol, fg = REGISTRY[model], fields_by_model[model]
    for f in pol.fields:
        if not fg[f].get("sortable"):
            assert f in pol.no_sort, f"{model}.{f} is not sortable in Odoo but not listed in no_sort"
        if not fg[f].get("searchable"):
            assert f in pol.no_search, f"{model}.{f} is not searchable in Odoo but not listed in no_search"
    for term in pol.default_order.split(","):
        assert fg[term.split()[0]].get("sortable"), f"{model} default_order uses unsortable {term!r}"

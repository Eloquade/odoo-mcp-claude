from __future__ import annotations

import pytest

from tests.harness import OAuthFlow, LiveServer, seed_state, start_server, db_connect


def _odoo_up() -> bool:
    try:
        db_connect().close()
        return seed_state() is not None
    except Exception:  # noqa: BLE001
        return False


def pytest_collection_modifyitems(config, items):
    if _odoo_up():
        return
    skip = pytest.mark.skip(reason="Odoo 18 test bed not running/seeded (docker compose -p odoomcp-test up; testbed/seed.sh 18)")
    for it in items:
        if "odoo" in it.keywords:
            it.add_marker(skip)


@pytest.fixture(scope="session")
def seed():
    return seed_state()


@pytest.fixture(scope="module")
def server():
    srv = start_server(write_mode="elicit", login_attempts_per_login=500, login_attempts_per_ip=500, rate_per_minute=100000)
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def server_token_only():
    srv = start_server(write_mode="token_only", login_attempts_per_login=500, login_attempts_per_ip=500, rate_per_minute=100000)
    yield srv
    srv.stop()


def login_tokens(srv: LiveServer, seed, who: str, *, allow_write: bool = True):
    return OAuthFlow(srv).full(who, seed["keys"][who], allow_write=allow_write)

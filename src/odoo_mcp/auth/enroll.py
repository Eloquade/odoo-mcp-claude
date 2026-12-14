"""Enrollment preflight: may this Odoo login be connected to Claude at all?

Enforces the least-privilege contract BEFORE a credential is stored:
  1. the login matches the dedicated-user pattern (default ``mcp.*``),
  2. the key authenticates and belongs to that login,
  3. the user holds none of the forbidden groups (Administration / Settings by default),
  4. the account is internal (Odoo only lets internal users create API keys:
     res.users.apikeys ``check_access_make_key``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..config import Settings
from ..odoo import BackendFactory, Credential, OdooAuthError, OdooError
from ..odoo.base import OdooIdentity


class EnrollmentRefused(Exception):
    """``reason`` is safe to show on the login page."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Enrolled:
    identity: OdooIdentity
    credential: Credential


async def preflight(settings: Settings, factory: BackendFactory, login: str, api_key: str) -> Enrolled:
    login = login.strip()
    if not re.fullmatch(settings.login_regex, login):
        raise EnrollmentRefused(
            "This Odoo login is not allowed to connect. Use the dedicated MCP user created for you (see your administrator)."
        )
    if not (20 <= len(api_key) <= 256) or not api_key.isprintable():
        raise EnrollmentRefused("That does not look like an Odoo API key.")
    cred = Credential(login=login, api_key=api_key)
    backend = factory.for_credential(cred)
    try:
        ident = await backend.identify()
        if ident.login != login:
            raise EnrollmentRefused("The API key does not belong to that login.")
        for group in settings.forbidden_groups:
            if await backend.user_has_group(group):
                raise EnrollmentRefused(
                    "This Odoo user has administrator-level rights and cannot be connected. "
                    "Create a dedicated least-privilege user instead."
                )
    except OdooAuthError:
        raise EnrollmentRefused("Odoo rejected that login/API key.") from None
    except OdooError:
        raise EnrollmentRefused("Could not verify the credentials with Odoo right now. Try again later.") from None
    return Enrolled(identity=ident, credential=cred)

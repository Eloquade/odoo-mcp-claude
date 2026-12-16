"""The ONE interface through which this server talks to Odoo.

Everything above this layer (tools, policy, audit) is backend-agnostic. Two
implementations exist:

* ``XmlRpcBackend``  - Odoo 18 (``/xmlrpc/2``). XML-RPC and ``/jsonrpc`` are
  scheduled for removal in Odoo 22 / Online 21.1 (Odoo 19 docs, "External
  JSON-2 API", deprecation notice).
* ``Json2Backend``   - Odoo 19+ (``/json/2/<model>/<method>``).

Design rules enforced here, not in the callers:

* There is no ``unlink`` on the interface, and ``call_method`` refuses it (and
  every private / dangerous method) by name. "No deletes" is structural.
* The RPC ``context`` is fixed by the server. It is never taken from tool
  input: ``call_kw`` lets a caller choose context keys such as
  ``allowed_company_ids`` or ``tracking_disable`` (odoo/api.py ``call_kw``).
* Odoo exceptions are mapped to a small typed hierarchy. Tracebacks and raw
  fault strings never leave this layer (they can contain data, group names and
  record names; see ``ir.model.access._make_access_error``).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

Domain = list[Any]
Record = dict[str, Any]


# --------------------------------------------------------------------------- errors
class OdooError(Exception):
    """Base class. ``public_message`` is safe to show to the model/user."""

    code = "odoo_error"

    def __init__(self, public_message: str, *, detail: str | None = None) -> None:
        super().__init__(public_message)
        self.public_message = public_message
        # ``detail`` is for the server-side audit log only. Never returned to a client.
        self.detail = detail


class OdooAuthError(OdooError):
    """Credentials rejected (bad, expired or revoked API key; inactive user)."""

    code = "odoo_auth"


class OdooAccessError(OdooError):
    """Odoo itself refused the operation (``odoo.exceptions.AccessError``): ACL or record rule."""

    code = "odoo_access_denied"


class OdooUserError(OdooError):
    """Business/validation rule (``UserError`` / ``ValidationError`` / ``MissingError``)."""

    code = "odoo_user_error"


class OdooConnectionError(OdooError):
    code = "odoo_unreachable"


class OdooServerError(OdooError):
    code = "odoo_server_error"


class OdooPolicyError(OdooError):
    """Blocked by THIS server before reaching Odoo (forbidden method, bad shape)."""

    code = "policy_blocked"


# --------------------------------------------------------------------------- values
@dataclass(frozen=True)
class Credential:
    """What a request authenticates to Odoo with. ``api_key`` must never be logged."""

    login: str
    api_key: str = field(repr=False)
    #: Known uid (from enrollment). Saves one ``authenticate`` round trip, which on Odoo 18 costs a full API-key hash
    #: check (~100 ms). Safe: ``execute_kw(db, uid, key, ...)`` verifies the key against THAT uid, so a wrong hint just fails.
    uid: int | None = None


@dataclass(frozen=True)
class OdooIdentity:
    uid: int
    login: str
    name: str
    company_id: int | None
    company_ids: tuple[int, ...]
    lang: str | None = None


@dataclass(frozen=True)
class ServerVersion:
    major: int
    minor: int
    series: str  # e.g. "18.0", "saas~18.2"
    raw: str


# Methods this adapter will ever invoke through ``call_method``. Everything else
# is refused before the network. Adding one is a reviewed code change.
ALLOWED_METHODS: frozenset[str] = frozenset(
    {
        # read side
        "search_read",
        "search_count",
        "read",
        "fields_get",
        "read_group",  # 18.x public aggregation; 19+ prefers formatted_read_group
        "formatted_read_group",
        "has_group",
        "context_get",
        "check_access_rights",  # deprecated in 18, used only as a capability probe
        "has_access",
        # write side (the *only* mutating entry points)
        "create",
        "write",
        "message_post",
        "action_confirm",
    }
)

# Belt and braces: even if someone adds these to ALLOWED_METHODS they are refused.
FORBIDDEN_METHODS: frozenset[str] = frozenset(
    {"unlink", "sudo", "with_user", "with_env", "browse", "execute", "execute_kw", "_auto_init"}
)


def assert_method_allowed(method: str) -> None:
    if method in FORBIDDEN_METHODS or method.startswith("_") or method not in ALLOWED_METHODS:
        raise OdooPolicyError(f"Method '{method}' is not permitted by this server.")


# --------------------------------------------------------------------------- interface
class OdooBackend(ABC):
    """Per-credential handle to one Odoo database. Cheap to create per request."""

    flavor: Literal["xmlrpc", "json2"]

    # -- identity / metadata ------------------------------------------------
    @abstractmethod
    async def server_version(self) -> ServerVersion: ...

    @abstractmethod
    async def identify(self) -> OdooIdentity:
        """Authenticate and return who Odoo says this credential is. Raises OdooAuthError."""

    @abstractmethod
    async def user_has_group(self, xmlid: str) -> bool:
        """``res.users.has_group`` for the authenticated user (used by the privilege preflight)."""

    # -- reads ----------------------------------------------------------------
    @abstractmethod
    async def search_read(
        self,
        model: str,
        domain: Domain,
        fields: list[str],
        *,
        limit: int,
        offset: int = 0,
        order: str | None = None,
    ) -> list[Record]: ...

    @abstractmethod
    async def search_count(self, model: str, domain: Domain) -> int: ...

    @abstractmethod
    async def read(self, model: str, ids: list[int], fields: list[str]) -> list[Record]: ...

    @abstractmethod
    async def aggregate(
        self,
        model: str,
        domain: Domain,
        groupby: list[str],
        measures: list[str],
        *,
        limit: int,
    ) -> list[Record]:
        """Grouped aggregation. ``measures`` are ``"field:agg"`` specs (e.g. ``amount_total:sum``).

        Each backend adapts to its Odoo series (``read_group`` on 18, ``formatted_read_group`` on 19+)
        and returns rows shaped ``{<groupby>: value, "__count": n, "<field>": aggregate...}``.
        """

    @abstractmethod
    async def fields_get(self, model: str, attributes: list[str] | None = None) -> dict[str, dict[str, Any]]: ...

    @abstractmethod
    async def can(self, model: str, operation: Literal["read", "write", "create", "unlink"]) -> bool:
        """Model-level ACL probe (``ir.model.access``) for the authenticated user."""

    # -- writes (no unlink, by design) -----------------------------------------
    @abstractmethod
    async def create(self, model: str, values: dict[str, Any]) -> int: ...

    @abstractmethod
    async def create_many(self, model: str, values_list: list[dict[str, Any]]) -> list[int]:
        """Create several records in ONE call, hence one Odoo transaction: all of them or none."""

    @abstractmethod
    async def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool: ...

    @abstractmethod
    async def call_method(
        self, model: str, method: str, ids: list[int], args: list[Any] | None = None, kwargs: dict[str, Any] | None = None
    ) -> Any:
        """Invoke an allowlisted public method (see ``ALLOWED_METHODS``)."""

    @abstractmethod
    async def aclose(self) -> None: ...

    async def __aenter__(self) -> "OdooBackend":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()


def clean_text(value: str, limit: int = 300) -> str:
    """Squash a fault string to one short, traceback-free line for audit/public use."""
    lines = [ln.strip() for ln in value.strip().splitlines() if ln.strip()]
    if not lines:
        return ""
    # Odoo returns a full Python traceback for unexpected errors; the informative line is the LAST one.
    chosen = lines[-1] if lines[0].startswith("Traceback") else lines[0]
    return chosen[:limit]

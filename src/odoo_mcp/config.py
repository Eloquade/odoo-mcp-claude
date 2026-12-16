"""Environment-driven configuration. Secrets may come from ``*_FILE`` (Docker/K8s secrets)."""

from __future__ import annotations

import os
import re
import json
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str | None = None) -> str | None:
    file_name = os.environ.get(f"ODOO_MCP_{name}_FILE")
    if file_name:
        return Path(file_name).read_text().strip()
    return os.environ.get(f"ODOO_MCP_{name}", default)


def _bool(v: str | None, default: bool) -> bool:
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


DEFAULT_REDIRECTS = (
    r"https://claude\.ai/api/mcp/auth_callback",       # hosted Claude apps (Claude connector docs, "Callback URLs")
    r"http://localhost:\d+/callback",                   # Claude Code loopback (RFC 8252), any port
    r"http://127\.0\.0\.1:\d+/callback",
)


@dataclass(frozen=True)
class Settings:
    odoo_url: str
    odoo_db: str
    odoo_backend: str  # "xmlrpc" | "json2"
    public_url: str  # e.g. https://mcp.example.com  (no trailing slash)
    master_key: str
    data_dir: Path
    #: "elicit": writes need a human to approve in the client (default).
    #: "token_only": writes need only propose->apply (relies on the client's own tool-approval UI). Test/headless only.
    #: "off": the write tools refuse everything.
    write_mode: str = "elicit"
    login_regex: str = r"^mcp[._-].+"
    forbidden_groups: tuple[str, ...] = ("base.group_system", "base.group_erp_manager")
    allowed_redirects: tuple[str, ...] = DEFAULT_REDIRECTS
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 86400
    auth_code_ttl: int = 300
    change_ttl: int = 600
    static_keys_enabled: bool = True
    odoo_timeout_s: float = 20.0
    odoo_verify_tls: bool = True
    rate_per_minute: int = 60
    max_clients: int = 500
    allowed_origins: tuple[str, ...] = ("https://claude.ai",)
    odoo_lang: str = "en_US"
    login_attempts_per_login: int = 6  # per 5 minutes
    login_attempts_per_ip: int = 10  # per 5 minutes
    register_per_hour: int = 20  # dynamic client registrations per client IP per hour (POST /register)
    # Operator-set, never model-set: {"mcp.lawrence": "lawrence@company.com"} makes timesheet.log / find_timesheets(mine_only)
    # act on the employee of that Odoo login instead of the MCP user's own employee. Odoo still enforces access rights.
    timesheet_as: dict[str, str] = field(default_factory=dict)
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def mcp_path(self) -> str:
        return "/mcp"

    @property
    def resource_url(self) -> str:
        return f"{self.public_url}{self.mcp_path}"

    @property
    def host(self) -> str:
        return re.sub(r"^https?://", "", self.public_url).split("/")[0]

    @classmethod
    def from_env(cls) -> "Settings":
        missing = [k for k in ("ODOO_URL", "ODOO_DB", "PUBLIC_URL", "MASTER_KEY") if not _env(k)]
        if missing:
            raise SystemExit("Missing required settings: " + ", ".join(f"ODOO_MCP_{m}" for m in missing))
        public = _env("PUBLIC_URL").rstrip("/")  # type: ignore[union-attr]
        if not public.startswith(("https://", "http://localhost", "http://127.0.0.1")):
            raise SystemExit("ODOO_MCP_PUBLIC_URL must be https:// (http only for localhost development).")
        backend = _env("ODOO_BACKEND", "xmlrpc")
        if backend not in ("xmlrpc", "json2"):
            raise SystemExit("ODOO_MCP_ODOO_BACKEND must be 'xmlrpc' or 'json2'.")
        write_mode = _env("WRITE_MODE", "elicit")
        if write_mode not in ("elicit", "token_only", "off"):
            raise SystemExit("ODOO_MCP_WRITE_MODE must be elicit, token_only or off.")
        redirects = _env("ALLOWED_REDIRECTS")
        ts_raw = _env("TIMESHEET_AS")
        timesheet_as: dict[str, str] = {}
        if ts_raw:
            try:
                parsed = json.loads(ts_raw)
                if not isinstance(parsed, dict) or not all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in parsed.items()):
                    raise ValueError
                timesheet_as = parsed
            except ValueError:
                raise SystemExit('ODOO_MCP_TIMESHEET_AS must be a JSON object of login -> login, e.g. {"mcp.lawrence": "lawrence@example.com"}.') from None
        return cls(
            odoo_url=_env("ODOO_URL").rstrip("/"),  # type: ignore[union-attr]
            odoo_db=_env("ODOO_DB"),  # type: ignore[arg-type]
            odoo_backend=backend,  # type: ignore[arg-type]
            public_url=public,
            master_key=_env("MASTER_KEY"),  # type: ignore[arg-type]
            data_dir=Path(_env("DATA_DIR", "./data")),  # type: ignore[arg-type]
            write_mode=write_mode,  # type: ignore[arg-type]
            login_regex=_env("LOGIN_REGEX", r"^mcp[._-].+"),  # type: ignore[arg-type]
            allowed_redirects=tuple(x for x in redirects.split(",") if x) if redirects else DEFAULT_REDIRECTS,
            static_keys_enabled=_bool(_env("STATIC_KEYS"), True),
            odoo_verify_tls=_bool(_env("ODOO_VERIFY_TLS"), True),
            rate_per_minute=int(_env("RATE_PER_MINUTE", "60")),  # type: ignore[arg-type]
            login_attempts_per_login=int(_env("LOGIN_ATTEMPTS_PER_LOGIN", "6")),  # type: ignore[arg-type]
            login_attempts_per_ip=int(_env("LOGIN_ATTEMPTS_PER_IP", "10")),  # type: ignore[arg-type]
            register_per_hour=int(_env("REGISTER_PER_HOUR", "20")),  # type: ignore[arg-type]
            timesheet_as=timesheet_as,
        )

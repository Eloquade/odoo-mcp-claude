"""Who is calling, and which Odoo credential acts for them."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass

from ..odoo.base import Credential

SCOPE_READ = "odoo.read"
SCOPE_WRITE = "odoo.write"
ALL_SCOPES = (SCOPE_READ, SCOPE_WRITE)


@dataclass(frozen=True)
class Principal:
    login: str
    uid: int
    kind: str  # "oauth" | "static"
    scopes: frozenset[str]
    credential: Credential
    grant_id: str | None = None
    key_label: str | None = None

    @property
    def audit_id(self) -> str:
        return f"{self.kind}:{self.login}"

    def can_write(self) -> bool:
        return SCOPE_WRITE in self.scopes


class SlidingWindowLimiter:
    """In-process limiter (single replica). Use a shared store if you ever scale out."""

    def __init__(self, limit: int, window_s: float = 60.0) -> None:
        self.limit, self.window = limit, window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True

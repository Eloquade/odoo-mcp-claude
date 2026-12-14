"""Single SQLite store: OAuth state, encrypted Odoo credentials, static keys, audit chain.

* Odoo API keys are stored ONLY encrypted (Fernet, purpose-bound sub-key).
* Bearer tokens / codes / static keys are stored ONLY as SHA-256 hashes.
* The audit log is append-only by convention and hash-chained: each row commits
  to the previous row's hash, so deleting or editing a row breaks verification.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

audit_logger = logging.getLogger("odoo_mcp.audit")

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS clients(client_id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS grants(
  id TEXT PRIMARY KEY, login TEXT NOT NULL, uid INTEGER NOT NULL, enc_key TEXT NOT NULL,
  scopes TEXT NOT NULL, client_id TEXT, created_at REAL NOT NULL, last_used REAL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS codes(
  hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  redirect_explicit INTEGER NOT NULL, challenge TEXT NOT NULL, scopes TEXT NOT NULL, resource TEXT, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(
  hash TEXT PRIMARY KEY, kind TEXT NOT NULL, grant_id TEXT NOT NULL, client_id TEXT NOT NULL,
  scopes TEXT NOT NULL, resource TEXT, expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(grant_id);
CREATE TABLE IF NOT EXISTS static_keys(
  hash TEXT PRIMARY KEY, label TEXT NOT NULL, login TEXT NOT NULL, uid INTEGER NOT NULL, enc_key TEXT NOT NULL,
  scopes TEXT NOT NULL, expires REAL, revoked INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, last_used REAL);
CREATE TABLE IF NOT EXISTS used_changes(nonce TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
  event TEXT NOT NULL, principal TEXT, tool TEXT, status TEXT, duration_ms INTEGER, detail TEXT);
"""

GENESIS = "0" * 64


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        except (OSError, sqlite3.OperationalError) as exc:
            raise SystemExit(f"Cannot open the state database at {path}: {exc}. "
                             "ODOO_MCP_DATA_DIR must be a writable directory (in Docker, mount a volume on /data).") from None
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(SCHEMA)
        try:
            path.chmod(0o600)
        except OSError:  # pragma: no cover - non-POSIX
            pass

    # ------------------------------------------------------------------ helpers
    def _one(self, sql: str, args: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _exec(self, sql: str, args: tuple[Any, ...] = ()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    # ------------------------------------------------------------------ OAuth clients
    def put_client(self, client_id: str, data: dict[str, Any], max_clients: int) -> None:
        with self._lock:
            n = self._one("SELECT COUNT(*) c FROM clients")["c"]  # type: ignore[index]
            if n >= max_clients:  # evict oldest: DCR registers a client per fresh connection
                self._exec("DELETE FROM clients WHERE client_id IN (SELECT client_id FROM clients ORDER BY created_at LIMIT ?)", (n - max_clients + 1,))
            self._exec("INSERT OR REPLACE INTO clients VALUES(?,?,?)", (client_id, json.dumps(data), time.time()))

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT data FROM clients WHERE client_id=?", (client_id,))
        return json.loads(row["data"]) if row else None

    # ------------------------------------------------------------------ grants
    def put_grant(self, gid: str, login: str, uid: int, enc_key: str, scopes: list[str], client_id: str | None) -> None:
        self._exec(
            "INSERT INTO grants(id,login,uid,enc_key,scopes,client_id,created_at) VALUES(?,?,?,?,?,?,?)",
            (gid, login, uid, enc_key, " ".join(scopes), client_id, time.time()),
        )

    def get_grant(self, gid: str) -> sqlite3.Row | None:
        row = self._one("SELECT * FROM grants WHERE id=? AND revoked=0", (gid,))
        if row:
            self._exec("UPDATE grants SET last_used=? WHERE id=?", (time.time(), gid))
        return row

    def revoke_grant(self, gid: str) -> None:
        with self._lock:
            self._exec("UPDATE grants SET revoked=1 WHERE id=?", (gid,))
            self._exec("DELETE FROM tokens WHERE grant_id=?", (gid,))
            self._exec("DELETE FROM codes WHERE grant_id=?", (gid,))

    def revoke_grants_for_login(self, login: str) -> int:
        ids = [r["id"] for r in self._all("SELECT id FROM grants WHERE login=? AND revoked=0", (login,))]
        for gid in ids:
            self.revoke_grant(gid)
        n = self._exec("UPDATE static_keys SET revoked=1 WHERE login=? AND revoked=0", (login,))
        return len(ids) + n

    def list_grants(self) -> list[dict[str, Any]]:
        return [dict(r) | {"enc_key": "<hidden>"} for r in self._all("SELECT * FROM grants ORDER BY created_at DESC")]

    # ------------------------------------------------------------------ auth codes / tokens
    def put_code(self, h: str, grant_id: str, client_id: str, redirect_uri: str, explicit: bool, challenge: str,
                 scopes: list[str], resource: str | None, expires: float) -> None:
        self._exec("INSERT INTO codes VALUES(?,?,?,?,?,?,?,?,?)",
                   (h, grant_id, client_id, redirect_uri, int(explicit), challenge, " ".join(scopes), resource, expires))

    def pop_code(self, h: str) -> sqlite3.Row | None:
        """Atomic one-time read: a code can be redeemed once."""
        with self._lock:
            row = self._one("SELECT * FROM codes WHERE hash=?", (h,))
            if row:
                self._exec("DELETE FROM codes WHERE hash=?", (h,))
            return row

    def peek_code(self, h: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM codes WHERE hash=?", (h,))

    def put_token(self, h: str, kind: str, grant_id: str, client_id: str, scopes: list[str], resource: str | None, expires: float) -> None:
        self._exec("INSERT INTO tokens(hash,kind,grant_id,client_id,scopes,resource,expires) VALUES(?,?,?,?,?,?,?)",
                   (h, kind, grant_id, client_id, " ".join(scopes), resource, expires))

    def get_token(self, h: str, kind: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM tokens WHERE hash=? AND kind=?", (h, kind))

    def mark_token_used(self, h: str) -> None:
        self._exec("UPDATE tokens SET used=1 WHERE hash=?", (h,))

    def delete_token(self, h: str) -> None:
        self._exec("DELETE FROM tokens WHERE hash=?", (h,))

    def purge_expired(self) -> None:
        now = time.time()
        self._exec("DELETE FROM tokens WHERE expires<?", (now,))
        self._exec("DELETE FROM codes WHERE expires<?", (now,))
        self._exec("DELETE FROM used_changes WHERE ts<?", (now - 86400,))

    # ------------------------------------------------------------------ static keys
    def put_static_key(self, h: str, label: str, login: str, uid: int, enc_key: str, scopes: list[str], expires: float | None) -> None:
        self._exec("INSERT INTO static_keys(hash,label,login,uid,enc_key,scopes,expires,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (h, label, login, uid, enc_key, " ".join(scopes), expires, time.time()))

    def get_static_key(self, h: str) -> sqlite3.Row | None:
        row = self._one("SELECT * FROM static_keys WHERE hash=? AND revoked=0 AND (expires IS NULL OR expires>?)", (h, time.time()))
        if row:
            self._exec("UPDATE static_keys SET last_used=? WHERE hash=?", (time.time(), h))
        return row

    def revoke_static_key(self, label: str) -> int:
        return self._exec("UPDATE static_keys SET revoked=1 WHERE label=? AND revoked=0", (label,))

    def list_static_keys(self) -> list[dict[str, Any]]:
        return [dict(r) | {"enc_key": "<hidden>", "hash": r["hash"][:8] + "…"} for r in self._all("SELECT * FROM static_keys ORDER BY created_at DESC")]

    # ------------------------------------------------------------------ single-use confirmation tokens
    def consume_change(self, nonce: str) -> bool:
        """True the first time a nonce is seen, False on replay."""
        with self._lock:
            try:
                self._exec("INSERT INTO used_changes VALUES(?,?)", (nonce, time.time()))
                return True
            except sqlite3.IntegrityError:
                return False

    def release_change(self, nonce: str) -> None:
        """Un-consume after a failure that happened before any write (so the user can retry)."""
        self._exec("DELETE FROM used_changes WHERE nonce=?", (nonce,))

    # ------------------------------------------------------------------ audit chain
    def audit(self, event: str, *, principal: str | None = None, tool: str | None = None, status: str | None = None,
              duration_ms: int | None = None, detail: dict[str, Any] | None = None) -> int:
        detail_json = json.dumps(detail or {}, sort_keys=True, default=str, ensure_ascii=False)
        with self._lock:
            last = self._one("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1")
            prev = last["hash"] if last else GENESIS
            ts = round(time.time(), 3)
            body = json.dumps([ts, prev, event, principal, tool, status, duration_ms, detail_json], ensure_ascii=False)
            h = hashlib.sha256(body.encode()).hexdigest()
            cur = self._db.execute(
                "INSERT INTO audit(ts,prev_hash,hash,event,principal,tool,status,duration_ms,detail) VALUES(?,?,?,?,?,?,?,?,?)",
                (ts, prev, h, event, principal, tool, status, duration_ms, detail_json),
            )
            seq = int(cur.lastrowid or 0)
        audit_logger.info(json.dumps({"seq": seq, "ts": ts, "event": event, "principal": principal, "tool": tool, "status": status,
                                      "duration_ms": duration_ms, "detail": json.loads(detail_json)}, ensure_ascii=False))
        return seq

    def audit_rows(self, limit: int = 50, since_seq: int = 0) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM audit WHERE seq>? ORDER BY seq DESC LIMIT ?", (since_seq, limit))
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]

    def verify_audit_chain(self) -> int | None:
        """Return None if intact, else the seq of the first row whose hash/link does not verify."""
        prev = GENESIS
        for r in self._all("SELECT * FROM audit ORDER BY seq ASC"):
            body = json.dumps([r["ts"], r["prev_hash"], r["event"], r["principal"], r["tool"], r["status"], r["duration_ms"], r["detail"]], ensure_ascii=False)
            if r["prev_hash"] != prev or hashlib.sha256(body.encode()).hexdigest() != r["hash"]:
                return int(r["seq"])
            prev = r["hash"]
        return None


class AsyncStore:
    """Runs every ``Store`` method on a worker thread so SQLite never blocks the event loop."""

    def __init__(self, store: Store) -> None:
        self.sync = store

    def __getattr__(self, name: str):  # noqa: ANN204
        fn = getattr(self.sync, name)

        async def call(*args: Any, **kwargs: Any) -> Any:
            return await asyncio.to_thread(fn, *args, **kwargs)

        return call

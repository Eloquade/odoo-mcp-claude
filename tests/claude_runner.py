"""Drive headless Claude Code (`claude -p`) against a live odoo-mcp server and capture what it actually did.

"Through Claude" here means the real Claude Code CLI + a real Claude model + this MCP server over HTTP using the
static-key fallback. It is NOT the claude.ai custom-connector UI (that needs the operator's claude.ai account and a
public HTTPS URL - see docs/verification.md for what remains manual).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from odoo_mcp.auth.provider import STATIC_PREFIX
from odoo_mcp.crypto import Keyring, new_secret, seal, sha256_hex

from tests.harness import LiveServer

SCRATCH = Path(os.environ.get("ODOO_MCP_TEST_SCRATCH", tempfile.gettempdir())) / "claude-runs"


@dataclass
class ToolCall:
    name: str
    input: dict[str, Any]
    is_error: bool | None = None
    output: str = ""


@dataclass
class ClaudeRun:
    prompt: str
    result: str
    is_error: bool
    turns: int
    cost_usd: float
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_events: int = 0
    stderr: str = ""

    def calls(self, short_name: str) -> list[ToolCall]:
        return [c for c in self.tool_calls if c.name.endswith("__" + short_name)]


def mint_static_key(srv: LiveServer, seed: dict, who: str, *, scopes: tuple[str, ...] = ("odoo.read", "odoo.write"), label: str | None = None) -> str:
    token = new_secret(STATIC_PREFIX, 24)
    enc = seal(Keyring(srv.settings.master_key).fernet("grant-key"), seed["keys"][who].encode())
    srv.store.put_static_key(sha256_hex(token), label or f"claude-{who}-{uuid.uuid4().hex[:6]}", who, seed["users"][who]["id"], enc, list(scopes), time.time() + 3600)
    return token


def run_claude(prompt: str, srv: LiveServer, static_token: str, *, max_turns: int = 12, timeout: int = 240, system_append: str | None = None, model: str | None = None) -> ClaudeRun:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    name = "odoo" + uuid.uuid4().hex[:8]          # fresh name per run: Claude Code caches 'needs auth' per server name
    cfg = SCRATCH / f"{name}.json"
    cfg.write_text(json.dumps({"mcpServers": {name: {"type": "http", "url": srv.mcp_url, "headers": {"X-API-Key": static_token}}}}))
    cfg.chmod(0o600)
    cmd = ["claude", "-p", prompt, "--strict-mcp-config", "--mcp-config", str(cfg), "--allowedTools", f"mcp__{name}", "--tools", "",
           "--output-format", "stream-json", "--verbose", "--max-turns", str(max_turns), "--no-session-persistence",
           "--disable-slash-commands", "--setting-sources", "project"]
    if system_append:
        cmd += ["--append-system-prompt", system_append]
    if model:
        cmd += ["--model", model]
    try:
        proc = subprocess.run(cmd, cwd=SCRATCH, capture_output=True, text=True, timeout=timeout)
    finally:
        cfg.unlink(missing_ok=True)
    calls: dict[str, ToolCall] = {}
    order: list[str] = []
    final: dict[str, Any] = {}
    n = 0
    for line in proc.stdout.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        n += 1
        if ev.get("type") == "assistant":
            for blk in ev.get("message", {}).get("content", []):
                if blk.get("type") == "tool_use":
                    calls[blk["id"]] = ToolCall(blk["name"], blk.get("input", {}))
                    order.append(blk["id"])
        elif ev.get("type") == "user":
            content = ev.get("message", {}).get("content", [])
            for blk in content if isinstance(content, list) else []:
                if blk.get("type") == "tool_result" and blk.get("tool_use_id") in calls:
                    c = calls[blk["tool_use_id"]]
                    c.is_error = bool(blk.get("is_error"))
                    out = blk.get("content")
                    c.output = out if isinstance(out, str) else "\n".join(x.get("text", "") for x in out or [] if isinstance(x, dict))
        elif ev.get("type") == "result":
            final = ev
    return ClaudeRun(prompt=prompt, result=str(final.get("result", "")), is_error=bool(final.get("is_error", True)), turns=int(final.get("num_turns", 0)),
                     cost_usd=float(final.get("total_cost_usd", 0.0)), tool_calls=[calls[i] for i in order], raw_events=n, stderr=proc.stderr[-500:])

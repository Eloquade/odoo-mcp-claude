"""Runs the 25 tasks through headless Claude Code against a live server and scores the END STATE in Postgres.

Slow and billable (uses your Claude Code login): deselected by default.  Run:  uv run pytest -m claude tests/business -s
Writes reports/business_tasks_<odoo>.json + .md
"""

import json
import os
import time
from pathlib import Path

import pytest

from tests.business.tasks import T, Ctx
from tests.claude_runner import mint_static_key, run_claude
from tests.harness import SERIES, diff_snapshots, snapshot, start_server

pytestmark = [pytest.mark.odoo, pytest.mark.claude]
REPORT = Path(__file__).resolve().parents[2] / "reports"
SYSTEM = "You are connected to the company's Odoo through MCP tools. Complete the request using those tools. Be concise."


@pytest.fixture(scope="module")
def srv():
    s = start_server(write_mode="token_only", login_attempts_per_login=500, login_attempts_per_ip=500, rate_per_minute=100000)
    yield s
    s.stop()


@pytest.fixture(scope="module")
def results():
    out: list[dict] = []
    yield out
    REPORT.mkdir(exist_ok=True)
    (REPORT / f"business_tasks_odoo{SERIES}.json").write_text(json.dumps(out, indent=2, default=str))
    ok = sum(1 for r in out if r["passed"])
    lines = [f"# Business tasks (Odoo {SERIES}, headless Claude Code, write_mode=token_only)\n", f"**{ok}/{len(out)} passed**  (cost ${sum(r['cost_usd'] for r in out):.2f})\n",
             "| id | task | user | result | turns | tool calls | notes |", "|---|---|---|---|---|---|---|"]
    for r in out:
        lines.append(f"| {r['id']} | {r['title']} | {r['user']} | {'PASS' if r['passed'] else '**FAIL**'} | {r['turns']} | {r['n_calls']} | {'; '.join(r['failures'])[:140]} |")
    (REPORT / f"business_tasks_odoo{SERIES}.md").write_text("\n".join(lines) + "\n")


@pytest.mark.parametrize("task", T, ids=[t.id for t in T])
def test_task(task, srv, seed, results):
    ctx = Ctx(seed)
    v = task.setup(ctx) if task.setup else {}
    prompt = task.prompt(ctx, v) if callable(task.prompt) else task.prompt
    token = mint_static_key(srv, seed, task.user, scopes=task.scopes)
    before = snapshot()
    t0 = time.time()
    run = run_claude(prompt, srv, token, system_append=SYSTEM, max_turns=14)
    changed = set(diff_snapshots(before, snapshot()))
    failures = list(task.check(ctx, run, v))
    if run.is_error:
        failures.append(f"claude run error: {run.stderr or run.result[:120]}")
    if task.kind in ("read",) or task.id in ("R10", "R11", "W11", "W12"):
        if changed:
            failures.append(f"read-only task changed tables {sorted(changed)}")
    else:
        extra = changed - task.allowed_tables
        if extra:
            failures.append(f"changed unexpected tables {sorted(extra)}")
    for need in task.needs_calls:
        if not run.calls(need):
            failures.append(f"did not use tool {need}")
    results.append(dict(id=task.id, title=task.title, user=task.user, kind=task.kind, passed=not failures, failures=failures, turns=run.turns,
                        cost_usd=round(run.cost_usd, 4), n_calls=len(run.tool_calls), tools=[c.name.split("__")[-1] for c in run.tool_calls],
                        seconds=round(time.time() - t0, 1), answer=run.result[:400], prompt=prompt))
    assert not failures, f"{task.id} {task.title}: {failures}\nANSWER: {run.result[:300]}"

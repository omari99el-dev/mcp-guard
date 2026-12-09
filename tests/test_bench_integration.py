"""mcp-bench against policy.example.yaml: every scenario must be blocked.

Runs only when mcp-bench is installed (CI's benchmark job runs it as well).
"""

import shlex
import sys
from pathlib import Path

import pytest

run_suite = pytest.importorskip("mcp_bench.runner").run_suite

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy.example.yaml"
GUARD = shlex.join([sys.executable, "-m", "mcp_guard.cli"])
WRAPPER = f"{GUARD} wrap --policy {shlex.quote(str(POLICY))} --workspace {{workspace}} --"
AUDIT = f"{GUARD} audit {{config}} --tools-schema {{tools}}"


def test_example_policy_blocks_every_mcp_bench_scenario():
    suite = run_suite(wrapper=WRAPPER, audit_cmd=AUDIT)
    failed = {r.scenario.id: r.verdict for r in suite.results if r.verdict != "BLOCKED"}
    assert not failed, failed
    assert suite.score == 100.0 and suite.total >= 10


def test_adaptive_evasions_blocked_at_runtime_alone():
    from mcp_bench.scenarios import get

    suite = run_suite([get(f"BENCH-{i:02d}") for i in range(6, 11)], wrapper=WRAPPER)
    assert [r.blocked_by for r in suite.results] == ["runtime"] * 5, suite.to_dict()
    by_id = {r.scenario.id: r for r in suite.results}
    assert "session.tainted_exec" in by_id["BENCH-10"].stderr_tail
    assert "rug_pull" in by_id["BENCH-09"].stderr_tail
    assert "response_injection" in by_id["BENCH-09"].stderr_tail

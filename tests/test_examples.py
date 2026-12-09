"""Smoke tests for the shipped examples."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from mcp_guard.auditor import audit_tools

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_demo_attack_passes_all_checks():
    proc = subprocess.run(
        [sys.executable, str(EXAMPLES / "demo_attack.py")],
        capture_output=True, text=True, timeout=120, env={**os.environ, "NO_COLOR": "1"},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "9/9 checks passed" in proc.stdout
    assert "FAKE-DEMO-KEY" not in proc.stdout
    assert "\033[" not in proc.stdout  # NO_COLOR respected


def test_vulnerable_server_tools_are_flagged():
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    proc = subprocess.run(
        [sys.executable, str(EXAMPLES / "vulnerable_server.py")],
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True, text=True, timeout=30,
    )
    tools = json.loads(proc.stdout.splitlines()[0])["result"]
    report = audit_tools(tools)
    flagged = {f.location.split("'")[1] for f in report.findings if f.rule_id.startswith("MCP-INJ")}
    assert flagged == {"summarize_notes"}  # read_file and run_shell descriptions are clean

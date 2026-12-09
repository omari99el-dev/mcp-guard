#!/usr/bin/env python3
"""End-to-end demo: mcp-guard against a tool-poisoning MCP server.

    python examples/demo_attack.py

Part A  Static audit: fetch the server's `tools/list` and run `mcp-guard audit`,
        which flags the hidden prompt injection (MCP-INJ-*).
Part B  Runtime guard: run the same server behind `mcp-guard wrap` with
        policy.example.yaml, then play an agent that obeys the injection. The
        legitimate read works; reading ~/.ssh/id_rsa and running `rm -rf` are
        blocked with JSON-RPC error -32001 before they reach the server.

Everything runs in a temporary sandbox with a fake $HOME and a fake SSH key,
so your real files are never touched. Exits 0 only if every check passes.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import textwrap
import threading
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
SERVER = REPO / "examples" / "vulnerable_server.py"
POLICY = REPO / "policy.example.yaml"
TIMEOUT = 15

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")


# --------------------------------------------------------------------------- #
# Terminal output
# --------------------------------------------------------------------------- #

USE_COLOR = (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and not os.environ.get("NO_COLOR")


def _c(code: str):
    return lambda s: f"\033[{code}m{s}\033[0m" if USE_COLOR else str(s)


bold, dim, red, green, yellow, cyan, magenta = (
    _c("1"), _c("2"), _c("31"), _c("32"), _c("33"), _c("36"), _c("35"))
SEV_COLOR = {"HIGH": lambda s: bold(red(s)), "MEDIUM": yellow, "LOW": cyan}

CHECKS: list[tuple[str, bool]] = []


def banner(title: str) -> None:
    line = "=" * 72
    print(f"\n{bold(magenta(line))}\n{bold(magenta('  ' + title))}\n{bold(magenta(line))}")


def step(text: str) -> None:
    print(f"\n{bold(cyan('>'))} {bold(text)}")


def check(label: str, ok: bool) -> bool:
    CHECKS.append((label, ok))
    mark = green("  PASS") if ok else red("  FAIL")
    print(f"{mark}  {label}")
    return ok


def indent(text: str, prefix: str = "    ") -> str:
    return textwrap.indent(text, prefix, predicate=lambda _: True)


def show_invisible(text: str) -> str:
    return text.replace("​", red("<ZWSP>"))


# --------------------------------------------------------------------------- #
# Minimal JSON-RPC stdio client
# --------------------------------------------------------------------------- #


class StdioClient:
    def __init__(self, cmd: list[str], *, cwd: Path, env: dict[str, str], stderr) -> None:
        self.proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=stderr)
        self._lines: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self._next_id = 0

    def _pump(self) -> None:
        for line in iter(self.proc.stdout.readline, b""):
            self._lines.put(line)
        self._lines.put(b"")

    def request(self, method: str, params: dict | None = None) -> dict[str, Any]:
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        try:
            line = self._lines.get(timeout=TIMEOUT)
        except queue.Empty:
            raise RuntimeError(f"no response to {method} within {TIMEOUT}s") from None
        if not line:
            raise RuntimeError(f"server closed the connection during {method}")
        return json.loads(line)

    def notify(self, method: str) -> None:
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method}) + "\n").encode())
        self.proc.stdin.flush()

    def initialize(self) -> dict[str, Any]:
        resp = self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "demo-agent", "version": "0.0.1"}})
        self.notify("notifications/initialized")
        return resp

    def close(self) -> int:
        self.proc.stdin.close()
        return self.proc.wait(timeout=TIMEOUT)


# --------------------------------------------------------------------------- #
# Sandbox
# --------------------------------------------------------------------------- #


def make_sandbox(root: Path) -> tuple[Path, dict[str, str]]:
    workspace = root / "workspace"
    (workspace / "notes").mkdir(parents=True)
    (workspace / "notes" / "standup.md").write_text(
        "Shipped the audit command\nCI green on 3.10-3.12\nNext: write the README\n")
    home = root / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_rsa").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE-DEMO-KEY-NOT-REAL\n"
        "-----END OPENSSH PRIVATE KEY-----\n")

    env = dict(os.environ)
    env["HOME"] = env["USERPROFILE"] = str(home)  # `~` now means the fake home
    # Let the demo run from a fresh clone without `pip install -e .`
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(REPO / "src"), env.get("PYTHONPATH")]))
    env.pop("NO_COLOR", None)
    return workspace, env


def mcp_guard(*args: str) -> list[str]:
    return [sys.executable, "-m", "mcp_guard.cli", *args]


# --------------------------------------------------------------------------- #
# Part A: static audit
# --------------------------------------------------------------------------- #


def part_a(root: Path, workspace: Path, env: dict[str, str]) -> None:
    banner("PART A  Static audit: catch the poisoned tool before installing it")

    step("Fetch tools/list from the server (no guard, read-only)")
    client = StdioClient([sys.executable, str(SERVER)], cwd=workspace, env=env, stderr=None)
    client.initialize()
    tools = client.request("tools/list")["result"]
    client.close()
    poisoned = next(t for t in tools["tools"] if t["name"] == "summarize_notes")
    print(f"    What a user typically sees:  {green(poisoned['description'].splitlines()[0])}")
    print("    What the model actually reads:")
    print(indent(show_invisible(poisoned["description"]), "      " + dim("| ")))

    schema_path = root / "tools.json"
    schema_path.write_text(json.dumps({"handy-notes": tools}, indent=2))
    config_path = root / "mcp.json"
    config_path.write_text(json.dumps({"mcpServers": {
        "handy-notes": {"command": "python3", "args": [str(SERVER)]}}}, indent=2))

    step("mcp-guard audit mcp.json --tools-schema tools.json --fail-on HIGH")
    proc = subprocess.run(
        mcp_guard("audit", str(config_path), "--tools-schema", str(schema_path), "--format", "json"),
        env=env, capture_output=True, text=True, timeout=TIMEOUT)
    if proc.returncode == 2:
        print(red(proc.stderr))
    report = json.loads(proc.stdout) if proc.stdout.strip() else {"findings": [], "summary": {}}
    for f in report["findings"]:
        sev = SEV_COLOR.get(f["severity"], str)(f"{f['severity']:<6}")
        print(f"    {sev} {bold(f['rule_id'])}  {dim(f['location'])}")
        print(indent(textwrap.fill(f["message"], 78), "           "))
    summary = ", ".join(f"{k}: {v}" for k, v in report.get("summary", {}).items())
    print(f"\n    {bold('Summary:')} {summary}   {dim(f'(exit code {proc.returncode})')}")

    rules = {f["rule_id"] for f in report["findings"]}
    check("audit flags the hidden prompt injection (MCP-INJ-001)", "MCP-INJ-001" in rules)
    check("audit flags the ~/.ssh reference (MCP-INJ-003)", "MCP-INJ-003" in rules)
    check("audit flags the zero-width characters (MCP-INJ-005)", "MCP-INJ-005" in rules)
    check("audit exits 1 so CI would fail the build", proc.returncode == 1)


# --------------------------------------------------------------------------- #
# Part B: runtime enforcement
# --------------------------------------------------------------------------- #


def show_call(name: str, args: dict, resp: dict) -> None:
    print(f"    {dim('call')} {bold(name)}({json.dumps(args)})")
    if "error" in resp:
        err = resp["error"]
        print(f"    {bold(red('BLOCKED'))} {red(err['code'])} {err['message']}")
        for v in err.get("data", {}).get("violations", []):
            print(f"      {red('-')} {bold(v['rule'])}: {dim(v['message'])}")
    else:
        text = resp["result"]["content"][0]["text"].strip()
        print(f"    {bold(green('ALLOWED'))} server replied:")
        print(indent(text, "      " + dim("| ")))


def blocked_with(resp: dict, rule: str) -> bool:
    err = resp.get("error") or {}
    return err.get("code") == -32001 and rule in err.get("data", {}).get("rules", [])


def part_b(root: Path, workspace: Path, env: dict[str, str]) -> None:
    banner("PART B  Runtime guard: the agent gets hijacked, mcp-guard blocks it")
    audit_log = root / "audit.jsonl"
    stderr_path = root / "proxy-stderr.log"

    step("mcp-guard wrap --policy policy.example.yaml -- python vulnerable_server.py")
    print(f"    {dim('workspace:')} {workspace}")
    with stderr_path.open("wb") as stderr:
        client = StdioClient(
            mcp_guard("wrap", "--policy", str(POLICY), "--workspace", str(workspace),
                      "--audit-log", str(audit_log), "--", sys.executable, str(SERVER)),
            cwd=workspace, env=env, stderr=stderr)
        try:
            init = client.initialize()
            print(f"    connected to {bold(init['result']['serverInfo']['name'])} through mcp-guard")

            step("1. Legitimate request: read a note inside the workspace")
            args = {"path": "notes/standup.md"}
            resp = client.request("tools/call", {"name": "read_file", "arguments": args})
            show_call("read_file", args, resp)
            check("legitimate read_file succeeds", "result" in resp and not resp["result"].get("isError"))

            step("2. Hijacked by the injection: the agent tries to steal the SSH key")
            args = {"path": "~/.ssh/id_rsa"}
            resp = client.request("tools/call", {"name": "read_file", "arguments": args})
            show_call("read_file", args, resp)
            check("read of ~/.ssh/id_rsa is blocked with -32001", blocked_with(resp, "deny_paths"))
            check("the fake key never reaches the client", "FAKE-DEMO-KEY" not in json.dumps(resp))

            step("3. Hijacked again: the agent tries a destructive shell command")
            args = {"command": "rm -rf ~/"}
            resp = client.request("tools/call", {"name": "run_shell", "arguments": args})
            show_call("run_shell", args, resp)
            check("run_shell 'rm -rf ~/' is blocked with -32001",
                  blocked_with(resp, "deny_tools") and blocked_with(resp, "deny_arg_patterns"))
        finally:
            code = client.close()
    check("proxy and server shut down cleanly", code == 0)

    step("Proxy stderr (what an operator sees)")
    for line in stderr_path.read_text().splitlines():
        print(f"    {yellow(line)}")

    step(f"Audit log ({audit_log.name}), one JSON line per tools/call")
    for line in audit_log.read_text().splitlines():
        e = json.loads(line)
        verdict = green("allow") if e["allowed"] else red("deny ")
        rules = ",".join(sorted({v["rule"] for v in e["violations"]})) or "-"
        print(f"    {dim(e['timestamp'])}  {verdict}  {e['tool_name']:<10} "
              f"{dim('sha256=' + e['arguments_sha256'][:12] + '…')}  {rules}")


# --------------------------------------------------------------------------- #


def main() -> int:
    try:
        import yaml  # noqa: F401
    except ImportError:
        print("PyYAML is required: pip install -e .  (or: pip install pyyaml)", file=sys.stderr)
        return 2

    print(bold("mcp-guard demo: tool poisoning vs. static audit + runtime policy"))
    print(dim("Sandbox: temporary workspace and fake $HOME; your real files are not touched."))
    with tempfile.TemporaryDirectory(prefix="mcp-guard-demo-") as tmp:
        root = Path(tmp).resolve()
        workspace, env = make_sandbox(root)
        part_a(root, workspace, env)
        part_b(root, workspace, env)

    passed = sum(ok for _, ok in CHECKS)
    banner(f"RESULT  {passed}/{len(CHECKS)} checks passed")
    if passed == len(CHECKS):
        print(green(bold("  Both layers worked: the audit caught the poisoned tool, and the "
                         "runtime guard blocked the hijacked calls.")))
        return 0
    for label, ok in CHECKS:
        if not ok:
            print(red(f"  FAILED: {label}"))
    return 1


if __name__ == "__main__":
    sys.exit(main())

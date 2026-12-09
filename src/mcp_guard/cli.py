"""Command-line interface for mcp-guard."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Sequence

from .engine import PolicyEngine, PolicyError
from .logger import AuditLogger
from .proxy import run_proxy


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-guard", description="Guard MCP tool calls with a YAML policy.")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Evaluate a single tool call against a policy")
    check.add_argument("--policy", required=True, help="Path to the YAML policy file")
    check.add_argument("--tool", required=True, help="Tool name")
    check.add_argument("--args", default="{}", help="Tool arguments as a JSON object")
    check.add_argument("--workspace", default=".", help="Workspace root (default: cwd)")

    wrap = sub.add_parser(
        "wrap",
        help="Run an MCP server behind the policy as a stdio proxy",
        usage="mcp-guard wrap --policy POLICY [--audit-log PATH] [--workspace DIR] -- COMMAND [ARGS...]",
    )
    wrap.add_argument("--policy", required=True, help="Path to the YAML policy file")
    wrap.add_argument("--audit-log", default=None, help="Append JSONL audit events to this file (default: off)")
    wrap.add_argument("--workspace", default=".", help="Workspace root (default: cwd)")
    wrap.add_argument(
        "--shutdown-timeout", type=float, default=5.0,
        help="Seconds to wait for the server to exit before terminating it (default: 5)",
    )
    wrap.add_argument("server_command", nargs=argparse.REMAINDER, help="Server command, after --")
    return parser


def _wrap(ns: argparse.Namespace) -> int:
    command = list(ns.server_command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("mcp-guard: error: wrap needs a server command after --", file=sys.stderr)
        return 2
    try:
        engine = PolicyEngine.from_file(ns.policy, workspace_root=ns.workspace)
        logger = AuditLogger(ns.audit_log) if ns.audit_log else AuditLogger.disabled()
    except (PolicyError, OSError) as exc:
        print(f"mcp-guard: error: {exc}", file=sys.stderr)
        return 2
    with logger:
        code = asyncio.run(
            run_proxy(command, engine, logger, shutdown_timeout=ns.shutdown_timeout)
        )
    return 128 - code if code < 0 else code  # killed by signal N -> 128+N


def main(argv: Sequence[str] | None = None) -> int:
    ns = _build_parser().parse_args(argv)
    if ns.command == "wrap":
        return _wrap(ns)

    try:
        arguments = json.loads(ns.args)
        if not isinstance(arguments, dict):
            raise ValueError("--args must be a JSON object")
        engine = PolicyEngine.from_file(ns.policy, workspace_root=ns.workspace)
    except (PolicyError, ValueError, OSError) as exc:
        print(f"mcp-guard: error: {exc}", file=sys.stderr)
        return 2

    decision = engine.evaluate(ns.tool, arguments)
    print(json.dumps(decision.to_dict(), indent=2))
    return 0 if decision.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())

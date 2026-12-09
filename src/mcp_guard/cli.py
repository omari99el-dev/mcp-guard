"""Command-line interface for mcp-guard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .engine import PolicyEngine, PolicyError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-guard", description="Guard MCP tool calls with a YAML policy.")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Evaluate a single tool call against a policy")
    check.add_argument("--policy", required=True, help="Path to the YAML policy file")
    check.add_argument("--tool", required=True, help="Tool name")
    check.add_argument("--args", default="{}", help="Tool arguments as a JSON object")
    check.add_argument("--workspace", default=".", help="Workspace root (default: cwd)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    ns = _build_parser().parse_args(argv)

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

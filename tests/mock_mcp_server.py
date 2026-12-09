"""Minimal newline-delimited JSON-RPC MCP server used by the proxy tests.

Options:
  --record PATH   append every message received (one JSON per line)
  --ignore-eof    keep running after stdin closes (tests forced termination)
"""

from __future__ import annotations

import argparse
import json
import sys
import time


def respond(msg_id, result=None, error=None):
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = error
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


def handle(msg):
    method = msg.get("method")
    if "id" not in msg:
        return  # notification
    msg_id = msg["id"]
    if method == "initialize":
        respond(msg_id, {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mock", "version": "0.0.1"},
        })
    elif method == "tools/list":
        respond(msg_id, {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]})
    elif method == "tools/call":
        params = msg.get("params", {})
        text = json.dumps({"tool": params.get("name"), "arguments": params.get("arguments")})
        respond(msg_id, {"content": [{"type": "text", "text": text}], "isError": False})
    elif method == "ping":
        respond(msg_id, {})
    elif method == "crash":
        sys.stderr.write("mock-server: crashing\n")
        sys.stderr.flush()
        sys.exit(3)
    else:
        respond(msg_id, error={"code": -32601, "message": "Method not found"})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record")
    parser.add_argument("--ignore-eof", action="store_true")
    args = parser.parse_args()

    sys.stderr.write("mock-server: started\n")
    sys.stderr.flush()
    for line in sys.stdin:
        if not line.strip():
            continue
        if args.record:
            with open(args.record, "a", encoding="utf-8") as fh:
                fh.write(line if line.endswith("\n") else line + "\n")
        try:
            msg = json.loads(line)
        except ValueError:
            respond(None, error={"code": -32700, "message": "Parse error"})
            continue
        if isinstance(msg, list):
            for item in msg:
                handle(item)
        else:
            handle(msg)

    sys.stderr.write("mock-server: stdin closed\n")
    sys.stderr.flush()
    if args.ignore_eof:
        while True:
            time.sleep(1)


if __name__ == "__main__":
    main()

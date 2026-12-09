"""End-to-end tests: real `mcp-guard wrap` process in front of a mock MCP server."""

from __future__ import annotations

import asyncio
import functools
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_guard.cli import main
from mcp_guard.logger import hash_arguments
from mcp_guard.proxy import BLOCKED_ERROR_CODE, BLOCKED_ERROR_MESSAGE

MOCK_SERVER = Path(__file__).with_name("mock_mcp_server.py")
TIMEOUT = 10.0

ENFORCE_POLICY = """
mode: enforce
deny_tools: [shell_exec]
enforce_workspace_boundary: true
deny_paths: ["**/.env"]
deny_arg_patterns: ['rm\\s+-rf']
"""


def async_test(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return asyncio.run(asyncio.wait_for(fn(*args, **kwargs), 30))
    return wrapper


class Proxy:
    def __init__(self, tmp_path: Path, policy: str, *, server_args: list[str] = (),
                 shutdown_timeout: float = 5.0, audit_log: bool = True) -> None:
        self.tmp_path = tmp_path
        self.policy_path = tmp_path / "policy.yaml"
        self.policy_path.write_text(policy)
        self.audit_path = tmp_path / "audit.jsonl"
        self.record_path = tmp_path / "server-received.jsonl"
        self.workspace = tmp_path / "ws"
        self.workspace.mkdir(exist_ok=True)
        self.audit_log = audit_log
        self.server_args = list(server_args)
        self.shutdown_timeout = shutdown_timeout
        self.proc: asyncio.subprocess.Process | None = None
        self.stderr = b""

    async def start(self) -> "Proxy":
        cmd = [sys.executable, "-m", "mcp_guard.cli", "wrap", "--policy", str(self.policy_path),
               "--workspace", str(self.workspace),
               "--shutdown-timeout", str(self.shutdown_timeout)]
        if self.audit_log:
            cmd += ["--audit-log", str(self.audit_path)]
        cmd += ["--", sys.executable, str(MOCK_SERVER), "--record", str(self.record_path),
                *self.server_args]
        self.proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, limit=16 * 1024 * 1024,
        )
        return self

    async def send(self, message: Any) -> None:
        raw = message if isinstance(message, bytes) else (json.dumps(message) + "\n").encode()
        self.proc.stdin.write(raw)
        await self.proc.stdin.drain()

    async def recv(self) -> Any:
        line = await asyncio.wait_for(self.proc.stdout.readline(), TIMEOUT)
        assert line, "proxy closed stdout unexpectedly"
        return json.loads(line)

    async def request(self, message: Any) -> Any:
        await self.send(message)
        return await self.recv()

    async def close(self) -> int:
        """Close the client's stdin and wait for the proxy to exit."""
        if not self.proc.stdin.is_closing():
            self.proc.stdin.close()
        rest, self.stderr = await asyncio.wait_for(self.proc.communicate(), TIMEOUT)
        self.leftover_stdout = rest
        return self.proc.returncode

    def server_received(self) -> list[Any]:
        if not self.record_path.exists():
            return []
        return [json.loads(line) for line in self.record_path.read_text().splitlines()]

    def audit_events(self) -> list[dict]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


def call(msg_id: Any, name: str, arguments: Any = None, **extra) -> dict:
    params: dict[str, Any] = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    msg = {"jsonrpc": "2.0", "method": "tools/call", "params": params, **extra}
    if msg_id is not None:
        msg["id"] = msg_id
    return msg


# --------------------------------------------------------------------------- #
# Pass-through
# --------------------------------------------------------------------------- #


@async_test
async def test_non_tool_traffic_passes_through(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    init = await p.request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["id"] == 1 and init["result"]["serverInfo"]["name"] == "mock"
    await p.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    tools = await p.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools["result"]["tools"][0]["name"] == "echo"
    assert await p.close() == 0
    assert [m["method"] for m in p.server_received()] == [
        "initialize", "notifications/initialized", "tools/list"]
    assert not p.audit_path.read_text()  # only tools/call is evaluated


@async_test
async def test_allowed_call_is_forwarded_and_logged(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    args = {"path": "src/main.py", "text": "hello"}
    resp = await p.request(call(7, "echo", args))
    assert resp["id"] == 7
    assert json.loads(resp["result"]["content"][0]["text"]) == {"tool": "echo", "arguments": args}
    assert await p.close() == 0

    (event,) = p.audit_events()
    assert event["tool_name"] == "echo"
    assert event["allowed"] is True
    assert event["mode"] == "enforce"
    assert event["violations"] == []
    assert event["arguments_sha256"] == hash_arguments(args)
    assert event["latency_ms"] >= 0
    assert event["timestamp"].endswith("Z")


# --------------------------------------------------------------------------- #
# Enforce mode
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "name, arguments, rule",
    [
        ("shell_exec", {"command": "ls"}, "deny_tools"),
        ("read_file", {"path": "../../etc/passwd"}, "workspace_boundary"),
        ("read_file", {"path": "config/.env"}, "deny_paths"),
        ("run", {"script": "rm -rf /"}, "deny_arg_patterns"),
    ],
)
@async_test
async def test_enforce_blocks_without_forwarding(tmp_path, name, arguments, rule):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    resp = await p.request(call("req-42", name, arguments))
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == "req-42"
    assert "result" not in resp
    assert resp["error"]["code"] == BLOCKED_ERROR_CODE == -32001
    assert resp["error"]["message"] == BLOCKED_ERROR_MESSAGE == "Blocked by mcp-guard policy"
    assert rule in resp["error"]["data"]["rules"]
    assert resp["error"]["data"]["tool"] == name
    assert resp["error"]["data"]["violations"]

    # The proxy keeps working after a block.
    assert (await p.request({"jsonrpc": "2.0", "id": 2, "method": "ping"}))["id"] == 2
    assert await p.close() == 0

    assert [m.get("method") for m in p.server_received()] == ["ping"]
    (event,) = p.audit_events()
    assert event["allowed"] is False and event["tool_name"] == name
    assert b"blocked tools/call" in p.stderr


@async_test
async def test_blocked_notification_gets_no_response(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.send(call(None, "shell_exec", {"command": "ls"}))
    # The next thing on stdout must be the ping response, not an error.
    resp = await p.request({"jsonrpc": "2.0", "id": 99, "method": "ping"})
    assert resp == {"jsonrpc": "2.0", "id": 99, "result": {}}
    assert await p.close() == 0
    assert p.leftover_stdout == b""
    assert [m.get("method") for m in p.server_received()] == ["ping"]


@async_test
async def test_null_and_numeric_ids_are_echoed(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    assert (await p.request(call(0, "shell_exec")))["id"] == 0
    assert (await p.request(call(None, "shell_exec", id=None)))["id"] is None
    await p.close()
    assert p.server_received() == []


@async_test
async def test_batch_blocks_only_violating_calls(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.send([
        call(1, "echo", {"x": 1}),
        call(2, "shell_exec", {"command": "id"}),
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ])
    replies = [await p.recv(), await p.recv(), await p.recv()]
    assert await p.close() == 0

    by_id = {}
    for reply in replies:
        for item in reply if isinstance(reply, list) else [reply]:
            by_id[item["id"]] = item
    assert by_id[2]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "result" in by_id[1] and "result" in by_id[3]
    (forwarded_batch,) = p.server_received()
    assert [m["id"] for m in forwarded_batch] == [1, 3]


@async_test
async def test_unparseable_and_duplicate_key_messages_are_rejected(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    resp = await p.request(b"{not json\n")
    assert resp["error"]["code"] == -32700 and resp["id"] is None
    # Duplicate "name" keys: we must not let parser differences smuggle a call.
    smuggle = (b'{"jsonrpc":"2.0","id":5,"method":"tools/call",'
               b'"params":{"name":"shell_exec","name":"echo","arguments":{}}}\n')
    resp = await p.request(smuggle)
    assert resp["error"]["code"] == -32700
    assert await p.close() == 0
    assert p.server_received() == []


@async_test
async def test_blank_lines_are_ignored(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.send(b"\n   \n")
    assert (await p.request({"jsonrpc": "2.0", "id": 1, "method": "ping"}))["id"] == 1
    assert await p.close() == 0


@async_test
async def test_large_message(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    big = "a" * 2_000_000
    resp = await p.request(call(1, "echo", {"text": big}))
    assert json.loads(resp["result"]["content"][0]["text"])["arguments"]["text"] == big
    assert await p.close() == 0


# --------------------------------------------------------------------------- #
# Audit mode
# --------------------------------------------------------------------------- #


@async_test
async def test_audit_mode_logs_and_forwards(tmp_path):
    policy = ENFORCE_POLICY.replace("mode: enforce", "mode: audit")
    p = await Proxy(tmp_path, policy).start()
    resp = await p.request(call(1, "shell_exec", {"command": "rm -rf /tmp/x"}))
    assert "error" not in resp
    assert json.loads(resp["result"]["content"][0]["text"])["tool"] == "shell_exec"
    assert await p.close() == 0

    assert [m["params"]["name"] for m in p.server_received()] == ["shell_exec"]
    (event,) = p.audit_events()
    assert event["mode"] == "audit"
    assert event["allowed"] is True
    assert event["action"] == "audit"
    assert {v["rule"] for v in event["violations"]} == {"deny_tools", "deny_arg_patterns"}
    assert b"[audit] would block tools/call 'shell_exec'" in p.stderr


@async_test
async def test_audit_mode_forwards_unparseable(tmp_path):
    p = await Proxy(tmp_path, "mode: audit\n").start()
    resp = await p.request(b"{oops\n")
    assert resp["error"]["code"] == -32700  # from the mock server
    assert await p.close() == 0
    assert b"forwarding unparseable" in p.stderr


@async_test
async def test_no_audit_log_flag_writes_nothing(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY, audit_log=False).start()
    await p.request(call(1, "echo", {}))
    await p.request(call(2, "shell_exec", {}))
    assert await p.close() == 0
    assert not p.audit_path.exists()


# --------------------------------------------------------------------------- #
# Process lifecycle and stderr
# --------------------------------------------------------------------------- #


@async_test
async def test_server_stderr_passes_through(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    await p.close()
    assert b"mock-server: started\n" in p.stderr
    assert b"mock-server: stdin closed\n" in p.stderr


@async_test
async def test_stdin_close_shuts_down_server_gracefully(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    start = time.monotonic()
    assert await p.close() == 0
    assert time.monotonic() - start < 4
    # The server saw EOF and exited by itself (it was not killed).
    assert b"mock-server: stdin closed" in p.stderr


@async_test
async def test_responses_in_flight_are_flushed_on_stdin_close(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    for i in range(20):
        await p.send({"jsonrpc": "2.0", "id": i, "method": "ping"})
    assert await p.close() == 0
    ids = [json.loads(line)["id"] for line in p.leftover_stdout.splitlines()]
    assert ids == list(range(20))


@async_test
async def test_hung_server_is_terminated(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY, server_args=["--ignore-eof"],
                    shutdown_timeout=0.5).start()
    await p.request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    start = time.monotonic()
    code = await p.close()
    assert time.monotonic() - start < 5
    assert code == 128 + 15  # server terminated by SIGTERM


@async_test
async def test_sigterm_to_proxy_terminates_server(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY, server_args=["--ignore-eof"]).start()
    await p.request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    p.proc.terminate()
    rc = await asyncio.wait_for(p.proc.wait(), TIMEOUT)
    assert rc == 128 + 15  # exit code reflects the server being terminated
    await p.close()


@async_test
async def test_server_exit_ends_proxy_with_its_code(tmp_path):
    p = await Proxy(tmp_path, ENFORCE_POLICY).start()
    await p.send({"jsonrpc": "2.0", "id": 1, "method": "crash"})
    rc = await asyncio.wait_for(p.proc.wait(), TIMEOUT)
    assert rc == 3
    await p.close()
    assert b"mock-server: crashing" in p.stderr


@async_test
async def test_missing_server_binary(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text("{}")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "mcp_guard.cli", "wrap", "--policy", str(policy),
        "--", str(tmp_path / "does-not-exist"),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, err = await asyncio.wait_for(proc.communicate(), TIMEOUT)
    assert proc.returncode == 1
    assert b"failed to start server" in err


# --------------------------------------------------------------------------- #
# CLI argument handling
# --------------------------------------------------------------------------- #


def test_wrap_requires_command(tmp_path, capsys):
    policy = tmp_path / "p.yaml"
    policy.write_text("{}")
    assert main(["wrap", "--policy", str(policy)]) == 2
    assert main(["wrap", "--policy", str(policy), "--"]) == 2
    assert "server command" in capsys.readouterr().err


def test_wrap_bad_policy(tmp_path, capsys):
    policy = tmp_path / "p.yaml"
    policy.write_text("mode: nope")
    assert main(["wrap", "--policy", str(policy), "--", "true"]) == 2


def test_wrap_bad_audit_log_path(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("{}")
    bad = tmp_path / "no-such-dir" / "a.jsonl"
    assert main(["wrap", "--policy", str(policy), "--audit-log", str(bad), "--", "true"]) == 2

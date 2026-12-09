"""Async stdio JSON-RPC proxy that guards MCP `tools/call` requests.

Client (stdin/stdout)  <-->  mcp-guard  <-->  target MCP server (subprocess)

Messages are newline-delimited JSON-RPC 2.0. Every `tools/call` request from
the client is evaluated by the PolicyEngine before it reaches the server:

* enforce mode: a blocked call is never forwarded; the client gets a JSON-RPC
  error (-32001) with the request's id. Notifications (no id) are dropped.
* audit mode: violations are logged (audit log + stderr) and the call is
  forwarded unchanged.

Server -> client traffic is inspected too, when the policy asks for it:

* ``pin_tool_schemas``: the first ``tools/list`` is pinned. A tool whose
  definition later changes (a rug-pull, typically announced with
  ``notifications/tools/list_changed``), or a new tool with HIGH-severity
  injection findings, is quarantined: it is removed from later ``tools/list``
  results and every call to it is blocked (rule ``rug_pull``).
* ``scan_responses``: ``tools/call`` results are scanned for prompt-injection
  instructions (MCP-INJ-001/002/005). In enforce mode the result is replaced by
  a -32001 error (rule ``response_injection``); in audit mode it is logged.

Everything else passes through byte-for-byte. The server's stderr is inherited,
so it reaches the proxy's stderr untouched.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import sys
import threading
import time
from typing import IO, Any, Sequence

from .auditor import Severity, audit_tool, scan_text
from .engine import Decision, PolicyEngine, Violation
from .logger import AuditLogger

BLOCKED_ERROR_CODE = -32001
BLOCKED_ERROR_MESSAGE = "Blocked by mcp-guard policy"
PARSE_ERROR_CODE = -32700
STREAM_LIMIT = 64 * 1024 * 1024  # max size of a single JSON-RPC line
LIST_CHANGED = "notifications/tools/list_changed"
# Injection rules that block a tool result: instructions aimed at the model,
# exfiltration instructions, hidden characters. (Sensitive-file mentions and
# URLs are normal in tool output.)
RESPONSE_BLOCK_RULES = ("MCP-INJ-001", "MCP-INJ-002", "MCP-INJ-005")


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Parsers disagree on which duplicate wins; refusing them stops a call from
    # looking harmless to us and different to the server.
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateKeyError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _parse(line: bytes) -> Any:
    return json.loads(line, object_pairs_hook=_reject_duplicate_keys)


def _encode(message: Any) -> bytes:
    return (json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _log(message: str) -> None:
    print(f"mcp-guard: {message}", file=sys.stderr, flush=True)


def blocked_response(request_id: Any, decision: Decision) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": BLOCKED_ERROR_CODE,
            "message": BLOCKED_ERROR_MESSAGE,
            "data": {
                "tool": decision.tool,
                "rules": sorted({v.rule for v in decision.violations}),
                "violations": [v.to_dict() for v in decision.violations],
            },
        },
    }


class _Guard:
    """Evaluates client messages and decides what to forward and what to answer."""

    def __init__(self, engine: PolicyEngine, audit_logger: AuditLogger) -> None:
        self.engine = engine
        self.policy = engine.policy
        self.audit_logger = audit_logger
        self.mode = engine.policy.mode
        # Forwarded requests awaiting a response: canonical id -> (method, tool name).
        self._pending: dict[str, tuple[str, str]] = {}
        self._pinned: dict[str, str] = {}  # tool name -> canonical JSON definition
        self._first_list_done = False
        self.list_changed = 0

    # -- client -> server --------------------------------------------------- #

    @staticmethod
    def _id_key(msg_id: Any) -> str:
        return json.dumps(msg_id, sort_keys=True)

    def _track(self, message: Any) -> None:
        if not isinstance(message, dict) or "id" not in message:
            return
        method = message.get("method")
        if method == "tools/list" and self.policy.pin_tool_schemas:
            self._pending[self._id_key(message["id"])] = ("tools/list", "")
        elif method == "tools/call" and self.policy.scan_responses:
            params = message.get("params")
            name = params.get("name") if isinstance(params, dict) else None
            self._pending[self._id_key(message["id"])] = (
                "tools/call", name if isinstance(name, str) else "")

    def _check(self, message: Any) -> dict[str, Any] | None:
        """Return an error response if the message must be blocked, else None.

        A blocked notification returns {} (nothing to send back).
        """
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return None
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        name = params.get("name")
        tool_name = name if isinstance(name, str) else ""
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        eval_args = arguments if isinstance(arguments, dict) else {"arguments": arguments}

        start = time.perf_counter()
        decision = self.engine.evaluate(tool_name, eval_args)
        latency_ms = (time.perf_counter() - start) * 1000
        self.audit_logger.log_decision(decision, arguments, self.mode, latency_ms)

        if decision.violations:
            details = "; ".join(f"{v.rule}: {v.message}" for v in decision.violations)
            verb = "blocked" if not decision.allowed else "[audit] would block"
            _log(f"{verb} tools/call '{tool_name}': {details}")

        if decision.allowed:
            return None
        if "id" not in message:
            return {}
        return blocked_response(message["id"], decision)

    def handle(self, line: bytes) -> tuple[bytes | None, bytes | None]:
        """Return (bytes to forward to the server, bytes to answer the client)."""
        try:
            message = _parse(line)
        except (ValueError, UnicodeDecodeError) as exc:
            if self.mode == "audit":
                _log(f"[audit] forwarding unparseable message: {exc}")
                return line, None
            _log(f"rejected unparseable message: {exc}")
            error = {"jsonrpc": "2.0", "id": None,
                     "error": {"code": PARSE_ERROR_CODE, "message": "Parse error"}}
            return None, _encode(error)

        if isinstance(message, list):
            forward: list[Any] = []
            replies: list[Any] = []
            for item in message:
                reply = self._check(item)
                if reply is None:
                    forward.append(item)
                    self._track(item)
                elif reply:
                    replies.append(reply)
            if len(forward) == len(message):
                return line, None  # nothing blocked: forward the original bytes
            return (_encode(forward) if forward else None), (_encode(replies) if replies else None)

        reply = self._check(message)
        if reply is None:
            self._track(message)
            return line, None
        return None, (_encode(reply) if reply else None)

    # -- server -> client --------------------------------------------------- #

    def _record(self, tool: str, violations: list[Violation], block: bool) -> Decision:
        action = "deny" if block else ("audit" if violations else "allow")
        decision = Decision(tool=tool, allowed=not block, action=action, violations=violations)
        self.audit_logger.log_decision(decision, None, self.mode, 0.0)
        details = "; ".join(f"{v.rule}: {v.message}" for v in violations)
        _log(f"{'blocked' if block else '[audit] would block'} {tool or 'server message'}: {details}")
        return decision

    def _inspect_tools_list(self, result: dict[str, Any]) -> bool:
        """Pin / compare tool definitions; return True if ``result`` was modified."""
        tools = result.get("tools")
        if not isinstance(tools, list):
            return False
        kept: list[Any] = []
        changed = False
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str):
                kept.append(tool)
                continue
            canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False)
            reason = None
            if name in self._pinned:
                if self._pinned[name] != canonical:
                    reason = "its definition changed after the first tools/list (rug-pull)"
            elif self._first_list_done:
                high = [f for f in audit_tool(tool) if f.severity >= Severity.HIGH]
                if high:
                    reason = ("added after the first tools/list with injection findings: "
                              + ", ".join(sorted({f.rule_id for f in high})))
                else:
                    self._pinned[name] = canonical
            else:
                self._pinned[name] = canonical
            if reason is not None:
                self.engine.quarantine(name, reason)
            if name in self.engine.quarantined:
                block = self.mode == "enforce"
                self._record(name, [Violation(
                    "rug_pull", f"tool '{name}' quarantined: {self.engine.quarantined[name]}")], block)
                if block:
                    changed = True
                    continue
            kept.append(tool)
        if "nextCursor" not in result or not result.get("nextCursor"):
            self._first_list_done = True
        if changed:
            result["tools"] = kept
        return changed

    def _inspect_call_result(self, msg: dict[str, Any], tool: str) -> dict[str, Any] | None:
        """Return an error response replacing ``msg`` if its result carries an injection."""
        result = msg.get("result")
        if not isinstance(result, dict):
            return None
        texts: list[str] = []
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    texts.append(item["text"])
        if "structuredContent" in result:
            texts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
        hits = scan_text("\n".join(texts), RESPONSE_BLOCK_RULES) if texts else []
        if not hits:
            return None
        violations = [Violation("response_injection", f"{rule}: \"{snip}\" in the result of '{tool}'")
                      for rule, snip in hits]
        block = self.mode == "enforce"
        decision = self._record(tool, violations, block)
        if not block:
            return None
        return blocked_response(msg.get("id"), decision)

    def _inspect_one(self, msg: Any) -> tuple[Any, bool]:
        """Return (message to send or None to drop, modified?)."""
        if not isinstance(msg, dict):
            return msg, False
        if msg.get("method") == LIST_CHANGED:
            self.list_changed += 1
            if self.policy.pin_tool_schemas:
                _log("server sent tools/list_changed; the next tools/list is checked against "
                     "the pinned schemas")
            return msg, False
        if "id" not in msg or not ("result" in msg or "error" in msg):
            return msg, False
        pending = self._pending.pop(self._id_key(msg["id"]), None)
        if pending is None or "result" not in msg:
            return msg, False
        method, tool = pending
        if method == "tools/list" and isinstance(msg["result"], dict):
            return msg, self._inspect_tools_list(msg["result"])
        if method == "tools/call":
            replacement = self._inspect_call_result(msg, tool)
            if replacement is not None:
                return replacement, True
        return msg, False

    def inspect_server(self, line: bytes) -> bytes:
        """Inspect one line from the server; return the bytes to send to the client."""
        if not self._pending and not self.policy.pin_tool_schemas:
            return line
        try:
            message = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            return line
        if isinstance(message, list):
            out, modified = [], False
            for item in message:
                new, mod = self._inspect_one(item)
                out.append(new)
                modified |= mod
            return _encode(out) if modified else line
        new, modified = self._inspect_one(message)
        return _encode(new) if modified else line


async def _stdin_reader() -> asyncio.StreamReader:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=STREAM_LIMIT)
    try:
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    except (ValueError, OSError, NotImplementedError):
        # Not a pipe/tty (e.g. a regular file): read it on a thread instead.
        def pump() -> None:
            stream = sys.stdin.buffer
            for chunk in iter(lambda: stream.readline(), b""):
                loop.call_soon_threadsafe(reader.feed_data, chunk)
            loop.call_soon_threadsafe(reader.feed_eof)

        threading.Thread(target=pump, name="mcp-guard-stdin", daemon=True).start()
    return reader


async def run_proxy(
    command: Sequence[str],
    engine: PolicyEngine,
    audit_logger: AuditLogger | None = None,
    *,
    client_in: asyncio.StreamReader | None = None,
    client_out: IO[bytes] | None = None,
    shutdown_timeout: float = 5.0,
) -> int:
    """Run the proxy until the client or the server goes away.

    Returns the server's exit code (or 1 if it could not be started).
    """
    if not command:
        raise ValueError("command must not be empty")
    guard = _Guard(engine, audit_logger or AuditLogger.disabled())
    reader = client_in if client_in is not None else await _stdin_reader()
    out = client_out if client_out is not None else sys.stdout.buffer

    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,  # inherit: server stderr goes straight to ours
            limit=STREAM_LIMIT,
        )
    except OSError as exc:
        _log(f"failed to start server {command[0]!r}: {exc}")
        return 1
    assert proc.stdin is not None and proc.stdout is not None
    server_in, server_out = proc.stdin, proc.stdout

    def write_client(data: bytes) -> bool:
        try:
            out.write(data)
            out.flush()
            return True
        except (BrokenPipeError, ValueError, OSError):
            return False

    async def client_to_server() -> None:
        while True:
            line = await reader.readline()
            if not line:
                return  # client closed stdin
            if not line.strip():
                continue
            if not line.endswith(b"\n"):
                line += b"\n"
            to_server, to_client = guard.handle(line)
            if to_client is not None and not write_client(to_client):
                return
            if to_server is not None:
                try:
                    server_in.write(to_server)
                    await server_in.drain()
                except (BrokenPipeError, ConnectionResetError):
                    return

    async def server_to_client() -> None:
        while True:
            line = await server_out.readline()
            if not line:
                return  # server closed stdout / exited
            if line.strip():
                line = guard.inspect_server(line)
            if not write_client(line):
                return

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    installed: list[int] = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
            loop.add_signal_handler(sig, stop.set)
            installed.append(sig)

    c2s = asyncio.create_task(client_to_server())
    s2c = asyncio.create_task(server_to_client())
    stop_wait = asyncio.create_task(stop.wait())

    try:
        await asyncio.wait({c2s, s2c, stop_wait}, return_when=asyncio.FIRST_COMPLETED)

        if c2s.done() and not stop.is_set():
            # Client went away: close the server's stdin and let it finish and
            # flush its remaining output before we stop.
            with contextlib.suppress(Exception):
                server_in.close()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(proc.wait(), shutdown_timeout)
        await _terminate(proc, shutdown_timeout)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(asyncio.shield(s2c), 1.0)
    finally:
        for task in (c2s, s2c, stop_wait):
            task.cancel()
        await asyncio.gather(c2s, s2c, stop_wait, return_exceptions=True)
        for sig in installed:
            loop.remove_signal_handler(sig)
        with contextlib.suppress(Exception):
            server_in.close()
        await _terminate(proc, shutdown_timeout)

    return proc.returncode if proc.returncode is not None else 1


def _signal(proc: asyncio.subprocess.Process, sig: int) -> None:
    """Send ``sig`` to the server without reaping it.

    ``Process.terminate()`` / ``kill()`` go through ``Popen.send_signal()``,
    which calls ``poll()`` first (bpo-38630). Its ``waitpid(WNOHANG)`` can reap
    a server that has just exited before asyncio's child watcher does; the
    watcher then gets ECHILD and reports returncode 255 instead of the server's
    real exit code. ``os.kill`` leaves reaping to the watcher. A server that
    already exited is a zombie until the watcher reaps it, so its pid is not
    reused; the remaining window (between the watcher's reap and asyncio
    setting ``returncode``) is a few microseconds on the event loop.
    """
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            os.kill(proc.pid, sig)


async def _terminate(proc: asyncio.subprocess.Process, timeout: float) -> None:
    if proc.returncode is not None:
        return
    _signal(proc, signal.SIGTERM)
    try:
        await asyncio.wait_for(proc.wait(), timeout)
    except asyncio.TimeoutError:
        _signal(proc, signal.SIGKILL)
        await proc.wait()

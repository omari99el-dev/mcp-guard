"""Async stdio JSON-RPC proxy that guards MCP `tools/call` requests.

Client (stdin/stdout)  <-->  mcp-guard  <-->  target MCP server (subprocess)

Messages are newline-delimited JSON-RPC 2.0. Every `tools/call` request from
the client is evaluated by the PolicyEngine before it reaches the server:

* enforce mode: a blocked call is never forwarded; the client gets a JSON-RPC
  error (-32001) with the request's id. Notifications (no id) are dropped.
* audit mode: violations are logged (audit log + stderr) and the call is
  forwarded unchanged.

Everything else passes through byte-for-byte. The server's stderr is inherited,
so it reaches the proxy's stderr untouched.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys
import threading
import time
from typing import IO, Any, Sequence

from .engine import Decision, PolicyEngine
from .logger import AuditLogger

BLOCKED_ERROR_CODE = -32001
BLOCKED_ERROR_MESSAGE = "Blocked by mcp-guard policy"
PARSE_ERROR_CODE = -32700
STREAM_LIMIT = 64 * 1024 * 1024  # max size of a single JSON-RPC line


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
        self.audit_logger = audit_logger
        self.mode = engine.policy.mode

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
                elif reply:
                    replies.append(reply)
            if len(forward) == len(message):
                return line, None  # nothing blocked: forward the original bytes
            return (_encode(forward) if forward else None), (_encode(replies) if replies else None)

        reply = self._check(message)
        if reply is None:
            return line, None
        return None, (_encode(reply) if reply else None)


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


async def _terminate(proc: asyncio.subprocess.Process, timeout: float) -> None:
    if proc.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), timeout)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()

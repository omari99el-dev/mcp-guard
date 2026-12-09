"""Regression: the proxy must report a crashed server's real exit code.

`_terminate()` used to call `Process.terminate()`. On Python < 3.12 that goes
through `Popen.send_signal()`, which first calls `poll()` (bpo-38630). poll()
does `waitpid(WNOHANG)` and could reap a server that had just exited, before
asyncio's child watcher thread did. The watcher then got ECHILD and reported
returncode 255 ("Unknown child process pid ..."), so `mcp-guard wrap` exited
255 instead of the server's code, a few percent of the time.
"""

import asyncio
import logging

from mcp_guard.proxy import _terminate

RUNS = 300  # the old code returned 255 in ~1.5% of runs: P(miss) < 1.5%


def test_terminate_after_exit_keeps_real_returncode():
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)

    async def once() -> int:
        proc = await asyncio.create_subprocess_exec(
            "sh", "-c", "exit 3", stdout=asyncio.subprocess.PIPE)
        await proc.stdout.read()  # EOF, as when server_to_client() returns
        await _terminate(proc, 5.0)
        return proc.returncode

    async def many() -> list[int]:
        return [await once() for _ in range(RUNS)]

    codes = asyncio.run(many())
    assert set(codes) == {3}, {c: codes.count(c) for c in set(codes)}


def test_terminate_still_stops_a_running_server():
    async def run() -> int:
        proc = await asyncio.create_subprocess_exec("sleep", "30")
        await _terminate(proc, 5.0)
        return proc.returncode

    assert asyncio.run(run()) == -15  # SIGTERM


def test_terminate_kills_a_server_that_ignores_sigterm():
    async def run() -> int:
        proc = await asyncio.create_subprocess_exec(
            "sh", "-c", "trap '' TERM; sleep 30")
        await asyncio.sleep(0.2)  # let the trap install
        await _terminate(proc, 0.3)
        return proc.returncode

    assert asyncio.run(run()) == -9  # SIGKILL after the timeout

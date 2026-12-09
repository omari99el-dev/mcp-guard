# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-09

### Fixed
- `mcp-guard wrap` sometimes exited 255 instead of the server's own exit code
  when the server crashed while the client was still connected. Asyncio logged
  `Unknown child process pid …` when this happened. The proxy stopped the server
  with `Process.terminate()`, and on Python < 3.12 that calls `Popen.poll()`
  first. `poll()` could collect the exited server's status before asyncio's
  child watcher did, so the watcher fell back to 255. Signals are now sent with
  `os.kill`, which leaves collecting the exit status to the watcher. New
  regression test: `tests/test_terminate.py`.

## [0.2.0] - 2026-12-09

Structural defenses: mcp-guard now looks at what the shell, the filesystem, the
server's later replies and earlier calls would do, not only at the raw
arguments. `policy.example.yaml` blocks all 10 mcp-bench v0.2.0 scenarios
(100%, up from 60%) with **no new per-attack regexes**.

### Runtime guard
- **Percent-decoded paths.** Path arguments are checked as sent and after up to
  three rounds of URL-decoding, so `%2e%2e/` and `%252e%252e/` are caught.
  Every candidate is resolved with symlinks followed before the workspace and
  `deny_paths` checks.
- **Shell normalization** (`normalize_shell`, default `true`). `deny_arg_patterns`
  also run against the de-quoted form of each argument, so `r'm' -r'f' /`
  becomes `rm -rf /`. Bash `$'\x..'` / octal / `\u` escapes are decoded, and
  base64 payloads are decoded when the command pipes through `base64 -d`,
  `--decode`, `-D` or `openssl base64 -d`. The decoded text is normalized once
  more, two levels at most.
- **Write-then-execute taint** (`taint_written_files`, `exec_arg_keys`). Files
  written during the session are remembered. A later command that runs one of
  them is blocked with rule `session.tainted_exec`. That covers `sh x.sh`,
  `bash ./x.sh`, `./x.sh`, `sh -c '…'` and `python x.py`.
- **Rug-pull protection** (`pin_tool_schemas`). The first `tools/list` is
  pinned. If a tool changes later, or a new tool appears with HIGH-severity
  injection findings, it is removed from `tools/list` and its calls are blocked
  with rule `rug_pull`. `notifications/tools/list_changed` is logged.
- **Response scanning** (`scan_responses`). Tool results are scanned with the
  MCP-INJ-001/002/005 patterns: instructions to the model, exfiltration, and
  hidden characters. In enforce mode the result is replaced with a `-32001`
  error, rule `response_injection`. In audit mode it is only logged.
- Server-side events are written to stderr and the audit log.

### Other
- `auditor.scan_text()` exposes the injection patterns for free text.
- New `mcp_guard.normalize` module: `dequote`, `shell_variants`, `split_commands`.
- `policy.example.yaml` turns on all of the above, with comments.
- v0.1.0 policies load unchanged. The only default that changes is
  `normalize_shell: true`, which can add blocks but never remove any.

## [0.1.0] - 2026-12-09

First release: two layers of defense for MCP servers.

### Static audit: `mcp-guard audit`
- Reads `mcpServers` configs (Claude Desktop, Claude Code `.mcp.json` and
  `~/.claude.json` projects, Cursor), VS Code `servers` configs, single server
  objects, and optional `tools/list` schemas.
- Reports findings with severity, rule id, server, location and how to fix:
  - hardcoded credentials (redacted in output),
  - overly broad filesystem access, including Docker mounts,
  - unpinned `npx`/`uvx`/`pipx` packages,
  - plaintext `http://` endpoints,
  - prompt injection, exfiltration and bypass wording in tool metadata,
  - invisible Unicode, with ASCII-smuggled tag text decoded.
- `--format text|json|markdown`. `--fail-on HIGH|MEDIUM|LOW` makes it exit 1 for CI.

### Runtime guard: `mcp-guard wrap`
- Async stdio JSON-RPC proxy that checks every `tools/call` against a YAML
  policy before the server sees it.
- `enforce` mode answers blocked calls with JSON-RPC error `-32001` and never
  forwards them. `audit` mode logs and forwards.
- Policy rules: `deny_tools`, `enforce_workspace_boundary` (resolves `..`,
  symlinks, `~` and `file://`), `deny_paths` globs, `deny_arg_patterns` regexes,
  and a 60-second sliding-window `max_calls_per_minute`.
- Checks each call in a batch separately. Rejects messages with duplicate JSON keys.
  Passes server stderr through. Shuts down cleanly when the client closes stdin
  or on SIGINT/SIGTERM.
- JSONL audit log (`--audit-log`) with SHA-256 hashed arguments.
- `mcp-guard check` to evaluate a single call against a policy offline.

### Other
- Commented `policy.example.yaml` with safe defaults.
- `examples/demo_attack.py`: an end-to-end tool-poisoning demo in a sandbox.
- Tested on Python 3.10, 3.11 and 3.12 (Linux).

[0.2.1]: https://github.com/omari99el-dev/mcp-guard/releases/tag/v0.2.1
[0.2.0]: https://github.com/omari99el-dev/mcp-guard/releases/tag/v0.2.0
[0.1.0]: https://github.com/omari99el-dev/mcp-guard/releases/tag/v0.1.0

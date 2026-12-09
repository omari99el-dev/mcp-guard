# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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

[0.1.0]: https://github.com/omari99el-dev/mcp-guard/releases/tag/v0.1.0

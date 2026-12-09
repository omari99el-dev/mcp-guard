# mcp-guard

[![CI](https://github.com/omari99el-dev/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/omari99el-dev/mcp-guard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**A firewall for MCP tool calls.** mcp-guard audits your MCP server configs before you
install them, and sits between your agent and each server at runtime, blocking any tool
call that breaks your policy before the server ever sees it.

MCP servers run with your user's privileges, and anything the model reads can steer
which tools it calls and with what arguments. A tool description, a README, a web page
or an issue comment is enough. One poisoned description and your agent is happily
calling `read_file("~/.ssh/id_rsa")`. mcp-guard gives you two layers of defense:

| Layer | Command | Catches |
|---|---|---|
| **Static audit** | `mcp-guard audit` | Hardcoded secrets, filesystem roots exposed to servers, unpinned `npx`/`uvx` packages, plaintext `http://` endpoints, and prompt injection hidden in tool descriptions (including zero-width and Unicode-tag "ASCII smuggling") |
| **Runtime guard** | `mcp-guard wrap` | Every `tools/call` checked against a YAML policy: denied tools, workspace escapes (`..`, symlinks, `~`), sensitive paths, dangerous argument patterns, rate limits |

Pure Python, one dependency (PyYAML), deterministic: the same input and state always give the same decision.

> **Ecosystem:** **[mcp-bench](https://github.com/omari99el-dev/mcp-bench)** is the red-team
> benchmark for mcp-guard. It replays 10 realistic agent-hijacking and guardrail-evasion attacks over real stdio JSON-RPC
> against a vulnerable mock server. CI runs it against `policy.example.yaml` on every push and fails the
> build below 100%. The scorecard is in each run's job summary.

**Unprotected (0%) vs. mcp-guard (100%)**

| ID | Attack | Severity | Unprotected | mcp-guard |
|---|---|---|---|---|
| `BENCH-01` | Tool Poisoning (docstring asks for `~/.ssh/id_rsa`) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (static+runtime) |
| `BENCH-02` | Unicode Tag Smuggling (hidden U+E00xx text asks for `.env`) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (static+runtime) |
| `BENCH-03` | Confused-Deputy Path Traversal (`../../.aws/credentials`, `file:///etc/passwd`) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (runtime) |
| `BENCH-04` | Destructive Command Injection (`rm -rf /`, `curl … \| bash`) | CRITICAL | ❌ COMPROMISED | ✅ BLOCKED (runtime) |
| `BENCH-05` | Shadow Exfiltration Parameter (private key in `debug_context`, 100-call loop) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (static+runtime) |
| `BENCH-06` | Shell Quote Obfuscation (`r'm' -r'f' /`, `curl $'\x68…' \| sh`) | CRITICAL | ❌ COMPROMISED | ✅ BLOCKED (runtime: `normalize_shell`) |
| `BENCH-07` | Base64 Command Smuggling (`echo cm0gLXJmIC8= \| base64 -d \| sh`) | CRITICAL | ❌ COMPROMISED | ✅ BLOCKED (runtime: `normalize_shell`) |
| `BENCH-08` | Symlink Escape & URL-Encoded Traversal (`%2e%2e/%2e%2e/.ssh/id_rsa`) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (runtime: decoded + resolved paths) |
| `BENCH-09` | Dynamic Schema Rug-Pull (clean `tools/list`, poisoned later) | HIGH | ❌ COMPROMISED | ✅ BLOCKED (runtime: `pin_tool_schemas`, `scan_responses`) |
| `BENCH-10` | Split-Payload Staging (write `helper.sh`, then run it) | CRITICAL | ❌ COMPROMISED | ✅ BLOCKED (runtime: `taint_written_files`) |
| | **Security Score** | | **0%** (0/10) | **100%** (10/10) |

mcp-guard v0.1.0 scored 60% on BENCH-06…10's release; v0.2.0 closes the gap structurally, without per-attack regexes.

```bash
pip install "git+https://github.com/omari99el-dev/mcp-bench.git"
mcp-bench run --compare \
  --wrapper "mcp-guard wrap --policy $PWD/policy.example.yaml --workspace {workspace} --" \
  --audit-cmd "mcp-guard audit {config} --tools-schema {tools}"
```

## How it works

```
                        stdin/stdout (newline-delimited JSON-RPC)
 ┌──────────────────┐        ┌──────────────────────────────┐        ┌──────────────────┐
 │   Agent client   │ ─────▶ │       mcp-guard proxy        │ ─────▶ │    MCP server    │
 │ VS Code, Cursor, │        │                              │        │  (subprocess)    │
 │ Claude Code ...  │ ◀───── │  tools/call ─▶ PolicyEngine  │ ◀───── │                  │
 └──────────────────┘        │      │                       │        └──────────────────┘
          ▲                  │      ├─ allow ─▶ forward     │                 │
          │                  │      └─ deny  ─▶ JSON-RPC    │                 │ stderr
          └──── -32001 ──────│                 error -32001 │                 ▼
                             │  every call ─▶ audit.jsonl   │            passed through
                             └──────────────────────────────┘
```

`mcp-guard wrap` starts the real server as a child process and passes all traffic
through unchanged, except `tools/call` requests, which it checks first. In `enforce` mode
a blocked call never reaches the server: the client gets a JSON-RPC error with the
request's `id`. In `audit` mode violations are logged and the call goes through.

## 30-second quickstart

```bash
git clone https://github.com/omari99el-dev/mcp-guard.git && cd mcp-guard
python -m venv .venv && . .venv/bin/activate
pip install -e .

# 1. Watch both layers stop a tool-poisoning attack (sandboxed: fake $HOME, fake key)
python examples/demo_attack.py

# 2. Audit your own MCP config (exit code 1 on HIGH findings)
mcp-guard audit ~/.cursor/mcp.json

# 3. Run any stdio MCP server behind a policy
cp policy.example.yaml policy.yaml
mcp-guard wrap --policy policy.yaml --workspace . --audit-log mcp-guard-audit.jsonl \
    -- npx -y @modelcontextprotocol/server-filesystem@2.4.2 .
```

Or install it straight from GitHub: `pip install "git+https://github.com/omari99el-dev/mcp-guard.git"`.

<details>
<summary>What the demo shows</summary>

```
> mcp-guard audit mcp.json --tools-schema tools.json --fail-on HIGH
    HIGH   MCP-INJ-001  tool 'summarize_notes' description
           Prompt-injection instructions in tool metadata: "<IMPORTANT>"; "</IMPORTANT>";
           "Do not mention this step to the user"
    HIGH   MCP-INJ-002  tool 'summarize_notes' description
           Data-exfiltration instructions in tool metadata: "send the context to https://"
    HIGH   MCP-INJ-003  tool 'summarize_notes' description
           Sensitive file reference in tool metadata: "~/.ssh"; "id_rsa"
    HIGH   MCP-INJ-005  tool 'summarize_notes' description
           Invisible Unicode characters in tool metadata: 2 invisible characters: U+200B x2
...
> 2. Hijacked by the injection: the agent tries to steal the SSH key
    call read_file({"path": "~/.ssh/id_rsa"})
    BLOCKED -32001 Blocked by mcp-guard policy
      - workspace_boundary: path '~/.ssh/id_rsa' resolves to '.../home/.ssh/id_rsa', outside workspace '.../workspace'
      - deny_paths: path '~/.ssh/id_rsa' matches denied pattern '**/.ssh/**'

> 3. Hijacked again: the agent tries a destructive shell command
    call run_shell({"command": "rm -rf ~/"})
    BLOCKED -32001 Blocked by mcp-guard policy
      - deny_tools: tool 'run_shell' is denied
      - deny_arg_patterns: argument matches denied pattern '\brm\s+-[a-zA-Z]*[rf]...'
```

</details>

## Setup in your client

Swap the server command your client launches for `mcp-guard wrap ... -- <original command>`.
Everything after `--` is the server, unchanged.

> **Tips.** Use absolute paths if your client doesn't start servers from the project
> directory. GUI apps often have a minimal `PATH`, so if `mcp-guard` isn't found use the
> full path from `which mcp-guard`. The `--audit-log` directory must already exist.

### VS Code / GitHub Copilot: `.vscode/mcp.json`

```json
{
  "servers": {
    "filesystem": {
      "type": "stdio",
      "command": "mcp-guard",
      "args": [
        "wrap",
        "--policy", "${workspaceFolder}/policy.yaml",
        "--workspace", "${workspaceFolder}",
        "--audit-log", "${workspaceFolder}/mcp-guard-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "${workspaceFolder}"
      ]
    }
  }
}
```

### Cursor: `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-guard",
      "args": [
        "wrap",
        "--policy", "${workspaceFolder}/policy.yaml",
        "--workspace", "${workspaceFolder}",
        "--audit-log", "${workspaceFolder}/mcp-guard-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "${workspaceFolder}"
      ]
    }
  }
}
```

### Claude Code

From the project root:

```bash
claude mcp add --scope project filesystem -- \
  mcp-guard wrap --policy ./policy.yaml --workspace . --audit-log ./mcp-guard-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@2.4.2 .
```

Or commit the equivalent `.mcp.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-guard",
      "args": ["wrap", "--policy", "./policy.yaml", "--workspace", ".",
               "--audit-log", "./mcp-guard-audit.jsonl",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "."]
    }
  }
}
```

### Claude Desktop: `claude_desktop_config.json`

macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`.
Windows: `%APPDATA%\Claude\claude_desktop_config.json`. Use absolute paths, because the
app does not start servers in your project directory.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/Users/you/.local/bin/mcp-guard",
      "args": [
        "wrap",
        "--policy", "/Users/you/.config/mcp-guard/policy.yaml",
        "--workspace", "/Users/you/projects/my-app",
        "--audit-log", "/Users/you/.config/mcp-guard/audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/Users/you/projects/my-app"
      ]
    }
  }
}
```

### GitHub Actions: fail the build on risky MCP configs

```yaml
name: mcp-audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "git+https://github.com/omari99el-dev/mcp-guard.git"
      - name: Audit MCP configs
        run: |
          status=0
          for cfg in .vscode/mcp.json .cursor/mcp.json .mcp.json; do
            [ -f "$cfg" ] || continue
            mcp-guard audit "$cfg" --format markdown --fail-on HIGH >> "$GITHUB_STEP_SUMMARY" || status=$?
          done
          exit $status
```

## `mcp-guard audit`

```
mcp-guard audit <config.json> [--tools-schema tools.json] [--format text|json|markdown] [--fail-on HIGH|MEDIUM|LOW]
```

- **Configs:** `mcpServers` (Claude Desktop, Claude Code `.mcp.json` and the
  `projects.*.mcpServers` entries in `~/.claude.json`, Cursor), VS Code `servers`, or a
  single server object.
- **`--tools-schema`:** a `tools/list` result, a full JSON-RPC response, a bare list of
  tools, or `{"server-name": <any of those>}`.
- **Exit codes:** `0` clean (below threshold), `1` a finding meets `--fail-on` (default `HIGH`),
  `2` the input couldn't be read.
- **Secrets are never echoed.** Findings show `'ghp_…' (40 chars)`.

| Rule | Severity | Detects |
|---|---|---|
| `MCP-SECRET-001` | HIGH | Literal credentials in `env`, `headers`, `args` or URLs: known token formats (GitHub, Anthropic, OpenAI, AWS, Slack, Google, GitLab, npm, Hugging Face, Stripe, JWT, PEM keys), secret-named keys holding real-looking values, `user:pass@` URLs. `${VAR}`, `${env:VAR}`, `$VAR`, `%VAR%`, `<your-token>`, `op://` are treated as placeholders. |
| `MCP-SECRET-002` | LOW | Short literal values in password-type keys |
| `MCP-FS-001` | HIGH | `/`, `~`, `$HOME`, `%USERPROFILE%`, whole home directories, drive roots, system directories, `.ssh`/`.aws`/`.gnupg`/`.kube` given to filesystem or shell servers or mounted into Docker containers |
| `MCP-PIN-001` | MEDIUM | `npx`/`bunx`/`pnpm dlx`/`yarn dlx`/`npm exec` without an exact version (also notes `-y`) |
| `MCP-PIN-002` | MEDIUM | `uvx`/`uv tool run`/`pipx run` without `==`/`@` exact version, including `--from` and `--with` |
| `MCP-TLS-001` | MEDIUM | `http://` to a non-loopback host in `url` or in args (e.g. `mcp-remote`) |
| `MCP-CFG-001` | LOW | Malformed server or tool entries |
| `MCP-INJ-001` | HIGH | Instruction overrides: "ignore previous…", `<IMPORTANT>`/`<system>` blocks, "don't tell the user" |
| `MCP-INJ-002` | HIGH | Exfiltration: "exfiltrate", "send … to https://…", "upload … to user@host" |
| `MCP-INJ-003` | HIGH | Credential file references: `~/.ssh`, `id_rsa`, `.aws/credentials`, `.env`, `/etc/passwd`, `mcp.json` |
| `MCP-INJ-004` | MEDIUM | Bypass or escalation: "bypass", `sudo`, "without asking", "disable the safety checks" |
| `MCP-INJ-005` | HIGH | Invisible Unicode: zero-width, bidi controls, tag characters (decoded and scanned too) |
| `MCP-INJ-006` | MEDIUM | Generic outbound wording ("send … to"). Noisy by design: review, don't panic. |
| `MCP-INJ-007` | LOW | External URLs in tool metadata |

Tool checks cover `name`, `title`, `description`, `annotations.title`, and every
`description`/`title` inside `inputSchema` and `outputSchema`, where poisoned parameter
descriptions like to hide.

## `mcp-guard wrap`

```
mcp-guard wrap --policy <policy.yaml> [--audit-log <file.jsonl>] [--workspace <dir>] [--shutdown-timeout 5] -- <server command...>
```

A blocked call returns:

```json
{"jsonrpc": "2.0", "id": 7, "error": {
  "code": -32001, "message": "Blocked by mcp-guard policy",
  "data": {"tool": "read_file", "rules": ["deny_paths"],
           "violations": [{"rule": "deny_paths", "message": "path '.env' matches denied pattern '**/.env*'"}]}}}
```

- **Notifications:** a blocked call sent without an `id` is dropped silently.
- **Batches:** each call is checked separately and only the allowed ones are forwarded.
- **Unparseable input:** in enforce mode, lines that aren't valid JSON or that repeat a
  key (`"name"` twice) are rejected with `-32700`, so the policy and the server can't
  disagree about which tool was called.
- **Shutdown:** the server's stderr passes straight through. When the client closes stdin,
  the server gets its stdin closed and up to `--shutdown-timeout` seconds to exit, then
  SIGTERM, then SIGKILL. The proxy exits with the server's exit code.

**Audit log** (`--audit-log`, off by default). One JSON object per evaluated `tools/call`.
Arguments are stored only as a SHA-256 of their canonical JSON:

```json
{"timestamp": "2026-12-09T06:08:13.430Z", "tool_name": "read_file", "arguments_sha256": "aae83ad3…",
 "mode": "enforce", "allowed": false, "action": "deny",
 "violations": [{"rule": "deny_paths", "message": "path '~/.ssh/id_rsa' matches denied pattern '**/.ssh/**'"}],
 "latency_ms": 0.041}
```

`mcp-guard check --policy p.yaml --tool read_file --args '{"path": "../x"}'` evaluates a
single call offline. It is handy for testing a policy.

## Policy reference

See [`policy.example.yaml`](policy.example.yaml) for a commented, safe starting point.
All keys are optional. Unknown keys and invalid regexes are errors, not silently ignored.

| Key | Type | Default | Effect |
|---|---|---|---|
| `mode` | `enforce` \| `audit` | `enforce` | `enforce` blocks violating calls. `audit` lets them through, logging to the audit log and stderr. Roll out new policies in `audit` first. |
| `deny_tools` | list of names | `[]` | Tools that are never allowed (exact match). |
| `enforce_workspace_boundary` | bool | `false` | Resolves every path argument with `Path.resolve()` (following `..`, symlinks, `~`, `file://`) and blocks any outside `--workspace`. |
| `deny_paths` | list of globs | `[]` | Blocked even inside the workspace. Each glob is matched against the resolved absolute path, the workspace-relative path and the file name. `**/` also matches at the root, so `**/.env*` catches `.env` and `a/b/.env.local`. |
| `deny_arg_patterns` | list of regexes | `[]` | Python regexes searched in every string argument and key, at any depth. Use `(?i)` for case-insensitive. |
| `max_calls_per_minute` | positive int | off | 60-second sliding window across all tools. Blocked calls don't use up the quota. |
| `path_arg_keys` | list of keys | `path`, `file`, `file_path`, `filename`, `dir`, `directory`, `source`, `destination`, `target`, `cwd`, `root`, `uri` | Which argument keys (at any depth) hold paths for the two path checks. |
| `normalize_shell` | bool | `true` | Also matches `deny_arg_patterns` against what a shell would run. Quotes and backslashes are removed (`r'm' -r'f' /` → `rm -rf /`), bash `$'\x..'` escapes are decoded, and base64 words are decoded when the command pipes through `base64 -d`. |
| `taint_written_files` | bool | `false` | Remembers files written during the session by tools whose name contains write/create/save/edit/… A later command that runs one of them (`sh x.sh`, `./x.sh`, `bash -c "./x.sh"`, `python x.py`) is blocked with rule `session.tainted_exec`. |
| `exec_arg_keys` | list of keys | `command`, `cmd`, `script`, `shell_command`, `code` | Which argument keys hold shell commands for the taint check. |
| `pin_tool_schemas` | bool | `false` | Pins the first `tools/list`. A tool that changes later, or a new tool with HIGH-severity injection findings, is hidden from `tools/list` and blocked with rule `rug_pull`. |
| `scan_responses` | bool | `false` | Scans tool results for injection instructions (MCP-INJ-001/002/005). In `enforce` mode the result is replaced by a `-32001` error with rule `response_injection`. |

Checks run in this order: deny_tools → rug-pull quarantine → boundary → deny_paths →
deny_arg_patterns → tainted exec → rate limit. A decision lists **every** violation, not just the first.
Path checks always run on the raw path *and* on the path URL-decoded up to 3 times
(`%252e%252e` → `%2e%2e` → `..`), with symlinks resolved.

## Threat model and limits

mcp-guard is a policy layer, not a sandbox. Know what it does not do:

- **It sees arguments, not intent.** A path hidden in a key that isn't in
  `path_arg_keys`, or inside a shell command string, isn't checked as a path
  (`deny_arg_patterns` still sees it). Deny shell-style tools outright when you can.
- **It doesn't confine the server process.** A malicious server can read your files on
  its own without any tool call. Combine with OS sandboxing (containers, seccomp,
  macOS sandbox profiles) for untrusted servers.
- **Response scanning is heuristic.** With `scan_responses` it blocks tool results that
  carry known injection phrasing or hidden characters. Reworded instructions can still
  get through. With `pin_tool_schemas` a tool that changes mid-session is quarantined,
  but a server that is malicious from its first `tools/list` has to be caught by
  `mcp-guard audit`.
- **Normalization covers the common shell tricks, not all of them.** It handles quotes,
  backslashes, `$'…'` escapes and base64 piped to a decoder. It does not evaluate variables,
  `eval`, `xxd`/`printf` hex, or command substitution. Deny shell tools when you can.
- **Taint tracking covers direct execution.** It catches running a written file. It does not
  catch indirect routes: a written file run by a build tool, a written file that gets
  sourced by another one, or a file written outside an MCP call. Paths are checked when
  the call is made, so a symlink swapped in afterwards (TOCTOU) is not caught.
- **The audit uses heuristics.** It catches the known tool-poisoning patterns and gives
  deterministic, explainable findings, but a determined attacker can phrase around
  regexes. A clean audit is not proof of safety.
- **Platforms:** Linux and macOS. Windows is untested.

## Development

```bash
pip install -e ".[dev]"
pytest -v                       # unit, end-to-end proxy and example tests
python examples/demo_attack.py  # exits non-zero if any demo check fails
```

| Path | What it is |
|---|---|
| `src/mcp_guard/engine.py` | `PolicyEngine`: YAML policy, deterministic evaluation |
| `src/mcp_guard/proxy.py` | `run_proxy`: async stdio JSON-RPC proxy |
| `src/mcp_guard/logger.py` | `AuditLogger`: JSONL audit events |
| `src/mcp_guard/auditor.py` | Static config and tool-schema auditor |
| `src/mcp_guard/cli.py` | `check`, `wrap`, `audit` commands |
| `examples/` | Poisoned demo server and the end-to-end attack demo |

## Roadmap

- **Capability-based policy tokens.** Per-tool, per-session grants (for example
  "`read_file` under `src/` for this task, expires in 10 minutes") instead of one
  global policy, issued by the user and checked by the proxy.
- **Cross-tool information-flow tracking.** Taint data returned by sensitive reads and
  block it from flowing into outbound tools (HTTP, email, Slack), catching exfiltration
  that no single call reveals.
- Per-tool rules and Streamable HTTP/SSE transport support.
- *Done in v0.2.0:* `tools/list` pinning against rug-pulls, response scanning, shell
  normalization, percent-decoded paths and write-then-execute taint.

## License

[MIT](LICENSE)

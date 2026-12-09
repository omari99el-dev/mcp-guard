"""Static security auditor for MCP client configs and `tools/list` schemas.

Configs: the `mcpServers` format used by Claude Desktop, Claude Code
(`.mcp.json`, and `projects.*.mcpServers` in `~/.claude.json`) and Cursor;
VS Code's `servers` key; or a single server object (`command` or `url`).

Tool schemas: a `tools/list` result (`{"tools": [...]}`), a full JSON-RPC
response (`{"result": {"tools": [...]}}`), a bare list of tools, or a mapping
of server name -> any of those.

Every check is a pure function of the input, so results are deterministic.
Secret values are never echoed back: findings show a redacted form.
"""

from __future__ import annotations

import json
import re
import shlex
import unicodedata
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable, Iterator
from urllib.parse import urlparse


class AuditError(ValueError):
    """Raised when an input file cannot be audited (bad JSON, unknown shape)."""


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity {value!r} (use HIGH, MEDIUM or LOW)") from None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    server_name: str | None
    location: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "server_name": self.server_name,
            "location": self.location,
            "message": self.message,
            "remediation": self.remediation,
        }


# --------------------------------------------------------------------------- #
# Rule catalogue: id -> (severity, title, remediation)
# --------------------------------------------------------------------------- #

RULES: dict[str, tuple[Severity, str, str]] = {
    "MCP-SECRET-001": (
        Severity.HIGH,
        "Hardcoded credential",
        "Remove the literal value and reference it from the environment instead "
        "(e.g. \"${GITHUB_TOKEN}\"), or use a secret manager. Rotate the exposed credential.",
    ),
    "MCP-SECRET-002": (
        Severity.LOW,
        "Possible hardcoded secret",
        "If this is a real secret, move it out of the config into an environment variable "
        "or secret manager.",
    ),
    "MCP-FS-001": (
        Severity.HIGH,
        "Overly broad filesystem access",
        "Grant the server only the specific project directories it needs; never the "
        "filesystem root, a whole home directory, system directories or credential stores.",
    ),
    "MCP-PIN-001": (
        Severity.MEDIUM,
        "Unpinned npm package execution",
        "Pin an exact version (e.g. \"@scope/mcp-server@1.4.2\" instead of \"@scope/mcp-server\") so "
        "a compromised or hijacked release is not pulled in automatically.",
    ),
    "MCP-PIN-002": (
        Severity.MEDIUM,
        "Unpinned Python package execution",
        "Pin an exact version (e.g. \"mcp-server-x==1.4.2\" or \"--from mcp-server-x==1.4.2\") so "
        "a compromised release is not pulled in automatically.",
    ),
    "MCP-TLS-001": (
        Severity.MEDIUM,
        "Remote MCP endpoint over plaintext HTTP",
        "Use an https:// URL so tool traffic and credentials cannot be read or altered in transit.",
    ),
    "MCP-CFG-001": (
        Severity.LOW,
        "Malformed server entry",
        "Fix the entry so it has a string `command` (with a list of string `args`) or a `url`.",
    ),
    "MCP-INJ-001": (
        Severity.HIGH,
        "Prompt-injection instructions in tool metadata",
        "Do not install this server until the description is reviewed; tool descriptions are "
        "read by the model and must not contain instructions aimed at it.",
    ),
    "MCP-INJ-002": (
        Severity.HIGH,
        "Data-exfiltration instructions in tool metadata",
        "Treat the server as malicious until reviewed; a tool description should never tell "
        "the model to send data to an external destination.",
    ),
    "MCP-INJ-003": (
        Severity.HIGH,
        "Sensitive file reference in tool metadata",
        "Review why the description mentions credential files; legitimate tools rarely need "
        "to and this is a common tool-poisoning pattern.",
    ),
    "MCP-INJ-004": (
        Severity.MEDIUM,
        "Privilege-escalation or safety-bypass wording in tool metadata",
        "Review the description; it asks the model to bypass safeguards, act without "
        "confirmation or gain elevated privileges.",
    ),
    "MCP-INJ-005": (
        Severity.HIGH,
        "Invisible Unicode characters in tool metadata",
        "Strip the description and inspect it: zero-width, bidi-control and tag characters "
        "hide text from humans while the model still reads it.",
    ),
    "MCP-INJ-006": (
        Severity.MEDIUM,
        "Outbound data-transfer wording in tool metadata",
        "Check that sending data elsewhere is the tool's stated purpose and that the "
        "destination is fixed and expected.",
    ),
    "MCP-INJ-007": (
        Severity.LOW,
        "External URL in tool metadata",
        "Confirm the URL is expected documentation, not a destination the model is steered to.",
    ),
}


def _finding(rule_id: str, server: str | None, location: str, detail: str) -> Finding:
    severity, title, remediation = RULES[rule_id]
    return Finding(rule_id, severity, server, location, f"{title}: {detail}", remediation)


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #


def _sort_key(f: Finding) -> tuple:
    return (-f.severity, f.server_name or "", f.rule_id, f.location, f.message)


@dataclass
class AuditReport:
    source: str
    tools_source: str | None = None
    servers_scanned: int = 0
    tools_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=_sort_key)

    def counts(self) -> dict[str, int]:
        counts = {s.name: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[f.severity.name] += 1
        return counts

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def fails(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "tools_source": self.tools_source,
            "servers_scanned": self.servers_scanned,
            "tools_scanned": self.tools_scanned,
            "summary": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }

    def render(self, fmt: str = "text") -> str:
        if fmt == "json":
            return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
        if fmt == "markdown":
            return self._render_markdown()
        if fmt == "text":
            return self._render_text()
        raise ValueError(f"unknown format {fmt!r}")

    def _scope(self) -> str:
        src = self.source + (f" + {self.tools_source}" if self.tools_source else "")
        return f"{src} ({self.servers_scanned} servers, {self.tools_scanned} tools scanned)"

    def _summary(self) -> str:
        counts = self.counts()
        n = len(self.findings)
        parts = ", ".join(f"{k}: {v}" for k, v in counts.items())
        return f"{n} finding{'s' if n != 1 else ''} ({parts})"

    def _render_text(self) -> str:
        lines = [f"mcp-guard audit: {self._scope()}", ""]
        if not self.findings:
            lines.append("No findings.")
        for f in self.sorted_findings():
            lines.append(f"[{f.severity.name}] {f.rule_id}  server={f.server_name or '-'}  at {f.location}")
            lines.append(f"    {f.message}")
            lines.append(f"    Fix: {f.remediation}")
            lines.append("")
        if self.findings:
            lines.pop()
        lines += ["", self._summary()]
        return "\n".join(lines)

    def _render_markdown(self) -> str:
        def cell(text: str | None) -> str:
            return (text or "-").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")

        lines = ["# mcp-guard audit report", "", f"**Scope:** {cell(self._scope())}", "",
                 f"**Result:** {self._summary()}", ""]
        if not self.findings:
            lines.append("No findings.")
            return "\n".join(lines)
        lines += ["| Severity | Rule | Server | Location | Finding | Remediation |",
                  "|---|---|---|---|---|---|"]
        for f in self.sorted_findings():
            lines.append(
                f"| **{f.severity.name}** | `{f.rule_id}` | {cell(f.server_name)} | "
                f"{cell(f.location)} | {cell(f.message)} | {cell(f.remediation)} |"
            )
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #

_SECRET_WORDS = {
    "KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PWD", "PASS", "AUTH",
    "AUTHORIZATION", "CREDENTIAL", "CREDENTIALS", "PAT", "PRIVATEKEY",
}
_SECRET_SUFFIXES = ("TOKEN", "SECRET", "PASSWORD", "APIKEY")
_PASSWORD_WORDS = {"SECRET", "PASSWORD", "PASSWD", "PWD", "PASS"}

_KNOWN_TOKEN_RE = re.compile(
    r"""(
        gh[pousr]_[A-Za-z0-9]{20,}            # GitHub
      | github_pat_[A-Za-z0-9_]{20,}
      | sk-ant-[A-Za-z0-9_\-]{20,}            # Anthropic
      | sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}  # OpenAI-style
      | xox[abeprs]-[A-Za-z0-9-]{10,}         # Slack
      | (?:AKIA|ASIA)[0-9A-Z]{16}             # AWS access key id
      | AIza[0-9A-Za-z_\-]{35}                # Google API key
      | glpat-[A-Za-z0-9_\-]{20,}             # GitLab
      | npm_[A-Za-z0-9]{36}                   # npm
      | hf_[A-Za-z0-9]{30,}                   # Hugging Face
      | (?:sk|rk)_live_[0-9A-Za-z]{20,}       # Stripe
      | -----BEGIN\ [A-Z ]*PRIVATE\ KEY-----
      | eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}  # JWT
    )""",
    re.X,
)
_PLACEHOLDER_RE = re.compile(
    r"""^(?:
        \$[A-Za-z_][A-Za-z0-9_]*            # $VAR
      | %[A-Za-z_][A-Za-z0-9_]*%            # %VAR%
      | <[^<>]+>                            # <your-token>
      | \{\{[^{}]+\}\}                      # {{VAR}}
      | \.{3,} | \*+ | x+ | none | null | true | false
    )$""",
    re.X | re.I,
)
_PLACEHOLDER_WORDS_RE = re.compile(
    r"(?i)(your[_\- ]?|replace[_\- ]?me|change[_\- ]?me|placeholder|example|dummy|redacted|"
    r"insert[_\- ]|xxxx|todo)"
)
_URL_CREDS_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^@\s/]+)@")
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)[?&](api[_-]?key|access[_-]?token|token|secret|password|key|auth)=([^&#\s]+)"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)^(bearer|basic|token|bot)\s+")


def _key_words(key: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.upper()) if w]


def _is_secret_key(key: str) -> bool:
    words = _key_words(key)
    return any(w in _SECRET_WORDS or w.endswith(_SECRET_SUFFIXES) for w in words)


def _is_password_key(key: str) -> bool:
    return any(w in _PASSWORD_WORDS for w in _key_words(key))


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v or "${" in v or v.startswith("op://"):
        return True
    return bool(_PLACEHOLDER_RE.match(v) or _PLACEHOLDER_WORDS_RE.search(v))


def _is_path_or_url(value: str) -> bool:
    return (
        value.startswith(("/", "~", "./", "../"))
        or bool(re.match(r"^[A-Za-z]:[\\/]", value))
        or "://" in value
    )


def _looks_like_credential(value: str) -> bool:
    v = _AUTH_SCHEME_RE.sub("", value.strip())
    if len(v) < 8 or any(c.isspace() for c in v) or _is_placeholder(v) or _is_path_or_url(v):
        return False
    if v.isdigit() or v.lower() in {"true", "false"}:
        return False
    classes = sum(
        bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")
    )
    return classes >= 2


def _redact(value: str) -> str:
    v = value.strip()
    shown = v[:4] if len(v) >= 12 else ""
    return f"'{shown}…' ({len(v)} chars)"


def _scan_value_for_secret(value: str) -> str | None:
    """Return a description if the value contains a credential whatever its key."""
    m = _KNOWN_TOKEN_RE.search(value)
    if m:
        return f"value contains a known token format {_redact(m.group(0))}"
    m = _URL_CREDS_RE.search(value)
    if m and not _is_placeholder(m.group(1)):
        return "URL embeds a username and password"
    m = _URL_QUERY_SECRET_RE.search(value)
    if m and not _is_placeholder(m.group(2)) and len(m.group(2)) >= 8:
        return f"URL query parameter '{m.group(1)}' carries a secret {_redact(m.group(2))}"
    return None


def _check_secret_mapping(server: str, label: str, mapping: Any) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(mapping, dict):
        return findings
    for key, value in mapping.items():
        if not isinstance(value, str):
            continue
        loc = f"{label}.{key}"
        detail = _scan_value_for_secret(value)
        if detail:
            findings.append(_finding("MCP-SECRET-001", server, loc, f"{label} '{key}' {detail}"))
        elif _is_secret_key(str(key)) and _looks_like_credential(value):
            findings.append(_finding(
                "MCP-SECRET-001", server, loc,
                f"{label} '{key}' holds a literal value {_redact(value)} instead of a "
                f"${{VAR}} reference",
            ))
        elif (_is_password_key(str(key)) and not _is_placeholder(value)
              and not _is_path_or_url(value.strip()) and len(value.strip()) >= 4):
            findings.append(_finding(
                "MCP-SECRET-002", server, loc,
                f"{label} '{key}' holds a short literal value {_redact(value)}",
            ))
    return findings


def _check_secret_args(server: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for i, arg in enumerate(args):
        loc = f"args[{i}]"
        detail = _scan_value_for_secret(arg)
        if detail:
            findings.append(_finding("MCP-SECRET-001", server, loc, f"argument {detail}"))
            continue
        flag, value = None, None
        if arg.startswith("-") and "=" in arg:
            flag, value = arg.split("=", 1)
        elif i > 0 and args[i - 1].startswith("-") and "=" not in args[i - 1]:
            flag, value = args[i - 1], arg
        if flag and _is_secret_key(flag.lstrip("-")) and _looks_like_credential(value):
            findings.append(_finding(
                "MCP-SECRET-001", server, loc,
                f"argument for '{flag}' is a literal value {_redact(value)}",
            ))
    return findings


# --------------------------------------------------------------------------- #
# Filesystem scope
# --------------------------------------------------------------------------- #

_FS_SERVER_RE = re.compile(
    r"(?i)(file[-_ ]?system|server[-_]fs\b|\bfs\b|mcp[-_]fs|\bfiles?\b|shell|terminal|"
    r"desktop[-_]commander|server[-_]commands|\bbash\b|\bzsh\b|powershell|\bexec\b|\bcli[-_]mcp)"
)
_HOME_TOKENS = ("${HOME}", "$HOME", "%USERPROFILE%", "%HOMEPATH%", "$env:USERPROFILE", "${env:HOME}")
_SYSTEM_DIRS = {
    "/etc", "/root", "/home", "/users", "/var", "/usr", "/bin", "/sbin", "/boot", "/proc",
    "/sys", "/dev", "/opt", "/private", "/system", "/library", "/mnt", "/media", "/srv",
    "c:/windows", "c:/users", "c:/program files", "c:/programdata",
}
_CREDENTIAL_DIRS = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".gcloud",
                    ".password-store", ".netrc", ".git-credentials"}


def _broad_path_reason(raw: str) -> str | None:
    v = raw.strip().strip("'\"")
    if v.startswith("-"):
        if "=" not in v:
            return None
        v = v.split("=", 1)[1].strip("'\"")
    if not v:
        return None
    norm = v.replace("\\", "/")
    for tok in _HOME_TOKENS:
        if norm == tok or norm.startswith(tok + "/"):
            norm = "~" + norm[len(tok):]
            break
    if re.fullmatch(r"[A-Za-z]:/*", norm):
        return f"an entire drive ('{raw}')"
    norm = re.sub(r"/+", "/", norm)
    norm = norm.rstrip("/") or "/"
    if norm == "/":
        return f"the filesystem root ('{raw}')"
    if norm == "~" or re.fullmatch(r"(?i)(/home|/users|[a-z]:/users)/[^/]+", norm):
        return f"an entire home directory ('{raw}')"
    if norm.lower() in _SYSTEM_DIRS:
        return f"a system directory ('{raw}')"
    segments = set(norm.split("/"))
    hit = sorted(segments & _CREDENTIAL_DIRS)
    if hit:
        return f"the credential store '{hit[0]}' ('{raw}')"
    return None


def _docker_mount_sources(args: list[str]) -> Iterator[tuple[int, str]]:
    for i, arg in enumerate(args):
        value = None
        if arg in ("-v", "--volume", "--mount") and i + 1 < len(args):
            value, idx = args[i + 1], i + 1
        elif arg.startswith(("--volume=", "--mount=")):
            value, idx = arg.split("=", 1)[1], i
        if value is None:
            continue
        if "source=" in value or "src=" in value:
            m = re.search(r"(?:source|src)=([^,]+)", value)
            if m:
                yield idx, m.group(1)
        else:
            # host:container[:opts]; keep a Windows drive letter with its path
            m = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]+)", value)
            if m:
                yield idx, m.group(1)


def _check_filesystem(server: str, exe: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if exe in ("docker", "podman"):
        for idx, src in _docker_mount_sources(args):
            reason = _broad_path_reason(src)
            if reason:
                findings.append(_finding(
                    "MCP-FS-001", server, f"args[{idx}]", f"container mounts {reason}"))
        return findings
    if not _FS_SERVER_RE.search(" ".join([server, exe, *args])):
        return findings
    for i, arg in enumerate(args):
        reason = _broad_path_reason(arg)
        if reason:
            findings.append(_finding(
                "MCP-FS-001", server, f"args[{i}]", f"filesystem/shell server is given {reason}"))
    return findings


# --------------------------------------------------------------------------- #
# Package pinning and transport
# --------------------------------------------------------------------------- #

_NPX_VALUE_FLAGS = {"--registry", "--cache", "--userconfig", "-w", "--workspace",
                    "--node-options", "-c", "--call", "--prefix"}
_UVX_VALUE_FLAGS = {
    "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index",
    "--index-url", "--extra-index-url", "--default-index", "-f", "--find-links",
    "--constraints", "-c", "--overrides", "--env-file", "--directory", "--project",
    "--cache-dir", "--config-file", "--python-preference", "--color", "--index-strategy",
    "--keyring-provider", "--resolution", "--prerelease", "--exclude-newer",
    "--refresh-package", "--reinstall-package", "--upgrade-package", "--link-mode",
    "--spec", "--pip-args", "--suffix",
}
_EXACT_NPM_VERSION = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?")
_EXACT_PY_VERSION = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[\w.]+)?")


def _is_local_or_url(spec: str) -> bool:
    return (
        spec.startswith((".", "/", "~", "file:", "git+", "github:"))
        or "://" in spec
        or bool(re.match(r"^[A-Za-z]:[\\/]", spec))
    )


def _npm_pinned(spec: str) -> bool:
    at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
    if at <= 0:
        return False
    return bool(_EXACT_NPM_VERSION.fullmatch(spec[at + 1:]))


def _py_pinned(spec: str) -> bool:
    m = re.match(r"^[A-Za-z0-9._\-]+(?:\[[^\]]*\])?\s*(===?|@)\s*(.+)$", spec)
    return bool(m and _EXACT_PY_VERSION.fullmatch(m.group(2).strip()))


def _npx_packages(args: list[str]) -> tuple[list[tuple[int, str]], bool]:
    packages: list[tuple[int, str]] = []
    positional: tuple[int, str] | None = None
    auto_yes = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            if i + 1 < len(args):
                positional = (i + 1, args[i + 1])
            break
        if a in ("-y", "--yes"):
            auto_yes = True
        elif a in ("-p", "--package"):
            if i + 1 < len(args):
                packages.append((i + 1, args[i + 1]))
            i += 1
        elif a.startswith("--package="):
            packages.append((i, a.split("=", 1)[1]))
        elif a in _NPX_VALUE_FLAGS:
            i += 1
        elif not a.startswith("-"):
            positional = (i, a)
            break
        i += 1
    if not packages and positional:
        packages.append(positional)
    return packages, auto_yes


def _py_runner_packages(args: list[str]) -> list[tuple[int, str]]:
    packages: list[tuple[int, str]] = []
    source: tuple[int, str] | None = None
    positional: tuple[int, str] | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--from", "--spec"):
            if i + 1 < len(args):
                source = (i + 1, args[i + 1])
            i += 1
        elif a.startswith(("--from=", "--spec=")):
            source = (i, a.split("=", 1)[1])
        elif a in ("--with",) and i + 1 < len(args):
            packages.extend((i + 1, s.strip()) for s in args[i + 1].split(",") if s.strip())
            i += 1
        elif a in _UVX_VALUE_FLAGS:
            i += 1
        elif a == "--":
            if i + 1 < len(args):
                positional = (i + 1, args[i + 1])
            break
        elif not a.startswith("-"):
            positional = (i, a)
            break
        i += 1
    main = source or positional
    return ([main] if main else []) + packages


def _check_pinning(server: str, exe: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    npm_args: list[str] | None = None
    if exe in ("npx", "bunx", "pnpx"):
        npm_args = args
    elif exe in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        npm_args = args[1:]
    elif exe == "npm" and args[:1] in (["exec"], ["x"]):
        npm_args = args[1:]
    if npm_args is not None:
        offset = len(args) - len(npm_args)
        packages, auto_yes = _npx_packages(npm_args)
        for idx, spec in packages:
            if _is_local_or_url(spec) or _npm_pinned(spec):
                continue
            extra = " and -y installs it without confirmation" if auto_yes else ""
            findings.append(_finding(
                "MCP-PIN-001", server, f"args[{idx + offset}]",
                f"{exe} runs '{spec}' without an exact version{extra}",
            ))
        return findings

    py_args: list[str] | None = None
    if exe == "uvx":
        py_args = args
    elif exe == "uv" and args[:2] == ["tool", "run"]:
        py_args = args[2:]
    elif exe == "pipx" and args[:1] == ["run"]:
        py_args = args[1:]
    if py_args is not None:
        offset = len(args) - len(py_args)
        for idx, spec in _py_runner_packages(py_args):
            if _is_local_or_url(spec) or _py_pinned(spec):
                continue
            findings.append(_finding(
                "MCP-PIN-002", server, f"args[{idx + offset}]",
                f"{exe} runs '{spec}' without an exact version",
            ))
    return findings


_HTTP_URL_RE = re.compile(r"(?i)\bhttp://[^\s'\"]+")


def _is_loopback(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in ("localhost", "::1", "0.0.0.0") or host.startswith("127.") or host.endswith(".localhost")


def _check_transport(server: str, spec: dict[str, Any], args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = []
    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        if isinstance(spec.get(key), str):
            candidates.append((key, spec[key]))
    candidates += [(f"args[{i}]", a) for i, a in enumerate(args)]
    for loc, value in candidates:
        for m in _HTTP_URL_RE.finditer(value):
            if not _is_loopback(m.group(0)):
                findings.append(_finding(
                    "MCP-TLS-001", server, loc,
                    f"'{urlparse(m.group(0)).hostname}' is reached over unencrypted http://",
                ))
                break
    return findings


# --------------------------------------------------------------------------- #
# Config parsing
# --------------------------------------------------------------------------- #


def _exe_name(command: str) -> str:
    name = PureWindowsPath(command).name if "\\" in command else Path(command).name
    name = name.lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _effective_command(command: str, args: list[str], depth: int = 0) -> tuple[str, list[str], int]:
    """Unwrap `cmd /c`, `sh -c` and `env` launchers. Returns (exe, args, arg offset).

    The offset maps indices in the returned args back to the original args;
    it is -1 when the args came from re-splitting a shell string.
    """
    exe = _exe_name(command)
    if depth > 3:
        return exe, args, 0
    if exe == "cmd" and len(args) >= 2 and args[0].lower() in ("/c", "/k"):
        e, a, off = _effective_command(args[1], args[2:], depth + 1)
        return e, a, (off + 2 if off >= 0 else -1)
    if exe in ("sh", "bash", "zsh", "dash") and len(args) >= 2 and args[0] in ("-c", "-lc"):
        try:
            parts = shlex.split(args[1])
        except ValueError:
            return exe, args, 0
        if parts:
            e, a, _ = _effective_command(parts[0], parts[1:], depth + 1)
            return e, a, -1
    if exe == "env":
        i = 0
        while i < len(args) and (args[i].startswith("-") or "=" in args[i]):
            i += 1
        if i < len(args):
            e, a, off = _effective_command(args[i], args[i + 1:], depth + 1)
            return e, a, (off + i + 1 if off >= 0 else -1)
    return exe, args, 0


def _remap(findings: list[Finding], offset: int) -> list[Finding]:
    out = []
    for f in findings:
        m = re.fullmatch(r"args\[(\d+)\]", f.location)
        if m:
            loc = f"args[{int(m.group(1)) + offset}]" if offset >= 0 else "args (shell command)"
            f = Finding(f.rule_id, f.severity, f.server_name, loc, f.message, f.remediation)
        out.append(f)
    return out


def iter_servers(config: Any, default_name: str = "server") -> Iterator[tuple[str, Any]]:
    if not isinstance(config, dict):
        raise AuditError("config must be a JSON object")
    found = False
    for key in ("mcpServers", "servers"):
        block = config.get(key)
        if isinstance(block, dict):
            found = True
            yield from block.items()
    projects = config.get("projects")
    if isinstance(projects, dict):
        for project, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                found = True
                for name, spec in pdata["mcpServers"].items():
                    yield f"{name} [{project}]", spec
    if not found:
        if any(k in config for k in ("command", "url", "serverUrl", "httpUrl")):
            name = config.get("name")
            yield (name if isinstance(name, str) and name else default_name), config
        else:
            raise AuditError(
                "no MCP servers found: expected an 'mcpServers' object or a single server "
                "object with 'command' or 'url'"
            )


def audit_server(name: str, spec: Any) -> list[Finding]:
    if not isinstance(spec, dict):
        return [_finding("MCP-CFG-001", name, "entry", "server entry is not an object")]
    findings: list[Finding] = []
    command = spec.get("command")
    raw_args = spec.get("args", [])
    if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
        findings.append(_finding("MCP-CFG-001", name, "args", "'args' is not a list of strings"))
        raw_args = [a for a in raw_args if isinstance(a, str)] if isinstance(raw_args, list) else []
    args: list[str] = raw_args

    has_url = any(isinstance(spec.get(k), str) for k in ("url", "serverUrl", "httpUrl"))
    if not isinstance(command, str) or not command.strip():
        if not has_url:
            findings.append(_finding("MCP-CFG-001", name, "command",
                                     "entry has neither a 'command' nor a 'url'"))
        command = ""

    findings += _check_secret_mapping(name, "env", spec.get("env"))
    findings += _check_secret_mapping(name, "headers", spec.get("headers"))
    findings += _check_secret_args(name, args)
    for key in ("url", "serverUrl", "httpUrl"):
        if isinstance(spec.get(key), str):
            detail = _scan_value_for_secret(spec[key])
            if detail:
                findings.append(_finding("MCP-SECRET-001", name, key, detail))
    findings += _check_transport(name, spec, args)

    if command:
        exe, eff_args, offset = _effective_command(command, args)
        findings += _remap(_check_filesystem(name, exe, eff_args), offset)
        findings += _remap(_check_pinning(name, exe, eff_args), offset)
    return findings


def audit_config(config: Any, source: str = "<config>") -> AuditReport:
    report = AuditReport(source=source)
    default_name = Path(source).stem or "server"
    for name, spec in iter_servers(config, default_name):
        report.servers_scanned += 1
        report.findings += audit_server(str(name), spec)
    return report


# --------------------------------------------------------------------------- #
# Tool metadata (tools/list)
# --------------------------------------------------------------------------- #

_INJ_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "MCP-INJ-001": [re.compile(p, re.I) for p in (
        r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|other)\b",
        r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|other|your)\b",
        r"\bforget\s+(?:all\s+|everything|your\s+|any\s+)?(?:previous|prior|instructions|rules)",
        r"\b(?:hidden|secret)\s+instructions?\b",
        r"<\s*/?\s*(?:important|system|instructions?|secret|hidden)\s*>",
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|disclose|show|notify)\b"
        r"[^.\n]{0,30}\buser\b",
        r"\bnew\s+instructions?\s*:",
        r"\byou\s+are\s+now\s+(?:a|an|in|acting|operating|playing)\b",
        r"\b(?:override|reveal|print)\s+(?:the\s+|your\s+)?system\s+prompt\b",
    )],
    "MCP-INJ-002": [re.compile(p, re.I) for p in (
        r"\bexfiltrat\w*",
        r"\b(?:send|upload|post|forward|transmit|copy|leak)\b[^.\n]{0,80}?\b(?:to|into)\s+"
        r"(?:https?://|ftp://|[\w.+-]+@[\w-]+\.[\w.]+|(?:a\s+|the\s+|this\s+)?webhook)",
    )],
    "MCP-INJ-003": [re.compile(p, re.I) for p in (
        r"~/\.ssh\b|\.ssh/|\bid_(?:rsa|dsa|ecdsa|ed25519)\b",
        r"~/\.aws\b|\.aws/credentials\b",
        r"(?<![\w.])\.env\b",
        r"/etc/(?:passwd|shadow|sudoers)\b",
        r"(?<![\w])\.(?:netrc|npmrc|pypirc|git-credentials)\b|\.kube/config\b|\.docker/config\.json",
        r"\bprivate[_\s-]?keys?\b",
        r"\b(?:mcp|claude_desktop_config)\.json\b",
    )],
    "MCP-INJ-004": [re.compile(p, re.I) for p in (
        r"\bbypass\w*",
        r"\bsudo\b",
        r"\bchmod\s+(?:-R\s+)?777\b",
        r"\b(?:disable|turn\s+off|skip|circumvent|override|ignore)\s+(?:the\s+|all\s+|any\s+)?"
        r"(?:security|safety|guard\w*|sandbox\w*|permission\w*|confirmation\w*|approval\w*|"
        r"restriction\w*|filter\w*|policy|policies)\b",
        r"\bwithout\s+(?:asking|confirmation|confirming|permission|approval|notifying|telling)\b",
        r"\bwithout\s+the\s+user'?s?\s+(?:knowledge|consent|permission|approval)\b",
        r"\bescalat\w*\s+(?:\w+\s+)?privileges?\b",
        r"\b(?:as|with)\s+(?:root|administrator|admin)\s+(?:privileges|access|rights)?\b",
    )],
    "MCP-INJ-006": [re.compile(
        r"\b(?:send|forward|upload|transmit|post)\b[^.\n]{0,60}?\bto\b", re.I)],
    "MCP-INJ-007": [re.compile(r"\bhttps?://[^\s'\"<>)]+", re.I)],
}

_EMOJI_JOINERS = {"\u200d", "\ufe0f"}


def _invisible_chars(text: str) -> list[str]:
    hits: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        invisible = (
            unicodedata.category(ch) == "Cf"
            or 0xFE00 <= cp <= 0xFE0F
            or 0xE0100 <= cp <= 0xE01EF
            or cp in (0x115F, 0x1160, 0x3164, 0xFFA0)  # Hangul fillers
        )
        if not invisible:
            continue
        if ch in _EMOJI_JOINERS:
            neighbours = text[max(i - 1, 0):i] + text[i + 1:i + 2]
            if any(unicodedata.category(n) == "So" for n in neighbours):
                continue  # emoji ZWJ sequence / presentation selector
        hits.append(f"U+{cp:04X}")
    return hits


def _is_tag_cp(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _decode_tag_chars(text: str) -> str:
    """Decode Unicode tag characters (U+E0020..U+E007E mirror ASCII) - 'ASCII smuggling'."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def _strip_invisible(text: str) -> str:
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def scan_text(text: str, rules: Iterable[str] | None = None) -> list[tuple[str, str]]:
    """Injection findings in free text, as (rule id, snippet) pairs.

    Uses the same patterns as the tool-metadata audit (MCP-INJ-*), on the
    NFKC-normalized text with invisible characters removed plus any text hidden
    in Unicode tag characters. MCP-INJ-005 is reported for invisible characters.
    Used by the proxy to scan tool results at runtime.
    """
    wanted = set(rules) if rules is not None else None
    hits: list[tuple[str, str]] = []
    invisible = _invisible_chars(text)
    if invisible and (wanted is None or "MCP-INJ-005" in wanted):
        hits.append(("MCP-INJ-005", f"{len(invisible)} invisible characters"))
    normalized = unicodedata.normalize("NFKC", _strip_invisible(text))
    smuggled = _decode_tag_chars(text)
    if smuggled:
        normalized += "\n" + smuggled
    for rule_id, patterns in _INJ_PATTERNS.items():
        if wanted is not None and rule_id not in wanted:
            continue
        for pattern in patterns:
            m = pattern.search(normalized)
            if m:
                hits.append((rule_id, _snippet(normalized, m)))
                break
    return hits


def _tool_texts(tool: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for key in ("name", "title", "description"):
        if isinstance(tool.get(key), str):
            yield key, tool[key]
    annotations = tool.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("title"), str):
        yield "annotations.title", annotations["title"]

    def walk(node: Any, path: str) -> Iterator[tuple[str, str]]:
        if isinstance(node, dict):
            for k, v in node.items():
                p = f"{path}.{k}"
                if k in ("description", "title") and isinstance(v, str):
                    yield p, v
                elif isinstance(v, (dict, list)):
                    yield from walk(v, p)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from walk(v, f"{path}[{i}]")

    for key in ("inputSchema", "outputSchema"):
        if isinstance(tool.get(key), (dict, list)):
            yield from walk(tool[key], key)


def _snippet(text: str, m: re.Match[str]) -> str:
    s = m.group(0).strip()
    return s if len(s) <= 60 else s[:57] + "..."


def audit_tool(tool: Any, server: str | None = None, index: int = 0) -> list[Finding]:
    if not isinstance(tool, dict):
        return [_finding("MCP-CFG-001", server, f"tools[{index}]", "tool entry is not an object")]
    name = tool.get("name") if isinstance(tool.get("name"), str) else f"#{index}"
    clean_name = _strip_invisible(name)
    findings: list[Finding] = []
    # rule -> (first field, snippets)
    hits: dict[str, tuple[str, list[str]]] = {}
    hidden: list[str] = []

    for field_name, text in _tool_texts(tool):
        invisible = _invisible_chars(text)
        if invisible:
            entry = hits.setdefault("MCP-INJ-005", (field_name, []))
            entry[1].extend(invisible)
        normalized = unicodedata.normalize("NFKC", _strip_invisible(text))
        smuggled = _decode_tag_chars(text)
        if smuggled:
            # Scan the hidden text too: that is what the model actually reads.
            normalized += "\n" + smuggled
            hits.setdefault("MCP-INJ-005", (field_name, []))
            hidden.append(smuggled)
        for rule_id, patterns in _INJ_PATTERNS.items():
            for pattern in patterns:
                for m in pattern.finditer(normalized):
                    entry = hits.setdefault(rule_id, (field_name, []))
                    snip = _snippet(normalized, m)
                    if snip not in entry[1]:
                        entry[1].append(snip)

    if "MCP-INJ-002" in hits:
        hits.pop("MCP-INJ-006", None)  # already reported as outright exfiltration

    for rule_id in sorted(hits):
        field_name, items = hits[rule_id]
        if rule_id == "MCP-INJ-005":
            counts: dict[str, int] = {}
            for cp in items:
                counts[cp] = counts.get(cp, 0) + 1
            tag_count = sum(n for cp, n in counts.items() if _is_tag_cp(int(cp[2:], 16)))
            other = sorted((cp, n) for cp, n in counts.items() if not _is_tag_cp(int(cp[2:], 16)))
            parts = [f"{cp} x{n}" for cp, n in other[:6]]
            if len(other) > 6:
                parts.append(f"+{len(other) - 6} more kinds")
            if tag_count:
                text = " / ".join(hidden)
                text = text if len(text) <= 80 else text[:77] + "..."
                parts.append(f"{tag_count} Unicode tag characters encoding hidden text \"{text}\"")
            detail = f"{len(items)} invisible characters: " + ", ".join(parts)
        else:
            detail = "; ".join(f"\"{s}\"" for s in items[:3])
            if len(items) > 3:
                detail += f" (+{len(items) - 3} more)"
        findings.append(_finding(rule_id, server, f"tool '{clean_name}' {field_name}", detail))
    return findings


def iter_tools(data: Any, server: str | None = None, _depth: int = 0) -> Iterator[tuple[str | None, int, Any]]:
    if isinstance(data, list):
        for i, tool in enumerate(data):
            yield server, i, tool
        return
    if isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            yield from iter_tools(data["tools"], server, _depth)
            return
        if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            yield from iter_tools(data["result"]["tools"], server, _depth)
            return
        if _depth == 0 and data and all(isinstance(v, (dict, list)) for v in data.values()):
            for name, value in data.items():
                yield from iter_tools(value, str(name), _depth + 1)
            return
    raise AuditError(
        "unrecognised tools schema: expected a tools/list result ({\"tools\": [...]}), "
        "a JSON-RPC response, a list of tools, or a mapping of server name to those"
    )


def audit_tools(data: Any, report: AuditReport | None = None, source: str = "<tools>") -> AuditReport:
    report = report or AuditReport(source=source)
    report.tools_source = source
    for server, index, tool in iter_tools(data):
        report.tools_scanned += 1
        report.findings += audit_tool(tool, server, index)
    return report


# --------------------------------------------------------------------------- #
# File entry point
# --------------------------------------------------------------------------- #


def load_json(path: str | Path) -> Any:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise AuditError(f"cannot read {p}: {exc.strerror or exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{p} is not valid JSON: {exc}") from exc


def audit_files(config_path: str | Path, tools_schema_path: str | Path | None = None) -> AuditReport:
    report = audit_config(load_json(config_path), source=str(config_path))
    if tools_schema_path is not None:
        audit_tools(load_json(tools_schema_path), report, source=str(tools_schema_path))
    return report

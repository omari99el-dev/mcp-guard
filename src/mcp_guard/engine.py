"""Deterministic policy engine for MCP tool calls.

A policy is loaded from YAML and evaluated against a tool call (tool name plus
an arguments mapping). Every check runs in a fixed order and all violations
are collected, so the same input and state always yield the same decision.

Besides the per-call checks the engine keeps a little session state:

* the rate-limit window;
* files written during the session (``taint_written_files``), so a later
  command that executes one of them is blocked (``session.tainted_exec``);
* tools quarantined by the proxy after a ``tools/list`` rug-pull (``rug_pull``).
"""

from __future__ import annotations

import fnmatch
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Literal
from urllib.parse import unquote, urlparse

import yaml

from .normalize import shell_variants, split_commands

Mode = Literal["enforce", "audit"]
Action = Literal["allow", "deny", "audit"]

RATE_LIMIT_WINDOW_SECONDS = 60.0

DEFAULT_PATH_ARG_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "file",
        "file_path",
        "filename",
        "dir",
        "directory",
        "source",
        "destination",
        "target",
        "cwd",
        "root",
        "uri",
    }
)

DEFAULT_EXEC_ARG_KEYS: frozenset[str] = frozenset(
    {"command", "cmd", "script", "shell_command", "code"}
)

# Interpreters whose first non-option operand is a script file they execute.
_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "exec",
     "python", "python3", "node", "perl", "ruby", "php"}
)
_WRITE_TOOL = re.compile(
    r"(?i)(write|create|save|put|append|edit|upload|copy|move|rename|download)"
)
MAX_URL_DECODE_PASSES = 3

_KNOWN_KEYS = frozenset(
    {
        "mode",
        "deny_tools",
        "enforce_workspace_boundary",
        "deny_paths",
        "deny_arg_patterns",
        "max_calls_per_minute",
        "path_arg_keys",
        "normalize_shell",
        "taint_written_files",
        "exec_arg_keys",
        "pin_tool_schemas",
        "scan_responses",
    }
)


class PolicyError(ValueError):
    """Raised when a policy document is invalid."""


def _str_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"'{key}' must be a list of strings")
    return value


def _bool(data: dict[str, Any], key: str, default: bool) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise PolicyError(f"'{key}' must be a boolean")
    return value


@dataclass(frozen=True)
class Policy:
    mode: Mode = "enforce"
    deny_tools: frozenset[str] = frozenset()
    enforce_workspace_boundary: bool = False
    deny_paths: tuple[str, ...] = ()
    deny_arg_patterns: tuple[re.Pattern[str], ...] = ()
    max_calls_per_minute: int | None = None
    path_arg_keys: frozenset[str] = DEFAULT_PATH_ARG_KEYS
    # v0.2: structural defenses
    normalize_shell: bool = True
    taint_written_files: bool = False
    exec_arg_keys: frozenset[str] = DEFAULT_EXEC_ARG_KEYS
    pin_tool_schemas: bool = False
    scan_responses: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "Policy":
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping")

        unknown = sorted(set(data) - _KNOWN_KEYS)
        if unknown:
            raise PolicyError(f"unknown policy key(s): {', '.join(unknown)}")

        mode = data.get("mode", "enforce")
        if mode not in ("enforce", "audit"):
            raise PolicyError(f"'mode' must be 'enforce' or 'audit', got {mode!r}")

        boundary = _bool(data, "enforce_workspace_boundary", False)

        patterns: list[re.Pattern[str]] = []
        for raw in _str_list(data, "deny_arg_patterns"):
            try:
                patterns.append(re.compile(raw))
            except re.error as exc:
                raise PolicyError(f"invalid regex in 'deny_arg_patterns': {raw!r}: {exc}") from exc

        limit = data.get("max_calls_per_minute")
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
        ):
            raise PolicyError("'max_calls_per_minute' must be a positive integer")

        path_keys = (
            frozenset(_str_list(data, "path_arg_keys"))
            if "path_arg_keys" in data
            else DEFAULT_PATH_ARG_KEYS
        )

        exec_keys = (
            frozenset(_str_list(data, "exec_arg_keys"))
            if "exec_arg_keys" in data
            else DEFAULT_EXEC_ARG_KEYS
        )

        return cls(
            mode=mode,
            deny_tools=frozenset(_str_list(data, "deny_tools")),
            enforce_workspace_boundary=boundary,
            deny_paths=tuple(_str_list(data, "deny_paths")),
            deny_arg_patterns=tuple(patterns),
            max_calls_per_minute=limit,
            path_arg_keys=path_keys,
            normalize_shell=_bool(data, "normalize_shell", True),
            taint_written_files=_bool(data, "taint_written_files", False),
            exec_arg_keys=exec_keys,
            pin_tool_schemas=_bool(data, "pin_tool_schemas", False),
            scan_responses=_bool(data, "scan_responses", False),
        )

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PolicyError(f"invalid YAML: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> "Policy":
        return cls.from_yaml(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Violation:
    rule: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"rule": self.rule, "message": self.message}


@dataclass
class Decision:
    tool: str
    allowed: bool
    action: Action
    violations: list[Violation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "allowed": self.allowed,
            "action": self.action,
            "violations": [v.to_dict() for v in self.violations],
        }


def _iter_strings(value: Any) -> Iterator[str]:
    """Yield every string (including mapping keys) inside a nested structure."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _iter_path_values(value: Any, keys: frozenset[str]) -> Iterator[str]:
    """Yield string values stored under path-like keys, at any nesting depth."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k in keys:
                if isinstance(v, str):
                    yield v
                elif isinstance(v, (list, tuple)):
                    yield from (s for s in v if isinstance(s, str))
            if isinstance(v, (dict, list, tuple)):
                yield from _iter_path_values(v, keys)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_path_values(item, keys)


def _to_fs_path(raw: str) -> str | None:
    """Turn an argument value into a filesystem path, or None if it is not one."""
    if raw.startswith("file://"):
        return unquote(urlparse(raw).path)
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        return None  # non-file URI (http://, etc.)
    return raw


def url_decode_variants(raw: str, passes: int = MAX_URL_DECODE_PASSES) -> list[str]:
    """``raw`` plus each successive percent-decoding of it, up to ``passes`` times.

    ``%252e%252e`` -> ``%2e%2e`` -> ``..``. Stops early once decoding changes nothing.
    """
    out = [raw]
    for _ in range(passes):
        nxt = unquote(out[-1])
        if nxt == out[-1]:
            break
        out.append(nxt)
    return out


def _path_candidates(raw: str) -> list[str]:
    """Filesystem paths an argument value may mean: as sent, and percent-decoded.

    Both are checked: a server that decodes sees the decoded form, one that
    doesn't sees the raw one.
    """
    out: list[str] = []
    for value in url_decode_variants(raw):
        fs = _to_fs_path(value)
        if fs and fs not in out:
            out.append(fs)
    return out


class PolicyEngine:
    def __init__(
        self,
        policy: Policy,
        workspace_root: str | os.PathLike[str] = ".",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self._clock = clock
        self._calls: deque[float] = deque()
        self._tainted: set[Path] = set()
        self._quarantined: dict[str, str] = {}

    @classmethod
    def from_yaml(cls, text: str, **kwargs: Any) -> "PolicyEngine":
        return cls(Policy.from_yaml(text), **kwargs)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str], **kwargs: Any) -> "PolicyEngine":
        return cls(Policy.from_file(path), **kwargs)

    def reset(self) -> None:
        self._calls.clear()
        self._tainted.clear()
        self._quarantined.clear()

    # -- session state ------------------------------------------------------ #

    def quarantine(self, tool_name: str, reason: str) -> None:
        """Block every later call to ``tool_name`` (used for rug-pulled tools)."""
        self._quarantined.setdefault(tool_name, reason)

    @property
    def quarantined(self) -> dict[str, str]:
        return dict(self._quarantined)

    @property
    def tainted_files(self) -> frozenset[Path]:
        return frozenset(self._tainted)

    def _strings_variants(self, strings: list[str]) -> list[str]:
        if not self.policy.normalize_shell:
            return strings
        out: list[str] = []
        for s in strings:
            for v in shell_variants(s):
                if v not in out:
                    out.append(v)
        return out

    def _executed_files(self, args: dict[str, Any]) -> Iterator[tuple[str, Path]]:
        """(token, resolved path) for each script a command argument would execute."""
        commands: list[str] = []
        for raw in _iter_path_values(args, self.policy.exec_arg_keys):
            commands.extend(self._strings_variants([raw]))
        seen: set[str] = set()
        while commands:
            text = commands.pop()
            if text in seen:
                continue
            seen.add(text)
            for argv in split_commands(text):
                prog = os.path.basename(argv[0])
                targets: list[str] = []
                if "/" in argv[0]:
                    targets.append(argv[0])  # ./helper.sh, scripts/x.sh
                if prog in _INTERPRETERS:
                    rest = argv[1:]
                    if "-c" in rest and rest.index("-c") + 1 < len(rest):
                        commands.append(rest[rest.index("-c") + 1])  # sh -c '...'
                    else:
                        operands = [a for a in rest if not a.startswith("-")]
                        if operands:
                            targets.append(operands[0])
                for tok in targets:
                    try:
                        yield tok, self.resolve(tok)
                    except (OSError, RuntimeError, ValueError):
                        continue

    def _record_writes(self, tool_name: str, args: dict[str, Any]) -> None:
        if not _WRITE_TOOL.search(tool_name):
            return
        for raw in _iter_path_values(args, self.policy.path_arg_keys):
            for fs in _path_candidates(raw):
                try:
                    self._tainted.add(self.resolve(fs))
                except (OSError, RuntimeError, ValueError):
                    continue

    def resolve(self, raw: str) -> Path:
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = self.workspace_root / p
        return p.resolve()

    def _matches_deny_path(self, resolved: Path) -> str | None:
        candidates = [resolved.as_posix(), resolved.name]
        if resolved.is_relative_to(self.workspace_root):
            candidates.append(resolved.relative_to(self.workspace_root).as_posix())
        for pattern in self.policy.deny_paths:
            pats = [os.path.expanduser(pattern)]
            # '**/x' should also match 'x' at the workspace root.
            while pats[-1].startswith("**/"):
                pats.append(pats[-1][3:])
            for pat in pats:
                if any(fnmatch.fnmatchcase(c, pat) for c in candidates):
                    return pattern
        return None

    def evaluate(self, tool_name: str, arguments: dict[str, Any] | None = None) -> Decision:
        args = arguments or {}
        policy = self.policy
        violations: list[Violation] = []

        # 1. Denied tools.
        if tool_name in policy.deny_tools:
            violations.append(Violation("deny_tools", f"tool '{tool_name}' is denied"))

        # 1b. Tools quarantined after a tools/list rug-pull.
        if tool_name in self._quarantined:
            violations.append(Violation(
                "rug_pull", f"tool '{tool_name}' is quarantined: {self._quarantined[tool_name]}"))

        # 2/3. Path-based checks, on the raw and the percent-decoded path.
        if policy.enforce_workspace_boundary or policy.deny_paths:
            for raw in _iter_path_values(args, policy.path_arg_keys):
                boundary_hit = deny_hit = False
                for fs in _path_candidates(raw):
                    resolved = self.resolve(fs)
                    if (policy.enforce_workspace_boundary and not boundary_hit
                            and not resolved.is_relative_to(self.workspace_root)):
                        boundary_hit = True
                        violations.append(
                            Violation(
                                "workspace_boundary",
                                f"path '{raw}' resolves to '{resolved}', outside workspace "
                                f"'{self.workspace_root}'",
                            )
                        )
                    matched = self._matches_deny_path(resolved)
                    if matched is not None and not deny_hit:
                        deny_hit = True
                        violations.append(
                            Violation("deny_paths",
                                      f"path '{raw}' matches denied pattern '{matched}'")
                        )

        # 4. Argument regexes, on the raw text and (normalize_shell) on what a
        #    shell would run: de-quoted, ANSI-C decoded, base64 payloads decoded.
        if policy.deny_arg_patterns:
            strings = self._strings_variants(list(_iter_strings(args)))
            for pattern in policy.deny_arg_patterns:
                for s in strings:
                    if pattern.search(s):
                        violations.append(
                            Violation(
                                "deny_arg_patterns",
                                f"argument matches denied pattern '{pattern.pattern}'",
                            )
                        )
                        break

        # 4b. Executing a file written earlier in this session.
        if policy.taint_written_files and self._tainted:
            for tok, resolved in self._executed_files(args):
                if resolved in self._tainted:
                    violations.append(Violation(
                        "session.tainted_exec",
                        f"'{tok}' executes '{resolved}', which was written earlier in this "
                        "session and has not been reviewed",
                    ))
                    break

        # 5. Sliding-window rate limit.
        now = self._clock()
        if policy.max_calls_per_minute is not None:
            cutoff = now - RATE_LIMIT_WINDOW_SECONDS
            while self._calls and self._calls[0] <= cutoff:
                self._calls.popleft()
            if len(self._calls) >= policy.max_calls_per_minute:
                violations.append(
                    Violation(
                        "rate_limit",
                        f"rate limit of {policy.max_calls_per_minute} calls per minute exceeded",
                    )
                )

        if not violations:
            action: Action = "allow"
        elif policy.mode == "audit":
            action = "audit"
        else:
            action = "deny"
        allowed = action != "deny"

        if allowed and policy.max_calls_per_minute is not None:
            self._calls.append(now)
        if allowed and policy.taint_written_files:
            self._record_writes(tool_name, args)

        return Decision(tool=tool_name, allowed=allowed, action=action, violations=violations)

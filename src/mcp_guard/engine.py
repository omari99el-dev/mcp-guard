"""Deterministic policy engine for MCP tool calls.

A policy is loaded from YAML and evaluated against a tool call (tool name plus
an arguments mapping). Every check runs in a fixed order and all violations
are collected, so the same input and state always yield the same decision.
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

_KNOWN_KEYS = frozenset(
    {
        "mode",
        "deny_tools",
        "enforce_workspace_boundary",
        "deny_paths",
        "deny_arg_patterns",
        "max_calls_per_minute",
        "path_arg_keys",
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


@dataclass(frozen=True)
class Policy:
    mode: Mode = "enforce"
    deny_tools: frozenset[str] = frozenset()
    enforce_workspace_boundary: bool = False
    deny_paths: tuple[str, ...] = ()
    deny_arg_patterns: tuple[re.Pattern[str], ...] = ()
    max_calls_per_minute: int | None = None
    path_arg_keys: frozenset[str] = DEFAULT_PATH_ARG_KEYS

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

        boundary = data.get("enforce_workspace_boundary", False)
        if not isinstance(boundary, bool):
            raise PolicyError("'enforce_workspace_boundary' must be a boolean")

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

        return cls(
            mode=mode,
            deny_tools=frozenset(_str_list(data, "deny_tools")),
            enforce_workspace_boundary=boundary,
            deny_paths=tuple(_str_list(data, "deny_paths")),
            deny_arg_patterns=tuple(patterns),
            max_calls_per_minute=limit,
            path_arg_keys=path_keys,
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

    @classmethod
    def from_yaml(cls, text: str, **kwargs: Any) -> "PolicyEngine":
        return cls(Policy.from_yaml(text), **kwargs)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str], **kwargs: Any) -> "PolicyEngine":
        return cls(Policy.from_file(path), **kwargs)

    def reset(self) -> None:
        self._calls.clear()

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

        # 2/3. Path-based checks.
        if policy.enforce_workspace_boundary or policy.deny_paths:
            for raw in _iter_path_values(args, policy.path_arg_keys):
                fs = _to_fs_path(raw)
                if fs is None or fs == "":
                    continue
                resolved = self.resolve(fs)
                if policy.enforce_workspace_boundary and not resolved.is_relative_to(
                    self.workspace_root
                ):
                    violations.append(
                        Violation(
                            "workspace_boundary",
                            f"path '{raw}' resolves to '{resolved}', outside workspace "
                            f"'{self.workspace_root}'",
                        )
                    )
                matched = self._matches_deny_path(resolved)
                if matched is not None:
                    violations.append(
                        Violation("deny_paths", f"path '{raw}' matches denied pattern '{matched}'")
                    )

        # 4. Argument regexes.
        if policy.deny_arg_patterns:
            strings = list(_iter_strings(args))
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

        return Decision(tool=tool_name, allowed=allowed, action=action, violations=violations)

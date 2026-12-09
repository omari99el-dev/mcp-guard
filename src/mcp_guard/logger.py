"""JSONL audit logging for evaluated tool calls."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any, Callable

from .engine import Decision

DEFAULT_AUDIT_LOG = "mcp-guard-audit.jsonl"


def hash_arguments(arguments: Any) -> str:
    """SHA-256 of the canonical JSON form of the arguments (keys sorted)."""
    canonical = json.dumps(
        arguments if arguments is not None else {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuditLogger:
    """Appends one JSON object per line for every evaluated tool call.

    Arguments are never written in clear text, only their SHA-256 hash.
    A disabled logger accepts every call and writes nothing.
    """

    def __init__(
        self,
        path: str | os.PathLike[str] | None = DEFAULT_AUDIT_LOG,
        *,
        enabled: bool = True,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.enabled = enabled and path is not None
        self.path = Path(path) if path is not None else None
        self._now = now
        self._fh: IO[str] | None = None
        if self.enabled:
            assert self.path is not None
            # Open eagerly so a bad path fails at startup, not on the first call.
            self._fh = self.path.open("a", encoding="utf-8")

    @classmethod
    def disabled(cls) -> "AuditLogger":
        return cls(None, enabled=False)

    def log_decision(
        self,
        decision: Decision,
        arguments: Any,
        mode: str,
        latency_ms: float,
    ) -> dict[str, Any] | None:
        """Write one event; return it, or None when the logger is disabled."""
        if not self.enabled or self._fh is None:
            return None
        event = {
            "timestamp": self._now().astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "tool_name": decision.tool,
            "arguments_sha256": hash_arguments(arguments),
            "mode": mode,
            "allowed": decision.allowed,
            "action": decision.action,
            "violations": [v.to_dict() for v in decision.violations],
            "latency_ms": round(latency_ms, 3),
        }
        self._fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        self._fh.flush()
        return event

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> "AuditLogger":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

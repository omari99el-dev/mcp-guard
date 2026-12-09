from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

import pytest

from mcp_guard import Policy, PolicyEngine
from mcp_guard.logger import AuditLogger, hash_arguments


@pytest.fixture
def engine(tmp_path):
    return PolicyEngine(Policy.from_yaml("deny_tools: [shell]"), workspace_root=tmp_path)


def read_events(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_writes_one_jsonl_event_per_call(tmp_path, engine):
    log = tmp_path / "audit.jsonl"
    fixed = datetime(2026, 12, 9, 12, 30, 45, 123456, tzinfo=timezone.utc)
    with AuditLogger(log, now=lambda: fixed) as logger:
        args = {"b": 2, "a": "x"}
        ev = logger.log_decision(engine.evaluate("read", args), args, "enforce", 0.12345)
        logger.log_decision(engine.evaluate("shell", {"cmd": "ls"}), {"cmd": "ls"}, "enforce", 1.0)

    events = read_events(log)
    assert events[0] == ev
    assert events[0] == {
        "timestamp": "2026-12-09T12:30:45.123Z",
        "tool_name": "read",
        "arguments_sha256": hash_arguments({"a": "x", "b": 2}),
        "mode": "enforce",
        "allowed": True,
        "action": "allow",
        "violations": [],
        "latency_ms": 0.123,
    }
    assert events[1]["allowed"] is False
    assert events[1]["violations"] == [{"rule": "deny_tools", "message": "tool 'shell' is denied"}]


def test_appends_to_existing_file(tmp_path, engine):
    log = tmp_path / "audit.jsonl"
    log.write_text('{"existing": true}\n')
    with AuditLogger(log) as logger:
        logger.log_decision(engine.evaluate("read"), {}, "audit", 0)
    assert len(read_events(log)) == 2


def test_default_timestamp_is_utc_iso8601(tmp_path, engine):
    with AuditLogger(tmp_path / "a.jsonl") as logger:
        ev = logger.log_decision(engine.evaluate("read"), {}, "enforce", 0)
    ts = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
    assert ts.utcoffset().total_seconds() == 0


def test_hash_is_canonical_and_hides_arguments(tmp_path, engine):
    assert hash_arguments({"a": 1, "b": [1, 2]}) == hash_arguments({"b": [1, 2], "a": 1})
    expected = hashlib.sha256(b'{"a":1,"b":[1,2]}').hexdigest()
    assert hash_arguments({"b": [1, 2], "a": 1}) == expected
    assert hash_arguments(None) == hash_arguments({})

    log = tmp_path / "a.jsonl"
    with AuditLogger(log) as logger:
        logger.log_decision(engine.evaluate("read"), {"token": "s3cret"}, "enforce", 0)
    assert "s3cret" not in log.read_text()


@pytest.mark.parametrize("make", [AuditLogger.disabled, lambda: AuditLogger(None),
                                  lambda: AuditLogger("x.jsonl", enabled=False)])
def test_disabled_writes_nothing(tmp_path, monkeypatch, engine, make):
    monkeypatch.chdir(tmp_path)
    logger = make()
    assert logger.log_decision(engine.evaluate("read"), {}, "enforce", 0) is None
    logger.close()
    assert list(tmp_path.iterdir()) == []


def test_bad_path_fails_at_construction(tmp_path):
    with pytest.raises(OSError):
        AuditLogger(tmp_path / "missing-dir" / "a.jsonl")

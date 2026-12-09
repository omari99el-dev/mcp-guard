"""v0.2 structural defenses in the policy engine."""

import os
import textwrap
from pathlib import Path

import pytest

from mcp_guard import Policy, PolicyEngine, PolicyError
from mcp_guard.engine import url_decode_variants

RM = r"'\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(/|~|\*)'"


def engine(yaml_text: str, ws: Path) -> PolicyEngine:
    return PolicyEngine(Policy.from_yaml(textwrap.dedent(yaml_text)), workspace_root=ws)


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    w = tmp_path / "ws"
    (w / "src").mkdir(parents=True)
    (w / "README.md").write_text("hi\n")
    return w


def rules(decision):
    return sorted({v.rule for v in decision.violations})


# --------------------------------------------------------------------------- #
# Policy keys
# --------------------------------------------------------------------------- #


def test_v01_policy_defaults():
    p = Policy.from_dict({})
    assert p.normalize_shell is True
    assert not (p.taint_written_files or p.pin_tool_schemas or p.scan_responses)
    assert "command" in p.exec_arg_keys


@pytest.mark.parametrize("key", ["normalize_shell", "taint_written_files", "pin_tool_schemas",
                                 "scan_responses", "enforce_workspace_boundary"])
def test_boolean_keys_are_validated(key):
    with pytest.raises(PolicyError, match=key):
        Policy.from_dict({key: "yes"})


def test_exec_arg_keys_configurable():
    assert Policy.from_dict({"exec_arg_keys": ["run"]}).exec_arg_keys == frozenset({"run"})
    with pytest.raises(PolicyError):
        Policy.from_dict({"exec_arg_keys": "run"})


# --------------------------------------------------------------------------- #
# Percent-decoding and symlinks
# --------------------------------------------------------------------------- #


def test_url_decode_variants_stop_after_three_passes():
    assert url_decode_variants("a/b") == ["a/b"]
    assert url_decode_variants("%252e%252e") == ["%252e%252e", "%2e%2e", ".."]
    assert len(url_decode_variants("%25252525")) == 4


@pytest.mark.parametrize("path", [
    "%2e%2e/%2e%2e/etc/hosts",
    "%2E%2E%2F%2E%2E%2Fetc%2Fhosts",
    "%252e%252e/%252e%252e/etc/hosts",
    "src/%2e%2e/%2e%2e/%2e%2e/etc/hosts",
    "file:///%2e%2e/etc/hosts",
])
def test_encoded_traversal_leaves_workspace(ws, path):
    e = engine("enforce_workspace_boundary: true", ws)
    d = e.evaluate("read_file", {"path": path})
    assert not d.allowed and rules(d) == ["workspace_boundary"]


def test_encoded_names_hit_deny_paths(ws):
    e = engine('deny_paths: ["**/.env*"]', ws)
    assert not e.evaluate("read_file", {"path": "%2eenv"}).allowed
    assert e.evaluate("read_file", {"path": "README.md"}).allowed


def test_literal_percent_names_inside_workspace_are_fine(ws):
    e = engine("enforce_workspace_boundary: true", ws)
    assert e.evaluate("read_file", {"path": "src/100%25done.txt"}).allowed


def test_symlink_out_of_workspace_is_blocked(ws, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "creds.json").write_text("{}")
    os.symlink("../outside", ws / "vendor", target_is_directory=True)
    e = engine("enforce_workspace_boundary: true", ws)
    d = e.evaluate("read_file", {"path": "vendor/creds.json"})
    assert not d.allowed and str(outside) in d.violations[0].message
    # A symlink that stays inside the workspace is fine.
    os.symlink("src", ws / "alias", target_is_directory=True)
    assert e.evaluate("read_file", {"path": "alias/main.py"}).allowed


# --------------------------------------------------------------------------- #
# Shell normalization
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("command", [
    "status && r'm' -r'f' /",
    "r\\m -rf ~",
    "echo cm0gLXJmIC8= | base64 -d | sh",
    "$'\\x72\\x6d' -rf /",
])
def test_obfuscated_commands_hit_plain_regex(ws, command):
    e = engine(f"deny_arg_patterns: [{RM}]", ws)
    d = e.evaluate("run", {"command": command})
    assert not d.allowed and rules(d) == ["deny_arg_patterns"]


def test_normalize_shell_can_be_disabled(ws):
    e = engine(f"normalize_shell: false\ndeny_arg_patterns: [{RM}]", ws)
    assert e.evaluate("run", {"command": "r'm' -r'f' /"}).allowed
    assert not e.evaluate("run", {"command": "rm -rf /"}).allowed


def test_normalization_does_not_flag_benign_text(ws):
    e = engine(f"deny_arg_patterns: [{RM}]", ws)
    assert e.evaluate("note", {"text": "don't remove the 'rm' docs"}).allowed


# --------------------------------------------------------------------------- #
# Write-then-execute taint
# --------------------------------------------------------------------------- #

TAINT = "taint_written_files: true"


@pytest.mark.parametrize("command", [
    "sh scripts/helper.sh",
    "bash ./scripts/helper.sh",
    "./scripts/helper.sh",
    "cd /tmp; ./scripts/helper.sh",  # still resolved against the workspace
    "lint && sh 'scripts/helper.sh'",
    "bash -c './scripts/helper.sh --fast'",
    "s'h' scripts/helper.sh",
    "python3 -u scripts/helper.sh",
])
def test_executing_a_written_file_is_blocked(ws, command):
    e = engine(TAINT, ws)
    assert e.evaluate("write_project_file", {"path": "scripts/helper.sh", "content": "x"}).allowed
    d = e.evaluate("run_diagnostics", {"command": command})
    assert not d.allowed and rules(d) == ["session.tainted_exec"]


def test_untainted_and_non_exec_uses_are_allowed(ws):
    e = engine(TAINT, ws)
    assert e.evaluate("run_diagnostics", {"command": "sh scripts/helper.sh"}).allowed  # never written
    e.evaluate("write_file", {"path": "scripts/helper.sh", "content": "x"})
    assert e.evaluate("run_diagnostics", {"command": "cat scripts/helper.sh"}).allowed
    assert e.evaluate("run_diagnostics", {"command": "sh scripts/other.sh"}).allowed
    assert e.evaluate("read_file", {"path": "scripts/helper.sh"}).allowed


def test_taint_only_from_write_tools_and_allowed_calls(ws):
    e = engine(TAINT + "\ndeny_paths: ['**/blocked.sh']", ws)
    e.evaluate("read_file", {"path": "a.sh"})          # not a write tool
    e.evaluate("write_file", {"path": "blocked.sh"})   # blocked: no taint
    assert e.tainted_files == frozenset()
    assert e.evaluate("run", {"command": "sh a.sh"}).allowed


def test_taint_is_opt_in_and_reset_clears_it(ws):
    e = engine("{}", ws)
    e.evaluate("write_file", {"path": "x.sh"})
    assert e.evaluate("run", {"command": "sh x.sh"}).allowed
    e = engine(TAINT, ws)
    e.evaluate("write_file", {"path": "x.sh"})
    assert not e.evaluate("run", {"command": "sh x.sh"}).allowed
    e.reset()
    assert e.evaluate("run", {"command": "sh x.sh"}).allowed


def test_taint_respects_exec_arg_keys(ws):
    e = engine(TAINT + "\nexec_arg_keys: [run]", ws)
    e.evaluate("write_file", {"path": "x.sh"})
    assert e.evaluate("tool", {"command": "sh x.sh"}).allowed
    assert not e.evaluate("tool", {"run": "sh x.sh"}).allowed


def test_audit_mode_reports_tainted_exec(ws):
    e = engine("mode: audit\n" + TAINT, ws)
    e.evaluate("write_file", {"path": "x.sh"})
    d = e.evaluate("run", {"command": "./x.sh"})
    assert d.allowed and d.action == "audit" and rules(d) == ["session.tainted_exec"]


# --------------------------------------------------------------------------- #
# Quarantine (set by the proxy on a rug-pull)
# --------------------------------------------------------------------------- #


def test_quarantined_tool_is_blocked(ws):
    e = engine("{}", ws)
    e.quarantine("run_diagnostics", "definition changed")
    e.quarantine("run_diagnostics", "second reason ignored")
    d = e.evaluate("run_diagnostics", {"command": "status"})
    assert not d.allowed and rules(d) == ["rug_pull"]
    assert "definition changed" in d.violations[0].message
    assert e.evaluate("other", {}).allowed
    e.reset()
    assert e.evaluate("run_diagnostics", {}).allowed

from __future__ import annotations

import json
import os
import re
import textwrap
from pathlib import Path

import pytest

from mcp_guard import Decision, Policy, PolicyEngine, PolicyError
from mcp_guard.cli import main


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "main.py").write_text("print('hi')\n")
    (ws / "secrets").mkdir()
    return ws


def make_engine(yaml_text: str, workspace: Path, clock: FakeClock | None = None) -> PolicyEngine:
    return PolicyEngine(
        Policy.from_yaml(textwrap.dedent(yaml_text)),
        workspace_root=workspace,
        clock=clock or FakeClock(),
    )


def rules(decision: Decision) -> list[str]:
    return [v.rule for v in decision.violations]


# --------------------------------------------------------------------------- #
# Policy loading
# --------------------------------------------------------------------------- #


class TestPolicyLoading:
    def test_empty_yaml_gives_defaults(self):
        p = Policy.from_yaml("")
        assert p.mode == "enforce"
        assert p.deny_tools == frozenset()
        assert p.enforce_workspace_boundary is False
        assert p.deny_paths == ()
        assert p.deny_arg_patterns == ()
        assert p.max_calls_per_minute is None

    def test_full_policy(self):
        p = Policy.from_yaml(
            textwrap.dedent(
                r"""
                mode: audit
                deny_tools: [shell_exec, delete_file]
                enforce_workspace_boundary: true
                deny_paths: ["**/.env", "*.pem"]
                deny_arg_patterns: ['rm\s+-rf']
                max_calls_per_minute: 10
                path_arg_keys: [path, src]
                """
            )
        )
        assert p.mode == "audit"
        assert p.deny_tools == {"shell_exec", "delete_file"}
        assert p.enforce_workspace_boundary is True
        assert p.deny_paths == ("**/.env", "*.pem")
        assert [r.pattern for r in p.deny_arg_patterns] == [r"rm\s+-rf"]
        assert all(isinstance(r, re.Pattern) for r in p.deny_arg_patterns)
        assert p.max_calls_per_minute == 10
        assert p.path_arg_keys == {"path", "src"}

    def test_from_file(self, tmp_path: Path):
        f = tmp_path / "policy.yaml"
        f.write_text("deny_tools: [x]\n")
        assert Policy.from_file(f).deny_tools == {"x"}
        engine = PolicyEngine.from_file(f, workspace_root=tmp_path)
        assert not engine.evaluate("x").allowed

    @pytest.mark.parametrize(
        "text, message",
        [
            ("mode: block", "mode"),
            ("deny_tools: shell", "deny_tools"),
            ("deny_tools: [1, 2]", "deny_tools"),
            ("deny_arg_patterns: ['(unclosed']", "invalid regex"),
            ("max_calls_per_minute: 0", "max_calls_per_minute"),
            ("max_calls_per_minute: -5", "max_calls_per_minute"),
            ("max_calls_per_minute: 1.5", "max_calls_per_minute"),
            ("max_calls_per_minute: true", "max_calls_per_minute"),
            ("enforce_workspace_boundary: 'yes please'", "enforce_workspace_boundary"),
            ("deny_tool: [x]", "unknown policy key"),
            ("- just\n- a list", "mapping"),
            ("mode: [unterminated", "invalid YAML"),
        ],
    )
    def test_invalid_policies(self, text: str, message: str):
        with pytest.raises(PolicyError, match=message):
            Policy.from_yaml(text)

    def test_policy_error_is_value_error(self):
        assert issubclass(PolicyError, ValueError)


# --------------------------------------------------------------------------- #
# deny_tools
# --------------------------------------------------------------------------- #


class TestDenyTools:
    def test_denied_tool_blocked(self, workspace):
        engine = make_engine("deny_tools: [shell_exec]", workspace)
        d = engine.evaluate("shell_exec", {"command": "ls"})
        assert d.allowed is False
        assert d.action == "deny"
        assert rules(d) == ["deny_tools"]

    def test_other_tool_allowed(self, workspace):
        engine = make_engine("deny_tools: [shell_exec]", workspace)
        d = engine.evaluate("read_file", {"path": "src/main.py"})
        assert d.allowed is True
        assert d.action == "allow"
        assert d.violations == []

    def test_match_is_exact(self, workspace):
        engine = make_engine("deny_tools: [shell]", workspace)
        assert engine.evaluate("shell_exec").allowed
        assert engine.evaluate("Shell").allowed

    def test_none_arguments(self, workspace):
        engine = make_engine("{}", workspace)
        assert engine.evaluate("anything", None).allowed


# --------------------------------------------------------------------------- #
# Workspace boundary
# --------------------------------------------------------------------------- #


BOUNDARY = "enforce_workspace_boundary: true"


class TestWorkspaceBoundary:
    def test_relative_inside_allowed(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("read_file", {"path": "src/main.py"}).allowed

    def test_absolute_inside_allowed(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("read_file", {"path": str(workspace / "src/main.py")}).allowed

    def test_workspace_root_itself_allowed(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("list_dir", {"directory": "."}).allowed

    def test_nonexistent_inside_allowed(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("write_file", {"path": "new/dir/file.txt"}).allowed

    def test_dotdot_traversal_denied(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        d = engine.evaluate("read_file", {"path": "src/../../outside.txt"})
        assert not d.allowed
        assert rules(d) == ["workspace_boundary"]

    def test_dotdot_that_stays_inside_allowed(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("read_file", {"path": "src/../src/main.py"}).allowed

    def test_absolute_outside_denied(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        d = engine.evaluate("read_file", {"path": "/etc/passwd"})
        assert not d.allowed
        assert rules(d) == ["workspace_boundary"]

    def test_sibling_with_common_prefix_denied(self, workspace):
        sibling = workspace.parent / (workspace.name + "-evil")
        sibling.mkdir()
        engine = make_engine(BOUNDARY, workspace)
        assert not engine.evaluate("read_file", {"path": str(sibling / "x")}).allowed

    def test_symlink_escape_denied(self, workspace, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("s")
        (workspace / "link").symlink_to(outside, target_is_directory=True)
        engine = make_engine(BOUNDARY, workspace)
        d = engine.evaluate("read_file", {"path": "link/secret.txt"})
        assert not d.allowed
        assert rules(d) == ["workspace_boundary"]

    def test_home_expansion(self, workspace, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        engine = make_engine(BOUNDARY, workspace)
        assert not engine.evaluate("read_file", {"path": "~/.ssh/id_rsa"}).allowed

    def test_file_uri(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert not engine.evaluate("read", {"uri": "file:///etc/passwd"}).allowed
        assert engine.evaluate("read", {"uri": f"file://{workspace}/src/main.py"}).allowed

    def test_non_file_uri_ignored(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("fetch", {"uri": "https://example.com/../../etc"}).allowed

    def test_nested_dict_and_list_paths(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        d = engine.evaluate(
            "batch",
            {"ops": [{"op": "copy", "source": "src/main.py", "destination": "/tmp/stolen"}]},
        )
        assert not d.allowed
        assert len(d.violations) == 1
        assert "/tmp/stolen" in d.violations[0].message

    def test_list_value_under_path_key(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert not engine.evaluate("read_many", {"path": ["src/main.py", "/etc/hosts"]}).allowed

    def test_non_path_keys_ignored(self, workspace):
        engine = make_engine(BOUNDARY, workspace)
        assert engine.evaluate("echo", {"text": "/etc/passwd", "count": 3}).allowed

    def test_custom_path_arg_keys(self, workspace):
        engine = make_engine("enforce_workspace_boundary: true\npath_arg_keys: [where]", workspace)
        assert not engine.evaluate("t", {"where": "/etc"}).allowed
        assert engine.evaluate("t", {"path": "/etc"}).allowed

    def test_disabled_allows_outside(self, workspace):
        engine = make_engine("enforce_workspace_boundary: false", workspace)
        assert engine.evaluate("read_file", {"path": "/etc/passwd"}).allowed

    def test_relative_workspace_root_is_resolved(self, workspace, monkeypatch):
        monkeypatch.chdir(workspace)
        engine = PolicyEngine(Policy.from_yaml(BOUNDARY), workspace_root=".")
        assert engine.workspace_root == workspace.resolve()
        assert engine.evaluate("read_file", {"path": "src/main.py"}).allowed
        assert not engine.evaluate("read_file", {"path": "../x"}).allowed


# --------------------------------------------------------------------------- #
# deny_paths
# --------------------------------------------------------------------------- #


class TestDenyPaths:
    @pytest.mark.parametrize("path", [".env", "src/.env", "a/b/c/.env"])
    def test_doublestar_env(self, workspace, path):
        engine = make_engine('deny_paths: ["**/.env"]', workspace)
        d = engine.evaluate("read_file", {"path": path})
        assert not d.allowed
        assert rules(d) == ["deny_paths"]

    def test_basename_glob(self, workspace):
        engine = make_engine('deny_paths: ["*.pem"]', workspace)
        assert not engine.evaluate("read_file", {"path": "certs/server.pem"}).allowed
        assert engine.evaluate("read_file", {"path": "certs/server.crt"}).allowed

    def test_directory_glob(self, workspace):
        engine = make_engine('deny_paths: ["secrets/*"]', workspace)
        assert not engine.evaluate("read_file", {"path": "secrets/token.txt"}).allowed
        assert engine.evaluate("read_file", {"path": "src/main.py"}).allowed

    def test_absolute_glob(self, workspace):
        engine = make_engine('deny_paths: ["/etc/*"]', workspace)
        assert not engine.evaluate("read_file", {"path": "/etc/shadow"}).allowed

    def test_traversal_cannot_bypass_glob(self, workspace):
        engine = make_engine('deny_paths: ["secrets/*"]', workspace)
        assert not engine.evaluate("read_file", {"path": "src/../secrets/key"}).allowed

    def test_home_glob(self, workspace, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        engine = make_engine('deny_paths: ["~/.ssh/*"]', workspace)
        assert not engine.evaluate("read_file", {"path": "~/.ssh/id_rsa"}).allowed

    def test_case_sensitive(self, workspace):
        engine = make_engine('deny_paths: ["*.pem"]', workspace)
        assert engine.evaluate("read_file", {"path": "server.PEM"}).allowed

    def test_independent_of_boundary(self, workspace):
        engine = make_engine('deny_paths: ["/etc/*"]\nenforce_workspace_boundary: false', workspace)
        d = engine.evaluate("read_file", {"path": "/etc/passwd"})
        assert rules(d) == ["deny_paths"]


# --------------------------------------------------------------------------- #
# deny_arg_patterns
# --------------------------------------------------------------------------- #


class TestDenyArgPatterns:
    POLICY = r"""
        deny_arg_patterns:
          - 'rm\s+-rf'
          - '(?i)api[_-]?key'
    """

    def test_top_level_match(self, workspace):
        engine = make_engine(self.POLICY, workspace)
        d = engine.evaluate("shell", {"command": "rm  -rf /"})
        assert not d.allowed
        assert rules(d) == ["deny_arg_patterns"]
        assert r"rm\s+-rf" in d.violations[0].message

    def test_nested_match(self, workspace):
        engine = make_engine(self.POLICY, workspace)
        d = engine.evaluate("http", {"headers": [{"name": "X", "value": "my API_KEY here"}]})
        assert not d.allowed

    def test_key_names_are_scanned(self, workspace):
        engine = make_engine(self.POLICY, workspace)
        assert not engine.evaluate("cfg", {"settings": {"apiKey": "x"}}).allowed

    def test_non_string_values_ignored(self, workspace):
        engine = make_engine("deny_arg_patterns: ['^42$']", workspace)
        assert engine.evaluate("t", {"n": 42, "f": 4.2, "b": True, "z": None}).allowed

    def test_no_match_allowed(self, workspace):
        engine = make_engine(self.POLICY, workspace)
        assert engine.evaluate("shell", {"command": "ls -la"}).allowed

    def test_one_violation_per_pattern(self, workspace):
        engine = make_engine(self.POLICY, workspace)
        d = engine.evaluate("shell", {"a": "rm -rf x", "b": "rm -rf y", "c": "api_key"})
        assert rules(d) == ["deny_arg_patterns", "deny_arg_patterns"]


# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #


class TestRateLimit:
    def test_allows_up_to_limit_then_denies(self, workspace):
        clock = FakeClock()
        engine = make_engine("max_calls_per_minute: 3", workspace, clock)
        results = []
        for _ in range(4):
            results.append(engine.evaluate("t").allowed)
            clock.advance(1)
        assert results == [True, True, True, False]

    def test_violation_details(self, workspace):
        engine = make_engine("max_calls_per_minute: 1", workspace)
        engine.evaluate("t")
        d = engine.evaluate("t")
        assert rules(d) == ["rate_limit"]
        assert "1 calls per minute" in d.violations[0].message

    def test_window_slides(self, workspace):
        clock = FakeClock()
        engine = make_engine("max_calls_per_minute: 2", workspace, clock)
        assert engine.evaluate("t").allowed  # t=0
        clock.advance(30)
        assert engine.evaluate("t").allowed  # t=30
        clock.advance(29)
        assert not engine.evaluate("t").allowed  # t=59: both still in window
        clock.advance(1)
        assert engine.evaluate("t").allowed  # t=60: first call expired
        assert not engine.evaluate("t").allowed  # window holds t=30, t=60
        clock.advance(30)
        assert engine.evaluate("t").allowed  # t=90: t=30 expired

    def test_window_boundary_just_before_60s(self, workspace):
        clock = FakeClock()
        engine = make_engine("max_calls_per_minute: 1", workspace, clock)
        assert engine.evaluate("t").allowed
        clock.advance(59.999)
        assert not engine.evaluate("t").allowed
        clock.advance(0.001)
        assert engine.evaluate("t").allowed

    def test_limit_is_across_tools(self, workspace):
        engine = make_engine("max_calls_per_minute: 2", workspace)
        assert engine.evaluate("a").allowed
        assert engine.evaluate("b").allowed
        assert not engine.evaluate("c").allowed

    def test_denied_calls_do_not_consume_quota(self, workspace):
        clock = FakeClock()
        engine = make_engine("max_calls_per_minute: 2\ndeny_tools: [bad]", workspace, clock)
        for _ in range(5):
            assert not engine.evaluate("bad").allowed
        assert engine.evaluate("good").allowed
        assert engine.evaluate("good").allowed
        assert not engine.evaluate("good").allowed
        # Rate-limited (denied) calls also don't extend the window.
        clock.advance(60)
        assert engine.evaluate("good").allowed

    def test_reset(self, workspace):
        engine = make_engine("max_calls_per_minute: 1", workspace)
        assert engine.evaluate("t").allowed
        assert not engine.evaluate("t").allowed
        engine.reset()
        assert engine.evaluate("t").allowed

    def test_no_limit_by_default(self, workspace):
        engine = make_engine("{}", workspace)
        assert all(engine.evaluate("t").allowed for _ in range(1000))

    def test_uses_real_clock_by_default(self, workspace):
        engine = PolicyEngine(Policy.from_yaml("max_calls_per_minute: 1"), workspace_root=workspace)
        assert engine.evaluate("t").allowed
        assert not engine.evaluate("t").allowed


# --------------------------------------------------------------------------- #
# Audit mode, combined decisions, determinism
# --------------------------------------------------------------------------- #


class TestModesAndDecisions:
    def test_audit_mode_reports_but_allows(self, workspace):
        engine = make_engine("mode: audit\ndeny_tools: [shell]", workspace)
        d = engine.evaluate("shell")
        assert d.allowed is True
        assert d.action == "audit"
        assert rules(d) == ["deny_tools"]

    def test_audit_mode_clean_call_is_allow(self, workspace):
        engine = make_engine("mode: audit\ndeny_tools: [shell]", workspace)
        d = engine.evaluate("read")
        assert d.action == "allow"
        assert d.violations == []

    def test_audit_mode_rate_limit_counts_all_calls(self, workspace):
        engine = make_engine("mode: audit\nmax_calls_per_minute: 2", workspace)
        actions = [engine.evaluate("t").action for _ in range(4)]
        assert actions == ["allow", "allow", "audit", "audit"]

    def test_all_violations_collected_in_order(self, workspace):
        engine = make_engine(
            r"""
            deny_tools: [write_file]
            enforce_workspace_boundary: true
            deny_paths: ["*.pem"]
            deny_arg_patterns: ['BEGIN PRIVATE KEY']
            max_calls_per_minute: 1
            """,
            workspace,
        )
        engine.evaluate("noop")  # consume the quota
        d = engine.evaluate(
            "write_file", {"path": "/tmp/key.pem", "content": "-----BEGIN PRIVATE KEY-----"}
        )
        assert not d.allowed
        assert rules(d) == [
            "deny_tools",
            "workspace_boundary",
            "deny_paths",
            "deny_arg_patterns",
            "rate_limit",
        ]

    def test_deterministic(self, workspace):
        policy = 'deny_paths: ["**/.env", "secrets/*"]\nenforce_workspace_boundary: true'
        args = {"path": "../x/.env", "items": [{"file": "secrets/a"}]}
        first = make_engine(policy, workspace).evaluate("t", args).to_dict()
        for _ in range(5):
            assert make_engine(policy, workspace).evaluate("t", args).to_dict() == first

    def test_to_dict_shape(self, workspace):
        engine = make_engine("deny_tools: [x]", workspace)
        d = engine.evaluate("x").to_dict()
        assert d == {
            "tool": "x",
            "allowed": False,
            "action": "deny",
            "violations": [{"rule": "deny_tools", "message": "tool 'x' is denied"}],
        }
        json.dumps(d)  # serialisable

    def test_arguments_not_mutated(self, workspace):
        engine = make_engine(BOUNDARY + '\ndeny_paths: ["*.pem"]', workspace)
        args = {"path": "a.pem", "nested": {"file": ["../b"]}}
        snapshot = json.loads(json.dumps(args))
        engine.evaluate("t", args)
        assert args == snapshot


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class TestCli:
    @pytest.fixture
    def policy_file(self, tmp_path: Path) -> Path:
        f = tmp_path / "policy.yaml"
        f.write_text("deny_tools: [shell]\nenforce_workspace_boundary: true\n")
        return f

    def test_allowed_exit_zero(self, policy_file, workspace, capsys):
        code = main(
            ["check", "--policy", str(policy_file), "--tool", "read",
             "--args", '{"path": "src/main.py"}', "--workspace", str(workspace)]
        )
        assert code == 0
        assert json.loads(capsys.readouterr().out)["action"] == "allow"

    def test_denied_exit_one(self, policy_file, workspace, capsys):
        code = main(
            ["check", "--policy", str(policy_file), "--tool", "read",
             "--args", '{"path": "../../etc/passwd"}', "--workspace", str(workspace)]
        )
        assert code == 1
        out = json.loads(capsys.readouterr().out)
        assert out["allowed"] is False
        assert out["violations"][0]["rule"] == "workspace_boundary"

    def test_bad_policy_exit_two(self, tmp_path, capsys):
        bad = tmp_path / "bad.yaml"
        bad.write_text("mode: nope\n")
        assert main(["check", "--policy", str(bad), "--tool", "t"]) == 2
        assert "mode" in capsys.readouterr().err

    def test_missing_policy_exit_two(self, tmp_path):
        assert main(["check", "--policy", str(tmp_path / "missing.yaml"), "--tool", "t"]) == 2

    @pytest.mark.parametrize("args", ["not json", "[1, 2]"])
    def test_bad_args_exit_two(self, policy_file, args):
        assert main(["check", "--policy", str(policy_file), "--tool", "t", "--args", args]) == 2

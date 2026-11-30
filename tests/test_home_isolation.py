"""The suite must never read or write the ~/.aisbom of whoever runs it.

Monkeypatches stop at the process boundary, so a test that launches the real
CLI is only isolated by the environment it hands over.

No test here runs aisbom against the real home, even to prove a point: the
nested run is given a throwaway "real" home, and the guard tests launch
processes that touch nothing.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_action_entrypoint import BASE_ARGS, run_entrypoint
from tests.test_cli_integration import _run_cli

ROOT = Path(__file__).resolve().parent.parent
NOOP = [sys.executable, "-c", "pass"]


def _seed_loop_state(home: Path) -> Path:
    """A failing-loop record that any successful local scan would delete."""
    config = home / ".aisbom"
    config.mkdir(parents=True)
    state = config / "loop_state.json"
    state.write_text(json.dumps({
        "error_type": "seed", "http_status": "none", "target_type": "local", "count": 2,
    }))
    return state


def test_a_suite_run_leaves_the_callers_config_folder_alone(tmp_path):
    """Run real subprocess tests the way a developer would, from a home we own."""
    home = tmp_path / "home"
    state = _seed_loop_state(home)
    config = state.parent
    before = (state.read_bytes(), config.stat().st_mtime_ns)

    result = subprocess.run(
        [
            sys.executable, "-m", "pytest", "-q", "--no-cov", "-p", "no:cacheprovider",
            f"--basetemp={tmp_path / 'nested'}",
            "tests/test_cli_integration.py::test_cli_scan_no_artifacts_is_success",
            "tests/test_action_entrypoint.py::TestSharingIsOptIn",
        ],
        cwd=ROOT,
        env={**os.environ, "HOME": str(home), "USERPROFILE": str(home)},
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert state.exists(), "a suite subprocess deleted loop_state.json"
    # The folder's mtime also catches create-then-delete, such as the CLI's
    # writability probe, which leaves no file behind to notice.
    assert (state.read_bytes(), config.stat().st_mtime_ns) == before


def test_the_cli_subprocess_uses_the_tests_own_home(tmp_path, isolated_home):
    """Prove the redirect reaches the child, rather than that nothing happened."""
    state = _seed_loop_state(isolated_home)
    result = _run_cli(["scan", str(tmp_path), "--output", str(tmp_path / "o.json")], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert not state.exists()


def test_guard_rejects_the_real_home(real_homes):
    assert real_homes
    for home in real_homes:
        with pytest.raises(pytest.fail.Exception, match="real home"):
            subprocess.run(NOOP, env={**os.environ, "HOME": home, "USERPROFILE": home})


def test_guard_rejects_an_environment_with_no_home():
    """With HOME unset, Path.home() falls back to the account's real home."""
    with pytest.raises(pytest.fail.Exception, match="real home"):
        subprocess.run(NOOP, env={"PATH": os.environ["PATH"]})


def test_guard_rejects_positional_env(real_homes):
    """`env` is Popen's eleventh positional argument."""
    env = {**os.environ, "HOME": real_homes[0], "USERPROFILE": real_homes[0]}
    with pytest.raises(pytest.fail.Exception, match="real home"):
        subprocess.Popen(NOOP, -1, None, None, None, None, None, True, False, None, env)


def test_guard_sees_the_inherited_environment(monkeypatch, real_homes):
    monkeypatch.setenv("HOME", real_homes[0])
    monkeypatch.setenv("USERPROFILE", real_homes[0])
    with pytest.raises(pytest.fail.Exception, match="real home"):
        subprocess.run(NOOP)


def test_guard_covers_the_action_entrypoint(tmp_path, real_homes):
    with pytest.raises(pytest.fail.Exception, match="real home"):
        run_entrypoint(tmp_path, BASE_ARGS, extra_env={"HOME": real_homes[0], "USERPROFILE": real_homes[0]})


def test_guard_allows_another_home(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    assert subprocess.run(NOOP, env=env).returncode == 0

"""
Shared pytest fixtures for the aisbom-cli test suite.

The single fixture defined here, `_stub_telemetry`, autouses to neutralize
all `aisbom.telemetry` network and filesystem side-effects during tests
that exercise the CLI commands. Without it, the eventual `cli.py` wiring
of telemetry would cause every CliRunner-based test to fire real HTTP
POSTs to api.aisbom.io and to write to ~/.aisbom/config.json on the
runner's home directory.

The fixture is exempted for tests in test_telemetry.py, where the real
module behavior is the subject under test.
"""

from __future__ import annotations

import itertools
import os
import subprocess
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _stub_telemetry(request, monkeypatch):
    """
    Auto-stub `aisbom.telemetry` for every test except those in
    test_telemetry.py.

    Inert today (cli.py does not yet import aisbom.telemetry, so these
    patches replace symbols that nothing in the code-under-test calls).
    Activates the moment cli.py is wired to call post_event / config
    helpers, at which point this fixture prevents real HTTP and FS I/O
    in the test suite.
    """
    # Tests in test_telemetry.py exercise the real module's behavior
    # and must not be auto-stubbed.
    if request.module.__name__.endswith("test_telemetry"):
        return

    monkeypatch.setattr("aisbom.telemetry.post_event", lambda *a, **kw: None)
    monkeypatch.setattr("aisbom.telemetry.get_or_init_config", lambda: {})
    monkeypatch.setattr("aisbom.telemetry.get_config_dir", lambda: None)
    monkeypatch.setattr("aisbom.telemetry.is_ci", lambda: False)


def _find_real_homes() -> list[str]:
    """Every folder that counts as the home of whoever is running the suite.

    HOME and the account database can differ, and Path.home() falls back to
    the second when HOME is missing.
    """
    homes = [os.path.expanduser("~")]
    try:
        import pwd

        homes.append(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):  # Windows, or a uid with no account
        pass
    return list(dict.fromkeys(os.path.realpath(home) for home in homes))


# Computed at import, before any fixture moves HOME.
_REAL_HOMES = _find_real_homes()
_home_numbers = itertools.count()
_HOME_VAR = "USERPROFILE" if os.name == "nt" else "HOME"


@pytest.fixture
def real_homes() -> list[str]:
    return list(_REAL_HOMES)


@pytest.fixture(scope="session")
def _homes_base(tmp_path_factory):
    return tmp_path_factory.mktemp("homes")


@pytest.fixture(autouse=True)
def isolated_home(_homes_base, monkeypatch) -> Path:
    """Give every test, and every process it starts, an empty home.

    Subprocesses are out of reach of the module patches above, and the CLI
    keeps loop_state.json up to date even when offline, so a real home here
    means a real file rewritten or deleted.

    A sibling of `tmp_path` rather than a child: tests list `tmp_path`.
    """
    home = _homes_base / str(next(_home_numbers))
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


_POPEN_INIT = subprocess.Popen.__init__
_POPEN_ENV_POSITION = 10


@pytest.fixture(autouse=True)
def _refuse_real_home_in_subprocesses(monkeypatch, isolated_home):
    """Fail any test that starts a process with the real home.

    Checked before the process starts, so a mistake costs a red test and not
    the contents of ~/.aisbom. `pytest.fail` raises a BaseException, which an
    `except Exception` around the launch cannot swallow.
    """

    def checked_init(self, args, *rest, **kwargs):
        env = kwargs.get("env")
        if env is None and len(rest) > _POPEN_ENV_POSITION - 1:
            env = rest[_POPEN_ENV_POSITION - 1]
        home = (os.environ if env is None else env).get(_HOME_VAR)
        if not home or os.path.realpath(home) in _REAL_HOMES:
            # Popen.__del__ runs on the half-built object and reads this.
            self._child_created = False
            pytest.fail(
                f"test subprocess would run with the real home ({_HOME_VAR}={home!r}); "
                "pass on os.environ or set a temporary one",
                pytrace=True,
            )
        _POPEN_INIT(self, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", checked_init)


class _OfflineOSV:
    """Stands in for `requests` inside aisbom.osv: every call is a failure."""

    def post(self, *args, **kwargs):
        raise ConnectionError("OSV is not reachable from the test suite")

    get = post


@pytest.fixture(autouse=True)
def _stub_osv_network(monkeypatch):
    """Keep `scan --vex` from ever reaching api.osv.dev during tests.

    Only the *default* session is replaced, so tests that inject a fake OSV
    (tests/test_osv.py, the CLI integration tests) are unaffected, and a test
    that forgets to inject one sees the documented degraded behaviour rather
    than a live request. The air-gap test restores the real client on purpose.
    """
    monkeypatch.setattr("aisbom.osv._default_session", lambda: _OfflineOSV())


class _OfflinePyPI:
    """Stands in for the HTTP session inside aisbom.pypi: every call fails."""

    def get(self, *args, **kwargs):
        raise ConnectionError("PyPI is not reachable from the test suite")


@pytest.fixture(autouse=True)
def _stub_pypi_network(monkeypatch):
    """Keep the default-on license lookup from ever reaching pypi.org.

    Same shape as `_stub_osv_network`: only the default session is replaced,
    so tests that inject a fake PyPI are unaffected, and a scan that forgets
    to see the documented degraded behaviour (no license) instead of a live
    request.
    """
    monkeypatch.setattr("aisbom.pypi._default_session", lambda: _OfflinePyPI())


class _OfflineEol:
    """Stands in for the HTTP session inside aisbom.eol: every call fails."""

    def get(self, *args, **kwargs):
        raise ConnectionError("endoflife.date is not reachable from the test suite")


@pytest.fixture(autouse=True)
def _stub_eol_network(monkeypatch):
    """Keep `comply --framework fda` from ever reaching endoflife.date.

    Same shape as `_stub_pypi_network`: tests that inject a fake session are
    unaffected; one that forgets sees the degraded path (dates stay TODO).
    """
    monkeypatch.setattr("aisbom.eol._default_session", lambda: _OfflineEol())


class _OfflineKev:
    """Stands in for the HTTP session inside aisbom.kev: every call fails."""

    def get(self, *args, **kwargs):
        raise ConnectionError("cisa.gov is not reachable from the test suite")


@pytest.fixture(autouse=True)
def _stub_kev_network(monkeypatch):
    """Keep `comply --framework fda` from ever reaching the CISA KEV feed.

    Same shape as `_stub_eol_network`: tests that inject a fake session are
    unaffected; one that forgets sees the degraded path (KEV column TODO).
    """
    monkeypatch.setattr("aisbom.kev._default_session", lambda: _OfflineKev())


@pytest.fixture(autouse=True)
def _stub_hf_file_index(monkeypatch):
    """Keep local-file HF matching from ever reaching huggingface.co.

    Local scans of a tree that looks like an HF cache ask the Hub for the
    repo's file listing. Without a listing nothing can be proven, so no card
    is fetched either — the documented degraded behaviour. Tests that exercise
    matching inject their own fake; tests/test_remote.py imports the real
    function by name and is unaffected.
    """
    monkeypatch.setattr("aisbom.remote.fetch_huggingface_file_index", lambda *a, **kw: None)


@pytest.fixture(autouse=True)
def _reset_offline(monkeypatch):
    """`--offline` is process state; a CliRunner invocation must not hand it
    to the next test."""
    monkeypatch.setattr("aisbom.offline._forced", False)
    monkeypatch.delenv("AISBOM_OFFLINE", raising=False)


@pytest.fixture(autouse=True)
def _stub_version_check(monkeypatch):
    """Auto-stub the background update check for every test.

    `scan` and `diff` each start a daemon thread running
    `run_version_check_wrapper`, which calls `check_latest_version` (a real
    request to api.aisbom.io, suppressed only by AISBOM_NO_TELEMETRY) and
    writes the answer into the module-global `update_result`.

    Two problems follow, and this fixture closes both:

    1. **Real network I/O from the test suite.** Nine test modules invoke
       `scan` without stubbing this, so a plain `pytest` run makes live
       outbound requests.
    2. **A cross-test race.** The thread is a daemon and outlives the test
       that spawned it, so it can land in a *later* test and overwrite an
       `update_result` that test deliberately set — observed as an
       intermittent failure in test_loop_state.py's upgrade-hint test, whose
       monkeypatched {"version": "99.0.0"} was reset to None mid-test.

    Both the wrapper and the underlying check are stubbed: stubbing only the
    latter would stop the network but leave the thread still writing to the
    global, so the race would survive.

    Tests that want the update path assert on `update_result` directly (see
    test_version_check.py for the real function, which imports from
    `aisbom.version_check` and is unaffected by these `aisbom.cli` patches).
    """
    monkeypatch.setattr("aisbom.cli.run_version_check_wrapper", lambda: None)
    monkeypatch.setattr("aisbom.cli.check_latest_version", lambda: None)

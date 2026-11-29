"""The Action's job summary fallback for a PR comment it could not post."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Action wrapper lives in aisbom-cli/action/, not on the package path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from action.post_comment import JOB_SUMMARY_NOTE, main  # noqa: E402

POST = "action.post_comment.post_or_update_comment"
DENIED = RuntimeError("no")


def _sbom(name="evil.pt"):
    return {"components": [{
        "name": name,
        "type": "machine-learning-model",
        "description": "Risk: CRITICAL (Pickle Bomb) | Framework: PyTorch | "
                       "Legal: UNKNOWN | License: Unknown",
    }]}


@pytest.fixture
def run(monkeypatch, tmp_path, capsys):
    """Run main() with the API call stubbed; returns (stdout, body sent)."""
    monkeypatch.setenv("AISBOM_GITHUB_TOKEN", "t")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def _run(*, sbom=None, outcome=DENIED, pr=True, extra=()):
        sbom_path = tmp_path / "sbom.json"
        sbom_path.write_text(json.dumps(_sbom() if sbom is None else sbom))
        event_path = tmp_path / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 42}} if pr else {}))
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))
        effect = ({"side_effect": outcome} if isinstance(outcome, Exception)
                  else {"return_value": outcome})
        with patch(POST, **effect) as post, patch("action.post_comment.emit_telemetry"):
            rc = main(["--sbom", str(sbom_path),
                       "--scan-log", str(tmp_path / "none.log"), *extra])
        assert rc == 0
        body = post.call_args.args[0] if post.called else None
        return capsys.readouterr().out, body

    return _run


@pytest.fixture
def summary(run, monkeypatch, tmp_path):
    # Depends on `run`, which clears the variable first.
    path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    return path


def test_blocked_comment_is_written_to_the_summary(run, summary):
    out, body = run()
    assert summary.read_text(encoding="utf-8") == f"{JOB_SUMMARY_NOTE}\n\n{body}\n"
    assert "`evil.pt`" in body
    assert "job summary" in out


def test_clean_scan_is_written_too(run, summary):
    run(sbom={"components": []})
    assert "No CRITICAL or HIGH risks" in summary.read_text(encoding="utf-8")


def test_existing_summary_is_kept(run, summary):
    # Another step's text with no trailing newline: the note must not be
    # folded into its last line.
    summary.write_text("earlier | table |", encoding="utf-8")
    run()
    text = summary.read_text(encoding="utf-8")
    assert text.startswith(f"earlier | table |\n\n{JOB_SUMMARY_NOTE}\n\n")


@pytest.mark.parametrize("value", [None, ""])
def test_summary_env_missing(run, monkeypatch, value):
    if value is not None:
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", value)
    out, _ = run()
    assert out.count("job summary") == 1
    assert "GITHUB_STEP_SUMMARY is not set" in out


def test_summary_path_is_a_directory(run, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path))
    out, _ = run()
    assert out.count("job summary") == 1
    assert "IsADirectoryError" in out


def test_summary_parent_missing(run, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "gone" / "s.md"))
    out, _ = run()
    assert out.count("job summary") == 1
    assert "FileNotFoundError" in out


def test_invalid_summary_path_does_not_raise(run, monkeypatch):
    # An embedded NUL makes open() raise ValueError, not OSError. os.environ
    # refuses NULs, so swap the mapping.
    import action.post_comment as pc
    env = dict(pc.os.environ, GITHUB_STEP_SUMMARY="a\0b")
    with patch.object(pc.os, "environ", env):
        # run() sets the event path on the real environ, so call the helper.
        assert pc._write_job_summary("body") == "ValueError"


def test_undecodable_filename_still_produces_a_summary(run, summary):
    # A lone surrogate, as Python decodes a non-UTF-8 filename.
    run(sbom=_sbom("bad\udce9.pt"))
    assert "`bad\ufffd.pt`" in summary.read_text(encoding="utf-8")


def test_unencodable_body_is_still_written(summary):
    # Names are cleaned when rendered; the writer must not depend on that.
    from action.post_comment import _write_job_summary
    assert _write_job_summary("bad\udce9") is None
    assert "bad?" in summary.read_text(encoding="utf-8")


def test_summary_stays_under_the_step_limit(run, summary):
    # GitHub drops a step summary over 1 MiB.
    sbom = {"components": _sbom("é" * 200 + ".pt")["components"] * 5000}
    run(sbom=sbom, extra=("--max-rows", "5000"))
    assert summary.stat().st_size < 1024 * 1024


@pytest.mark.parametrize("kwargs", [
    {"outcome": "created"},
    {"outcome": "updated"},
    {"pr": False},
    {"sbom": {"components": []}, "extra": ("--comment-on-clean", "false")},
], ids=["created", "updated", "no_pr_context", "skipped_clean"])
def test_other_outcomes_leave_the_summary_alone(run, summary, kwargs):
    out, _ = run(**kwargs)
    assert not summary.exists()
    assert "job summary" not in out

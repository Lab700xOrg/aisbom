"""`is_fork_pr` on the Action's `permission_denied` telemetry.

GitHub gives fork PRs a read-only token, so a comment failure there can't be
fixed by the user. A missing `pull-requests: write` can. The param tells the
two apart; every other outcome's payload must stay exactly as it was.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Action wrapper lives in aisbom-cli/action/, not on the package path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from action.post_comment import _fork_pr_from_event, main  # noqa: E402

BASE = {"id": 1, "full_name": "owner/repo", "fork": False}
FORK = {"id": 2, "full_name": "contributor/repo", "fork": True}

SBOM = {"components": [{
    "name": "evil.pt",
    "type": "machine-learning-model",
    "description": "Risk: CRITICAL (Pickle Bomb) | Framework: PyTorch | "
                   "Legal: UNKNOWN | License: Unknown",
}]}

SEVERITY = {
    "risk_level_max": "CRITICAL",
    "findings_critical": "1",
    "findings_high": "0",
    "is_clean": "false",
}

ISSUE_COMMENT = {"issue": {"number": 42, "pull_request": {"url": "x"}}}


def _pr_event(head_repo, base_repo):
    return {"pull_request": {
        "number": 42,
        "head": {"repo": head_repo},
        "base": {"repo": base_repo},
    }}


class TestForkPRDetection:
    def _detect(self, monkeypatch, tmp_path, content):
        path = tmp_path / "event.json"
        path.write_bytes(content)
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
        return _fork_pr_from_event()

    @pytest.mark.parametrize("head,base,expected", [
        (FORK, BASE, "true"),
        (BASE, BASE, "false"),
        # A branch PR inside a repo that is itself a fork: `head.repo.fork` is
        # set, but this is not a cross-repository PR.
        (FORK, FORK, "false"),
        ({"id": 3, "fork": False}, BASE, "true"),
        # GitHub sends null once the fork has been deleted.
        (None, BASE, "unknown"),
        ({}, BASE, "unknown"),
        (FORK, {}, "unknown"),
        ({"id": "2"}, {"id": "1"}, "unknown"),
        ("contributor/repo", "owner/repo", "unknown"),
    ])
    def test_compares_head_and_base_repo(self, monkeypatch, tmp_path, head, base, expected):
        content = json.dumps(_pr_event(head, base)).encode()
        assert self._detect(monkeypatch, tmp_path, content) == expected

    @pytest.mark.parametrize("content", [
        b"",
        b"not json",
        b"\xff\xfe\x00",
        b"[" * 100_000,
        b"null",
        b"[]",
        b'"text"',
        b"{}",
        b'{"pull_request": null}',
        b'{"pull_request": []}',
        b'{"pull_request": {"head": null, "base": null}}',
        b'{"pull_request": {"head": [], "base": "x"}}',
        json.dumps(ISSUE_COMMENT).encode(),
    ], ids=range(13))
    def test_unusable_payload_is_unknown(self, monkeypatch, tmp_path, content):
        assert self._detect(monkeypatch, tmp_path, content) == "unknown"

    def test_env_unset_is_unknown(self, monkeypatch):
        monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
        assert _fork_pr_from_event() == "unknown"

    def test_missing_file_is_unknown(self, monkeypatch, tmp_path):
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "gone.json"))
        assert _fork_pr_from_event() == "unknown"


class TestRunTelemetryPayloads:
    """Exact payload per outcome, so the param can't leak into the others."""

    def _run(self, monkeypatch, tmp_path, *, event=None, sbom=SBOM,
             outcome="created", extra=()):
        sbom_path = tmp_path / "sbom.json"
        sbom_path.write_text(json.dumps(sbom))
        monkeypatch.setenv("AISBOM_GITHUB_TOKEN", "t")
        monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
        monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
        if event is not None:
            event_path = tmp_path / "event.json"
            event_path.write_text(json.dumps(event))
            monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))
        effect = ({"side_effect": outcome} if isinstance(outcome, Exception)
                  else {"return_value": outcome})
        with patch("action.post_comment.post_or_update_comment", **effect), \
             patch("action.post_comment.emit_telemetry") as emit:
            rc = main(["--sbom", str(sbom_path),
                       "--scan-log", str(tmp_path / "none.log"), *extra])
        assert rc == 0
        return [call.args for call in emit.call_args_list]

    @pytest.mark.parametrize("event,expected", [
        (_pr_event(FORK, BASE), "true"),
        (_pr_event(BASE, BASE), "false"),
        (_pr_event(None, BASE), "unknown"),
        (ISSUE_COMMENT, "unknown"),
    ])
    def test_permission_denied_carries_is_fork_pr(self, monkeypatch, tmp_path, event, expected):
        calls = self._run(monkeypatch, tmp_path, event=event, outcome=RuntimeError("no"))
        # Exact match, so no repo id or name can ride along either.
        assert calls == [("github_action_run", {
            **SEVERITY,
            "comment_created_or_updated": "permission_denied",
            "error_type": "RuntimeError",
            "is_fork_pr": expected,
        })]

    @pytest.mark.parametrize("outcome", ["created", "updated"])
    def test_posted_payload_unchanged(self, monkeypatch, tmp_path, outcome):
        calls = self._run(monkeypatch, tmp_path, event=_pr_event(FORK, BASE), outcome=outcome)
        assert calls == [
            ("github_action_run", {**SEVERITY, "comment_created_or_updated": outcome}),
            ("github_action_comment_posted", {
                "comment_action": outcome, "risk_level_max": "CRITICAL"}),
        ]

    def test_no_pr_context_payload_unchanged(self, monkeypatch, tmp_path):
        assert self._run(monkeypatch, tmp_path) == [
            ("github_action_run", {**SEVERITY, "comment_created_or_updated": "no_pr_context"})]

    def test_skipped_clean_payload_unchanged(self, monkeypatch, tmp_path):
        calls = self._run(monkeypatch, tmp_path, event=_pr_event(FORK, BASE),
                          sbom={"components": []}, extra=("--comment-on-clean", "false"))
        assert calls == [("github_action_run", {
            "risk_level_max": "CLEAN",
            "is_clean": "true",
            "comment_created_or_updated": "skipped_clean",
        })]

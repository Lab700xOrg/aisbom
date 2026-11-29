#!/usr/bin/env python3
"""
Phase 4.5 — Post or update an idempotent PR comment with AIsbom findings.

Runs inside the Action Docker container as the second step of entrypoint.sh,
after the scan. Reads the rendered SBOM and the scan log, builds a markdown
comment, and either creates a new comment or updates the existing one
identified by the hidden marker.

The comment renders entirely from the local SBOM; the hosted viewer link is
an optional extra, present only when the user opted into sharing (`share:
true`, which makes entrypoint.sh pass `--share --share-yes`). With sharing
off — the default — `parse_share_url` returns None and the link is omitted.

Telemetry is fire-and-forget against api.aisbom.io/v1/telemetry and honors
AISBOM_NO_TELEMETRY just like the CLI. Never raises from telemetry; never
fails the workflow over a comment-posting hiccup that wasn't actionable.

"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
import urllib.error
import urllib.request
from typing import Any

# Hidden marker on the comment's first line. Lets re-runs of the Action find
# the previous comment and update it in place instead of stacking new ones.
# Same pattern used by Dependabot, Renovate, Codecov, etc.
MARKER = "<!-- aisbom-action -->"

# Heads the job summary. Names no cause: the comment can fail for a fork PR's
# read-only token, a missing permission, or a plain network error.
JOB_SUMMARY_NOTE = "_The PR comment could not be posted, so the results are shown here._"

TELEMETRY_ENDPOINT = "https://api.aisbom.io/v1/telemetry"
TELEMETRY_TIMEOUT_SEC = 3.0
ACTION_USER_AGENT = "aisbom-action/1.0"

# Match the share URL anywhere in scan log. Tolerates Rich ANSI codes and any
# surrounding chrome the CLI may render around the URL.
SHARE_URL_RE = re.compile(r"https://aisbom\.io/viewer\?h=[A-Za-z0-9_-]+")

# Severity ordering (higher number = higher risk). Used for sorting + ranking.
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "CLEAN": 0}

# Risk icons in the table. Mirrors what aisbom scan prints to the terminal.
RISK_ICON = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "CLEAN": "🟢",
}

# Labels in the CycloneDX description, in the order the CLI writes them:
#   "Risk: CRITICAL (Legacy Binary) | Framework: PyTorch | Legal: UNKNOWN | License: MIT"
DESCRIPTION_LABELS = ("Framework", "Legal", "License")

# A value made only of these can't start any Markdown, so it needs no quoting.
PLAIN_CELL_RE = re.compile(r"[A-Za-z0-9 .,()+/:-]*")

# Longest scanned value shown, so one file can't push the rest out of the comment.
MAX_VALUE_CHARS = 300


# ---------------------------------------------------------------------------
# Findings extraction (pure functions, unit-testable)
# ---------------------------------------------------------------------------

def collect_findings(sbom: dict) -> list[dict]:
    """Walk a CycloneDX SBOM and return one record per model-artifact component.

    Library dependencies (type=library) are skipped — the PR comment is about
    the ML artifacts being scanned. Each returned dict has: name, severity,
    framework, legal, license, issue (short string for the table).
    """
    findings: list[dict] = []
    for c in sbom.get("components", []):
        # Only ML model components — skip pip libraries.
        if c.get("type") != "machine-learning-model":
            continue
        desc = c.get("description", "") or ""
        fields = _split_description(desc)
        risk_raw = fields.get("Risk") or "UNKNOWN"
        # Normalize "CRITICAL (Legacy Binary)" → severity=CRITICAL, issue=Legacy Binary.
        severity, issue = _split_risk_label(risk_raw)
        findings.append({
            "name": c.get("name", "?"),
            "severity": severity,
            "framework": fields.get("Framework") or "?",
            "legal": fields.get("Legal") or "?",
            "license": fields.get("License") or "Unknown",
            "issue": issue,
        })
    # Sort highest risk first so the table reads top-down.
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], -1), reverse=True)
    return findings


def _split_description(desc: str) -> dict[str, str]:
    """Split the description into its labelled fields.

    Reads left to right from the start, because only the leading risk level is
    the scanner's own: the threat detail, legal status and license all carry
    text from the scanned file, which may hold separators and labels too.
    """
    if not desc.startswith("Risk:"):
        return {}
    label, rest = "Risk", desc[len("Risk:"):]
    fields = {}
    for following in DESCRIPTION_LABELS:
        value, found, after = rest.partition(f" | {following}:")
        if found:
            fields[label] = value.strip()
            label, rest = following, after
    fields[label] = rest.strip()
    return fields


def _split_risk_label(raw: str) -> tuple[str, str]:
    """`CRITICAL (Legacy Binary)` → (`CRITICAL`, `Legacy Binary`)."""
    raw = raw.strip()
    m = re.match(r"([A-Z]+)\s*(?:\((.+)\))?", raw, re.DOTALL)
    if not m:
        return ("UNKNOWN", raw)
    severity = m.group(1)
    issue = m.group(2) or ""
    return (severity, issue)


def max_severity(findings: list[dict]) -> str:
    """Return the highest severity label across findings, or 'CLEAN' if empty."""
    if not findings:
        return "CLEAN"
    top = max(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], -1))
    return top["severity"]


def count_by_severity(findings: list[dict], severity: str) -> int:
    return sum(1 for f in findings if f["severity"] == severity)


def parse_share_url(scan_log_text: str) -> str | None:
    """Extract the aisbom.io viewer share URL from captured scan stdout.

    Returns None if no URL was printed (e.g. --share wasn't passed, or upload
    failed). The Action wrapper falls back to the SBOM-artifact-only comment
    in that case.
    """
    m = SHARE_URL_RE.search(scan_log_text)
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------

def _code(value: Any) -> str:
    """Show text from a scanned file as code, with no effect on the Markdown."""
    text = str(value)
    if len(text) > MAX_VALUE_CHARS:
        text = text[:MAX_VALUE_CHARS] + "…"
    # Control, format (bidi overrides), surrogate and line-separator characters
    # can split the row or reorder what the reader sees.
    text = "".join(
        "\ufffd" if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp") else ch
        for ch in text
    )
    if text.strip() and not re.search(r"[`|\\]", text):
        return f"`{text}`"
    # These three can't be written in a table's code span. Entities can't open
    # or close anything; the zero-width space stops "@" being read as a mention
    # or an email address.
    escaped = "".join(
        f"&#{ord(ch)};" if ch.isascii() and not ch.isalnum() and ch != " " else ch
        for ch in text
    )
    return f"<code>{escaped.replace('&#64;', '&#64;&#8203;')}</code>"


def _cell(value: str) -> str:
    """A table cell: bare when it can't be read as Markdown or a link."""
    if (len(value) <= MAX_VALUE_CHARS and PLAIN_CELL_RE.fullmatch(value)
            and "://" not in value and "www." not in value.lower()):
        return value
    return _code(value)


def render_body(
    findings: list[dict],
    share_url: str | None,
    max_rows: int,
    target_directory: str,
    total_components: int,
) -> str:
    """Render the comment body. Always starts with MARKER on its own line.

    Thresholding rule: the alarming "Findings" table only appears when at
    least one finding is CRITICAL or HIGH. MEDIUM/LOW-only scans collapse
    to the green-checkmark "no CRITICAL or HIGH risks" view — bias for
    action over noise. The full severity distribution is still in the
    SBOM artifact for anyone who wants the long tail.
    """
    severity = max_severity(findings)
    if severity not in ("CRITICAL", "HIGH"):
        return _render_clean(share_url, target_directory, total_components)

    return _render_findings(
        findings=findings,
        share_url=share_url,
        max_rows=max_rows,
        target_directory=target_directory,
        total_components=total_components,
    )


def _render_clean(share_url: str | None, target_directory: str, total_components: int) -> str:
    lines = [
        MARKER,
        "## 🛡️ AIsbom Security Scan",
        "",
        f"✅ No CRITICAL or HIGH risks found in {total_components} scanned artifact(s).",
        "",
    ]
    if share_url:
        lines.append(f"[View full SBOM in viewer →]({share_url}&ref=action)")
        lines.append("")
    lines.append(
        f"<sub>📦 Generated by [AIsbom](https://aisbom.io/?ref=action) · "
        f"scanned {_code(target_directory)} · {total_components} artifact(s) total</sub>"
    )
    return "\n".join(lines)


def _render_findings(
    *,
    findings: list[dict],
    share_url: str | None,
    max_rows: int,
    target_directory: str,
    total_components: int,
) -> str:
    severity = max_severity(findings)
    n_crit = count_by_severity(findings, "CRITICAL")
    n_high = count_by_severity(findings, "HIGH")
    n_med = count_by_severity(findings, "MEDIUM")
    n_low = count_by_severity(findings, "LOW")

    summary_bits = []
    if n_crit:
        summary_bits.append(f"{n_crit} CRITICAL")
    if n_high:
        summary_bits.append(f"{n_high} HIGH")
    if n_med:
        summary_bits.append(f"{n_med} MEDIUM")
    if n_low:
        summary_bits.append(f"{n_low} LOW")
    summary = ", ".join(summary_bits) if summary_bits else "no severity-tagged findings"

    lines = [
        MARKER,
        "## 🛡️ AIsbom Security Scan",
        "",
        f"**Summary:** {summary} across {len(findings)} model artifact(s).",
        "",
        "### Findings",
        "",
        "| Risk | Artifact | Format | License | Issue |",
        "|------|----------|--------|---------|-------|",
    ]

    visible = findings[:max_rows]
    for f in visible:
        icon = RISK_ICON.get(f["severity"], "⚪")
        issue = f["issue"] or f["legal"] or ""
        lines.append(
            f"| {icon} {f['severity']} | {_code(f['name'])} | {_cell(f['framework'])} | "
            f"{_cell(f['license'])} | {_cell(issue)} |"
        )

    hidden = len(findings) - len(visible)
    if hidden > 0:
        lines.append(f"| … | _+ {hidden} more findings — see full SBOM_ | | | |")

    lines.append("")
    if share_url:
        lines.append(f"[View full SBOM in viewer →]({share_url}&ref=action)")
        lines.append("")
    lines.append(
        f"<sub>📦 Generated by [AIsbom](https://aisbom.io/?ref=action) · "
        f"scanned {_code(target_directory)} · {total_components} artifact(s) total</sub>"
    )

    body = "\n".join(lines)
    # Guard against GitHub's 65,536 char comment cap.
    if len(body) > 65000:
        body = body[:65000] + "\n\n_…comment truncated; see full SBOM via the viewer link above._"
    return body


# ---------------------------------------------------------------------------
# GitHub comment posting (idempotent via marker)
# ---------------------------------------------------------------------------

def post_or_update_comment(body: str, token: str, repo: str, pr_number: int) -> str:
    """Find-or-create the comment. Returns 'created' or 'updated'.

    Uses PyGithub. Note: PullRequest.edit() doesn't trigger a notification
    on subsequent updates — exactly what we want for re-runs (the PR author
    gets notified once, then silent updates after).
    """
    from github import Github  # imported lazily so unit tests don't need PyGithub

    gh = Github(token)
    repo_obj = gh.get_repo(repo)
    pr = repo_obj.get_pull(pr_number)
    for c in pr.get_issue_comments():
        if c.body and c.body.startswith(MARKER):
            c.edit(body)
            return "updated"
    pr.create_issue_comment(body)
    return "created"


# ---------------------------------------------------------------------------
# Job summary — where the results go when the comment can't be posted
# ---------------------------------------------------------------------------

def _write_job_summary(body: str) -> str | None:
    """Append the rendered comment to the run page. Never raises.

    Returns None when written, otherwise a short reason for the log.
    """
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return "GITHUB_STEP_SUMMARY is not set"
    try:
        # errors="replace": a non-UTF-8 filename reaches us as lone
        # surrogates, and must not cost the author the whole summary.
        with open(path, "a", encoding="utf-8", errors="replace") as fh:
            lead = "\n\n" if fh.tell() else ""
            fh.write(f"{lead}{JOB_SUMMARY_NOTE}\n\n{body}\n")
    except (OSError, ValueError) as e:
        return type(e).__name__
    return None


# ---------------------------------------------------------------------------
# Telemetry — fire-and-forget, never raises
# ---------------------------------------------------------------------------

def emit_telemetry(event: str, params: dict[str, str]) -> None:
    """POST a single event to api.aisbom.io. Silent on any failure.

    Honors AISBOM_NO_TELEMETRY (same lever as CLI/edge). Sends from the
    container, so it counts as `is_ci=true` automatically via GITHUB_ACTIONS
    on the Worker UA detection — no special tagging needed here.
    """
    if os.environ.get("AISBOM_NO_TELEMETRY"):
        return
    try:
        req = urllib.request.Request(
            TELEMETRY_ENDPOINT,
            data=json.dumps({"event": event, "params": params}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": ACTION_USER_AGENT,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=TELEMETRY_TIMEOUT_SEC) as _resp:
            pass
    except (urllib.error.URLError, OSError, ValueError):
        # Never raise from telemetry. CI flakiness mustn't fail the workflow.
        return


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sbom", required=True, help="Path to the SBOM JSON file")
    p.add_argument("--scan-log", required=True, help="Path to captured scan stdout")
    p.add_argument("--max-rows", type=int, default=10)
    p.add_argument("--comment-on-clean", default="true",
                   help='"true" or "false" — post a comment when no findings')
    p.add_argument("--directory", default=".",
                   help="The scanned directory (shown in the comment footer)")
    p.add_argument("--share-enabled", default="false",
                   help='"true" or "false" — whether the user opted into '
                        "sharing. When false, no viewer link is put in the "
                        "comment, whatever the scan log happens to contain.")
    return p.parse_args(argv)


def _resolve_pr_number_from_event() -> int | None:
    """GitHub passes the event payload via GITHUB_EVENT_PATH."""
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path:
        return None
    try:
        with open(path) as fh:
            event = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    pr = event.get("pull_request") or {}
    n = pr.get("number")
    if isinstance(n, int):
        return n
    # Fallback for `issue_comment` events on PRs.
    issue = event.get("issue") or {}
    if isinstance(issue.get("pull_request"), dict):
        n = issue.get("number")
        if isinstance(n, int):
            return n
    return None


def _fork_pr_from_event() -> str:
    """Whether the PR comes from another repo: "true", "false" or "unknown".

    Compares head and base repo ids rather than reading `head.repo.fork`,
    which is also set on a same-repo PR inside a repo that is itself a fork.
    Only the verdict leaves this function, never an id or a name. Anything
    unreadable is "unknown": a deleted fork, an `issue_comment` payload (no
    head or base), or no payload at all.
    """
    try:
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
            pr = json.load(fh)["pull_request"]
        head, base = pr["head"]["repo"]["id"], pr["base"]["repo"]["id"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return "unknown"
    if not (isinstance(head, int) and isinstance(base, int)):
        return "unknown"
    return "true" if head != base else "false"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    # Load SBOM. Fail loud — entrypoint.sh shouldn't have called us if scan
    # didn't produce an SBOM, so a missing file is a genuine bug.
    with open(args.sbom) as fh:
        sbom = json.load(fh)
    findings = collect_findings(sbom)
    total_components = len(sbom.get("components", []))

    # Parse share URL from scan log (best-effort; missing = no link in comment).
    # Only when the user opted in: the log is scraped with a URL-shaped regex,
    # and a scan target or filename can be URL-shaped too, so an ungated scrape
    # could put a link in the comment on a run that shared nothing. Gate on the
    # input, so `share: false` means no viewer link by construction rather than
    # by the log happening not to match.
    share_url = None
    if args.share_enabled == "true":
        try:
            with open(args.scan_log) as fh:
                scan_log = fh.read()
        except OSError:
            scan_log = ""
        share_url = parse_share_url(scan_log)

    severity = max_severity(findings)
    is_clean = severity == "CLEAN"

    # Skip comment if user opted out of clean comments.
    if is_clean and args.comment_on_clean.lower() == "false":
        emit_telemetry("github_action_run", {
            "risk_level_max": "CLEAN",
            "is_clean": "true",
            "comment_created_or_updated": "skipped_clean",
        })
        print("[aisbom-action] Clean scan, comment skipped per comment-on-clean=false.")
        return 0

    # Resolve PR context. If we're not in a PR (push, schedule, etc.), do not
    # try to comment — still emit telemetry so the dashboards aren't blind.
    #
    # Token resolution order:
    #   1. AISBOM_GITHUB_TOKEN — exported by entrypoint.sh from positional $3.
    #   2. INPUT_GITHUB-TOKEN — direct read for the original env var, in case
    #      the script is invoked without the entrypoint wrapper.
    #   3. GITHUB_TOKEN — last-resort fallback (Docker actions don't get this
    #      auto-injected, but JS/composite actions do).
    pr_number = _resolve_pr_number_from_event()
    token = (
        os.environ.get("AISBOM_GITHUB_TOKEN")
        or os.environ.get("INPUT_GITHUB-TOKEN")
        or os.environ.get("GITHUB_TOKEN")
    )
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not (pr_number and token and repo):
        # Granular diagnostic so the next breakage is debuggable from the log
        # without needing to dig into the wrapper's source. We never log the
        # token itself, only whether it was resolved.
        missing = []
        if not pr_number:
            missing.append(f"pr_number (GITHUB_EVENT_PATH={os.environ.get('GITHUB_EVENT_PATH', 'unset')})")
        if not token:
            missing.append("github-token (positional $3 / AISBOM_GITHUB_TOKEN env)")
        if not repo:
            missing.append("GITHUB_REPOSITORY")
        emit_telemetry("github_action_run", {
            "risk_level_max": severity,
            "findings_critical": str(count_by_severity(findings, "CRITICAL")),
            "findings_high": str(count_by_severity(findings, "HIGH")),
            "is_clean": "true" if is_clean else "false",
            "comment_created_or_updated": "no_pr_context",
        })
        print(
            "[aisbom-action] Cannot post PR comment — missing: "
            + ", ".join(missing)
            + ". SBOM artifact still produced. "
            "(If the consuming workflow is on `pull_request` and has "
            "`pull-requests: write` permission, this is a bug — please file "
            "an issue at https://github.com/Lab700xOrg/aisbom/issues.)"
        )
        return 0

    body = render_body(
        findings=findings,
        share_url=share_url,
        max_rows=args.max_rows,
        target_directory=args.directory,
        total_components=total_components,
    )

    try:
        action_taken = post_or_update_comment(body, token, repo, pr_number)
    except Exception as e:  # PyGithub permission errors, network, etc.
        # Don't fail the user's CI over a permissions setup issue —
        # they'll see the error in the Actions log.
        emit_telemetry("github_action_run", {
            "risk_level_max": severity,
            "findings_critical": str(count_by_severity(findings, "CRITICAL")),
            "findings_high": str(count_by_severity(findings, "HIGH")),
            "is_clean": "true" if is_clean else "false",
            "comment_created_or_updated": "permission_denied",
            "error_type": type(e).__name__,
            "is_fork_pr": _fork_pr_from_event(),
        })
        print(f"[aisbom-action] Could not post PR comment ({type(e).__name__}: {e}). "
              "Check the workflow has `pull-requests: write` permission. "
              "SBOM artifact was still produced. Continuing without failing the job.")
        problem = _write_job_summary(body)
        if problem:
            print(f"[aisbom-action] Could not write the results to the job summary ({problem}).")
        else:
            print("[aisbom-action] Results written to the job summary on the run page instead.")
        return 0

    emit_telemetry("github_action_run", {
        "risk_level_max": severity,
        "findings_critical": str(count_by_severity(findings, "CRITICAL")),
        "findings_high": str(count_by_severity(findings, "HIGH")),
        "is_clean": "true" if is_clean else "false",
        "comment_created_or_updated": action_taken,
    })
    emit_telemetry("github_action_comment_posted", {
        "comment_action": action_taken,
        "risk_level_max": severity,
    })

    print(f"[aisbom-action] PR comment {action_taken}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

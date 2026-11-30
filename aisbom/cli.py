import typer
import json
import os
import tempfile
import tomllib
import unicodedata
import importlib.metadata
from enum import Enum
from rich.console import Console
from rich.table import Table
from rich.markup import escape
from rich.panel import Panel
from .mock_generator import create_mock_malware_file, create_mock_restricted_file, create_mock_gguf, create_demo_diff_sboms, create_mock_broken_file
from pathlib import Path
from urllib.parse import urlparse
import importlib.metadata
from .scanner import DeepScanner
from .diff import SBOMDiff
from .cyclonedx_gen import build_cyclonedx_json
from . import score as score_mod
from . import comply as comply_mod
from .vex import (
    baseline_findings,
    derive_statements,
    generate_cyclonedx_vex,
    generate_openvex,
)

import threading
import time
import uuid
from .version_check import check_latest_version
from . import hf_match
from . import loop_state
from . import eol
from . import kev
from . import offline
from . import osv
from . import pypi
from . import remote
from . import telemetry
import requests

app = typer.Typer()
# highlight=False disables Rich's auto-decoration of numbers/paths/IPs in
# plain f-strings. Without it, things like "aisbom 1.0.3" or "v1.6" get
# partial cyan coloring that looks like markup bugs.
console = Console(highlight=False, emoji=False)
# Fetch-failure messages go to stderr so they don't pollute piped stdout
# (SBOM JSON, markdown) and survive `aisbom scan … > out.json`.
err_console = Console(stderr=True, highlight=False, emoji=False)

# Emoji sequences and some scripts need these format characters to render.
_JOINERS = "\u200c\u200d"


def _plain(value) -> str:
    """``value`` as one line of text that any UTF-8 stream can carry.

    Control characters, line breaks, lone surrogates and invisible format
    characters are shown as escapes. A file name can hold any of them: a line
    break would start a new log line, and a surrogate cannot be encoded.
    """
    return "".join(
        ch.encode("unicode_escape").decode("ascii")
        if ch not in _JOINERS
        and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        else ch
        for ch in str(value)
    )


def _lit(value) -> str:
    """``value`` for use inside a Rich markup string, shown as written.

    Every value that comes from the scanned target or from the user goes
    through here. Rich raises on an unmatched closing tag, and the output is
    printed before the SBOM is written, so one unescaped value costs the run
    its document and its exit code.
    """
    return escape(_plain(value))


# How many files, and how many lines of each, the warning below names.
_MAX_UNPARSED_SHOWN = 10


def _warn_unparsed_requirements(results: dict) -> None:
    """Name the requirements.txt lines that gave no dependency, on stderr.

    A warning and not an error: the exit code stays the same.
    """
    _warn_requirement_lines(results.get("unparsed_requirements"), "could not be read")
    _warn_requirement_lines(results.get("unnamed_requirements"), "name no package")


def _warn_requirement_lines(entries, problem: str) -> None:
    if not entries:
        return
    err_console.print(
        f"[yellow]⚠ Some requirements.txt lines {problem}, so they are "
        "missing from the dependency list:[/yellow]"
    )
    for entry in entries[:_MAX_UNPARSED_SHOWN]:
        lines = entry["lines"]
        shown = ", ".join(str(n) for n in lines[:_MAX_UNPARSED_SHOWN])
        if len(lines) > _MAX_UNPARSED_SHOWN:
            shown += f" and {len(lines) - _MAX_UNPARSED_SHOWN} more"
        label = "line" if len(lines) == 1 else "lines"
        err_console.print(
            f"  - [yellow]{_lit(entry['file'])}[/yellow]: {label} {shown}"
        )
    hidden = len(entries) - _MAX_UNPARSED_SHOWN
    if hidden > 0:
        err_console.print(f"  and {hidden} more {'file' if hidden == 1 else 'files'}")


def _details_preview(details) -> str:
    """The first characters of an artifact's details, for the results table."""
    try:
        return str(details)[:20]
    except (RecursionError, ValueError):
        # Nested too deep, or an integer too long, to turn into text.
        return ""


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Print the installed version and exit.",
        is_eager=True,
    ),
):
    """
    AIsbom — AI Supply Chain Security Scanner.

    Deep introspection of ML model artifacts (.pt, .safetensors, .gguf) for
    malware, license risk, and silent drift. Run `aisbom` with no args to see
    a working example, or `aisbom <command> --help` for details on each command.

    Environment variables:

      AISBOM_NO_TELEMETRY=1   Disable all anonymous usage telemetry. Honored on
                              every code path; never overridden.

      AISBOM_NO_OSV=1         Same as `scan --no-osv`: never query OSV for
                              requirements.txt CVEs when emitting VEX.

      AISBOM_NO_EOL_LOOKUP=1  Same as `comply --no-eol-lookup`: never ask
                              endoflife.date for end-of-support dates.

      AISBOM_NO_KEV_LOOKUP=1  Same as `comply --no-kev-lookup`: never download
                              the CISA KEV catalogue.

      AISBOM_OFFLINE=1        Same as `--offline`: no network access of any
                              kind (PyPI, OSV, telemetry, update check).
    """
    # Order matters: --version wins over the no-args panel so that
    # `aisbom --version` is short and scriptable.
    if version:
        try:
            ver = importlib.metadata.version("aisbom-cli")
        except importlib.metadata.PackageNotFoundError:
            ver = "unknown (dev build)"
        console.print(f"aisbom {ver}")
        raise typer.Exit(code=0)

    # Owns the no-args codepath. When the user runs `aisbom` with no
    # subcommand, show a one-screen quickstart instead of Typer's auto-help
    # block. `--help` still short-circuits to Typer's full reference, and
    # subcommand invocations fall through (this callback is a no-op when
    # `ctx.invoked_subcommand` is set).
    if ctx.invoked_subcommand is None:
        console.print(
            Panel(
                "[bold cyan]Deep introspection of ML model artifacts[/bold cyan]\n"
                "[dim](.pt, .safetensors, .gguf) for malware, license risk, and silent drift.[/dim]\n\n"
                "[bold]Try it now:[/bold]\n\n"
                "    [white]$ aisbom scan hf://google-bert/bert-base-uncased[/white]\n\n"
                "[dim]Run [white]aisbom --help[/white] for the full command reference.[/dim]",
                title=" AIsbom ",
                border_style="cyan",
                padding=(1, 2),
                expand=False,
            )
        )
        raise typer.Exit(code=0)


# Thread-safe storage for update checks
update_result = {"version": None}

def run_version_check_wrapper():
    """Wrapper to run version check and store result."""
    update_result["version"] = check_latest_version()

def _check_update_status():
    """Checks if update thread finished and prints message if needed."""
    # We join with a tiny timeout to see if it's done without blocking
    # Since we call this at the END of the command, the network request likely finished.
    # If it's still hung, we skip showing the message to avoid delay.
    # Note: Threads in Python are daemon by default? No, we need to set daemon=True
    # so it doesn't block exit if network hangs. But here we just want to check results.
    if update_result["version"]:
        ver = update_result["version"]
        try:
             curr = importlib.metadata.version("aisbom-cli")
        except:
             curr = "unknown"
             
        console.print(Panel(
            f"💡 [bold yellow]Update Available:[/bold yellow] You are on v{curr}. v{ver} is available.\n"
            f"Run [bold white]pip install --upgrade aisbom-cli[/bold white] to update.",
            border_style="yellow",
            expand=False
        ))


def _classify_target(target: str) -> str:
    """Bucket the scan target into a category label for telemetry."""
    if target.startswith("hf://"):
        return "huggingface"
    if target.startswith("https://"):
        return "https"
    if target.startswith("http://"):
        return "http"
    return "local"


def _note_target_rewrite(scanner: DeepScanner) -> None:
    """Say so when a Hugging Face page URL is scanned as its exact equivalent.

    stderr only, so `--output -` and JSON consumers see nothing new; the user
    still learns which form to put in their pipeline next time.
    """
    original = getattr(scanner, "rewritten_from", None)
    if original:
        err_console.print(f"[dim]Scanning {_lit(original)} as {_lit(scanner.root_path)}[/dim]")


def _refuse_remote_target_offline(target: str) -> None:
    """A remote target has to be downloaded, which --offline forbids.

    Refused before scanning rather than left to fail as a fetch error: the
    user asked for no network, and a fetch attempt would be exactly that.
    """
    if offline.is_offline() and _classify_target(target) != "local":
        console.print(
            f"[bold red]✖ Cannot scan {_lit(target)} with --offline[/bold red] — a "
            "remote target has to be downloaded. Scan a local copy instead, or "
            "drop --offline (and unset AISBOM_OFFLINE)."
        )
        raise typer.Exit(code=1)


def _resolve_dependency_licenses(results: dict, out: Console) -> None:
    """Fill in PyPI-declared licenses for exact requirements.txt pins.

    Default-on, best-effort by contract: a failure costs those dependencies
    their license and prints why, and nothing else about the run changes.
    """
    dependencies = results.get("dependencies") or []
    if offline.is_offline() or not any(d.get("pinned") for d in dependencies):
        return
    with out.status("[cyan]Resolving dependency licenses from PyPI...[/cyan]"):
        lookup = pypi.resolve_dependency_licenses(dependencies)
    if lookup.error:
        err_console.print(
            f"[yellow]⚠ {_lit(lookup.error)}; those dependencies carry no license "
            "this run.[/yellow]"
        )
    line = (
        f"[dim]PyPI: resolved licenses for {lookup.resolved} of "
        f"{lookup.queried} pinned dependenc{'y' if lookup.queried == 1 else 'ies'}"
    )
    if lookup.skipped_unpinned:
        line += (
            f"; {lookup.skipped_unpinned} unpinned dependenc"
            f"{'y' if lookup.skipped_unpinned == 1 else 'ies'} skipped "
            "(only exact == pins are looked up)"
        )
    out.print(line + ".[/dim]")


def _match_local_model_cards(results: dict, target: str, no_hf_lookup: bool, out: Console) -> None:
    """Give local model files the modelCard of the HF repo they came from.

    Default-on and best-effort, like the PyPI license lookup: a file is matched
    only on local evidence proven by hash (see `hf_match`), and any failure
    costs that file its card and nothing else. A tree with no HF evidence makes
    no request and prints nothing, so its output is exactly as before.
    """
    if (
        _classify_target(target) != "local"
        or no_hf_lookup
        or hf_match.disabled_by_env()
        or offline.is_offline()
    ):
        return
    paths = results.get("artifact_paths") or []
    if not any(hf_match.candidates_for(p) for p in paths if p is not None):
        return
    with out.status("[cyan]Matching model files to Hugging Face repos...[/cyan]"):
        outcome = hf_match.match_local_artifacts(results.get("artifacts", []), paths)
    results["hf_local_matches"] = outcome.matches

    line = (
        f"[dim]Hugging Face: matched {outcome.matched} of {outcome.considered} "
        f"local model file{'' if outcome.considered == 1 else 's'} to their repo"
    )
    if outcome.ambiguous:
        line += f"; {outcome.ambiguous} matched more than one repo and got no card"
    out.print(line + ".[/dim]")


def _classify_http_status(exc: BaseException) -> str:
    """Bucket a fetch exception into a low-cardinality status label.

    Returns the numeric HTTP status as a string for an HTTPError (e.g. "401",
    "404"), "timeout" / "connection_error" for the corresponding network
    failures, or "other" for anything else. Never includes a response body or
    any URL — only the diagnostic bucket. Timeout is checked before
    ConnectionError so a ConnectTimeout (a subclass of both) buckets as a
    timeout.
    """
    if isinstance(exc, requests.exceptions.HTTPError):
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
        if status is not None:
            return str(status)
        return "other"
    if isinstance(exc, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "connection_error"
    return "other"


def _token_present() -> str:
    """Report whether an HF token env var is set, as "true"/"false".

    Only presence is reported — the token value is never read into telemetry.
    """
    has_token = bool(os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN"))
    return "true" if has_token else "false"


def _scan_error_payload(exc: BaseException, target: str) -> dict:
    """Build the `cli_error` telemetry payload for a scan-path failure.

    Single source of truth for the event shape so every emit
    site — the top-level `except` and the per-target fetch-failure path —
    sends exactly the same low-cardinality keys and never a URL, repo id,
    hostname, or response body.
    """
    return {
        "command": "scan",
        "error_type": type(exc).__name__,
        "http_status": _classify_http_status(exc),
        "token_present": _token_present(),
        "target_type": _classify_target(target),
    }


# `http_status` stand-in for failures that never touched the network.
# A distinct token rather than an HTTP code or "other", so the loop fingerprint
# and the GA4 dimension can never confuse it with a real fetch bucket.
NO_HTTP_STATUS = "none"


def _target_error_payload(err: dict, target: str) -> dict:
    """Build the `cli_error` payload for an unusable local scan target.

    A target error has no exception, so `_scan_error_payload` doesn't fit.
    `error_type` is the scanner's closed-set reason code; the error's `file`
    and `error` message — which carry the path and extension — are never read
    here.
    """
    return {
        "command": "scan",
        "error_type": err["target_error_type"],
        "http_status": NO_HTTP_STATUS,
        "token_present": _token_present(),
        "target_type": _classify_target(target),
    }


def _maybe_print_loop_warning(count: int, http_status: str) -> None:
    """Stale-loop nudge: warn once the same failure repeats N runs.

    Printed to stderr only, after the per-file error messages, so CI log
    parsers and `--output` consumers are unaffected. The upgrade line rides
    on the background version check that scan already started — when that
    thread hasn't reported a newer version, the line is simply omitted (no
    extra network call, no blocking).
    """
    if count < loop_state.LOOP_WARN_THRESHOLD:
        return
    # Wording note: the fingerprint is target-blind by design (no URLs/repo
    # ids on disk), so consecutive failures on *different* models with the
    # same error shape share one counter — say "your scans", not "this scan".
    lines = [
        f"[bold yellow]⚠ Your scans have hit the same error "
        f"{count} times in a row.[/bold yellow]"
    ]
    if http_status == NO_HTTP_STATUS:
        lines.append(
            "• The scan target is missing or unsupported — check the path "
            "your job passes to `aisbom scan`."
        )
    elif http_status in ("401", "403"):
        if _token_present() == "true":
            lines.append(
                "• A token is set but authentication keeps failing — verify "
                "HF_TOKEN is valid and the model's license is accepted "
                '(see README "Authentication").'
            )
        else:
            lines.append(
                "• If this is a gated/private Hugging Face repo: set HF_TOKEN "
                '(see README "Authentication").'
            )
    newer = update_result.get("version")
    if newer:
        try:
            curr = importlib.metadata.version("aisbom-cli")
        except Exception:
            curr = "unknown"
        lines.append(
            f"• You are on v{curr}; v{newer} includes fixes for repeated "
            "fetch failures — run: pip install --upgrade aisbom-cli"
        )
    err_console.print(
        Panel("\n".join(lines), border_style="yellow", expand=False)
    )


def _format_fetch_error(exc: BaseException, url: str) -> str:
    """Status-aware, traceback-free message for a fetch failure.

    Reactive: we make the request, then adapt the wording to
    the *observed* status — the message never claims a cause it can't see. Auth
    branches additionally split on whether a token was present, so a gated repo
    with no token and a bad/insufficient token get different remediation.
    """
    status = _classify_http_status(exc)
    if url.startswith("hf://"):
        # Resolve-time failure: the raw target is a repo id, not a byte URL.
        host = "huggingface.co"
        name = url[len("hf://"):] or url
    else:
        host = urlparse(url).hostname or "the remote host"
        name = Path(urlparse(url).path).name or url

    if status in ("401", "403"):
        if _token_present() == "true":
            return (
                f"Authentication failed for {name} despite a token being set. "
                "Verify HF_TOKEN is valid and has read access — you may need to "
                "accept the model's license on huggingface.co."
            )
        return (
            f"Authentication failed for {name}; the model appears to be private "
            "or gated. Set HF_TOKEN with a token that has read access."
        )
    if status == "timeout":
        # Its own wording: "network error" sends people to check a firewall,
        # when a timeout is usually a slow or stalled server.
        connect, read = remote.HF_REQUEST_TIMEOUT
        return (
            f"Timed out waiting for {host} (no response within {read}s, or no "
            f"connection within {connect}s). The server may be stalled; retry "
            "later. In CI, also check that egress allows HTTPS to "
            "huggingface.co and its LFS CDN."
        )
    if status == "connection_error":
        return (
            f"Network error reaching {host}. In CI, check that egress/firewall "
            "allows HTTPS to huggingface.co and its LFS CDN."
        )
    if status == "404":
        return f"{name} not found (HTTP 404); check the repo id / URL."
    if status.isdigit():
        return f"Failed to fetch {name} (HTTP {status})."
    return f"Failed to fetch {name}."


def _summarize_model_format(artifacts: list[dict]) -> str:
    """Reduce per-artifact `framework` values to a single label.

    Returns 'none' if no artifacts, the framework name if all match,
    or 'mixed' if multiple distinct frameworks were found."""
    if not artifacts:
        return "none"
    formats = {(a.get("framework") or "unknown").lower() for a in artifacts}
    if len(formats) == 1:
        return formats.pop()
    return "mixed"


def _maybe_emit_install_event() -> threading.Thread | None:
    """Fire cli_install_first_seen on the very first invocation per machine.

    Suppressed in CI (config dirs are ephemeral there) and when the home
    config dir isn't writable. Self-gates via the existence of
    ~/.aisbom/config.json — once that file is created, this is a no-op."""
    if telemetry.is_ci():
        return None
    home = telemetry.get_config_dir()
    if home is None:
        return None
    if (home / "config.json").exists():
        return None
    # post_event() will internally call get_or_init_config() which writes
    # config.json, so the next invocation sees it and skips this branch.
    return telemetry.post_event("cli_install_first_seen", {})


def _flush_telemetry_threads(threads: list[threading.Thread | None]) -> None:
    """Wait briefly for in-flight telemetry POSTs to flush before exit."""
    for t in threads:
        if t is not None:
            t.join(timeout=2.0)


def _attribution_ref(base_url: str) -> str:
    """Append `ref=cli` to a URL so we can attribute return visits to CLI
    users in GA4 Acquisition reports. Strips the tag when the user has opted
    out of telemetry — the URL stays useful, just untracked."""
    if os.getenv("AISBOM_NO_TELEMETRY"):
        return base_url
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}ref=cli"


def _render_scan_footer(
    *,
    share_url: str | None,
    output_path: str | None,
    output_format: "OutputFormat",
    share_attempted: bool,
) -> None:
    """Print the post-scan acquisition footer (Phase 4.3).

    Drives recurring engagement with aisbom.io properties — the viewer
    (per-scan) and the advisories page (weekly). Three flavors:

    1. `--share` succeeded → point at the hosted viewer URL.
    2. `--share` not used (or failed) and machine-readable format → drag-and-
       drop hint + a nudge to try `--share` next time.
    3. Markdown format → only the advisories link (no viewer hint, since
       the markdown report isn't a viewer input).

    URL attribution respects `AISBOM_NO_TELEMETRY` via `_attribution_ref`.
    """
    lines: list[str] = []

    if share_url:
        lines.append(
            f"🔗 [bold]View this SBOM online:[/bold] "
            f"[underline cyan]{_lit(_attribution_ref(share_url))}[/underline cyan]"
        )
    elif output_format in (OutputFormat.JSON, OutputFormat.SPDX) and output_path:
        lines.append(
            f"📊 [bold]Drag [cyan]{_lit(output_path)}[/cyan] into the offline viewer:[/bold]\n"
            f"   [underline cyan]{_attribution_ref('https://aisbom.io/viewer')}[/underline cyan]"
        )
        if not share_attempted:
            lines.append(
                "💡 [dim]Tip: re-run with [white]--share[/white] to get a hosted viewer link.[/dim]"
            )

    # Always: advisories. Recurring re-engagement vector independent of format.
    lines.append(
        f"📰 [bold]Latest model advisories:[/bold] "
        f"[underline cyan]{_attribution_ref('https://aisbom.io/advisories')}[/underline cyan]"
    )

    console.print(
        Panel(
            "\n".join(lines),
            title=" Next steps ",
            border_style="blue",
            expand=False,
        )
    )


class OutputFormat(str, Enum):
    JSON = "json"
    MARKDOWN = "markdown"
    SPDX = "spdx"


class VexFormat(str, Enum):
    OPENVEX = "openvex"
    CYCLONEDX = "cyclonedx"
    BOTH = "both"


# `--spdx-version` values the emitter can actually honour. 2.3 stays the
# default so existing `--format spdx` output is unchanged; 3.0 emits the
# AI Profile JSON-LD from `spdx3_gen`.
_SPDX_VERSIONS = {"2.3", "3.0"}

def _vex_paths(output: str) -> tuple[str, str]:
    """Derive the two VEX filenames from the SBOM's own output path.

    ``sbom.json`` yields ``sbom.openvex.json`` and ``sbom.vex.cdx.json``, so the
    three files sort together and it is obvious which SBOM they describe.
    """
    stem = output[: -len(".json")] if output.endswith(".json") else output
    return f"{stem}.openvex.json", f"{stem}.vex.cdx.json"


def _comply_pack_files(framework: "ComplyFramework") -> list[str]:
    """Every file name `aisbom comply` writes into its output folder."""
    names = [comply_mod.SBOM_FILE, comply_mod.README_FILE]
    if framework == ComplyFramework.FDA:
        names += [Path(p).name for p in _vex_paths(comply_mod.SBOM_FILE)]
        names += [comply_mod.SUPPORT_FILE, comply_mod.VULNERABILITIES_FILE]
    else:
        names += [comply_mod.ANNEX_XI_FILE, comply_mod.ART53_FILE]
    return names


def _emit_vex(
    *,
    sbom_json: str,
    artifacts: list[dict],
    output: str,
    vex_format: "VexFormat",
    baseline_path: str | None,
    schema_version: str,
    dependencies: list[dict] | None = None,
    osv_enabled: bool = False,
) -> list:
    """Write the VEX document(s) that accompany a just-written SBOM, and
    return the statements they carry.

    The serial number is read back out of the serialized SBOM rather than off
    the ``Bom`` object: it is the value the file on disk actually carries, and
    it is what makes every statement's product reference resolvable.
    """
    serial = json.loads(sbom_json).get("serialNumber")

    baseline = None
    if baseline_path:
        try:
            baseline = baseline_findings(baseline_path)
        except (json.JSONDecodeError, OSError) as exc:
            # A bad baseline must not silently produce a document claiming
            # every finding is `fixed` — that is the one failure mode of this
            # feature a consumer could act on and be badly wrong.
            err_console.print(
                f"[bold red]✖ Could not read VEX baseline[/bold red] "
                f"{_lit(baseline_path)}: {_lit(exc)}"
            )
            raise typer.Exit(code=1)

    statements = derive_statements(artifacts, baseline)

    # CVE-keyed statements for exact requirements.txt pins join the same
    # document. Best-effort by contract: a failed lookup costs these
    # statements and prints why, and nothing else about the run changes.
    osv_result = None
    if osv_enabled and dependencies:
        osv_result = osv.lookup_dependency_statements(dependencies)
        statements = statements + osv_result.statements
        if osv_result.error:
            err_console.print(
                f"[yellow]⚠ {_lit(osv_result.error)}; VEX carries no CVE statements "
                "for requirements.txt pins this run.[/yellow]"
            )

    openvex_path, cyclonedx_path = _vex_paths(output)

    if vex_format in (VexFormat.OPENVEX, VexFormat.BOTH):
        with open(openvex_path, "w") as f:
            f.write(generate_openvex(statements, sbom_serial=serial))
        console.print(
            f"[bold green]✔ VEX Generated:[/bold green] {_lit(openvex_path)} (OpenVEX 0.2.0)"
        )

    if vex_format in (VexFormat.CYCLONEDX, VexFormat.BOTH):
        with open(cyclonedx_path, "w") as f:
            f.write(generate_cyclonedx_vex(
                statements, sbom_serial=serial, spec_version=schema_version
            ))
        console.print(
            f"[bold green]✔ VEX Generated:[/bold green] {_lit(cyclonedx_path)} "
            f"(CycloneDX v{schema_version} VEX)"
        )

    affected = sum(1 for s in statements if s.status == "affected")
    fixed = sum(1 for s in statements if s.status == "fixed")
    summary = f"[dim]{len(statements)} VEX statement(s): {affected} affected"
    if fixed:
        summary += f", {fixed} fixed since baseline"
    console.print(summary + ".[/dim]")

    if osv_result is not None and osv_result.error is None:
        line = (
            f"[dim]OSV: {len(osv_result.statements)} CVE statement(s) across "
            f"{osv_result.queried} pinned dependenc"
            f"{'y' if osv_result.queried == 1 else 'ies'}"
        )
        if osv_result.skipped_unpinned:
            line += (
                f"; {osv_result.skipped_unpinned} unpinned dependenc"
                f"{'y' if osv_result.skipped_unpinned == 1 else 'ies'} skipped "
                "(only exact == pins are looked up)"
            )
        console.print(line + ".[/dim]")

    return statements


def _generate_markdown(results: dict) -> str:
    """Render a GitHub-flavored Markdown report for CI artifacts."""
    lines = []
    deps_count = len(results.get("dependencies", []))
    lines.append("## AIsbom Report")
    lines.append("")
    lines.append(f"- Dependencies found: **{deps_count}**")
    lines.append("")
    lines.append("| Filename | Framework | Security Risk | Legal Risk | SHA256 Hash |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")

    for art in results.get("artifacts", []):
        risk = art.get("risk_level", "UNKNOWN")
        legal = art.get("legal_status", "UNKNOWN")
        risk_upper = risk.upper()
        legal_upper = legal.upper()

        if "CRITICAL" in risk_upper or "HIGH" in risk_upper:
            risk_icon = "🔴"
        elif "MEDIUM" in risk_upper:
            risk_icon = "🟡"
        else:
            risk_icon = "🟢"

        legal_icon = "🔴" if "RISK" in legal_upper else "🟢"
        hash_short = (art.get("hash") or "")[:8] or "N/A"

        lines.append(
            f"| {_plain(art.get('name', '?'))} | {_plain(art.get('framework', '?'))} | "
            f"{risk_icon} {_plain(risk)} | {legal_icon} {_plain(legal)} | {hash_short} |"
        )

    return "\n".join(lines)

@app.command()
def scan(
    target: str = typer.Argument(
        ".",
        help=(
            "Local directory, HTTP(S) URL, or Hugging Face slug "
            "(e.g. ./models, https://example.com/model.pt, hf://google-bert/bert-base-uncased)."
        ),
    ),
    output: str | None = typer.Option(None, help="Output file path"),
    schema_version: str = typer.Option("1.7", help="CycloneDX schema version: 1.7 (default), 1.6, or 1.5", case_sensitive=False, rich_help_panel="Advanced Options"),
    spdx_version: str = typer.Option("2.3", help="SPDX version (2.3 or 3.0)", case_sensitive=False, rich_help_panel="Advanced Options"),
    fail_on_risk: bool = typer.Option(True, help="Return exit code 2 if Critical risks are found"),
    strict: bool = typer.Option(False, help="Enable strict allowlisting mode (flags any unknown imports)"),
    lint: bool = typer.Option(False, help="Enable Migration Linter (checks for weights_only=True compatibility)"),
    format: OutputFormat = typer.Option(OutputFormat.JSON, help="Output format (JSON for SBOM, MARKDOWN for Human Report, SPDX for Compliance)"),
    share: bool = typer.Option(
        False,
        help=(
            "Upload the generated SBOM to aisbom.io and print a public viewer URL. "
            "Anyone with the link can view the SBOM; data expires after 30 days. "
            "Prompts for confirmation before uploading unless --share-yes is also set."
        ),
    ),
    share_yes: bool = typer.Option(
        False,
        "--share-yes",
        help=(
            "Skip the --share confirmation prompt. Intended for CI/CD pipelines; "
            "do not pass this flag interactively unless you understand that the "
            "uploaded SBOM becomes publicly viewable for 30 days."
        ),
    ),
    vex: bool = typer.Option(
        False,
        "--vex",
        help=(
            "Also emit VEX documents alongside the SBOM, stating per finding "
            "whether each scanned artifact is actually affected."
        ),
        rich_help_panel="Advanced Options",
    ),
    vex_format: VexFormat = typer.Option(
        VexFormat.BOTH,
        help="VEX flavor to emit with --vex: openvex, cyclonedx, or both.",
        rich_help_panel="Advanced Options",
    ),
    vex_baseline: str | None = typer.Option(
        None,
        help=(
            "A previous CycloneDX SBOM. Findings present there and absent now "
            "are reported with VEX status `fixed`."
        ),
        rich_help_panel="Advanced Options",
    ),
    no_osv: bool = typer.Option(
        False,
        "--no-osv",
        help=(
            "With --vex, do not query OSV (api.osv.dev) for CVEs affecting "
            "exact requirements.txt pins. Use in air-gapped environments; "
            "AISBOM_NO_OSV=1 does the same."
        ),
        rich_help_panel="Advanced Options",
    ),
    no_hf_lookup: bool = typer.Option(
        False,
        "--no-hf-lookup",
        help=(
            "Do not ask huggingface.co for the model card of a local model file "
            "whose HF cache path or config.json names its repo. "
            "AISBOM_NO_HF_LOOKUP=1 does the same."
        ),
        rich_help_panel="Advanced Options",
    ),
    offline_mode: bool = typer.Option(
        False,
        "--offline",
        help=(
            "Make no network access of any kind: no PyPI license lookup, no "
            "OSV lookup, no Hugging Face model-card lookup, no telemetry, no "
            "update check. Remote targets and --share are refused. "
            "AISBOM_OFFLINE=1 does the same."
        ),
    ),
):
    """
    Deep Introspection Scan: Analyzes binary headers and dependency manifests.
    """
    offline.enable(offline_mode)

    # Start background check
    if not offline.is_offline():
        t = threading.Thread(target=run_version_check_wrapper, daemon=True)
        t.start()

    console.print(Panel.fit(f"🚀 [bold cyan]AIsbom[/bold cyan] Scanning: [underline]{_lit(target)}[/underline]"))

    _refuse_remote_target_offline(target)
    if share and offline.is_offline():
        console.print(
            "[bold red]✖ --share cannot be combined with --offline[/bold red] — "
            "it uploads the SBOM to aisbom.io."
        )
        raise typer.Exit(code=1)

    # Rejected up front rather than after the scan: the option is only read at
    # emission time, so an unrecognised value used to fall through to 2.3 and
    # hand back a document the user did not ask for, after a full scan's wait.
    if spdx_version not in _SPDX_VERSIONS:
        console.print(
            f"[bold red]✖ Unsupported SPDX version:[/bold red] {_lit(spdx_version)} "
            f"(expected one of: {', '.join(sorted(_SPDX_VERSIONS))})"
        )
        raise typer.Exit(code=1)

    # Rejected up front for the same reason. VEX statements address components
    # by the CycloneDX document's serial number and bom-refs, so a VEX file
    # emitted next to a Markdown report or an SPDX document would reference a
    # document the run never wrote — a dangling cross-reference is worse than
    # a refusal, and the user finds out now rather than after the scan.
    if vex and format != OutputFormat.JSON:
        console.print(
            "[bold red]✖ --vex requires --format json[/bold red] — VEX "
            "statements reference the CycloneDX SBOM's components by bom-ref, "
            f"which a '{format.value}' run does not produce."
        )
        raise typer.Exit(code=1)

    if vex and vex_baseline and not Path(vex_baseline).is_file():
        console.print(
            f"[bold red]✖ VEX baseline not found:[/bold red] {_lit(vex_baseline)}"
        )
        raise typer.Exit(code=1)

    # Telemetry: per-invocation scan_id groups all events from this scan into
    # one GA4 session. Started here so an early failure still has an id.
    scan_id = uuid.uuid4().hex
    t_start = time.monotonic()
    telemetry_threads: list[threading.Thread | None] = [
        _maybe_emit_install_event(),
    ]

    # Phase 4.3 — captured by the --share success path below and read by the
    # acquisition footer at scan end. Function-scope name so the inner JSON
    # branch can write to it and the footer can read it.
    share_url: str | None = None

    # 1. Run the Logic
    try:
        scanner = DeepScanner(target, strict_mode=strict, lint=lint)
        _note_target_rewrite(scanner)
        if isinstance(target, str) and (target.startswith("http://") or target.startswith("https://") or target.startswith("hf://")):
            with console.status("[cyan]Resolving remote repository...[/cyan]"):
                results = scanner.scan()
        else:
            results = scanner.scan()
    except Exception as e:
        # Safety net for unexpected scan crashes. Per-target *fetch* failures are
        # caught inside the scanner now (recorded as structured errors, no
        # traceback); anything reaching here is genuinely unexpected. Crashes
        # still feed the loop detector — a repeating crash is a loop too.
        payload = _scan_error_payload(e, target)
        crash_count = loop_state.record_failure(
            payload["error_type"], payload["http_status"], payload["target_type"]
        )
        payload["consecutive_failures"] = loop_state.bucket_count(crash_count)
        _maybe_print_loop_warning(crash_count, payload["http_status"])
        err_thread = telemetry.post_event(
            "cli_error",
            payload,
            scan_id=scan_id,
        )
        _flush_telemetry_threads(telemetry_threads + [err_thread])
        raise
    # Track highest risk for exit code purposes (CI friendly)
    def _risk_score(label: str) -> int:
        text = (label or "").upper()
        if "CRITICAL" in text:
            return 3
        if "MEDIUM" in text:
            return 2
        if "LOW" in text:
            return 1
        return 0

    highest_risk = max((_risk_score(a.get("risk_level")) for a in results['artifacts']), default=0)
    exit_code = 0
    if results['errors']:
        exit_code = max(exit_code, 1)
    if fail_on_risk and highest_risk >= 3:
        exit_code = 2

    # Reactive fetch-failure handling. The scanner caught these per-target
    # and kept going, so other targets still rendered above. For each one, print
    # a clean status-aware message to stderr (no traceback) and emit a cli_error
    # carrying the same diagnostic buckets as the top-level except — so a single
    # failed scan emits both a cli_error (the failure) and the normal cli_scan
    # (context) below. Intentional; see the slice notes.
    fetch_failures = [e for e in results['errors'] if e.get('fetch_failure')]
    target_errors = [e for e in results['errors'] if e.get('target_error')]
    # Files a model extension claimed that no parser could read. Split
    # out here, ahead of telemetry, so the count and subtypes ride into
    # `cli_scan` alongside the target-error split.
    unreadable = [e for e in results['errors'] if e.get('unreadable')]
    # Loop detection works at scan granularity ("N runs in a row"): the
    # first failure's fingerprint represents the invocation — a fetch failure
    # if there is one, else a target error (a cron job on a typo'd path
    # is the textbook stale loop, and used to *reset* the counter every run).
    # A scan with neither breaks any recorded loop for this target class.
    if fetch_failures:
        first_payload = _scan_error_payload(fetch_failures[0].get('exception'), target)
    elif target_errors:
        first_payload = _target_error_payload(target_errors[0], target)
    if fetch_failures or target_errors:
        loop_count = loop_state.record_failure(
            first_payload["error_type"],
            first_payload["http_status"],
            first_payload["target_type"],
        )
    else:
        loop_state.record_success(_classify_target(target))
        loop_count = 0
    # Sharded models fail one-per-shard with near-identical messages (12
    # shards → 12 lines differing only in filename). Group by status bucket
    # and print each distinct failure mode once, naming the first file and
    # counting the rest. Telemetry below stays per-file.
    failures_by_status: dict[str, list[dict]] = {}
    for err in fetch_failures:
        status = _classify_http_status(err.get('exception'))
        failures_by_status.setdefault(status, []).append(err)
    for group in failures_by_status.values():
        first = group[0]
        msg = _lit(_format_fetch_error(first.get('exception'), first.get('file', '')))
        if len(group) > 1:
            plural = "file" if len(group) == 2 else "files"
            msg += f" [dim](+{len(group) - 1} more {plural} with the same error)[/dim]"
        err_console.print(f"[bold red]✖[/bold red] {msg}")
    for err in fetch_failures:
        payload = _scan_error_payload(err.get('exception'), target)
        payload["consecutive_failures"] = loop_state.bucket_count(loop_count)
        telemetry_threads.append(
            telemetry.post_event("cli_error", payload, scan_id=scan_id)
        )
    for err in target_errors:
        payload = _target_error_payload(err, target)
        payload["consecutive_failures"] = loop_state.bucket_count(loop_count)
        telemetry_threads.append(
            telemetry.post_event("cli_error", payload, scan_id=scan_id)
        )
    if fetch_failures:
        _maybe_print_loop_warning(loop_count, first_payload["http_status"])

    # Telemetry: fire cli_scan plus any conditional follow-ups now that the
    # scan completed and risk is known. Non-blocking; flushed before exit.
    _risk_label = {3: "critical", 2: "medium", 1: "low", 0: "none"}.get(highest_risk, "unknown")
    scan_duration_ms = int((time.monotonic() - t_start) * 1000)
    scan_params = {
        "target_type": _classify_target(target),
        "model_format": _summarize_model_format(results.get("artifacts", [])),
        "risk_level_max": _risk_label,
        "scan_duration_ms": str(scan_duration_ms),
        "file_count": str(len(results.get("artifacts", []))),
        # Counts every error, target errors included — kept as-is so existing
        # GA4 history stays comparable. `target_error_count` is the
        # split that tells "scanned nothing" from "scanned a corrupt model".
        "parse_error_count": str(len(results.get("errors", []))),
        "target_error_count": str(len(target_errors)),
        # Unreadable model files, split out the same way as target errors.
        # The count answers "how much of this
        # tree could we not read", and the closed-set subtypes say why — which
        # is what tells a wave of failed downloads from a wave of clones
        # missing `git lfs pull`. Both are bounded cardinality by construction.
        "unreadable_count": str(len(unreadable)),
        "unreadable_types": ",".join(sorted(
            {e["unreadable_type"] for e in unreadable if e.get("unreadable_type")}
        )),
        "strict_mode": "true" if strict else "false",
    }
    telemetry_threads.append(
        telemetry.post_event("cli_scan", scan_params, scan_id=scan_id)
    )
    if highest_risk >= 3:
        critical_count = sum(
            1 for a in results.get("artifacts", [])
            if "CRITICAL" in (a.get("risk_level") or "").upper()
        )
        telemetry_threads.append(
            telemetry.post_event(
                "cli_scan_critical_found",
                {"critical_count": str(critical_count)},
                scan_id=scan_id,
            )
        )
    if strict:
        telemetry_threads.append(
            telemetry.post_event("cli_strict_mode", {}, scan_id=scan_id)
        )

    # 2. Render Results (UI)
    if results['artifacts']:
        table = Table(title="🧠 AI Model Artifacts Found")
        table.add_column("Filename", style="cyan")
        table.add_column("Framework", style="magenta")
        table.add_column("Security Risk", style="bold red")
        table.add_column("Legal Risk", style="yellow")
        table.add_column("Metadata", style="dim")
        
        for art in results['artifacts']:
            risk_style = "green" if "LOW" in art['risk_level'] else "red"
            legal_style = "red" if "RISK" in art['legal_status'] else "green"
            # Add Hash to table output to prove it works visually
            display_meta = f"SHA256: {art.get('hash', 'N/A')[:8]}... | " + _details_preview(art.get('details', ''))
            table.add_row(
                _lit(art['name']),
                _lit(art['framework'] or ""),
                f"[{risk_style}]{_lit(art['risk_level'])}[/{risk_style}]",
                f"[{legal_style}]{_lit(art['legal_status'])}[/{legal_style}]",
                _lit(display_meta)
            )
        console.print(table)
    else:
        # "No AI models found" is a claim about the target's contents, so it
        # must not be printed when the target was never scanned at all.
        # The target error itself is rendered below.
        if not any(e.get('target_error') for e in results['errors']):
            console.print("[yellow]No AI models found.[/yellow]")

    # LINT OUTPUT (Migration Report)
    lint_failures = [a for a in results['artifacts'] if a.get('details', {}).get('lint_report')]
    if lint_failures:
        console.print("\n[bold white]🛡️  Migration Readiness (weights_only=True)[/bold white]")
        lint_table = Table(show_header=True, header_style="bold magenta")
        lint_table.add_column("File", style="cyan")
        lint_table.add_column("Issue", style="red")
        lint_table.add_column("Recommendation", style="yellow")
        
        for art in lint_failures:
            report = art['details']['lint_report']
            for issue in report:
                lint_table.add_row(
                    _lit(art['name']),
                    _lit(issue['msg']),
                    _lit(issue['hint'])
                )
        console.print(lint_table)
        console.print("[dim]Use --no-lint to disable this check.[/dim]\n")


    if results['dependencies']:
        console.print(f"\n📦 Found [bold]{len(results['dependencies'])}[/bold] Python libraries.")
        # Only the outputs that carry a dependency license pay for the lookup:
        # Markdown has no dependency table.
        if format in (OutputFormat.JSON, OutputFormat.SPDX):
            _resolve_dependency_licenses(results, console)

    _warn_unparsed_requirements(results)

    # Only the outputs that carry model-card data pay for the lookup: the
    # CycloneDX 1.7 modelCard and SPDX 3.0 training datasets. 1.5/1.6, SPDX 2.3
    # and Markdown have nowhere to put it.
    if (format == OutputFormat.JSON and schema_version == "1.7") or (
        format == OutputFormat.SPDX and spdx_version == "3.0"
    ):
        _match_local_model_cards(results, target, no_hf_lookup, console)

    # Unusable targets: the path was missing or nothing could scan it,
    # so nothing was examined. Printed to stderr like fetch failures — it is a
    # failed instruction, not a finding about the model.
    for err in target_errors:
        err_console.print(
            f"[bold red]✖[/bold red] Cannot scan [yellow]{_lit(err['file'])}[/yellow]: {_lit(err['error'])}"
        )
    # The nudge follows the failure it is about; a fetch failure, when
    # present, owns the fingerprint and already printed its nudge above.
    if target_errors and not fetch_failures:
        _maybe_print_loop_warning(loop_count, first_payload["http_status"])

    # Files carrying a model extension that no parser could read. Their
    # own section, because "could not parse" describes a parser that ran and
    # failed, while these mostly never got that far — an empty file, a git-LFS
    # stub, a stream that stops mid-way. The distinction is the actionable
    # part: the LFS case is a `git lfs pull` away from scanning fine.
    if unreadable:
        console.print("\n[bold red]⚠️ Could not read:[/bold red]")
        for err in unreadable:
            console.print(f"  - [yellow]{_lit(err['file'])}[/yellow]: {_lit(err['error'])}")
        console.print(
            "\n[dim]These files were not examined, so they carry no risk "
            "verdict. A scan that cannot read an artifact is not a scan that "
            "found it clean.[/dim]"
        )

    # Parse errors only — fetch failures, target errors and unreadable files
    # already printed their own message and don't fit the "Could not parse"
    # framing.
    parse_errors = [
        e for e in results['errors']
        if not e.get('fetch_failure') and not e.get('target_error')
        and not e.get('unreadable')
    ]
    if parse_errors:
        console.print("\n[bold red]⚠️ Errors Encountered:[/bold red]")
        for err in parse_errors:
            console.print(f"  - Could not parse [yellow]{_lit(err['file'])}[/yellow]: {_lit(err['error'])}")
    
    # 3. Save to Disk
    if output is None:
        if format == OutputFormat.JSON:
             output = "sbom.json"
        elif format == OutputFormat.SPDX:
             output = "sbom.spdx.json"
        else:
             output = "aisbom-report.md"

    if format == OutputFormat.JSON:
        sbom_json = build_cyclonedx_json(results, schema_version)

        with open(output, "w") as f:
            f.write(sbom_json)
        
        console.print(f"\n[bold green]✔ Compliance Artifact Generated:[/bold green] {_lit(output)} (CycloneDX v{schema_version})")

        if vex:
            _emit_vex(
                sbom_json=sbom_json,
                artifacts=results['artifacts'],
                dependencies=results.get('dependencies', []),
                output=output,
                vex_format=vex_format,
                baseline_path=vex_baseline,
                schema_version=schema_version,
                osv_enabled=not (
                    no_osv or osv.disabled_by_env() or offline.is_offline()
                ),
            )

        has_content = bool(results.get('artifacts') or results.get('dependencies'))
        if share and has_content:
            do_share = True
            if not share_yes:
                do_share = typer.confirm(
                    "Upload this SBOM to aisbom.io to generate a shareable link?\n"
                    "Data will be public to anyone with the link and expires in 30 days.", 
                    default=False
                )
                if not do_share:
                    console.print("[dim]Share cancelled.[/dim]")

            if do_share:
                with console.status("[cyan]Uploading SBOM to aisbom.io...[/cyan]"):
                    try:
                        # The spliced string, not a fresh output_as_string() —
                        # otherwise the shared SBOM would silently lack the
                        # modelCard the local file has.
                        json_str = sbom_json
                        res = requests.post(
                            "https://aisbom.io/api/sbom-share",
                            data=json_str,
                            headers={
                                "Content-Type": "application/json",
                                "User-Agent": telemetry._build_user_agent()
                            },
                            timeout=15.0
                        )
                        res.raise_for_status()
                        share_url = res.json().get("url")
                        
                        console.print(f"\n[bold green]✔ Share Link Created:[/bold green] [underline cyan]{_lit(share_url)}[/underline cyan]")
                        console.print("[dim]Anyone with this link can view this SBOM. Expires in 30 days.[/dim]")
                        
                        telemetry_threads.append(telemetry.post_event(
                            "cli_share_created",
                            {"has_share_yes": "true" if share_yes else "false"},
                            scan_id=scan_id
                        ))
                    except Exception as e:
                        console.print(f"\n[bold red]✖ Failed to create share link:[/bold red] {_lit(e)}")

    elif format == OutputFormat.SPDX:
        # 3.0 is opt-in. Existing `--format spdx` users keep byte-identical
        # 2.3 output, matching how the CycloneDX path treats 1.5/1.6.
        if spdx_version == "3.0":
            from .spdx3_gen import generate_spdx3_sbom
            spdx_json = generate_spdx3_sbom(results)
        else:
            from .spdx_gen import generate_spdx_sbom
            spdx_json = generate_spdx_sbom(results)
        with open(output, "w") as f:
            f.write(spdx_json)
        console.print(f"\n[bold green]✔ Compliance Artifact Generated:[/bold green] {_lit(output)} (SPDX v{spdx_version})")
    else:
        markdown = _generate_markdown(results)
        with open(output, "w") as f:
            f.write(markdown)
        console.print(f"\n[bold green]✔ Markdown Report Generated:[/bold green] {_lit(output)}")

    # Phase 4.3 — acquisition footer (replaces the previous "Visualize this
    # report" panel). Always shown after a successful scan. Drives recurring
    # engagement with aisbom.io's viewer + advisories pages.
    _render_scan_footer(
        share_url=share_url,
        output_path=output,
        output_format=format,
        share_attempted=share,
    )

    # Signal exit behavior to the user
    if exit_code == 2:
        console.print("[bold red]CRITICAL risks detected.[/bold red] Exiting with code 2 (controlled by --fail-on-risk).")
    elif exit_code == 1:
        console.print("[bold yellow]Errors encountered during scan.[/bold yellow] Exiting with code 1.")

    # Check update status before exiting
    _check_update_status()

    # Flush in-flight telemetry POSTs so events aren't lost on exit.
    _flush_telemetry_threads(telemetry_threads)

    # Non-zero exit codes for CI/CD when high risk or errors are present
    raise typer.Exit(code=exit_code)

@app.command()
def info():
    """
    Display current version and environment info.
    """
    try:
        # CRITICAL FIX: Use "aisbom-cli" (the PyPI package name), not "aisbom" (the folder)
        ver = importlib.metadata.version("aisbom-cli")
    except importlib.metadata.PackageNotFoundError:
        ver = "unknown (dev build)"

    # Phase 4 help-pass: surface telemetry state in `info` so users have one
    # canonical place to confirm whether events are firing on their machine.
    if os.getenv("AISBOM_NO_TELEMETRY"):
        telemetry_state = "opted out via AISBOM_NO_TELEMETRY"
    elif offline.is_offline():
        telemetry_state = "disabled by AISBOM_OFFLINE (no network access)"
    else:
        telemetry_state = "enabled (set AISBOM_NO_TELEMETRY=1 to disable)"

    console.print(Panel(
        f"[bold cyan]AI SBOM[/bold cyan]: AI Software Bill of Materials - The Supply Chain for Artificial Intelligence\n"
        f"[bold]Version:[/bold] {ver}\n"
        f"[bold]License:[/bold] Apache 2.0\n"
        f"[bold]Website:[/bold] https://www.aisbom.io\n"
        f"[bold]Repository:[/bold] https://github.com/Lab700xOrg/aisbom\n"
        f"[bold]Telemetry:[/bold] {telemetry_state}",
        title=" System Info ",
        border_style="magenta",
        expand=False
    ))

@app.command()
def generate_test_artifacts(
    directory: str = typer.Argument(".", help="Directory to generate test files in")
):
    """
    Generates harmless 'mock' artifacts (Malware simulator & License risk) for testing.
    """
    target_path = Path(directory)
    if not target_path.exists():
        target_path.mkdir(parents=True)

    # FIX: Use relative path to hide your username/home folder
    # If it's the current dir, just show "."
    display_path = "." if directory == "." else directory

    console.print(Panel.fit(f"[bold blue]🧪 Generating Test Artifacts in:[/bold blue] {_lit(display_path)}"))
    
    # 1. Create Mock Malware
    mock_malware_path = create_mock_malware_file(target_path)
    console.print(f"  [red]• Created:[/red] {mock_malware_path.name} (Simulates Pickle RCE)")
    
    # 2. Create Mock Legal Risk
    mock_legal_path = create_mock_restricted_file(target_path)
    console.print(f"  [yellow]• Created:[/yellow] {mock_legal_path.name} (Simulates Restrictive License)")
    
    # 3. Create GGUF Risk (New)
    mock_gguf_path = create_mock_gguf(target_path)
    console.print(f"  [yellow]• Created:[/yellow] {mock_gguf_path.name} (Simulates GGUF License Risk)")

    # 4. Create Diff Testing Data (New)
    try:
        demo_old, demo_new = create_demo_diff_sboms(target_path)
        console.print(f"  [cyan]• Created:[/cyan] demo_data/ (Baseline & Drifted SBOMs for 'diff' testing)")
    except Exception as e:
        console.print(f"  [red]• Error creating diff demos:[/red] {e}")

    # 5. Create Broken Migration (The new Linter use case)
    broken_path = create_mock_broken_file(target_path)
    console.print(f"  [magenta]• Created:[/magenta] {broken_path.name} (Safe, but fails weights_only=True)")
    
    console.print("\n[bold green]Done.[/bold green] Now run: [code]aisbom scan .[/code]")


@app.command()
def bypass_scorecard(
    output_dir: str = typer.Option(
        None,
        "--output-dir",
        help="Where to materialize the corpus artifacts (default: a temp dir, discarded).",
    ),
    write: bool = typer.Option(
        False,
        "--write",
        help="Rewrite the committed baseline, raise the floor, and refresh docs/bypass-scorecard.md.",
    ),
    check: bool = typer.Option(
        False,
        "--check",
        help="Release gate: exit 2 if any case scores below tests/corpus/floor.json.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Print the machine-readable result only."),
):
    """
    Scan the pickle-evasion corpus and report what AIsbom catches.

    Regenerates the corpus of publicly-documented scanner bypasses, scans each
    one in both blocklist and strict mode, and prints the scorecard. Artifacts
    are synthesized and only ever disassembled — nothing is executed.

    Use --write after changing detection to refresh the committed baseline.
    """
    from aisbom import corpus

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(output_dir) if output_dir else Path(tmp)
        target.mkdir(parents=True, exist_ok=True)
        try:
            generated = corpus.generate_corpus(target)
        except corpus.CorpusDependencyError as exc:
            console.print(f"[bold red]Cannot build the corpus:[/bold red] {exc}")
            raise typer.Exit(code=1)
        results = corpus.score_corpus(generated)

    if json_output:
        console.print_json(json.dumps(results))
        return

    table = Table(title="Pickle-evasion bypass scorecard", show_lines=False)
    table.add_column("Case", style="cyan", no_wrap=True)
    table.add_column("Evasion class", style="white")
    table.add_column("Blocklist")
    table.add_column("Strict")

    styles = {
        "detected": "[green]detected[/green]",
        "clean": "[green]clean[/green]",
        "partial": "[yellow]partial[/yellow]",
        "missed": "[red]missed[/red]",
        "false-positive": "[red]false positive[/red]",
    }
    for case in corpus.CASES:
        row = results["cases"][case.id]
        table.add_row(
            case.id,
            case.evasion_class,
            styles[row["blocklist"]],
            styles[row["strict"]],
        )
    console.print(table)

    evasions = [c for c in corpus.CASES if not corpus.is_control(c)]
    caught = sum(
        1
        for c in evasions
        if results["cases"][c.id]["blocklist"] == "detected"
        or results["cases"][c.id]["strict"] == "detected"
    )
    console.print(
        f"\n[bold]{caught}/{len(evasions)}[/bold] evasion cases caught in at least one mode."
    )

    repo_root = Path(__file__).resolve().parent.parent
    baseline_path = repo_root / "tests" / "corpus" / "baseline.json"
    floor_path = repo_root / "tests" / "corpus" / "floor.json"
    doc_path = repo_root / "docs" / "bypass-scorecard.md"

    if write:
        existing_floor = json.loads(floor_path.read_text()) if floor_path.exists() else None
        floor = corpus.merge_floor(results, existing_floor)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        doc_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(corpus.render_baseline(results))
        floor_path.write_text(corpus.render_floor(floor))
        doc_path.write_text(corpus.render_markdown(results))
        console.print(f"[green]Wrote[/green] {baseline_path}")
        console.print(f"[green]Wrote[/green] {floor_path}")
        console.print(f"[green]Wrote[/green] {doc_path}")

    if check:
        if not floor_path.exists():
            console.print(f"[bold red]No floor to check against:[/bold red] {floor_path} is missing.")
            raise typer.Exit(code=2)
        regressions = corpus.check_floor(results, json.loads(floor_path.read_text()))
        if regressions:
            console.print(
                "\n[bold red]Detection regressed below the committed floor.[/bold red]"
            )
            for item in regressions:
                console.print(
                    f"  [red]•[/red] {item['case']} ({item['mode']}): "
                    f"was [green]{item['floor']}[/green], now [red]{item['current']}[/red]"
                )
            console.print(
                "\nThis gate does not accept regeneration. Either restore detection, or "
                "edit tests/corpus/floor.json by hand so the downgrade is reviewed."
            )
            raise typer.Exit(code=2)
        console.print("\n[green]Scorecard gate passed[/green] — no case below the floor.")


def _scan_whole_target(
    target: str,
    *,
    strict: bool,
    no_hf_lookup: bool,
    progress: Console,
    telemetry_threads: list,
    refusal: str,
    consequence: str,
) -> dict:
    """Scan TARGET for a command that builds a document from the result, and
    exit 1 unless every file was read.

    A fetch or parse failure is recorded in ``results["errors"]`` and the scan
    returns normally. A document built from what survived would silently
    describe a release missing the file that failed, so `score` and `comply`
    refuse it, as `scan` already exits 1 on the same errors.

    The enrichment `scan` applies runs here too, so the document describes the
    file a scan would have written.
    """
    progress.print(
        Panel.fit(f"🚀 [bold cyan]AIsbom[/bold cyan] Scanning: [underline]{_lit(target)}[/underline]")
    )
    try:
        scanner = DeepScanner(target, strict_mode=strict, lint=False)
        _note_target_rewrite(scanner)
        with progress.status("[cyan]Scanning...[/cyan]"):
            results = scanner.scan()
    except Exception as exc:
        console.print(f"[bold red]✖ Scan failed:[/bold red] {_lit(exc)}")
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    if results.get("errors"):
        console.print(
            f"[bold red]✖ {refusal}[/bold red] — "
            f"{len(results['errors'])} target(s) could not be read:"
        )
        for err in results["errors"]:
            console.print(
                f"  [red]•[/red] {_lit(err.get('file', '?'))}: {_lit(err.get('error', '?'))}"
            )
        console.print(f"\n[dim]{consequence}[/dim]")
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    _warn_unparsed_requirements(results)
    _resolve_dependency_licenses(results, progress)
    _match_local_model_cards(results, target, no_hf_lookup, progress)
    return results


def _render_score_footer() -> None:
    """Print the post-score footer, mirroring `scan`'s "Next steps" panel.

    Deliberately does *not* sell the gaps back to the user. Almost everything
    the plan asks for — `--vex`, a local re-scan, `hf://` metadata — is a free
    CLI action, so framing the gap list as a reason to buy would be both a dark
    pattern and inaccurate. What the platform genuinely adds over a one-shot
    grade is the trend across scans, which is what this points at.
    """
    console.print(Panel(
        "📈 [bold]Track this score across scans:[/bold]\n"
        f"   [underline cyan]{_attribution_ref('https://app.aisbom.io')}[/underline cyan]\n"
        f"📰 [bold]Latest model advisories:[/bold] "
        f"[underline cyan]{_attribution_ref('https://aisbom.io/advisories')}[/underline cyan]",
        title=" Next steps ",
        border_style="blue",
        expand=False,
    ))


def _grade_style(grade: str) -> str:
    return {
        "A": "bold green", "B": "green", "C": "yellow",
        "D": "bold yellow", "F": "bold red",
    }.get(grade, "white")


def _score_style(value: float) -> str:
    if value >= 85:
        return "green"
    if value >= 55:
        return "yellow"
    return "red"


@app.command()
def score(
    target: str = typer.Argument(
        "sbom.json",
        help=(
            "A CycloneDX SBOM to grade, or a scan target to scan and then grade "
            "(directory, hf:// slug, or HTTP(S) URL)."
        ),
    ),
    fail_under: float = typer.Option(
        None,
        "--fail-under",
        help="Exit with code 2 if the overall score is below this threshold (CI gate).",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Print the machine-readable result only."
    ),
    vex_file: str = typer.Option(
        None,
        "--vex",
        help=(
            "A VEX document to credit for the VEX dimension. Defaults to the "
            "files `scan --vex` writes next to the SBOM."
        ),
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        help="List every affected component under each improvement, not just a count.",
    ),
    strict: bool = typer.Option(
        False, help="Use strict allowlisting mode when TARGET is a scan target."
    ),
    no_hf_lookup: bool = typer.Option(
        False,
        "--no-hf-lookup",
        help=(
            "When TARGET is a directory, do not ask huggingface.co for the model "
            "card of local model files matched to their repo. "
            "AISBOM_NO_HF_LOOKUP=1 does the same."
        ),
    ),
    offline_mode: bool = typer.Option(
        False,
        "--offline",
        help=(
            "Make no network access of any kind (no PyPI license lookup, no "
            "Hugging Face model-card lookup, no telemetry, no update check); "
            "remote targets are refused. AISBOM_OFFLINE=1 does the same."
        ),
    ),
):
    """
    Grade an AIBOM for completeness and quality.

    Scores a CycloneDX document across seven dimensions — component identity,
    checksums, licenses, model-card coverage, dataset provenance, VEX presence
    and document provenance — and names the specific gaps behind each one.
    Use --fail-under to gate CI on the result.
    """
    offline.enable(offline_mode)
    if not offline.is_offline():
        t = threading.Thread(target=run_version_check_wrapper, daemon=True)
        t.start()
    _refuse_remote_target_offline(target)

    scan_id = uuid.uuid4().hex
    telemetry_threads: list[threading.Thread | None] = [_maybe_emit_install_event()]

    path = Path(target)
    sbom_path: Path | None = None

    if path.is_file():
        # An existing file is graded as-is. Its siblings are where `scan --vex`
        # would have put the VEX documents, so they are discoverable from here.
        try:
            doc = score_mod.load_sbom(path)
        except score_mod.ScoreInputError as exc:
            console.print(f"[bold red]✖ {_lit(exc)}[/bold red]")
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)
        sbom_path = path
    elif path.is_dir() or _classify_target(target) in ("huggingface", "https", "http"):
        # A scan target: produce the document, then grade what was produced.
        # Built through the same `build_cyclonedx_json` that `scan` writes, so
        # the grade describes exactly the file a scan would have handed over.
        #
        # Under --json the scan chrome goes to stderr: the flag promises the
        # machine-readable result *only*, so a progress panel on stdout would
        # make `aisbom score <dir> --json | jq` fail on the first line.
        progress = err_console if json_output else console
        results = _scan_whole_target(
            target,
            strict=strict,
            no_hf_lookup=no_hf_lookup,
            progress=progress,
            telemetry_threads=telemetry_threads,
            refusal="Refusing to score a partial scan",
            consequence=(
                "A grade computed from only the artifacts that scanned "
                "would overstate the document's completeness."
            ),
        )
        doc = json.loads(build_cyclonedx_json(results, "1.7"))
    else:
        console.print(
            f"[bold red]✖ Cannot score[/bold red] {_lit(target)}: not an existing file, "
            "a directory, an hf:// slug or an HTTP(S) URL."
        )
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    if vex_file:
        vex_documents = [Path(vex_file)]
        if not vex_documents[0].is_file():
            console.print(f"[bold red]✖ VEX document not found:[/bold red] {_lit(vex_file)}")
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)
    else:
        vex_documents = score_mod.discover_vex(sbom_path)

    report = score_mod.score_sbom(doc, vex_documents=vex_documents)

    telemetry_threads.append(telemetry.post_event(
        "cli_score",
        {"grade": report.grade, "models": str(report.model_count)},
        scan_id=scan_id,
    ))

    if json_output:
        console.print_json(json.dumps(report.to_dict()), ensure_ascii=True)
        _flush_telemetry_threads(telemetry_threads)
        if fail_under is not None and report.overall < fail_under:
            raise typer.Exit(code=2)
        return

    grade_style = _grade_style(report.grade)
    console.print(Panel.fit(
        f"[{grade_style}]{report.grade}[/{grade_style}]  "
        f"[bold]{report.overall:.1f}[/bold]/100\n"
        f"[dim]{report.component_count} component(s), "
        f"{report.model_count} model(s), CycloneDX {_lit(report.spec_version or '?')}[/dim]",
        title="AIBOM completeness",
    ))

    table = Table(title="Score by dimension", show_lines=False)
    table.add_column("Dimension", style="cyan", no_wrap=True)
    table.add_column("Weight", justify="right", style="dim")
    table.add_column("Score", justify="right")
    for dim in report.dimensions:
        style = _score_style(dim.score)
        table.add_row(
            dim.label, str(dim.weight), f"[{style}]{dim.score:.0f}[/{style}]"
        )
    console.print(table)

    # Ranked by points recoverable rather than listed by dimension. A flat list
    # gives a one-flag ten-point VEX fix the same weight as a sub-point missing
    # version string, and repeats an identical remedy once per component — on a
    # 50-model scan that is ~150 lines nobody reads. Per-component detail is
    # still available under --verbose, and always in --json.
    plan = report.improvement_plan()
    if plan:
        console.print(
            f"\n[bold]How to improve[/bold] "
            f"[dim]({report.overall:.1f} → {report.potential:.1f} possible)[/dim]"
        )
        for dim in plan:
            console.print(
                f"  [green]{'+' + format(dim.points_recoverable, '.1f'):>6}[/green]  "
                f"[bold]{dim.label}[/bold]"
                + (f" [dim]— {_lit(dim.summary)}[/dim]" if dim.summary else "")
            )
            if dim.remediation:
                console.print(f"         [cyan]→[/cyan] {_lit(dim.remediation)}")
            if verbose:
                for gap in dim.gaps:
                    console.print(f"           [dim]•[/dim] [dim]{_lit(gap)}[/dim]")
        if not verbose and any(len(d.gaps) > 1 for d in plan):
            console.print(
                "\n[dim]Re-run with --verbose to list every affected component, "
                "or --json for the full breakdown.[/dim]"
            )
    else:
        console.print("\n[green]No gaps found — every dimension is complete.[/green]")

    _render_score_footer()

    if fail_under is not None and report.overall < fail_under:
        console.print(
            f"\n[bold red]FAILURE: score {report.overall:.1f} is below the "
            f"--fail-under threshold of {fail_under:.1f}.[/bold red]"
        )
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=2)

    _check_update_status()
    _flush_telemetry_threads(telemetry_threads)


class ComplyFramework(str, Enum):
    EU_AI_ACT = "eu-ai-act"
    FDA = "fda"


def _lookup_end_of_support(dependencies: list, opted_out: bool) -> tuple[dict, str | None]:
    """endoflife.date answers keyed by dependency bom-ref, for exact pins only,
    and a README note saying why the lookup did not run or what failed.
    Never raises."""
    if offline.is_offline():
        return {}, "skipped (--offline)"
    if opted_out or eol.disabled_by_env():
        return {}, "skipped (--no-eol-lookup)"
    targets = comply_mod.eol_targets(dependencies)
    if not targets:
        return {}, None
    result = eol.lookup_end_of_support([(name, version) for _, name, version in targets])
    if result.error:
        console.print(f"[yellow]⚠ {_lit(result.error)}; those components stay TODO.[/yellow]",
                      highlight=False)
    answers = {
        ref: result.answers[(name, version)]
        for ref, name, version in targets
        if (name, version) in result.answers
    }
    return answers, result.error


def _lookup_known_exploited(statements: list, opted_out: bool
                            ) -> tuple[dict | None, str | None, str | None]:
    """``(kev_added, catalog_version, note)`` for the FDA pack's dependency CVEs.

    ``kev_added`` is None when the lookup did not run or failed, so the pack
    marks the column TODO rather than claiming no CVE is listed. No request
    is made when there is no CVE to match. Never raises."""
    if offline.is_offline():
        return None, None, "skipped (--offline)"
    if opted_out or kev.disabled_by_env():
        return None, None, "skipped (--no-kev-lookup)"
    ids = comply_mod.kev_cve_ids(statements)
    if not ids:
        return {}, None, None
    result = kev.lookup_known_exploited(ids)
    if result.error:
        console.print(f"[yellow]⚠ {_lit(result.error)}; the CISA KEV column stays TODO.[/yellow]",
                      highlight=False)
        return None, None, result.error
    return result.added, result.catalog_version, None


@app.command()
def comply(
    target: str = typer.Argument(
        ..., help="What to scan: a directory, a model file, an hf:// slug, or an HTTP(S) URL."
    ),
    framework: ComplyFramework = typer.Option(
        ...,
        "--framework",
        case_sensitive=False,
        help=(
            "eu-ai-act: Annex XI technical documentation + Article 53 training-content "
            "summary. fda: §524B SBOM, VEX and component support table."
        ),
    ),
    output_dir: str | None = typer.Option(
        None,
        "--output-dir",
        help="Folder to write the pack into. Defaults to ./aisbom-comply-<framework>.",
    ),
    strict: bool = typer.Option(
        False, help="Enable strict allowlisting mode (flags any unknown imports)."
    ),
    no_osv: bool = typer.Option(
        False,
        "--no-osv",
        help=(
            "For --framework fda, do not query OSV (api.osv.dev) for CVEs affecting "
            "exact requirements.txt pins. AISBOM_NO_OSV=1 does the same."
        ),
    ),
    no_hf_lookup: bool = typer.Option(
        False,
        "--no-hf-lookup",
        help=(
            "When TARGET is a directory, do not ask huggingface.co for the model "
            "card of local model files matched to their repo. "
            "AISBOM_NO_HF_LOOKUP=1 does the same."
        ),
    ),
    no_eol_lookup: bool = typer.Option(
        False,
        "--no-eol-lookup",
        help=(
            "For --framework fda, do not ask endoflife.date for the end-of-support "
            "date of each pinned dependency (sends package names only). "
            "AISBOM_NO_EOL_LOOKUP=1 does the same."
        ),
    ),
    no_kev_lookup: bool = typer.Option(
        False,
        "--no-kev-lookup",
        help=(
            "For --framework fda, do not download CISA's Known Exploited "
            "Vulnerabilities catalogue to mark dependency CVEs (sends nothing "
            "about your project). AISBOM_NO_KEV_LOOKUP=1 does the same."
        ),
    ),
    offline_mode: bool = typer.Option(
        False,
        "--offline",
        help=(
            "Make no network access of any kind; remote targets are refused. "
            "AISBOM_OFFLINE=1 does the same."
        ),
    ),
    answers_file: str | None = typer.Option(
        None,
        "--answers",
        help=(
            "YAML file of your answers, keyed by field id (see docs/comply.md), "
            "that fills the pack's TODO fields on every run. Answers are tagged "
            "provider-supplied and never replace a value the scan read."
        ),
    ),
    write_answers_template: str | None = typer.Option(
        None,
        "--write-answers-template",
        help=(
            "Also write a starter answers file to this path, listing every field "
            "id and the scanned components. Refuses to overwrite an existing file."
        ),
    ),
):
    """
    Generate a regulator-facing documentation pack pre-filled from a scan.

    Fields are filled only from what the scan read, each tagged with its
    source; everything else is left as a TODO for the provider, or filled
    from your --answers file. The pack describes files, not your
    organisation, and is not legal advice.
    """
    offline.enable(offline_mode)
    if not offline.is_offline():
        t = threading.Thread(target=run_version_check_wrapper, daemon=True)
        t.start()
    _refuse_remote_target_offline(target)

    scan_id = uuid.uuid4().hex
    telemetry_threads: list[threading.Thread | None] = [_maybe_emit_install_event()]

    if _classify_target(target) == "local" and not Path(target).exists():
        console.print(
            f"[bold red]✖ Cannot build a pack from[/bold red] {_lit(target)}: not an existing "
            "file or directory, an hf:// slug or an HTTP(S) URL."
        )
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    # Check the provider's files before spending a scan on them. Neither may
    # be a file the pack is about to write: the run would overwrite the
    # answers, or clobber a pack file with the template.
    out = Path(output_dir or f"aisbom-comply-{framework.value}")
    pack_files = {(out / name).resolve(): name for name in _comply_pack_files(framework)}
    for flag, path in (("--answers", answers_file),
                       ("--write-answers-template", write_answers_template)):
        if path and Path(path).resolve() in pack_files:
            console.print(
                f"[bold red]✖ {flag} {_lit(path)}[/bold red] is the pack's own "
                f"{pack_files[Path(path).resolve()]}, which this run writes. "
                "Choose a path outside the pack's files."
            )
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)

    answers = None
    if answers_file:
        try:
            answers = comply_mod.load_answers(Path(answers_file).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            console.print(f"[bold red]✖ Cannot read answers file[/bold red] {_lit(answers_file)}: {_lit(exc)}")
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)
        except comply_mod.AnswersError as exc:
            console.print(f"[bold red]✖ Answers file[/bold red] {_lit(answers_file)} [bold red]cannot be used:[/bold red]")
            for problem in exc.problems:
                console.print(f"  • {_plain(problem)}", markup=False, highlight=False)
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)
        for where, word in comply_mod.verdict_words_in(answers):
            console.print(
                f"[yellow]⚠ {_lit(where)} uses \"{_lit(word)}\". It is written as you gave it, "
                "but reads as a regulatory verdict; consider describing what you did "
                "instead.[/yellow]",
                highlight=False,
            )
    if write_answers_template and Path(write_answers_template).exists():
        console.print(
            f"[bold red]✖ Not overwriting[/bold red] {_lit(write_answers_template)}: it already "
            "exists and may hold your answers. Choose another path."
        )
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    results = _scan_whole_target(
        target,
        strict=strict,
        no_hf_lookup=no_hf_lookup,
        progress=console,
        telemetry_threads=telemetry_threads,
        refusal="Refusing to build a pack from a partial scan",
        consequence=(
            "Documentation built from only the files that scanned would "
            "describe a release that is missing the ones that failed."
        ),
    )
    sbom_json = build_cyclonedx_json(results, "1.7")
    doc = json.loads(sbom_json)

    out.mkdir(parents=True, exist_ok=True)
    sbom_path = out / comply_mod.SBOM_FILE
    sbom_path.write_text(sbom_json)

    vex_names: list[str] = []
    if framework == ComplyFramework.FDA:
        vex_names = [Path(p).name for p in _vex_paths(str(sbom_path))]
        statements = _emit_vex(
            sbom_json=sbom_json,
            artifacts=results["artifacts"],
            dependencies=results.get("dependencies", []),
            output=str(sbom_path),
            vex_format=VexFormat.BOTH,
            baseline_path=None,
            schema_version="1.7",
            osv_enabled=not (no_osv or osv.disabled_by_env() or offline.is_offline()),
        )
        eol_answers, eol_note = _lookup_end_of_support(
            results.get("dependencies", []), no_eol_lookup)
        kev_added, kev_catalog_version, kev_note = _lookup_known_exploited(
            statements, no_kev_lookup)
        pack = comply_mod.build_fda_pack(
            doc,
            target=target,
            vex_statements=statements,
            vex_files=vex_names,
            answers=answers,
            eol_answers=eol_answers,
            eol_note=eol_note,
            kev_added=kev_added,
            kev_catalog_version=kev_catalog_version,
            kev_note=kev_note,
        )
        title = "FDA §524B pack"
        for entry in comply_mod.unmatched_component_answers(doc, answers or comply_mod.Answers()):
            console.print(
                f"[yellow]⚠ Answers entry ({_lit(entry)}) matches no component in this scan; "
                "its support data was not used.[/yellow]",
                highlight=False,
            )
    else:
        pack = comply_mod.build_eu_ai_act_pack(doc, target=target, answers=answers)
        title = "EU AI Act pack"

    for name, content in pack.items():
        (out / name).write_text(content, errors="backslashreplace")

    written = sorted([comply_mod.SBOM_FILE, *vex_names, *pack])
    console.print(f"\n[bold green]✔ {title} written to[/bold green] {_lit(out)}/")
    for name in written:
        console.print(f"  [dim]•[/dim] {name}")
    if write_answers_template:
        # Exclusive create: a file that appeared during the scan is not ours
        # to overwrite either.
        try:
            with open(write_answers_template, "x", encoding="utf-8",
                      errors="backslashreplace") as fh:
                fh.write(comply_mod.answers_template(doc))
        except FileExistsError:
            console.print(
                f"[bold red]✖ Not overwriting[/bold red] {_lit(write_answers_template)}: it "
                "appeared while the pack was being built. The pack is written; "
                "rerun with another template path."
            )
            _flush_telemetry_threads(telemetry_threads)
            raise typer.Exit(code=1)
        console.print(
            f"[bold green]✔ Answers template written to[/bold green] {_lit(write_answers_template)}. "
            "Fill it in and pass it back with --answers."
        )
    console.print(
        f"\n[dim]Start with {_lit(out / comply_mod.README_FILE)}. Every "
        f"'{comply_mod.TODO}' field needs your input, and pre-filled values "
        "should be checked before use. This is not legal advice.[/dim]"
    )
    if not (answers_file or write_answers_template):
        console.print(
            "[dim]To answer the TODOs once and keep them across runs, rerun with "
            "--write-answers-template comply.yaml, fill it in, then pass "
            "--answers comply.yaml.[/dim]"
        )

    telemetry_threads.append(telemetry.post_event(
        "cli_comply", {"framework": framework.value}, scan_id=scan_id,
    ))
    _check_update_status()
    _flush_telemetry_threads(telemetry_threads)


@app.command()
def diff(
    old_file: str = typer.Argument(..., help="Path to baseline SBOM (JSON)"),
    new_file: str = typer.Argument(..., help="Path to new SBOM (JSON)"),
    fail_on_risk_increase: bool = typer.Option(True, help="Exit with code 1 if risk increases or hashes drift")
):
    """
    Compare two SBOM files (CycloneDX JSON) and detect drift in risks, licenses, dependencies, or model hashes.
    """
    # Start background check
    t = threading.Thread(target=run_version_check_wrapper, daemon=True)
    t.start()

    # Telemetry: per-invocation scan_id groups events into one GA4 session.
    scan_id = uuid.uuid4().hex
    telemetry_threads: list[threading.Thread | None] = [
        _maybe_emit_install_event(),
    ]

    path_old = Path(old_file)
    path_new = Path(new_file)

    if not path_old.exists() or not path_new.exists():
        console.print("[bold red]Error:[/bold red] One or both files do not exist.")
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    try:
        differ = SBOMDiff(path_old, path_new)
        result = differ.compare()
    except Exception as e:
        console.print(f"[bold red]Error parsing SBOMs:[/bold red] {_lit(e)}")
        telemetry_threads.append(telemetry.post_event(
            "cli_error",
            {"command": "diff", "error_type": type(e).__name__},
            scan_id=scan_id,
        ))
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    # Telemetry: comparison succeeded; fire cli_diff with drift signal.
    has_drift = bool(result.added or result.removed or result.changed)
    telemetry_threads.append(telemetry.post_event(
        "cli_diff",
        {"has_drift": "true" if has_drift else "false"},
        scan_id=scan_id,
    ))

    console.print(Panel.fit(f"[bold cyan]Comparing[/bold cyan] {_lit(path_old.name)} -> {_lit(path_new.name)}"))

    table = Table(title="Drift Analysis")
    table.add_column("Component", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("Change", style="yellow")
    table.add_column("Security Risk", style="bold red")
    table.add_column("Legal Risk", style="yellow")
    table.add_column("Details", style="white")

    # Added
    for item in result.added:
        risk = differ._get_risk(item)
        lic = differ._get_license(item)
        legal_stat = differ._get_legal_status(item)
        
        sec_style = "bold red" if risk == "CRITICAL" else "green"
        legal_style = "bold red" if legal_stat == "LEGAL RISK" else "green"
        
        table.add_row(
            _lit(item['name']), "Added", "NEW",
            f"[{sec_style}]{_lit(risk)}[/{sec_style}]",
            f"[{legal_style}]{_lit(legal_stat)}[/{legal_style}]",
            f"Lic: {_lit(lic)}",
        )

    # Removed
    for item in result.removed:
        table.add_row(_lit(item['name']), "Removed", "DELETED", "-", "-", "")

    # Changed
    for change in result.changed:
        details = []
        sec_risk_disp = "-"
        legal_risk_disp = "-"
        
        if change.risk_diff:
            old_r, new_r = change.risk_diff
            style = "bold red" if new_r == "CRITICAL" else "yellow"
            sec_risk_disp = f"{_lit(old_r)} -> [{style}]{_lit(new_r)}[/{style}]"
        
        if change.legal_status_diff:
            old_s, new_s = change.legal_status_diff
            style = "bold red" if new_s == "LEGAL RISK" else "green"
            legal_risk_disp = f"{_lit(old_s)} -> [{style}]{_lit(new_s)}[/{style}]"
        
        # If license text changed but status didn't, still allow DETAILS to show the text change
        # But ensure 'Legal Risk' column reflects current status if not drifted
        if not change.legal_status_diff and change.license_diff:
             # Just show current status
             # We need to re-fetch current status to show it, or leave it blank/dash if not drifted?
             # User implies they want to assess risk. If it's a diff, we usually show what changed.
             # If status is stuck at "LEGAL RISK" -> "LEGAL RISK" but license changed, we should probably show that?
             # For now, if no status diff, we leave it as "-" to indicate STABLE risk level, but details show the change.
             pass

        if change.renamed_from:
            # Same bytes under a new name, matched by SHA-256. Informational:
            # a rename alone never fails the diff.
            details.append(f"from: {_lit(change.renamed_from)}")

        if change.license_diff:
            old_l, new_l = change.license_diff
            details.append(f"Lic: {_lit(old_l)} -> {_lit(new_l)}")
            
        if change.version_diff:
            old_v, new_v = change.version_diff
            details.append(f"Ver: {_lit(old_v)} -> {_lit(new_v)}")
            
        if change.hash_diff:
            old_h, new_h = change.hash_diff
            details.append(f"Hash: {_lit(old_h[:8])}... -> [red]{_lit(new_h[:8])}...[/red]")
            # If hash drifted, this is an Integrity Failure regardless of scanner score
            if sec_risk_disp == "-":
                sec_risk_disp = "[bold red]INTEGRITY FAIL[/bold red]"
            else:
                # If risk ALSO increased, append it
                sec_risk_disp += "\n[bold red]INTEGRITY FAIL[/bold red]"
        
        only_renamed = change.renamed_from and not (
            change.version_diff or change.hash_diff or change.risk_diff
            or change.legal_status_diff or change.license_diff
        )
        table.add_row(
            _lit(change.name),
            "Renamed" if change.renamed_from else "Modified",
            "RENAMED" if only_renamed else "DRIFT",
            sec_risk_disp,
            legal_risk_disp,
            ", ".join(details),
        )

    if result.added or result.removed or result.changed:
        console.print(table)
    else:
        console.print("[green]No changes detected.[/green]")

    if fail_on_risk_increase and (result.risk_increased or result.hash_drifted):
        console.print("\n[bold red]FAILURE: Critical risk increase or hash drift detected![/bold red]")
        _flush_telemetry_threads(telemetry_threads)
        raise typer.Exit(code=1)

    console.print("\n[bold green]Success: No critical regression detected.[/bold green]")

    _check_update_status()
    _flush_telemetry_threads(telemetry_threads)

if __name__ == "__main__":
    app()

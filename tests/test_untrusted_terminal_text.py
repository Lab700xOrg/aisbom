"""Text read from the scanned target is printed literally and never stops a run.

File names, licenses, threat names and parser messages come from whoever made
the target. The terminal output is rendered before the SBOM is written, so a
value the renderer rejects used to end the run with no document and exit 1,
whatever else the scan had found.
"""

import json
import os
import pickle
import struct
import sys

import pytest
from typer.testing import CliRunner

from aisbom import cli as cli_mod
from aisbom.cli import _details_preview, _generate_markdown, _lit, app
from aisbom.scanner import DeepScanner

runner = CliRunner()

EVIL = b"cos\nsystem\n(S'true'\ntR."
TENSOR = {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}

FORMATS = {
    "cdx16": ["--format", "json"],
    "cdx17": ["--format", "json", "--schema-version", "1.7"],
    "vex": ["--format", "json", "--vex"],
    "spdx23": ["--format", "spdx"],
    "spdx30": ["--format", "spdx", "--spdx-version", "3.0"],
    "markdown": ["--format", "markdown"],
}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setenv("AISBOM_OFFLINE", "1")


def _safetensors(header) -> bytes:
    blob = json.dumps(header).encode()
    return struct.pack("<Q", len(blob)) + blob + b"\0" * 4


def _licensed(value) -> bytes:
    return _safetensors({"__metadata__": {"license": value}, "x": TENSOR})


def _nested_metadata(depth: int) -> bytes:
    inner = '{"k":' * depth + "1" + "}" * depth
    blob = ('{"__metadata__":{"license":"mit","n":' + inner + '},"x":'
            + json.dumps(TENSOR) + "}").encode()
    return struct.pack("<Q", len(blob)) + blob + b"\0" * 4


# relative path -> bytes, each beside (or itself being) a CRITICAL pickle.
HOSTILE = {
    "path closing tag": {"[/x].pkl": EVIL},
    "path closing tag, no extension clash": {"a [/bold]/x.pkl": EVIL},
    "unreadable path": {"[/b].safetensors": b"junkjunkjunkjunk"},
    "path with newline": {"a\n::stop-commands::x\n.pkl": EVIL},
    "path with escape code": {"a\x1b[2Jb.pkl": EVIL},
    "path ending in a backslash": {"d\\/x.pkl": EVIL, "x.pkl\\.pkl": EVIL},
    "license closing tag": {"m.safetensors": _licensed("agpl [/bogus]")},
    "license surrogate": {"m.safetensors": _licensed("agpl \ud800")},
    "license trailing backslash": {"m.safetensors": _licensed("agpl \\")},
    "huge shape": {"m.safetensors": _safetensors(
        {"x": dict(TENSOR, shape=[10**3000, 10**3000])})},
    "huge total": {"m.safetensors": _safetensors(
        {"x": dict(TENSOR, shape=[10**4299]), "y": dict(TENSOR, shape=[9 * 10**4299])})},
    "nested metadata": {"m.safetensors": _nested_metadata(900)},
    "bad requirements": {"[/r]/requirements.txt": b"\xff\xfe\xff"},
}


def _build(root, files):
    root.mkdir()
    (root / "evil.pkl").write_bytes(EVIL)
    for rel, blob in files.items():
        path = root / rel
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
        except OSError:
            pytest.skip("this filesystem cannot store the name")


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("case", HOSTILE)
def test_critical_still_exits_2_and_the_document_is_written(tmp_path, case, fmt):
    _build(tmp_path / "t", HOSTILE[case])
    out = tmp_path / "out.json"
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), *FORMATS[fmt], "--output", str(out)])
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2
    assert out.stat().st_size > 0
    assert "evil.pkl" in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("case", HOSTILE)
def test_no_line_of_output_is_an_actions_command(tmp_path, case):
    _build(tmp_path / "t", HOSTILE[case])
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), "--output", str(tmp_path / "o.json")])
    assert "\x1b[2J" not in result.output
    assert not any(line.lstrip().startswith("::") for line in result.output.splitlines())


@pytest.mark.parametrize("command", ["comply-eu", "comply-fda", "score", "score-json"])
@pytest.mark.parametrize("case", HOSTILE)
def test_comply_and_score_do_not_crash(tmp_path, case, command):
    _build(tmp_path / "t", HOSTILE[case])
    target = str(tmp_path / "t")
    args = {
        "comply-eu": ["comply", target, "--framework", "eu-ai-act", "--output-dir", str(tmp_path / "p")],
        "comply-fda": ["comply", target, "--framework", "fda", "--output-dir", str(tmp_path / "p")],
        "score": ["score", target, "--verbose"],
        "score-json": ["score", target, "--json"],
    }[command]
    result = runner.invoke(app, args)
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == (
        1 if case in ("unreadable path", "bad requirements")
        and DeepScanner(target).scan()["errors"] else 0), result.output


def _sbom(path, name, risk, legal, sha="a" * 64):
    path.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{
            "type": "machine-learning-model", "name": name, "version": "1",
            "hashes": [{"alg": "SHA-256", "content": sha}],
            "description": f"Risk: {risk} | Framework: X | Legal: {legal} | License: {legal}",
        }]}))
    return str(path)


@pytest.mark.parametrize("text", ["[/x]", "\ud800", "a\\", "[red]y"])
@pytest.mark.parametrize("shape", ["added", "removed", "changed", "renamed"])
def test_diff_does_not_crash(tmp_path, text, shape):
    old = _sbom(tmp_path / "o.json", text if shape != "added" else "other", "LOW", "PASS")
    new_sha = "a" * 64 if shape == "renamed" else "b" * 64
    name = {"changed": text, "renamed": "new " + text, "added": text}.get(shape, "other")
    new = _sbom(tmp_path / "n.json", name, "LOW" + text, "LEGAL RISK " + text, new_sha)
    result = runner.invoke(app, ["diff", old, new])
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)


def test_a_target_whose_own_path_is_markup(tmp_path):
    _build(tmp_path / "[", {"b].pkl": EVIL})
    out = tmp_path / "[" / "o].json"
    result = runner.invoke(app, ["scan", str(tmp_path / "["), "--output", str(out)])
    assert result.exit_code == 2 and out.exists()


def test_missing_target_path_is_markup(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path / "[" / "gone]")])
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert "/gone]" in result.output.replace("\n", "")


def test_style_tags_in_a_name_are_shown_not_applied(tmp_path):
    """A name must not be able to blank itself out of the table."""
    _build(tmp_path / "t", {"[black]a.pkl": EVIL})
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), "--output", str(tmp_path / "o.json")])
    assert "[black]" in result.output


def test_emoji_codes_in_a_name_are_shown_as_written(tmp_path):
    _build(tmp_path / "t", {":bomb:.pkl": EVIL})
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), "--output", str(tmp_path / "o.json")])
    assert ":bomb:" in result.output


@pytest.mark.skipif(sys.platform != "linux", reason="needs a filesystem that keeps raw bytes")
@pytest.mark.parametrize("fmt", FORMATS)
def test_non_utf8_filename(tmp_path, fmt):
    _build(tmp_path / "t", {})
    with open(os.fsencode(tmp_path / "t") + b"/a\xff.pkl", "wb") as fh:
        fh.write(EVIL)
    out = tmp_path / "o.json"
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), *FORMATS[fmt], "--output", str(out)])
    assert result.exit_code == 2 and out.stat().st_size > 0


def test_threat_text_from_the_scanner_is_literal(tmp_path, monkeypatch):
    """Whatever a detector puts in the label, including a file's own symbols."""
    _build(tmp_path / "t", {})
    real = DeepScanner.scan

    def scan(self):
        results = real(self)
        results["artifacts"][0]["risk_level"] = "CRITICAL (RCE: [/x] \ud800)"
        results["artifacts"][0]["framework"] = "[/y]"
        results["artifacts"][0]["details"] = {
            "lint_report": [{"msg": "[/m] \ud800", "hint": "[/h]"}]}
        return results

    monkeypatch.setattr(DeepScanner, "scan", scan)
    out = tmp_path / "o.json"
    result = runner.invoke(
        app, ["scan", str(tmp_path / "t"), "--lint", "--output", str(out)])
    assert result.exit_code == 2 and out.exists(), repr(result.exception)


def test_fetch_failure_message_is_literal(tmp_path, monkeypatch):
    def scan(self):
        return {"artifacts": [], "dependencies": [], "errors": [{
            "file": "https://h/[/x].pkl", "error": "e", "fetch_failure": True,
            "exception": ConnectionError("no")}]}

    monkeypatch.setattr(DeepScanner, "scan", scan)
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--output", str(tmp_path / "o.json")])
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("raw,shown", [
    ("plain name (v1) é 模型 👩‍🔬.pt", "plain name (v1) é 模型 👩‍🔬.pt"),
    ("a\nb\tc\r", "a\\nb\\tc\\r"),
    ("\x1b[0m", "\\x1b[0m"),
    ("\x9b1m", "\\x9b1m"),
    ("\ud800", "\\ud800"),
    (" x‮y", "\\u2028x\\u202ey"),
    ("[red]x[/red]", "[red]x[/red]"),
    (":bomb:", ":bomb:"),
    ("a\\", "a\\"),
    ("[x]\\", "[x]\\"),
    (None, "None"),
])
def test_lit_round_trips_through_the_console(raw, shown):
    console = cli_mod.Console(highlight=False, emoji=False, width=200)
    with console.capture() as capture:
        console.print(f"<[red]{_lit(raw)}[/red]>")
    assert capture.get() == f"<{shown}>\n"


def test_details_preview_survives_values_str_rejects():
    class Bad:
        def __repr__(self):
            raise RecursionError

    assert _details_preview({"a": Bad()}) == ""
    assert _details_preview({"n": 10**5000}) == ""
    assert _details_preview({"threats": ["x"] * 9}) == str({"threats": ["x"] * 9})[:20]


def test_markdown_report_is_unchanged_for_ordinary_values():
    art = {"name": "a [v1].pt", "framework": "PyTorch", "risk_level": "LOW",
           "legal_status": "PASS", "hash": "ab" * 32}
    assert "| a [v1].pt | PyTorch | 🟢 LOW | 🟢 PASS | abababab |" in _generate_markdown(
        {"artifacts": [art]})


@pytest.mark.parametrize("shape,expected", [
    ([2**62], 2**62),
    ([2**63 - 1], 2**63 - 1),
    ([2**63], None),
    ([2**40, 2**40], None),
    ([2**40, 2**40, 0], None),
])
def test_parameter_count_is_bounded(shape, expected):
    assert DeepScanner._safetensors_parameters({"x": {"shape": shape}}) == expected


def test_parameter_total_is_bounded():
    entry = {"shape": [2**62]}
    assert DeepScanner._safetensors_parameters({"x": entry}) == 2**62
    assert DeepScanner._safetensors_parameters({"x": entry, "y": entry}) is None
    assert pickle.loads(pickle.dumps(entry)) == entry

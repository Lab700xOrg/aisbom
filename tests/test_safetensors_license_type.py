"""A license that is not text is a problem with that file, not with the scan."""

import io
import json
import struct

import pytest
from typer.testing import CliRunner

from aisbom.cli import app
from aisbom.scanner import DeepScanner

runner = CliRunner()

EVIL = b"cos\nsystem\n(S'true'\ntR."

WRONG = {
    "list": (["mit"], "a list"),
    "empty list": ([], "a list"),
    "object": ({"id": "mit"}, "an object"),
    "empty object": ({}, "an object"),
    "integer": (5, "a number"),
    "zero": (0, "a number"),
    "float": (1.5, "a number"),
    "true": (True, "a boolean"),
    "false": (False, "a boolean"),
}

FORMATS = {
    "cdx15": ["--format", "json", "--schema-version", "1.5"],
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
    return _safetensors({
        "__metadata__": {"license": value},
        "x": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    })


@pytest.mark.parametrize("critical", [False, True])
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("case", WRONG)
def test_scan_completes_and_keeps_the_other_findings(tmp_path, case, fmt, critical):
    target = tmp_path / "t"
    target.mkdir()
    (target / "bad.safetensors").write_bytes(_licensed(WRONG[case][0]))
    (target / "good.safetensors").write_bytes(_licensed("apache-2.0"))
    if critical:
        (target / "evil.pkl").write_bytes(EVIL)
    out = tmp_path / "out.json"
    result = runner.invoke(app, ["scan", str(target), *FORMATS[fmt], "--output", str(out)])
    assert isinstance(result.exception, SystemExit) or result.exception is None
    assert result.exit_code == (2 if critical else 1)
    text = out.read_text(encoding="utf-8")
    assert "good.safetensors" in text and "bad.safetensors" in text
    assert ("evil.pkl" in text) is critical
    shown = " ".join(result.output.split())
    assert "Could not read" in shown and WRONG[case][1] in shown


@pytest.mark.parametrize("case", WRONG)
def test_the_file_is_marked_unreadable_and_carries_no_license(tmp_path, case):
    (tmp_path / "m.safetensors").write_bytes(_licensed(WRONG[case][0]))
    results = DeepScanner(tmp_path).scan()
    (art,), (err,) = results["artifacts"], results["errors"]
    assert art["unreadable"] and art["framework"] is None
    assert (art["license"], art["legal_status"]) == ("Unknown", "UNKNOWN")
    assert err["unreadable"] and WRONG[case][1] in err["error"]


@pytest.mark.parametrize("header", [
    {"__metadata__": {"license": "mit"}},
    {"__metadata__": {"license": ""}},
    {"__metadata__": {"license": None}},
    {"__metadata__": {}},
    {},
])
def test_text_null_and_absent_licenses_are_still_read(tmp_path, header):
    (tmp_path / "m.safetensors").write_bytes(_safetensors(header))
    results = DeepScanner(tmp_path).scan()
    assert results["errors"] == []
    assert results["artifacts"][0]["risk_level"] == "LOW"
    assert results["artifacts"][0]["framework"] == "SafeTensors"


def test_restricted_license_is_still_flagged(tmp_path):
    (tmp_path / "m.safetensors").write_bytes(_licensed("cc-by-nc-4.0"))
    art = DeepScanner(tmp_path).scan()["artifacts"][0]
    assert art["legal_status"].startswith("LEGAL RISK")


def test_a_remote_stream_is_checked_the_same_way():
    meta = DeepScanner(".")._inspect_safetensors(
        io.BytesIO(_licensed(["mit"])), "m.safetensors", is_remote=True)
    assert meta["unreadable"] and meta["license"] == "Unknown"


@pytest.mark.parametrize("args", [["score"], ["comply", "--framework", "eu-ai-act"]])
def test_score_and_comply_refuse_it_cleanly(tmp_path, args):
    (tmp_path / "m.safetensors").write_bytes(_licensed(["mit"]))
    result = runner.invoke(app, [args[0], str(tmp_path), *args[1:]])
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert "Refusing to" in result.output

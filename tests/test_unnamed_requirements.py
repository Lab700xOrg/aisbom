"""A requirement that names no package is reported, except the project itself."""

import json

import pytest
from typer.testing import CliRunner

from aisbom.cli import app
from aisbom.scanner import DeepScanner

runner = CliRunner()


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setenv("AISBOM_OFFLINE", "1")


def _scan(tmp_path, text):
    (tmp_path / "requirements.txt").write_bytes(text.encode("utf-8"))
    return DeepScanner(str(tmp_path)).scan()


@pytest.mark.parametrize(
    "line",
    [
        "./pkg",
        "/abs/pkg",
        "a/b",
        "..",
        "./.",
        "./foo-1.0.tar.gz",
        "foo.zip",
        "[/bold]x==",
        "file:///x/y",
        "git+https://github.com/a/b",
        "https://ex.com/archive/main.zip",
        "-e ./pkg",
        "-e foo",
        "-e ../",
        "-e git+https://github.com/a/b",
        "./x; python_version>'3'",
        # The project itself, followed by something that is lost.
        "-e . -e ./other",
        "-e . other",
        "-e foo bar",
        "-e .; python_version>'3' -e ./other",
    ],
)
def test_unnamed_line_is_reported(tmp_path, line):
    results = _scan(tmp_path, f"numpy==1.26.0\n{line}\n")

    assert results["unnamed_requirements"] == [
        {"file": str(tmp_path / "requirements.txt"), "lines": [2]}
    ]
    assert results["unparsed_requirements"] == []
    assert results["errors"] == []
    assert [d["name"] for d in results["dependencies"]] == ["numpy"]


@pytest.mark.parametrize(
    "line",
    [
        ".",
        "./",
        ".[dev]",
        "-e .",
        "-e ./",
        "-e.",
        "--editable .",
        "--editable=.",
        "-e .[dev,test]",
        "-e './[dev]'",
        '-e ".[dev]"',
        "-e   .   # the project",
        "-e \\\n .",
        ".; python_version > '3'",
    ],
)
def test_project_itself_is_silent(tmp_path, line):
    results = _scan(tmp_path, line + "\n")

    assert results["unnamed_requirements"] == []
    assert results["unparsed_requirements"] == []
    assert results["dependencies"] == []


@pytest.mark.parametrize(
    "line",
    [
        "numpy",
        "pkg @ file:///x",
        "git+https://x/y#egg=z",
        "-e git+https://x/y#egg=z",
        "./foo-1.0-py3-none-any.whl",
    ],
)
def test_named_line_is_listed_and_not_reported(tmp_path, line):
    results = _scan(tmp_path, line + "\n")

    assert results["unnamed_requirements"] == []
    assert len(results["dependencies"]) == 1


def test_every_line_and_file_is_reported(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "requirements.txt").write_text("./a\n")
    results = _scan(tmp_path, "./a\n-e .\nnumpy\n-e \\\n ./b\n./c\n")

    assert sorted((e["file"], e["lines"]) for e in results["unnamed_requirements"]) == [
        (str(tmp_path / "requirements.txt"), [1, 4, 6]),
        (str(sub / "requirements.txt"), [1]),
    ]


def _scan_cli(tmp_path, text):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "requirements.txt").write_bytes(text.encode("utf-8"))
    out = tmp_path / "out.json"
    result = runner.invoke(
        app, ["scan", str(tree), "--output", str(out)], env={"COLUMNS": "500"}
    )
    return result, out


def test_scan_warns_on_stderr_and_exits_zero(tmp_path):
    result, out = _scan_cli(tmp_path, "numpy\n./a\n./b\n")
    err = " ".join(result.stderr.split())

    assert result.exit_code == 0
    assert "requirements.txt: lines 2, 3" in err
    assert "name no package" in err
    assert "could not be read" not in err
    assert "name no package" not in result.stdout
    names = [c["name"] for c in json.loads(out.read_text())["components"]]
    assert names == ["numpy"]


def test_both_kinds_are_listed_apart(tmp_path):
    result, _ = _scan_cli(tmp_path, "foo==\n./a\n")
    err = " ".join(result.stderr.split())

    unread, unnamed = err.split("name no package")
    assert "requirements.txt: line 1" in unread
    assert "requirements.txt: line 2" in unnamed


def test_project_itself_prints_nothing(tmp_path):
    result, _ = _scan_cli(tmp_path, "-e .\nnumpy\n")

    assert "name no package" not in result.stderr


def test_line_text_is_never_printed(tmp_path):
    result, _ = _scan_cli(
        tmp_path, "git+https://user:hunter2@ex.com/a\n./\x1b[31mevil\n[/bold]x==\n"
    )

    assert result.exit_code == 0
    for secret in ("hunter2", "evil", "\x1b[31m", "[/bold]"):
        assert secret not in result.output


@pytest.mark.parametrize("command", ["score", "comply"])
def test_documents_built_from_a_scan_warn_too(tmp_path, command):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "requirements.txt").write_text("numpy==1.26.0\n./a\n")
    args = [command]
    if command == "comply":
        args += ["--framework", "eu-ai-act", "--output-dir", str(tmp_path / "pack")]
    result = runner.invoke(app, [*args, str(tree)], env={"COLUMNS": "500"})

    assert "requirements.txt: line 2" in " ".join(result.stderr.split())


def test_marker_cannot_stall_the_check(tmp_path):
    results = _scan(tmp_path, "-e .[" + "[" * 2000 + "\n-e ." + " " * 60_000 + "x\n")

    assert results["unnamed_requirements"][0]["lines"][-1] == 2

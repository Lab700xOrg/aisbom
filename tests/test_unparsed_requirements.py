"""A requirements.txt line the parser rejects is reported, never just dropped.

Which lines are rejected depends on the installed `packaging`, so the cases
whose outcome differs between versions assert only that a line is accounted
for: it is either listed as a dependency or reported.
"""

import json

import pytest
from typer.testing import CliRunner

from aisbom.cli import app
from aisbom.scanner import DeepScanner

runner = CliRunner()


def _nested_marker(depth):
    return "foo; " + "(" * depth + "python_version>'3'" + ")" * depth


def _scan(tmp_path, text):
    (tmp_path / "requirements.txt").write_bytes(text.encode("utf-8"))
    return DeepScanner(str(tmp_path)).scan()


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setenv("AISBOM_OFFLINE", "1")


@pytest.mark.parametrize(
    "line",
    [
        "foo==",
        "qux~=1.0é",
        "u @ https://ex.com/a b.whl",
        "foo --config-settings a=b",
        "foo --hash",
        "https://ex.com/foo.whl",
        "-r",
        _nested_marker(2000),
        _nested_marker(100_000),
    ],
    ids=lambda line: line[:30],
)
def test_rejected_line_is_reported(tmp_path, line):
    results = _scan(tmp_path, f"numpy==1.26.0\n{line}\n")

    assert results["unparsed_requirements"] == [
        {"file": str(tmp_path / "requirements.txt"), "lines": [2]}
    ]
    assert [d["name"] for d in results["dependencies"]] == ["numpy"]
    # Errors mean exit 1; a rejected line does not change the exit code.
    assert results["errors"] == []


@pytest.mark.parametrize(
    "line",
    [
        "foo===",
        "u @ https://ex.com/a b.whl",
        "baz===1.0, >=0.5",
        _nested_marker(250),
    ],
    ids=["empty-arbitrary", "nbsp-url", "arbitrary-in-list", "nested-marker"],
)
def test_version_dependent_line_is_listed_or_reported(tmp_path, line):
    results = _scan(tmp_path, line + "\n")

    listed = len(results["dependencies"])
    reported = sum(len(e["lines"]) for e in results["unparsed_requirements"])
    assert listed + reported == 1


@pytest.mark.parametrize(
    "text",
    [
        "",
        "# comment\n\n",
        "numpy==1.26.0 # pinned\ntorch>=2\n",
        "foo \\\n  ==1.0\n",
        "-r other.txt\n-c constraints.txt\n--index-url https://ex.com/simple\n",
        # Read as an option by the parser, which then adds a remark about it.
        # No requirement is lost.
        "--no-use-wheel\n",
    ],
)
def test_readable_file_reports_nothing(tmp_path, text):
    assert _scan(tmp_path, text)["unparsed_requirements"] == []


def test_every_line_and_file_is_reported(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "requirements.txt").write_text("bar==\n")
    results = _scan(tmp_path, "foo==\nnumpy\nbaz \\\n==\n")

    assert sorted((e["file"], e["lines"]) for e in results["unparsed_requirements"]) == [
        (str(tmp_path / "requirements.txt"), [1, 3]),
        (str(sub / "requirements.txt"), [1]),
    ]


def _scan_cli(tmp_path, text):
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / "requirements.txt").write_bytes(text.encode("utf-8"))
    out = tmp_path / "out.json"
    result = runner.invoke(
        app, ["scan", str(tree), "--output", str(out)], env={"COLUMNS": "500"}
    )
    return result, out


def _flat(text):
    return " ".join(text.split())


def test_scan_warns_on_stderr_and_exits_zero(tmp_path):
    result, out = _scan_cli(tmp_path, "numpy\nfoo==\nbar==\n")

    assert result.exit_code == 0
    assert "requirements.txt: lines 2, 3" in _flat(result.stderr)
    assert "missing from the dependency list" in _flat(result.stderr)
    assert "lines 2, 3" not in result.stdout
    names = [c["name"] for c in json.loads(out.read_text())["components"]]
    assert names == ["numpy"]


def test_readable_file_prints_no_warning(tmp_path):
    result, _ = _scan_cli(tmp_path, "numpy\n")

    assert result.exit_code == 0
    assert "could not be read" not in _flat(result.stderr)


def test_line_text_is_never_printed(tmp_path):
    """The text is untrusted and can hold a URL's credentials."""
    result, _ = _scan_cli(
        tmp_path,
        "u @ https://user:hunter2@ex.com/a b.whl\n"
        "\x1b[31mevil==\n[bold]x==\na‮b==\n",
    )

    assert result.exit_code == 0
    assert "lines 1, 2, 3, 4" in _flat(result.stderr)
    for secret in ("hunter2", "evil", "\x1b[31m", "‮", "[bold]"):
        assert secret not in result.output


def test_file_name_is_printed_literally(tmp_path):
    tree = tmp_path / "tree"
    odd = tree / "[bold]\x1b[31m"
    odd.mkdir(parents=True)
    (odd / "requirements.txt").write_text("foo==\n")
    result = runner.invoke(
        app,
        ["scan", str(tree), "--output", str(tmp_path / "out.json")],
        env={"COLUMNS": "500"},
    )

    assert result.exit_code == 0
    assert r"[bold]\x1b[31m/requirements.txt: line 1" in _flat(result.stderr)


def test_long_list_of_lines_is_cut(tmp_path):
    result, _ = _scan_cli(tmp_path, "foo==\n" * 25)

    assert "lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 15 more" in _flat(result.stderr)


def test_long_list_of_files_is_cut(tmp_path):
    for i in range(14):
        sub = tmp_path / "tree" / f"d{i}"
        sub.mkdir(parents=True)
        (sub / "requirements.txt").write_text("foo==\n")
    result, _ = _scan_cli(tmp_path, "numpy\n")

    assert _flat(result.stderr).count("requirements.txt: line 1") == 10
    assert "4 more files" in _flat(result.stderr)


@pytest.mark.parametrize("command", ["score", "comply"])
def test_documents_built_from_a_scan_warn_too(tmp_path, command):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "requirements.txt").write_text("numpy==1.26.0\nfoo==\n")
    args = ["comply", "--framework", "eu-ai-act"] if command == "comply" else ["score"]
    if command == "comply":
        args += ["--output-dir", str(tmp_path / "pack")]
    args.append(str(tree))
    result = runner.invoke(app, args, env={"COLUMNS": "500"})

    assert "requirements.txt: line 2" in _flat(result.stderr)
    assert "could not be read" not in result.stdout

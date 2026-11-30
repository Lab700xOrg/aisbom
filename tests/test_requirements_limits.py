"""A crafted requirements.txt cannot stall a scan, and what is skipped is said."""

import re
import time

import pip_requirements_parser as prp
import pytest

from aisbom import requirements_limits as limits
from aisbom.scanner import DeepScanner

# Each case took far longer than this, or minutes, without the limits.
BUDGET_SECONDS = 10


def _scan(tmp_path, text):
    (tmp_path / "requirements.txt").write_bytes(text.encode("utf-8"))
    start = time.monotonic()
    results = DeepScanner(str(tmp_path)).scan()
    assert time.monotonic() - start < BUDGET_SECONDS
    return results


def _rejected(results):
    return [n for e in results["unparsed_requirements"] for n in e["lines"]]


@pytest.mark.parametrize("space", [" ", "\t", " "])
def test_run_of_spaces(tmp_path, space):
    results = _scan(tmp_path, "numpy\nf" + space * 300_000 + "x==\nscipy\n")

    assert _rejected(results) == [2]
    assert [d["name"] for d in results["dependencies"]] == ["numpy", "scipy"]


def test_run_of_spaces_before_an_option(tmp_path):
    results = _scan(tmp_path, "--index-url" + " " * 300_000 + "x y\nscipy\n")

    assert [d["name"] for d in results["dependencies"]] == ["scipy"]
    assert _rejected(results) == [1]


@pytest.mark.parametrize(
    "line",
    [
        "https://x/" + "a-" * 200 + "%0A.whl",
        "https://x/" + "a%2D" * 200 + "%0A.whl",
        "./" + "1-" * 200 + "%0A.whl",
    ],
)
def test_wheel_name_that_backtracks(tmp_path, line):
    results = _scan(tmp_path, f"numpy\n{line}\nscipy\n")

    assert _rejected(results) == [2]
    assert [d["name"] for d in results["dependencies"]] == ["numpy", "scipy"]


@pytest.mark.parametrize("prefix", ["./", "-e ./"])
def test_run_of_brackets(tmp_path, prefix):
    results = _scan(tmp_path, f"{prefix}{'[a' * 200_000}\nscipy\n")

    assert _rejected(results) == [1]


def test_length_limits_are_per_requirement_and_inclusive(tmp_path):
    ok = "a" * limits.MAX_REQUIREMENT_CHARS
    results = _scan(tmp_path, f"{ok}\n{ok}a\n-e {ok}/\n-e ./{ok}\n")

    assert [d["name"] for d in results["dependencies"]][:1] == [ok]
    assert _rejected(results) == [2, 3, 4]


def test_long_hash_list_is_still_read(tmp_path):
    """Hundreds of hashes on one folded line is an ordinary lock file."""
    hashes = "".join(f" \\\n    --hash=sha256:{i:064x}" for i in range(500))
    results = _scan(tmp_path, f"numpy==1.26.0{hashes}\nscipy==1.0\n")

    assert [d["name"] for d in results["dependencies"]] == ["numpy", "scipy"]
    assert _rejected(results) == []


def test_too_long_line_is_reported(tmp_path):
    long = "numpy" + " --hash=sha256:a" * (limits.MAX_LINE_CHARS // 16 + 1)
    results = _scan(tmp_path, f"{long}\nscipy\n")

    assert _rejected(results) == [1]
    assert [d["name"] for d in results["dependencies"]] == ["scipy"]


def test_spaces_inside_the_line_limit(tmp_path):
    line = "f" + " " * (limits.MAX_LINE_CHARS - 2) + "x"
    results = _scan(tmp_path, f"{line}\n" * 60)

    assert len(_rejected(results)) == 60


def test_run_of_words(tmp_path):
    ok = "numpy" + " --hash=x" * (limits.MAX_LINE_WORDS - 1)
    results = _scan(tmp_path, f"{ok}\n{ok} -\n" + f"f{' -' * 32_000}\n" * 64)

    assert [d["name"] for d in results["dependencies"]] == ["numpy"]
    assert _rejected(results) == list(range(2, 67))


def test_long_comment_loses_nothing(tmp_path):
    results = _scan(tmp_path, "numpy # " + "x" * 200_000 + "\n# " + "y " * 200_000)

    assert [d["name"] for d in results["dependencies"]] == ["numpy"]
    assert _rejected(results) == []


def test_lines_past_the_count_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_LINES", 3)
    results = _scan(tmp_path, "a\n# c\n\nb\nc\nd\ne\n")

    assert [d["name"] for d in results["dependencies"]] == ["a", "b", "c"]
    assert _rejected(results) == [6, 7]


def test_count_starts_again_for_each_file(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_LINES", 1)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "requirements.txt").write_text("b\n")
    results = _scan(tmp_path, "a\n")

    assert sorted(d["name"] for d in results["dependencies"]) == ["a", "b"]


def test_lines_past_the_count_do_not_reach_the_parser(tmp_path, monkeypatch):
    """Counted and not timed, so a slow machine doesn't decide the result."""
    calls = []
    original = prp.get_line_parser

    def counting():
        parse_line = original()
        return lambda line: calls.append(line) or parse_line(line)

    monkeypatch.setattr(prp, "get_line_parser", counting)
    monkeypatch.setattr(limits, "MAX_LINES", 100)
    results = _scan(tmp_path, "a\n" * 5000)

    assert len(calls) == 100
    assert len(results["dependencies"]) == 100
    assert len(_rejected(results)) == 4900


def test_file_over_the_size_limit_is_an_error(tmp_path, monkeypatch):
    """No line of it was read, so it is an unreadable file and not a warning."""
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 12)
    results = _scan(tmp_path, "numpy\nscipy\n")
    assert len(results["dependencies"]) == 2
    assert results["errors"] == []

    results = _scan(tmp_path, "numpy\nscipy\n\n")
    assert results["dependencies"] == []
    [error] = results["errors"]
    assert error["file"] == str(tmp_path / "requirements.txt")
    assert "over the 12 byte limit" in error["error"]


def test_parser_is_restored(tmp_path):
    names = ("COMMENT_RE", "get_line_parser")
    before = [getattr(prp, n) for n in names] + [prp.Wheel.wheel_file_re]
    with pytest.raises(OSError):
        limits.parse_file(tmp_path / "missing")
    _scan(tmp_path, "numpy\n")

    assert [getattr(prp, n) for n in names] + [prp.Wheel.wheel_file_re] == before


@pytest.mark.parametrize(
    "line",
    ["", "#", " #x", "a #b #c", "a#b", "a \t# b", "  a  ", "#a #b", "a  b  # c",
     " ", " #x", "a  #x", "x\\ #y", "a # b  ", "a  #", "\x1f#"],
)
def test_comment_pattern_splits_the_same(line):
    """The replacement differs from the parser's own pattern in speed only."""
    original = re.compile(r"(^|\s+)(#.*)$")
    assert prp.COMMENT_RE.pattern == original.pattern
    assert limits.COMMENT_RE.split(line) == original.split(line)
    assert bool(limits.COMMENT_RE.match(line)) == bool(original.match(line))


@pytest.mark.parametrize("name", ["foo-1.0-py3-none-any.whl", "foo-1.0-1-py3-none-any.whl", "foo.whl"])
def test_ordinary_wheel_names_match_the_same(name):
    ours = limits._BoundedWheelPattern(prp.Wheel.wheel_file_re).match(name)
    theirs = prp.Wheel.wheel_file_re.match(name)
    assert (ours and ours.groupdict()) == (theirs and theirs.groupdict())

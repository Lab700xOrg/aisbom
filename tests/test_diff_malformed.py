"""`aisbom diff` on SBOMs whose JSON parses but whose shape is wrong.

These used to surface as a bare TypeError or AttributeError from deep inside
the comparison. Each must instead name the file and the problem, and exit 1:
reading a malformed component list as an empty one would report every
component as removed and pass.
"""
import json

import pytest
from typer.testing import CliRunner

from aisbom.cli import app
from aisbom.diff import InvalidSBOMError, SBOMDiff
from aisbom.remote import resolve_huggingface_repo

runner = CliRunner()

GOOD = {"components": [{"name": "a", "version": "1"}]}
DIGEST = "ab" * 32

MALFORMED = {
    "top-level null": None,
    "top-level list": [],
    "components null": {"components": None},
    "components object": {"components": {}},
    "component string": {"components": ["a"]},
    "component null": {"components": [None]},
    "name missing": {"components": [{"version": "1"}]},
    "name list": {"components": [{"name": ["a"]}]},
    "description number": {"components": [{"name": "a", "description": 3}]},
    "hashes string": {"components": [{"name": "a", "hashes": "x"}]},
    "hash string": {"components": [{"name": "a", "hashes": ["x"]}]},
    "hash content number": {
        "components": [{"name": "a", "hashes": [{"alg": "SHA-256", "content": 5}]}]
    },
}


@pytest.fixture
def write(tmp_path):
    def _write(name, data):
        path = tmp_path / name
        path.write_text(json.dumps(data))
        return path

    return _write


@pytest.mark.parametrize("side", ["old", "new"])
@pytest.mark.parametrize("data", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_sbom_is_an_invalid_sbom_error(write, data, side):
    good, bad = write("good.json", GOOD), write("bad.json", data)
    pair = (bad, good) if side == "old" else (good, bad)
    with pytest.raises(InvalidSBOMError, match="bad.json"):
        SBOMDiff(*pair).compare()


@pytest.mark.parametrize("data", MALFORMED.values(), ids=MALFORMED.keys())
def test_cli_exits_1_and_records_the_error_type(write, data, monkeypatch):
    events = []
    monkeypatch.setattr(
        "aisbom.telemetry.post_event", lambda event, params=None, **kw: events.append((event, params))
    )
    result = runner.invoke(
        app, ["diff", str(write("good.json", GOOD)), str(write("bad.json", data))]
    )
    assert result.exit_code == 1
    assert "Error parsing SBOMs" in result.output
    assert "Success" not in result.output
    assert [p for e, p in events if e == "cli_error"] == [
        {"command": "diff", "error_type": "InvalidSBOMError"}
    ]
    assert not [e for e, _ in events if e == "cli_diff"]


def test_a_bracketed_file_name_is_printed_as_is(write):
    result = runner.invoke(
        app, ["diff", str(write("good.json", GOOD)), str(write("[red]b.json", None))]
    )
    assert result.exit_code == 1
    assert "[red]b.json" in result.output


@pytest.mark.parametrize(
    "component",
    [
        {"name": "a"},
        {"name": "a", "description": None, "hashes": None},
        {"name": "a", "hashes": []},
        {"name": "a", "hashes": [{"alg": "SHA-256", "content": None}]},
        {"name": "a", "hashes": [{"alg": "SHA-256"}]},
        {"name": "a", "hashes": [{"alg": "SHA-256", "content": DIGEST}]},
        {"name": ""},
    ],
)
def test_shapes_that_already_compared_still_do(write, component):
    path = write("ok.json", {"components": [component]})
    result = SBOMDiff(path, path).compare()
    assert not (result.added or result.removed or result.changed)


def test_an_sbom_without_a_components_key_still_compares(write):
    old = write("old.json", {"bomFormat": "CycloneDX"})
    result = SBOMDiff(old, write("new.json", GOOD)).compare()
    assert [c["name"] for c in result.added] == ["a"]


@pytest.mark.parametrize("listing", [None, 1, {"error": "x"}])
def test_a_hugging_face_listing_that_is_not_a_list_is_a_value_error(monkeypatch, listing):
    """1.0.4 raised TypeError here, on a 200 response with a null body."""

    class Response:
        links = {}

        def raise_for_status(self):
            pass

        def json(self):
            return listing

    monkeypatch.setattr("aisbom.remote.requests.get", lambda *a, **kw: Response())
    with pytest.raises(ValueError, match="was not a list"):
        resolve_huggingface_repo("hf://owner/repo")

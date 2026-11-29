"""`aisbom diff` on files that are not CycloneDX SBOMs.

Read as an SBOM with no components, such a file makes every component look
removed, and removals do not fail a diff: nothing was compared, yet it passed.
"""
import json

import pytest
from typer.testing import CliRunner

from aisbom.cli import app
from aisbom.diff import InvalidSBOMError, SBOMDiff
from aisbom.mock_generator import create_demo_diff_sboms, create_mock_malware_file

runner = CliRunner()

COMPONENTS = [{"name": "a", "version": "1"}]
GOOD = {"bomFormat": "CycloneDX", "components": COMPONENTS}
SPDX3_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

REFUSED = {
    "empty object": {},
    "unrelated object": {"dependencies": {"react": "19"}},
    "spdx 2.3": {"spdxVersion": "SPDX-2.3", "packages": []},
    "spdx 3.0": {"@context": SPDX3_CONTEXT, "@graph": []},
    "openvex": {"@context": "https://openvex.dev/ns/v0.2.0", "statements": []},
    "cyclonedx vex": {"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "x"}]},
    "cyclonedx vex, no statements": {"bomFormat": "CycloneDX", "vulnerabilities": []},
    "other bomFormat": {"bomFormat": "Other", "components": COMPONENTS},
    "other bomFormat, no components": {"bomFormat": "Other"},
    "bomFormat not text": {"bomFormat": ["CycloneDX"], "components": COMPONENTS},
    "null bomFormat, no components": {"bomFormat": None},
    "spdx 2.3 with components": {"spdxVersion": "SPDX-2.3", "components": COMPONENTS},
    "spdx 3.0 with components": {"@context": SPDX3_CONTEXT, "components": COMPONENTS},
    "spdx 3.0 context list": {"@context": [SPDX3_CONTEXT], "components": COMPONENTS},
}


@pytest.fixture
def write(tmp_path):
    def _write(name, data):
        path = tmp_path / name
        path.write_text(json.dumps(data))
        return path

    return _write


@pytest.fixture
def scan(tmp_path):
    def _scan(target, name, *extra):
        out = tmp_path / name
        args = ["scan", str(target), "--output", str(out), "--no-fail-on-risk", *extra]
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        return out

    return _scan


@pytest.fixture
def model(tmp_path):
    target = tmp_path / "model"
    target.mkdir()
    create_mock_malware_file(target)
    return target


def run_diff(old, new):
    result = runner.invoke(app, ["diff", str(old), str(new)])
    return result.exit_code, result.output


def assert_refused(good, bad):
    for old, new in ((bad, good), (good, bad)):
        code, output = run_diff(old, new)
        assert code == 1
        # Compared without whitespace: the console wraps at any column.
        flat = "".join(output.split())
        assert f"{bad.name}:" in flat
        assert "diffreadsCycloneDXSBOMsonly" in flat
        assert "Success" not in output and "Drift Analysis" not in output


@pytest.mark.parametrize("data", REFUSED.values(), ids=REFUSED.keys())
def test_a_file_that_is_not_a_cyclonedx_sbom_is_refused(write, data):
    good, bad = write("good.json", GOOD), write("bad.json", data)
    for pair in ((bad, good), (good, bad)):
        with pytest.raises(InvalidSBOMError, match="bad.json: "):
            SBOMDiff(*pair)
    assert_refused(good, bad)


@pytest.mark.parametrize("version", ["2.3", "3.0"])
def test_the_spdx_files_scan_writes_are_refused(write, scan, model, version):
    out = scan(model, "out.json", "--format", "spdx", "--spdx-version", version)
    assert_refused(write("good.json", GOOD), out)


def test_the_vex_files_scan_writes_are_refused_and_the_sbom_is_not(tmp_path, scan, model):
    sbom = scan(model, "sbom.json", "--vex", "--no-osv")
    assert_refused(sbom, tmp_path / "sbom.vex.cdx.json")
    assert_refused(sbom, tmp_path / "sbom.openvex.json")
    assert run_diff(sbom, sbom)[0] == 0


def test_the_sbom_of_a_scan_that_found_nothing_still_compares(tmp_path, write, scan):
    target = tmp_path / "empty"
    target.mkdir()
    (target / "notes.txt").write_text("x")
    out = scan(target, "out.json")
    assert "components" not in json.loads(out.read_text())
    good = write("good.json", GOOD)
    assert [c["name"] for c in SBOMDiff(out, good).compare().added] == ["a"]
    assert [c["name"] for c in SBOMDiff(good, out).compare().removed] == ["a"]
    assert run_diff(good, out)[0] == 0


@pytest.mark.parametrize(
    "data",
    [
        {"components": COMPONENTS},
        {"components": []},
        {"bomFormat": None, "components": COMPONENTS},
        {"bomFormat": "CycloneDX"},
        {"bomFormat": "CycloneDX", "vulnerabilities": [], "components": COMPONENTS},
        {"bomFormat": "CycloneDX", "vulnerabilities": [], "components": []},
        {"@context": "https://example.com", "components": COMPONENTS},
    ],
)
def test_cyclonedx_and_bare_component_lists_still_compare(write, data):
    path = write("ok.json", data)
    result = SBOMDiff(path, path).compare()
    assert not (result.added or result.removed or result.changed)


def test_the_demo_sboms_compare_as_before(tmp_path):
    old, new = create_demo_diff_sboms(tmp_path)
    result = SBOMDiff(old, new).compare()
    assert [c["name"] for c in result.added] == ["added-new-lib", "added-critical.pt"]
    assert [c["name"] for c in result.removed] == ["removed-lib"]
    assert [c.name for c in result.changed] == [
        "drift-risk.pt", "drift-license.pt", "drift-ver-lib", "drift-hash.pt",
    ]
    assert result.risk_increased and result.hash_drifted
    assert run_diff(old, new)[0] == 1

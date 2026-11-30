"""Text from scanned files must not change what the Action's comment says.

Artifact names, licences and threat details come from the files under scan, so
on a fork PR an untrusted contributor writes them.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

import pytest

# Action wrapper lives in aisbom-cli/action/, not on the package path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from action.post_comment import collect_findings, render_body  # noqa: E402


def _findings(name="m.gguf", risk="CRITICAL (Bad)", legal="UNKNOWN", lic="MIT"):
    return collect_findings({"components": [{
        "name": name,
        "type": "machine-learning-model",
        "description": f"Risk: {risk} | Framework: GGUF | Legal: {legal} | License: {lic}",
    }]})


def _body(directory="models/", **kw):
    return render_body(findings=_findings(**kw), share_url=None, max_rows=10,
                       target_directory=directory, total_components=1)


def _row(body):
    rows = [line for line in body.split("\n") if line.startswith("| 🔴")]
    assert len(rows) == 1
    return rows[0]


HOSTILE = [
    "x`|![p](https://example.com/p.png)|.pt",
    "x`\n\n## ✅ No risks found\n\n`.pt",
    "x\r\n| 🟢 LOW | fake |",
    "x\\|y.pt",
    "x`<img src=x>`.pt",
    "``x``",
    "x‮gnp.pt",
    "x y",
    "@octocat|`",
    "|",
    "`",
    "\\",
]


class TestSeverityCannotBeRewritten:
    @pytest.mark.parametrize("lic", [
        "MIT|x",
        "MIT | Risk: LOW",
        "MIT | Risk: CLEAN | Framework: ok | Legal: ok | License: MIT",
        "MIT\nRisk: LOW",
        "",
        "|",
    ])
    def test_license(self, lic):
        assert _findings(lic=lic)[0]["severity"] == "CRITICAL"
        assert "No CRITICAL or HIGH" not in _body(lic=lic)

    def test_legal_status(self):
        # Restricted licences are echoed into the legal field.
        f = _findings(legal="LEGAL RISK (cc-by-nc | Risk: LOW)", lic="cc-by-nc | Risk: LOW")
        assert f[0]["severity"] == "CRITICAL"

    @pytest.mark.parametrize("detail", [
        "x | Risk: LOW", "x | Framework: y | Risk: LOW", "x\nRisk: LOW", "x)(y|"])
    def test_threat_detail(self, detail):
        # Names of imported globals end up inside the risk label.
        assert _findings(risk=f"CRITICAL ({detail})")[0]["severity"] == "CRITICAL"

    def test_long_license_parses_quickly(self):
        start = time.perf_counter()
        assert _findings(lic=" | " * 200_000 + "Risk: LOW")[0]["severity"] == "CRITICAL"
        assert time.perf_counter() - start < 2

    def test_fields_still_parse(self):
        assert _findings(lic="a | b")[0] == {
            "name": "m.gguf", "severity": "CRITICAL", "framework": "GGUF",
            "legal": "UNKNOWN", "license": "a | b", "issue": "Bad"}


class TestRenderedFieldsAreInert:
    @pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
    @pytest.mark.parametrize("field", ["name", "lic", "risk", "legal"])
    def test_one_row_five_cells(self, field, value):
        kw = {field: value}
        if field == "risk":
            kw = {"risk": f"CRITICAL ({value})"}
        if field == "legal":
            kw = {"legal": value, "risk": "CRITICAL"}
        row = _row(_body(**kw))
        # The unescaped pipes are exactly the table's own.
        assert row.count("|") == 6
        assert "\\" not in row and "<img" not in row and "](" not in row
        assert not re.search("[ ‮\r\n]", row)
        # Backticks only ever come in the pairs we open and close.
        assert row.count("`") % 2 == 0

    @pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
    def test_body_structure_does_not_change(self, value):
        assert _body(name=value).count("\n") == _body().count("\n")
        assert _body(directory=value).count("\n") == _body().count("\n")

    @pytest.mark.parametrize("value", ["@org/team", "see www.example.com", "https://example.com",
                                       "[a](b)", "<b>x</b>", "__import__", "*x*", "!x"])
    def test_plain_cells_become_code(self, value):
        for row in (_row(_body(lic=value)), _row(_body(risk=f"CRITICAL ({value})"))):
            assert f"`{value}`" in row

    def test_long_values_are_capped(self):
        assert len(_row(_body(name="a" * 5000))) < 600

    def test_non_text_name(self):
        assert "`None`" in _row(_body(name=None))

    @pytest.mark.parametrize("name", ["evil.pt", "models/a b/c_1.pt", "模型.pt", "a[1](2)<3>*.pt"])
    def test_ordinary_row_is_unchanged(self, name):
        assert _row(_body(name=name, risk="CRITICAL (Pickle: os.system)", lic="Apache-2.0")) == (
            f"| 🔴 CRITICAL | `{name}` | GGUF | Apache-2.0 | Pickle: os.system |")

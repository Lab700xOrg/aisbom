import json
import os
import subprocess
import sys
import importlib
from aisbom.cli import app
from typer.testing import CliRunner
from pathlib import Path

from aisbom.mock_generator import create_mock_malware_file, create_mock_restricted_file, create_mock_gguf
from tests.test_scanner_cli import _write_malicious_pt


def _aisbom_executable() -> str:
    """Return the aisbom console script next to the current Python executable."""
    exe_path = Path(sys.executable).with_name("aisbom")
    return str(exe_path)


def _run_cli(args, cwd: Path, env=None):
    env_vars = os.environ.copy()
    # A subprocess is out of reach of every conftest module patch, so without
    # this a real `scan` here would query pypi.org for its requirements pins,
    # post telemetry and run the update check. Callers that need the network
    # can override. It does not stop writes to ~/.aisbom; the temporary HOME
    # that conftest's `isolated_home` puts in os.environ does.
    env_vars["AISBOM_OFFLINE"] = "1"
    if env:
        env_vars.update(env)
    result = subprocess.run(
        [_aisbom_executable(), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env_vars,
    )
    return result


runner = CliRunner()


def test_cli_scan_subprocess_creates_sbom(tmp_path):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    (tmp_path / "requirements.txt").write_text("torch==2.1.0\nrequests>=2.0\n")

    output_path = tmp_path / "sbom.json"
    result = _run_cli(["scan", str(tmp_path), "--output", str(output_path)], cwd=tmp_path)

    assert result.returncode != 0, "Critical risk should trigger non-zero exit"
    assert output_path.is_file()

    sbom = json.loads(output_path.read_text())
    names = {c["name"] for c in sbom["components"]}
    assert {"mock_malware.pt", "mock_restricted.safetensors", "mock_restricted.gguf", "torch", "requests"} <= names


def test_cli_scan_emits_namespaced_properties_per_format(tmp_path):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)

    output_path = tmp_path / "sbom.json"
    _run_cli(["scan", str(tmp_path), "--output", str(output_path)], cwd=tmp_path)

    sbom = json.loads(output_path.read_text())
    by_name = {c["name"]: c for c in sbom["components"]}

    def props(comp):
        out = {}
        for p in comp.get("properties", []):
            out.setdefault(p["name"], []).append(p["value"])
        return out

    # Pickle: format + at least one opcode + a count, all aisbom:* namespaced.
    pkl = props(by_name["mock_malware.pt"])
    assert pkl["aisbom:format"] == ["pickle"]
    assert len(pkl["aisbom:pickle:opcode"]) >= 1
    assert pkl["aisbom:pickle:opcode_count"][0] == str(len(pkl["aisbom:pickle:opcode"]))

    # SafeTensors: format + tensor count.
    st = props(by_name["mock_restricted.safetensors"])
    assert st["aisbom:format"] == ["safetensors"]
    assert "aisbom:safetensors:tensor_count" in st

    # GGUF: format + metadata keys.
    gg = props(by_name["mock_restricted.gguf"])
    assert gg["aisbom:format"] == ["gguf"]
    assert "aisbom:gguf:metadata_keys" in gg

    # Backwards compatibility: the human description string is unchanged.
    assert by_name["mock_malware.pt"]["description"].startswith("Risk:")
    for comp in (by_name["mock_malware.pt"], by_name["mock_restricted.safetensors"]):
        for name in props(comp):
            assert name.startswith("aisbom:")


def test_cli_info_shows_version(tmp_path):
    result = _run_cli(["info"], cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "Version:" in result.stdout


def test_generate_test_artifacts_creates_all_mocks(tmp_path):
    # Run the generator via CLI to ensure all mock files are produced
    result = _run_cli(["generate-test-artifacts", str(tmp_path)], cwd=tmp_path)
    assert result.returncode == 0, result.stderr

    expected = {"mock_malware.pt", "mock_restricted.safetensors", "mock_restricted.gguf"}
    produced = {p.name for p in tmp_path.iterdir() if p.is_file()}
    assert expected <= produced


def test_cli_scan_no_artifacts_is_success(tmp_path):
    output_path = tmp_path / "sbom.json"
    result = _run_cli(["scan", str(tmp_path), "--output", str(output_path)], cwd=tmp_path)
    assert result.returncode == 0
    assert output_path.is_file()


def test_cli_scan_defaults_to_sbom_json_when_output_missing(tmp_path, monkeypatch):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    sbom_path = tmp_path / "sbom.json"
    assert sbom_path.exists()


def test_cli_scan_schema_v15_branch(tmp_path):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    output_path = tmp_path / "sbom15.json"
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--schema-version", "1.5", "--output", str(output_path)],
    )
    assert result.exit_code == 2
    assert output_path.exists()


# ---------------------------------------------------------------------------
# CycloneDX 1.7 is the default output.
# ---------------------------------------------------------------------------


def _scan_to_sbom(tmp_path, name, *extra_args):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    output_path = tmp_path / name
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--output", str(output_path), *extra_args]
    )
    assert result.exit_code == 2
    return json.loads(output_path.read_text())


def test_cli_scan_defaults_to_cyclonedx_1_7(tmp_path):
    sbom = _scan_to_sbom(tmp_path, "default.json")
    assert sbom["specVersion"] == "1.7"
    assert sbom["bomFormat"] == "CycloneDX"


def test_cli_scan_explicit_1_6_still_emits_1_6_without_model_cards(tmp_path):
    """Pinning the old version keeps the exact pre-1.7 document shape."""
    sbom = _scan_to_sbom(tmp_path, "pinned.json", "--schema-version", "1.6")
    assert sbom["specVersion"] == "1.6"
    assert all("modelCard" not in c for c in sbom["components"])


def test_local_gguf_scan_carries_a_model_card_with_no_network(tmp_path):
    """AC: local scans benefit too — the family comes from the GGUF header.

    Uses a GGUF that actually declares `general.architecture`; the shared mock
    fixture only carries a license key, so it legitimately yields no card.
    """
    from tests.test_gguf_template import _gguf_with_templates

    _gguf_with_templates(tmp_path / "llama-model.gguf", {})
    output_path = tmp_path / "gguf.json"
    runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path)])

    sbom = json.loads(output_path.read_text())
    (gguf,) = [c for c in sbom["components"] if c["name"] == "llama-model.gguf"]
    assert gguf["modelCard"]["modelParameters"] == {"architectureFamily": "llama"}


def test_gguf_without_an_architecture_gets_no_model_card(tmp_path):
    """Nothing known → no empty `modelCard: {}` noise in the artifact."""
    sbom = _scan_to_sbom(tmp_path, "sparse.json")
    gguf = [c for c in sbom["components"] if c["name"].endswith(".gguf")]
    assert gguf and "modelCard" not in gguf[0]


def test_default_scan_preserves_every_1_6_component_field(tmp_path):
    """The additive guarantee, asserted through the real CLI rather than a
    hand-built BOM: descriptions, hashes, licenses and aisbom:* properties all
    survive the default flip untouched."""
    old = _scan_to_sbom(tmp_path, "old.json", "--schema-version", "1.6")
    new = _scan_to_sbom(tmp_path, "new.json")

    old_by_name = {c["name"]: c for c in old["components"]}
    new_by_name = {c["name"]: c for c in new["components"]}
    assert set(old_by_name) == set(new_by_name)

    for name, old_component in old_by_name.items():
        for key, value in old_component.items():
            if key == "bom-ref":
                continue  # random UUID per run
            assert new_by_name[name][key] == value, f"{name}.{key} regressed"
        added = set(new_by_name[name]) - set(old_component)
        assert added <= {"modelCard"}, f"{name} grew unexpected keys: {added}"


def test_remote_sentinel_hashes_are_never_emitted_as_digests(tmp_path, monkeypatch):
    """Regression: `remote_unhashed` was written into a SHA-256 hash field.

    Range-request scans never read the whole file, so the scanner stores a
    sentinel where a digest would go. The old guard only filtered
    `hash_error`, so every hf:// SBOM carried `"content": "remote_unhashed"`
    and failed CycloneDX validation — at 1.6 as well as 1.7. Caught by
    validating a real `hf://` scan rather than a fixture.
    """
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    import aisbom.scanner as scanner_module

    def fake_scan(self):
        return {
            "artifacts": [
                {
                    "name": "remote.safetensors",
                    "framework": "SafeTensors",
                    "risk_level": "LOW",
                    "legal_status": "OK",
                    "hash": "remote_unhashed",
                    "details": {},
                },
                {
                    "name": "unreadable.pt",
                    "framework": "PyTorch",
                    "risk_level": "LOW",
                    "legal_status": "OK",
                    "hash": "hash_error",
                    "details": {},
                },
                {
                    "name": "local.gguf",
                    "framework": "GGUF",
                    "risk_level": "LOW",
                    "legal_status": "OK",
                    "hash": "a" * 64,
                    "details": {},
                },
            ],
            "dependencies": [],
            "errors": [],
            "hf_model_card": None,
        }

    monkeypatch.setattr(scanner_module.DeepScanner, "scan", fake_scan)
    output_path = tmp_path / "sentinels.json"
    runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path)])

    raw = output_path.read_text()
    assert "remote_unhashed" not in raw
    assert "hash_error" not in raw

    by_name = {c["name"]: c for c in json.loads(raw)["components"]}
    assert "hashes" not in by_name["remote.safetensors"], "sentinel must omit the field"
    assert "hashes" not in by_name["unreadable.pt"]
    assert by_name["local.gguf"]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]

    errors = JsonStrictValidator(SchemaVersion.V1_7).validate_str(raw)
    assert errors is None, f"sentinel hashes broke 1.7 validation: {errors}"


def test_default_scan_output_validates_against_the_1_7_schema(tmp_path):
    """AC #1, end to end: what the CLI actually writes to disk is valid 1.7."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    output_path = tmp_path / "validated.json"
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path)])

    errors = JsonStrictValidator(SchemaVersion.V1_7).validate_str(output_path.read_text())
    assert errors is None, f"CLI output failed 1.7 validation: {errors}"


def test_cli_scan_markdown_default_output(tmp_path, monkeypatch):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_restricted_file(tmp_path)
    create_mock_gguf(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "markdown"])
    assert result.exit_code == 2
    md_path = tmp_path / "aisbom-report.md"
    assert md_path.exists()
    content = md_path.read_text()
    assert "AIsbom Report" in content
    assert "mock_malware.pt" in content
    assert "mock_malware.pt" in content

def test_cli_diff_command(tmp_path):
    # Use generator to make real files
    create_mock_malware_file(tmp_path)
    (tmp_path / "sbom1.json").write_text(json.dumps({"components": []}))
    (tmp_path / "sbom2.json").write_text(json.dumps({
        "components": [{
            "name": "mock_malware.pt", 
            "version": "1.0", 
            "description": "Risk: CRITICAL"
        }]
    }))
    
    result = runner.invoke(app, ["diff", str(tmp_path/"sbom1.json"), str(tmp_path/"sbom2.json")])
    assert result.exit_code == 1
    assert "FAILURE" in result.stdout
    assert "mock_malware.pt" in result.stdout


# ---------------------------------------------------------------------------
# VEX output alongside the SBOM.
# ---------------------------------------------------------------------------


def _scan_with_vex(tmp_path, *extra_args, expect_exit=2):
    """Scan a tree holding one malicious .pt and one GGUF, emitting VEX."""
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_gguf(tmp_path)
    output_path = tmp_path / "sbom.json"
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--output", str(output_path), "--vex", *extra_args],
    )
    assert result.exit_code == expect_exit, result.output
    return output_path, result


def test_vex_writes_both_flavors_beside_the_sbom(tmp_path):
    _scan_with_vex(tmp_path)
    assert (tmp_path / "sbom.openvex.json").exists()
    assert (tmp_path / "sbom.vex.cdx.json").exists()


def test_vex_products_resolve_into_the_sbom_the_same_run_wrote(tmp_path):
    """AC #3: the cross-reference must actually join the two documents."""
    output_path, _ = _scan_with_vex(tmp_path)
    sbom = json.loads(output_path.read_text())
    openvex = json.loads((tmp_path / "sbom.openvex.json").read_text())

    serial = sbom["serialNumber"]
    sbom_refs = {c["bom-ref"] for c in sbom["components"]}

    assert openvex["statements"], "expected at least one statement"
    for statement in openvex["statements"]:
        document, _, ref = statement["products"][0]["@id"].partition("#")
        assert document == serial
        assert ref in sbom_refs


def test_vex_cyclonedx_affects_resolve_into_the_sbom(tmp_path):
    output_path, _ = _scan_with_vex(tmp_path)
    sbom = json.loads(output_path.read_text())
    vex = json.loads((tmp_path / "sbom.vex.cdx.json").read_text())

    sbom_refs = {c["bom-ref"] for c in sbom["components"]}
    for vulnerability in vex["vulnerabilities"]:
        for affected in vulnerability["affects"]:
            assert affected["ref"] in sbom_refs


def test_vex_reports_the_malicious_pickle_as_affected(tmp_path):
    _scan_with_vex(tmp_path)
    openvex = json.loads((tmp_path / "sbom.openvex.json").read_text())
    affected = [
        s for s in openvex["statements"]
        if s["status"] == "affected"
        and s["vulnerability"]["name"] == "AISBOM-PICKLE-RCE"
    ]
    assert len(affected) == 1
    assert "mock_malware.pt" in affected[0]["products"][0]["@id"]


def test_vex_format_openvex_writes_only_that_flavor(tmp_path):
    _scan_with_vex(tmp_path, "--vex-format", "openvex")
    assert (tmp_path / "sbom.openvex.json").exists()
    assert not (tmp_path / "sbom.vex.cdx.json").exists()


def test_vex_format_cyclonedx_writes_only_that_flavor(tmp_path):
    _scan_with_vex(tmp_path, "--vex-format", "cyclonedx")
    assert (tmp_path / "sbom.vex.cdx.json").exists()
    assert not (tmp_path / "sbom.openvex.json").exists()


def test_no_vex_flag_writes_no_vex_files(tmp_path):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    output_path = tmp_path / "sbom.json"
    runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path)])
    assert output_path.exists()
    assert not (tmp_path / "sbom.openvex.json").exists()
    assert not (tmp_path / "sbom.vex.cdx.json").exists()


def test_vex_is_refused_for_non_cyclonedx_output(tmp_path):
    """A VEX file next to an SPDX document would dangle."""
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    result = runner.invoke(
        app,
        [
            "scan", str(tmp_path),
            "--format", "spdx",
            "--output", str(tmp_path / "sbom.spdx.json"),
            "--vex",
        ],
    )
    assert result.exit_code == 1
    assert "--vex requires --format json" in result.output
    assert not list(tmp_path.glob("*openvex*"))


def test_vex_missing_baseline_fails_before_scanning(tmp_path):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    result = runner.invoke(
        app,
        [
            "scan", str(tmp_path),
            "--output", str(tmp_path / "sbom.json"),
            "--vex",
            "--vex-baseline", str(tmp_path / "nope.json"),
        ],
    )
    assert result.exit_code == 1
    assert "VEX baseline not found" in result.output


def test_vex_baseline_turns_a_removed_finding_into_fixed(tmp_path):
    """Remediation evidence: scan a dirty tree, clean it, re-scan with baseline."""
    import pickle
    import zipfile

    _write_malicious_pt(tmp_path / "mock_malware.pt")
    baseline_path = tmp_path / "baseline.json"
    runner.invoke(app, ["scan", str(tmp_path), "--output", str(baseline_path)])
    assert baseline_path.exists()

    # Replace the malicious payload with a benign pickle at the same path, so
    # the artifact index (and therefore the bom-ref) is unchanged.
    with zipfile.ZipFile(tmp_path / "mock_malware.pt", "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zf.writestr("archive/version", "3")

    result = runner.invoke(
        app,
        [
            "scan", str(tmp_path),
            "--output", str(tmp_path / "after.json"),
            "--vex",
            "--vex-format", "openvex",
            "--vex-baseline", str(baseline_path),
        ],
    )
    assert result.exit_code == 0, result.output

    openvex = json.loads((tmp_path / "after.openvex.json").read_text())
    fixed = [s for s in openvex["statements"] if s["status"] == "fixed"]
    assert len(fixed) == 1
    assert fixed[0]["vulnerability"]["name"] == "AISBOM-PICKLE-RCE"
    assert "fixed since baseline" in result.output


# ---------------------------------------------------------------------------
# CVE-keyed statements for requirements.txt pins, via OSV.
# ---------------------------------------------------------------------------


def _osv_tree(tmp_path, requirements="requests==2.19.0\ntorch>=2.0\n"):
    _write_malicious_pt(tmp_path / "mock_malware.pt")
    create_mock_gguf(tmp_path)
    (tmp_path / "requirements.txt").write_text(requirements)
    return tmp_path / "sbom.json"


def _fake_osv(monkeypatch):
    from tests.test_osv import FakeOSV, _requests_advisory

    fake = FakeOSV(
        [_requests_advisory()],
        matches={("requests", "2.19.0"): ["GHSA-x84v-xcm2-53pg"]},
    )
    monkeypatch.setattr("aisbom.osv._default_session", lambda: fake)
    return fake


def _finding_class_statements(openvex):
    return sorted(
        (s["vulnerability"]["name"], s["products"][0]["@id"].partition("#")[2],
         s["status"])
        for s in openvex["statements"]
        if s["vulnerability"]["name"].startswith("AISBOM-")
    )


def test_vex_carries_cve_statements_for_pinned_dependencies(tmp_path, monkeypatch):
    output_path = _osv_tree(tmp_path)
    fake = _fake_osv(monkeypatch)

    result = runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path), "--vex"])
    assert result.exit_code == 2, result.output
    output = " ".join(result.output.split())  # Rich wraps long lines
    assert "1 CVE statement(s) across 1 pinned dependency" in output
    assert "1 unpinned dependency skipped" in output

    sbom = json.loads(output_path.read_text())
    refs = {c["bom-ref"] for c in sbom["components"]}
    openvex = json.loads((tmp_path / "sbom.openvex.json").read_text())
    cdx = json.loads((tmp_path / "sbom.vex.cdx.json").read_text())

    [cve] = [s for s in openvex["statements"]
             if s["vulnerability"]["name"] == "CVE-2018-18074"]
    assert cve["status"] == "affected"
    assert cve["products"][0]["@id"].partition("#")[2] in refs
    # The model findings are still in the same document.
    assert any(s["vulnerability"]["name"] == "AISBOM-PICKLE-RCE"
               and s["status"] == "affected" for s in openvex["statements"])

    [entry] = [v for v in cdx["vulnerabilities"] if v["id"] == "CVE-2018-18074"]
    assert all(a["ref"] in refs for a in entry["affects"])
    # Only the exact pin was sent to OSV.
    assert [q["package"]["name"] for q in fake.posts[0]["queries"]] == ["requests"]


def test_no_osv_flag_makes_no_request(tmp_path, monkeypatch):
    output_path = _osv_tree(tmp_path)
    fake = _fake_osv(monkeypatch)
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--output", str(output_path), "--vex", "--no-osv"]
    )
    assert result.exit_code == 2, result.output
    assert fake.calls == 0
    openvex = json.loads((tmp_path / "sbom.openvex.json").read_text())
    assert not any(s["vulnerability"]["name"].startswith("CVE-")
                   for s in openvex["statements"])


def test_no_osv_env_var_makes_no_request(tmp_path, monkeypatch):
    output_path = _osv_tree(tmp_path)
    fake = _fake_osv(monkeypatch)
    monkeypatch.setenv("AISBOM_NO_OSV", "1")
    result = runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path), "--vex"])
    assert result.exit_code == 2, result.output
    assert fake.calls == 0


def test_a_scan_without_vex_never_contacts_osv(tmp_path, monkeypatch):
    output_path = _osv_tree(tmp_path)
    fake = _fake_osv(monkeypatch)
    result = runner.invoke(app, ["scan", str(tmp_path), "--output", str(output_path)])
    assert result.exit_code == 2, result.output
    assert fake.calls == 0


def test_air_gapped_scan_still_succeeds_with_every_model_finding(tmp_path, monkeypatch):
    """Verified, not assumed: the real HTTP client, with the network cut.

    The conftest stub is undone so `requests` genuinely tries to connect, and
    the socket layer refuses. The run must exit exactly as a --no-osv run of
    the same tree does, carrying the identical finding-class statements.
    """
    import socket

    import requests as real_requests

    offline_dir = tmp_path / "offline"
    disabled_dir = tmp_path / "disabled"
    offline_dir.mkdir()
    disabled_dir.mkdir()

    disabled_out = _osv_tree(disabled_dir)
    baseline = runner.invoke(
        app, ["scan", str(disabled_dir), "--output", str(disabled_out), "--vex", "--no-osv"]
    )

    attempts = []

    def refuse(*args, **kwargs):
        attempts.append(args)
        raise OSError("network is unreachable (air-gapped test)")

    monkeypatch.setattr("aisbom.osv._default_session", lambda: real_requests)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)

    offline_out = _osv_tree(offline_dir)
    offline = runner.invoke(
        app, ["scan", str(offline_dir), "--output", str(offline_out), "--vex"]
    )

    assert attempts, "the lookup never tried the network, so nothing was proven"
    assert offline.exit_code == baseline.exit_code == 2, offline.output
    assert "VEX carries no CVE statements" in " ".join(offline.output.split())

    offline_vex = json.loads((offline_dir / "sbom.openvex.json").read_text())
    disabled_vex = json.loads((disabled_dir / "sbom.openvex.json").read_text())
    assert _finding_class_statements(offline_vex) == _finding_class_statements(disabled_vex)
    assert _finding_class_statements(offline_vex), "expected model findings"
    assert not any(s["vulnerability"]["name"].startswith("CVE-")
                   for s in offline_vex["statements"])
    assert json.loads((offline_dir / "sbom.vex.cdx.json").read_text())["vulnerabilities"]

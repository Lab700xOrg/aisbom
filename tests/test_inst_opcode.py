"""Imports spelled with the INST opcode, and pickles that resemble a codec.

INST (`i` + "module\\nname\\n") imports and calls in one opcode, so its
arguments come *before* it, unlike GLOBAL's. Nothing here is ever loaded.
"""

import time

import pytest

from aisbom import pickle_containers as pc
from aisbom.linter import MigrationLinter
from aisbom.safety import salvage_globals, scan_pickle_stream
from aisbom.scanner import DeepScanner

INST = b"(S'echo hi'\nios\nsystem\n."
BOTH_MODES = pytest.mark.parametrize("strict", [False, True])


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def scan_file(tmp_path, filename, blob, strict=False, **kwargs):
    (tmp_path / filename).write_bytes(blob)
    results = DeepScanner(str(tmp_path), strict_mode=strict, **kwargs).scan()
    assert len(results["artifacts"]) == 1
    return results["artifacts"][0]


# --- judged like GLOBAL --------------------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("stream", [
    INST,
    b"\x80\x02" + INST,
    b"ios\nsystem\n.",           # imported before the missing MARK is noticed
    b"(S'echo hi'\nios\nsystem\n",  # no STOP
    b"N." + INST,                # second stream of a legacy file
], ids=["bare", "proto2", "no-mark", "no-stop", "second-stream"])
def test_inst_import_is_named(stream, strict):
    assert scan_pickle_stream(stream, strict)[0] == labelled("os.system", strict)


@BOTH_MODES
@pytest.mark.parametrize("ext", ["bin", "pt", "pth", "pkl", "joblib"])
@pytest.mark.parametrize("prefix", [b"", b"\x80\x02"], ids=["proto0", "proto2"])
def test_inst_import_is_critical_in_every_extension(tmp_path, ext, prefix, strict):
    artifact = scan_file(tmp_path, f"m.{ext}", prefix + INST, strict)
    assert artifact["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('os.system', strict)})"
    )


def test_inst_of_an_unknown_class_is_flagged_only_by_strict():
    stream = b"(isome_module\nSomeClass\n."
    assert scan_pickle_stream(stream) == []
    assert scan_pickle_stream(stream, True) == ["UNSAFE_IMPORT: some_module.SomeClass"]


@BOTH_MODES
def test_inst_of_an_allowlisted_class_is_clean(strict):
    assert scan_pickle_stream(b"(icollections\nOrderedDict\n.", strict) == []


@pytest.mark.parametrize("lines", [2, 3, 4, 7])
def test_import_lines_in_a_path_config_are_not_an_inst(tmp_path, lines):
    body = b"".join(b"import package_%d\n" % i for i in range(lines))
    assert scan_file(tmp_path, "m.pth", body, strict=True)["risk_level"] == "LOW"


@BOTH_MODES
def test_import_lines_do_not_hide_an_inst_that_follows(strict):
    stream = b"import a\nimport b\n" + INST
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


def test_a_module_named_like_an_import_line_is_still_unknown_to_strict():
    assert scan_pickle_stream(b"(import\nThing\n.", True) == ["UNSAFE_IMPORT: mport.Thing"]


# --- dual-use constructors: the arguments are already on the stack -------

DUAL_USE_ARGUMENTS = {
    "STRING": b"(S'system'\n",
    "UNICODE": b"(Vsystem\n",
    "BINSTRING": b"(T\x06\x00\x00\x00system",
    "SHORT_BINSTRING": b"(U\x06system",
    "BINUNICODE": b"(X\x06\x00\x00\x00system",
    "SHORT_BINUNICODE": b"(\x8c\x06system",
    "BINUNICODE8": b"(\x8d\x06" + b"\x00" * 7 + b"system",
    "memo, pushed before the MARK": b"S'system'\np0\n0(g0\n",
    "behind another import": b"(S'system'\nccollections\nOrderedDict\n0",
}


@BOTH_MODES
@pytest.mark.parametrize("args", DUAL_USE_ARGUMENTS.values(), ids=DUAL_USE_ARGUMENTS)
@pytest.mark.parametrize("ctor", ["operator.methodcaller", "_operator.attrgetter"])
def test_dual_use_inst_is_judged_by_the_arguments_before_it(args, ctor, strict):
    stream = args + b"i" + ctor.replace(".", "\n").encode() + b"\n."
    assert scan_pickle_stream(stream, strict) == [labelled(f"{ctor}('system')", strict)]


@BOTH_MODES
def test_dual_use_inst_with_an_ordinary_argument_is_clean(strict):
    assert scan_pickle_stream(b"(S'weight'\nioperator\nattrgetter\n.", strict) == []


@BOTH_MODES
def test_an_inst_among_the_arguments_does_not_settle_a_pending_constructor(strict):
    stream = (b"coperator\nmethodcaller\n((icollections\nOrderedDict\n0"
              b"Vsystem\ntR.")
    assert scan_pickle_stream(stream, strict) == [
        labelled("operator.methodcaller('system')", strict)
    ]


@BOTH_MODES
def test_a_second_constructor_does_not_discard_the_first(strict):
    stream = (b"coperator\nmethodcaller\n(Vsystem\n(icollections\nOrderedDict\n"
              b"coperator\nattrgetter\n(Vweight\ntR.")
    assert scan_pickle_stream(stream, strict) == [
        labelled("operator.methodcaller('system')", strict)
    ]


# --- salvage ---------------------------------------------------------------

NOT_A_PICKLE = b"\x00\x01\x02\xff"


@BOTH_MODES
def test_salvage_names_an_inst_import(strict):
    assert scan_pickle_stream(NOT_A_PICKLE + INST, strict) == [
        labelled("os.system", strict)
    ]


@pytest.mark.parametrize("lead", [b"c", b"i", b"cc", b"cos", b"A\nc"])
def test_salvage_is_not_shifted_by_the_byte_before_the_opcode(lead):
    for opcode in (b"c", b"i"):
        data = NOT_A_PICKLE + lead + opcode + b"os\nsystem\n"
        assert ("os", "system") in salvage_globals(data)


PUSHES = {
    "SHORT_BINUNICODE": lambda s: b"\x8c" + bytes([len(s)]) + s,
    "BINUNICODE": lambda s: b"X" + len(s).to_bytes(4, "little") + s,
    "BINUNICODE8": lambda s: b"\x8d" + len(s).to_bytes(8, "little") + s,
}


@pytest.mark.parametrize("memo", [b"", b"\x94", b"q\x00", b"q\x58"])
@pytest.mark.parametrize("name_push", PUSHES.values(), ids=PUSHES)
@pytest.mark.parametrize("module_push", PUSHES.values(), ids=PUSHES)
@pytest.mark.parametrize("module,name", [
    ("os", "system"), ("asyncio.unix_events", "run"), ("pip._internal.cli.main", "main"),
])
def test_salvage_reads_every_stack_global_spelling(module_push, name_push, memo, module, name):
    data = (NOT_A_PICKLE + module_push(module.encode()) + memo
            + name_push(name.encode()) + memo + b"\x93")
    assert salvage_globals(data) == [(module, name)]


def test_salvage_skips_a_lookalike_module_and_bad_utf8():
    push = PUSHES["SHORT_BINUNICODE"]
    tail = push(b"run") + b"\x93"
    assert salvage_globals(push(b"asyncio.\xff") + tail) == []
    assert salvage_globals(push(b"osmium") + push(b"system") + b"\x93") == []
    assert salvage_globals(push(b"os") + push(b"path") + b"\x93") == []
    assert salvage_globals(push(b"os") + push(b"run") + b"\x93") == []


DECOYS = {
    "benign GLOBALs": b"".join(b"cm%d\nName\n" % i for i in range(200)),
    "stray STACK_GLOBALs": b"\x93" * 250_000,
    "lookalike pushes": b"\x8c\x02os" * 50_000,
}


@BOTH_MODES
@pytest.mark.parametrize("decoy", DECOYS.values(), ids=DECOYS)
@pytest.mark.parametrize("payload", [
    INST, b"cos\nsystem\n", b"\x8c\x02os\x94\x8c\x06system\x94\x93",
], ids=["INST", "GLOBAL", "STACK_GLOBAL"])
def test_decoys_cannot_use_up_the_salvage_limits(decoy, payload, strict):
    assert scan_pickle_stream(NOT_A_PICKLE + decoy + payload, strict) == [
        labelled("os.system", strict)
    ]


@pytest.mark.parametrize("unit", [
    b"\x93", b"c", b"i", b"cos.", b"ios\n", b"\x8c\x02os", b"\x8c\x03run\x93",
    b"X\x02\x00\x00\x00os", b"\x8c\x02os\x8c\x06system", b"c" * 250 + b"\nrun\n",
    b"casyncio." + b"a" * 250,
])
def test_salvage_cost_stays_linear(unit):
    data = unit * (1_000_000 // len(unit))
    started = time.process_time()
    salvage_globals(data)
    # A second on slow CI is ample: the old walk needed minutes for this size.
    assert time.process_time() - started < 5


# --- a codec claim that the bytes do not honour --------------------------

GLOBAL_AFTER_S = b"(S'a'\n0cos\nsystem\n(S'x'\ntR."

# Opens as a pickle that pushes a string, and as bzip2 by its three-byte magic.
BZ2_LOOKALIKE = b"BZh\x00\x00" + b"A" * 0x685A + INST
# `(r` also satisfies the zlib header test; the rest is not deflate data.
ZLIB_BY_LONG_BINPUT = b"(r\xff\xff\xff\xff0" + INST


@BOTH_MODES
@pytest.mark.parametrize("ext", ["pkl", "joblib"])
@pytest.mark.parametrize("blob", [GLOBAL_AFTER_S, BZ2_LOOKALIKE, ZLIB_BY_LONG_BINPUT],
                         ids=["zlib", "bz2", "zlib-binput"])
def test_a_failed_codec_claim_does_not_skip_the_scan(tmp_path, ext, blob, strict):
    artifact = scan_file(tmp_path, f"m.{ext}", blob, strict)
    assert labelled("os.system", strict) in artifact["details"]["threats"]
    assert artifact["risk_level"].startswith("CRITICAL (RCE Detected")


@BOTH_MODES
@pytest.mark.parametrize("magic", [b"\x04\x22\x4d\x18", b"\x28\xb5\x2f\xfd", b"ZF0x1 "])
def test_bytes_behind_an_unopened_codec_are_scanned(tmp_path, magic, strict):
    artifact = scan_file(tmp_path, "m.joblib", magic + b"\xff" + INST, strict)
    assert labelled("os.system", strict) in artifact["details"]["threats"]


def test_a_pickle_that_is_not_the_claimed_codec_is_reported_as_a_pickle(tmp_path):
    artifact = scan_file(tmp_path, "m.pkl", b"(S'hello'\nl.")
    assert artifact["risk_level"] == "MEDIUM (Pickle Present)"
    assert artifact["details"]["container"] == "bare"
    assert "compression" not in artifact["details"]


def test_the_linter_still_reads_a_pickle_that_is_not_the_claimed_codec(tmp_path):
    artifact = scan_file(tmp_path, "m.pkl", GLOBAL_AFTER_S, lint=True)
    assert any("os.system" in str(issue) for issue in artifact["details"]["lint_report"])


def test_a_damaged_codec_is_still_an_unscanned_container(tmp_path):
    artifact = scan_file(tmp_path, "m.pkl", b"\x78\x9c" + b"\xff" * 64)
    assert artifact["risk_level"] == "MEDIUM (Unscanned Container: zlib)"
    assert artifact["details"]["scan_incomplete"] is True


def test_raw_bytes_running_past_the_stream_limit_are_not_a_clean_bill(tmp_path, monkeypatch):
    monkeypatch.setattr("aisbom.safety.PICKLE_MAX_STREAMS", 2)
    artifact = scan_file(tmp_path, "m.pkl", b"(S'a'\nl." + b"N." * 5)
    assert artifact["risk_level"] == "MEDIUM (Pickle Scan Incomplete)"


@BOTH_MODES
def test_a_pickle_that_also_inflates_is_read_both_ways(tmp_path, monkeypatch, strict):
    """zlib has no magic, so one file can be valid as both. The `(S"` opening is
    also the start of a fixed-Huffman block, which can inflate to something
    harmless while the loader reads the pickle."""
    monkeypatch.setattr(pc, "decompress", lambda *a, **k: (b"N.", True))
    artifact = scan_file(tmp_path, "m.pkl", INST, strict)
    assert artifact["details"]["threats"] == [labelled("os.system", strict)]


# --- migration linter ------------------------------------------------------

def test_linter_checks_the_inst_import():
    errors = MigrationLinter().lint_pickle(INST)
    assert [e.message for e in errors if e.severity == "ERROR"] == [
        "Custom Class Import Detected: os.system"
    ]
    assert any("INST" in e.message for e in errors if e.severity == "WARNING")


def test_linter_accepts_an_inst_of_a_default_safe_class():
    errors = MigrationLinter().lint_pickle(b"(icollections\nOrderedDict\n.")
    assert [e for e in errors if e.severity == "ERROR"] == []

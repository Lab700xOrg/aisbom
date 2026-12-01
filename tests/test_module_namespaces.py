"""A module's own namespace, from which any builtin can be fetched by key.

Nothing here is ever loaded.
"""

import pickle
import string
import textwrap
import time

import pytest

from aisbom.safety import salvage_globals, scan_pickle_stream
from aisbom.scanner import DeepScanner

dill = pytest.importorskip("dill")

NOT_A_PICKLE = b"\x00\x01\x02\xff"
BOTH_MODES = pytest.mark.parametrize("strict", [False, True])
EVERY_IMPORT = pytest.mark.parametrize("opcode", ["GLOBAL", "INST", "STACK_GLOBAL"])


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def spell(opcode, module, name):
    module, name = module.encode(), name.encode()
    if opcode == "STACK_GLOBAL":
        return (b"\x8c" + bytes([len(module)]) + module + b"\x94"
                + b"\x8c" + bytes([len(name)]) + name + b"\x94\x93")
    return (b"c" if opcode == "GLOBAL" else b"(i") + module + b"\n" + name + b"\n"


# What the unpickler would run if it were given this: operator.getitem(namespace, key).
def getitem(namespace, key=b"Veval\n"):
    return b"coperator\ngetitem\n(" + namespace + key + b"tR."


MODULES = pytest.mark.parametrize("module", ["functools", "operator", "collections", "torch", "my.pkg"])


@BOTH_MODES
@EVERY_IMPORT
@MODULES
@pytest.mark.parametrize("name", ["__builtins__", "__globals__"])
@pytest.mark.parametrize("header", [b"", b"\x80\x02", b"\x80\x04"])
def test_a_namespace_import_is_reported(module, name, header, opcode, strict):
    expected = labelled(f"{module}.{name}", strict)
    assert expected in scan_pickle_stream(header + spell(opcode, module, name) + b".", strict)
    assert expected in scan_pickle_stream(header + getitem(spell(opcode, module, name)), strict)


@BOTH_MODES
@EVERY_IMPORT
@MODULES
def test_a_module_dict_is_reported_when_something_is_called(module, opcode, strict):
    expected = labelled(f"{module}.__dict__", strict)
    assert expected in scan_pickle_stream(getitem(spell(opcode, module, "__dict__")), strict)


CALLS = {
    "REDUCE": b"ccollections\nOrderedDict\n)R.",
    "NEWOBJ": b"ccollections\nOrderedDict\n)\x81.",
    "NEWOBJ_EX": b"ccollections\nOrderedDict\n)}\x92.",
    "OBJ": b"(ccollections\nOrderedDict\no.",
    "INST": b"(icollections\nOrderedDict\n.",
    "no STOP": b"ccollections\nOrderedDict\n)R",
    "cut short": b"ccollections\nOrderedDict\n)R\xff",
}


@BOTH_MODES
@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS)
def test_any_call_counts_wherever_it_is(call, strict):
    namespace = b"cfunctools\n__dict__\n0"
    expected = labelled("functools.__dict__", strict)
    assert scan_pickle_stream(namespace + call, strict) == [expected]
    if call.endswith(b"."):
        assert scan_pickle_stream(call[:-1] + b"0" + namespace + b"N.", strict) == [expected]


@BOTH_MODES
def test_a_call_in_another_stream_does_not_count(strict):
    streams = b"cstring\n__dict__\n." + b"ccollections\nOrderedDict\n)R."
    assert scan_pickle_stream(streams, strict) == []


@BOTH_MODES
@EVERY_IMPORT
@pytest.mark.parametrize("module,name", [
    ("functools", "wraps.__globals__"), ("functools", "wraps.__builtins__"),
    ("functools", "__builtins__.get"), ("functools", "__dict__.get"),
    ("collections", "OrderedDict.__dict__"), ("torch", "a.b.__globals__.get"),
])
def test_a_path_through_a_namespace_is_reported(module, name, opcode, strict):
    stream = b"\x80\x04" + spell(opcode, module, name) + b"."
    assert scan_pickle_stream(stream, strict) == [labelled(f"{module}.{name}", strict)]


@BOTH_MODES
@pytest.mark.parametrize("stream", [
    b"coperator\ngetitem\n(cfunctools\n__builtins__\nVeval\ntR(V1\ntR.",
    b"\x80\x04coperator\ngetitem\n(coperator\ngetitem\n(cfunctools\nwraps.__globals__\n"
    b"V__builtins__\ntRVeval\ntR(V1\ntR.",
    b"citertools\nstarmap\n(coperator\ngetitem\n]((cfunctools\n__dict__\nV__builtins__\ntetR.",
    b"cfunctools\n__builtins__\np0\n0coperator\ngetitem\n(g0\nVeval\ntR.",
])
@pytest.mark.parametrize("ext", ["pkl", "pt", "bin", "joblib"])
def test_the_chain_is_critical(tmp_path, ext, stream, strict):
    (tmp_path / f"m.{ext}").write_bytes(stream)
    artifact = DeepScanner(str(tmp_path), strict_mode=strict).scan()["artifacts"][0]
    assert artifact["risk_level"].startswith("CRITICAL (RCE Detected")


# --- what ordinary pickles hold --------------------------------------------

@pytest.mark.parametrize("recurse", [False, True])
@pytest.mark.parametrize("protocol", range(6))
@pytest.mark.parametrize("namespace", [string.__dict__, textwrap.__dict__])
def test_a_module_dict_saved_by_dill_gains_no_finding(namespace, protocol, recurse):
    """dill writes `module\\n__dict__` for one, and calls nothing."""
    data = dill.dumps(namespace, protocol, recurse=recurse)
    assert b"__dict__" in data
    assert scan_pickle_stream(data) == []
    assert not [t for t in scan_pickle_stream(data, True) if t.endswith("string.__dict__")]


@BOTH_MODES
@pytest.mark.parametrize("protocol", range(6))
def test_the_names_as_plain_strings_are_clean(protocol, strict):
    value = [{"__dict__": 1, "__globals__": "__builtins__"}, "functools", "__builtins__",
             ("functools", "__globals__")]
    assert scan_pickle_stream(pickle.dumps(value, protocol), strict) == []


@BOTH_MODES
@pytest.mark.parametrize("name", ["__init__", "builtins", "dict", "globals_", "__dictoffset__"])
def test_similar_names_are_clean(name, strict):
    assert scan_pickle_stream(getitem(b"ctorch\n" + name.encode() + b"\n"), strict) == []


def test_dots_are_part_of_the_name_below_protocol_4():
    assert scan_pickle_stream(b"\x80\x02cfunctools\nwraps.__globals__\n.") == []


# --- salvage ---------------------------------------------------------------

@BOTH_MODES
@EVERY_IMPORT
@MODULES
@pytest.mark.parametrize("name", ["__builtins__", "__globals__", "__dict__"])
def test_salvage_finds_a_namespace_behind_raw_bytes(module, name, opcode, strict):
    threats = scan_pickle_stream(NOT_A_PICKLE + spell(opcode, module, name) + b".", strict)
    assert len(threats) == 1 and threats[0].endswith(f".{name}")


PUSHES = {
    "STRING": lambda s: b"S'" + s + b"'\n", "UNICODE": lambda s: b"V" + s + b"\n",
    "SHORT_BINSTRING": lambda s: b"U" + bytes([len(s)]) + s,
    "BINUNICODE": lambda s: b"X" + len(s).to_bytes(4, "little") + s,
}


@pytest.mark.parametrize("memo", [b"", b"\x94", b"q\x00", b"p12\n", b"r\x00\x01\x00\x00"])
@pytest.mark.parametrize("push", PUSHES.values(), ids=PUSHES)
def test_salvage_reads_the_string_spellings(push, memo):
    data = NOT_A_PICKLE + push(b"functools") + memo + push(b"__builtins__") + memo + b"\x93"
    assert len(salvage_globals(data)) == 1


@pytest.mark.parametrize("data", [
    b"object\n__dict__\nabstract\n__globals__\nbasic\n__builtins__\n",       # a list of names
    "café object\n__dict__\nicon\n__builtins__\n".encode(),
    b"\xff\x8c\x08__dict__\x94h\x01h\x02\x93",      # a key, then a global from the memo
    b"\xff\x8c\x08__dict__\x94K\x01\x93", b"\xff__dict__", b"\xffc\n__dict__\n",
])
def test_salvage_leaves_ordinary_mentions_alone(data):
    assert salvage_globals(data) == []


@pytest.mark.parametrize("unit", [
    b"ca\n__dict__", b"c" * 99 + b"\n__", b"__dict__", b"__builtins__\x94", b"__globals__q\x00",
    b"ca\n__dict__\n", b"__dict__\x93",
])
def test_salvage_of_namespaces_stays_linear(unit):
    data = NOT_A_PICKLE + unit * (1_000_000 // len(unit))
    started = time.process_time()
    salvage_globals(data)
    assert time.process_time() - started < 8

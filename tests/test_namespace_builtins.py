"""Builtins that hand back a namespace, from which any builtin can be fetched by key.

`vars(module)` is the module's `__dict__` and `globals()` is the loader's, so
`operator.getitem` on either reaches `eval` without naming it. Nothing here is
ever loaded.
"""

import pickle

import pytest

from aisbom.safety import salvage_globals, scan_pickle_stream

BOTH_MODES = pytest.mark.parametrize("strict", [False, True])
NAMESPACES = pytest.mark.parametrize("name", ["vars", "globals", "locals"])


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def spell(opcode, module, name):
    module, name = module.encode(), name.encode()
    if opcode == "STACK_GLOBAL":
        return (b"\x8c" + bytes([len(module)]) + module + b"\x94"
                + b"\x8c" + bytes([len(name)]) + name + b"\x94\x93")
    return (b"c" if opcode == "GLOBAL" else b"(i") + module + b"\n" + name + b"\n"


def getitem(namespace, key):
    return b"coperator\ngetitem\n(" + namespace + key + b"tR"


@BOTH_MODES
@NAMESPACES
@pytest.mark.parametrize("opcode", ["GLOBAL", "INST", "STACK_GLOBAL"])
def test_a_namespace_builtin_is_reported(name, opcode, strict):
    stream = b"\x80\x04" + spell(opcode, "builtins", name) + b"."
    assert labelled(f"builtins.{name}", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
@NAMESPACES
def test_the_python_2_spelling_is_reported(name, strict):
    stream = b"\x80\x02c__builtin__\n" + name.encode() + b"\n."
    assert labelled(f"__builtin__.{name}", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
def test_vars_of_an_imported_module_reaches_eval(strict):
    # getitem(getitem(vars(posixpath.os), '__builtins__'), 'eval')
    vars_of_os = b"cbuiltins\nvars\n(cposixpath\nos\ntR"
    builtins_dict = getitem(vars_of_os, b"V__builtins__\n")
    stream = getitem(builtins_dict, b"Veval\n") + b"."
    assert labelled("builtins.vars", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
def test_globals_of_the_loader_reaches_eval(strict):
    globals_ = b"cbuiltins\nglobals\n)R"
    stream = getitem(getitem(globals_, b"V__builtins__\n"), b"Veval\n") + b"."
    assert labelled("builtins.globals", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
@NAMESPACES
def test_a_dotted_path_to_one_is_reported(name, strict):
    stream = b"\x80\x04" + spell("STACK_GLOBAL", "functools", f"__builtins__.{name}") + b"."
    assert scan_pickle_stream(stream, strict)


@NAMESPACES
def test_salvage_finds_one_in_bytes_that_do_not_disassemble(name):
    data = b"\x00\x01\xff" + spell("GLOBAL", "builtins", name) + b"\xff\xff"
    assert ("builtins", name) in salvage_globals(data)


@pytest.mark.parametrize("value", [
    {"a": [1, 2.5, "x"], "b": (None, True)},
    {1, 2, 3},
    frozenset({"a"}),
    bytearray(b"ab"),
    slice(1, 2),
    range(3),
    complex(1, 2),
])
@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_ordinary_builtins_stay_clean(value, protocol):
    assert scan_pickle_stream(pickle.dumps(value, protocol), False) == []

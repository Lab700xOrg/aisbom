"""Names a pickle builds or hands over at load time instead of spelling out.

Three routes reach a sink without the file naming it as an import:

- `getattr(module, "system")`: the sink is an attribute name, not a global.
- An import whose module or name is the result of a call, such as
  `codecs.decode("flfgrz", "rot13")`, so neither string is in the file.
- `functools.partial(operator.methodcaller)`, which moves the method name to a
  later call.

Python writes `getattr` for every bound method and `partial` for every partial
object, so both stay clean when what they are given is harmless. Nothing here
is ever loaded.
"""

import datetime
import functools
import operator
import pickle
from collections import OrderedDict

import pytest

from aisbom.safety import UNRESOLVED_IMPORT, scan_pickle_stream

BOTH_MODES = pytest.mark.parametrize("strict", [False, True])


def new_kinds(threats):
    """Findings of the kinds these rules add. Strict mode's allowlist has its own
    verdict on names such as `builtins.len`, which is not what is tested here."""
    return [t for t in threats
            if t == UNRESOLVED_IMPORT or "getattr(" in t or "caller(" in t or "getter(" in t]


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def u(text):
    """SHORT_BINUNICODE."""
    data = text.encode()
    return b"\x8c" + bytes([len(data)]) + data


def computed(text):
    """A string that only exists once `codecs.decode` has run."""
    return b"c_codecs\ndecode\n(V" + text.encode() + b"\nVrot13\ntR"


OS = b"cposixpath\nos\n"      # the os module, by an allowlisted name
CALL = b"(S'echo hi'\ntR."    # call the result with one argument, then STOP


# --- getattr ---------------------------------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("stream", [
    b"cbuiltins\ngetattr\n(" + OS + b"S'system'\ntR" + CALL,
    b"c__builtin__\ngetattr\n(" + OS + b"S'system'\ntR" + CALL,
    b"\x80\x02c__builtin__\ngetattr\n" + OS + b"U\x06system\x86R" + CALL,
    b"\x80\x04" + u("builtins") + u("getattr") + b"\x93" + OS + u("system") + b"\x86R" + CALL,
    # The argument tuple built first and fetched from the memo.
    b"\x80\x02" + OS + b"U\x06system\x86q\x010c__builtin__\ngetattr\nh\x01R" + CALL,
    # OBJ and INST take the arguments from the stack.
    b"(cbuiltins\ngetattr\n" + OS + b"S'system'\no" + CALL,
    b"(" + OS + b"S'system'\nibuiltins\ngetattr\n" + CALL,
], ids=["GLOBAL", "py2 name", "proto 2", "STACK_GLOBAL", "memo", "OBJ", "INST"])
def test_getattr_on_an_import_is_judged_as_the_dotted_import(stream, strict):
    # getattr(posixpath.os, "system") is posixpath.os.system.
    assert labelled("posixpath.os.system", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
def test_getattr_chains_are_followed(strict):
    stream = (b"cbuiltins\ngetattr\n(cbuiltins\ngetattr\n(cposixpath\ngenericpath\nS'os'\ntR"
              b"S'system'\ntR" + CALL)
    assert labelled("posixpath.genericpath.os.system", strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
@pytest.mark.parametrize("target", [
    b"cfunctools\nwraps\n",                   # an import
    b"cdatetime\ndate\n(K\x01K\x01K\x01tR",  # something a call built
])
def test_getattr_of_a_namespace_name_is_reported_on_anything(target, strict):
    stream = b"cbuiltins\ngetattr\n(" + target + b"S'__globals__'\ntR."
    assert labelled("builtins.getattr('__globals__')", strict) in scan_pickle_stream(stream, strict)


@pytest.mark.parametrize("name", [b"run", b"compile", b"system", b"eval", b"__init__", b"__reduce__"])
def test_getattr_of_a_method_name_on_an_instance_is_clean(name):
    # What Python writes for a bound method, whatever the method is called.
    stream = b"cbuiltins\ngetattr\n(cdatetime\ndate\n(K\x01K\x01K\x01tRS'" + name + b"'\ntR."
    assert scan_pickle_stream(stream) == []


@pytest.mark.parametrize("module,cls,name", [
    (b"threading", b"Thread", b"run"), (b"collections", b"OrderedDict", b"__init__"),
    (b"datetime", b"date", b"__reduce__"),
])
def test_getattr_of_a_class_function_is_clean(module, cls, name):
    # What Python writes below protocol 4 for a function defined in a class.
    stream = b"cbuiltins\ngetattr\n(c" + module + b"\n" + cls + b"\nS'" + name + b"'\ntR."
    assert scan_pickle_stream(stream) == []


@BOTH_MODES
def test_getattr_of_a_computed_name_is_unresolved(strict):
    stream = b"cbuiltins\ngetattr\n(" + OS + computed("flfgrz") + b"tR" + CALL
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)


class _Helper:
    def method(self):
        return 1


@BOTH_MODES
@pytest.mark.parametrize("protocol", range(6))
@pytest.mark.parametrize("value", [
    [].append, {}.get, "text".upper, str.upper, dict.fromkeys,
    OrderedDict(a=1).keys, datetime.datetime.now,
], ids=["list.append", "dict.get", "str.upper", "unbound", "classmethod", "OrderedDict",
        "datetime"])
def test_ordinary_bound_methods_stay_clean(value, protocol, strict):
    threats = scan_pickle_stream(pickle.dumps(value, protocol), strict)
    assert (new_kinds(threats) if strict else threats) == []


@pytest.mark.parametrize("protocol", range(6))
def test_a_bound_method_of_an_ordinary_class_gains_no_finding(protocol):
    assert scan_pickle_stream(pickle.dumps(_Helper().method, protocol)) == []


# --- imports whose names are computed -------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("stream", [
    b"\x80\x04" + computed("bf") + computed("flfgrz") + b"\x93" + CALL,
    b"\x80\x04" + computed("bf") + u("system") + b"\x93" + CALL,
    b"\x80\x04" + u("os") + computed("flfgrz") + b"\x93" + CALL,
    # Kept in the memo, with a harmless import in between to reset any
    # memory of the last two strings.
    b"\x80\x04" + computed("bf") + b"q\x010" + computed("flfgrz") + b"q\x020"
    + u("collections") + u("OrderedDict") + b"\x930h\x01h\x02\x93" + CALL,
], ids=["both", "module", "name", "memo"])
def test_an_import_with_a_computed_name_is_unresolved(stream, strict):
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)


@pytest.mark.parametrize("stream", [
    # Neither operand is a string, so every unpickler refuses the import.
    b"\x80\x04NN\x93.",
    b"\x80\x04" + b"K\x01K\x02\x93.",
    # Too few operands: the load fails before anything is imported.
    b"\x80\x04" + computed("bf") + b"\x93.",
    b"\x80\x04" + computed("bf") + b"(" + computed("flfgrz") + b"\x93.",
    # The operands come from the memo as literals, as joblib writes them.
    b"\x80\x04" + u("numpy") + b"\x94" + u("dtype") + b"\x94h\x00h\x01\x93.",
], ids=["None", "ints", "one", "under a mark", "memo literals"])
def test_only_a_computed_operand_counts(stream):
    assert UNRESOLVED_IMPORT not in scan_pickle_stream(stream)


@BOTH_MODES
def test_a_dual_use_constructor_given_a_computed_name_is_unresolved(strict):
    stream = b"coperator\nmethodcaller\n(" + computed("flfgrz") + b"tR(" + OS + b"tR."
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)


# --- functools.partial -----------------------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("stream,label", [
    # partial(methodcaller) called with the name later, from the memo.
    (b"S'system'\n\x85q\x010cfunctools\npartial\n(coperator\nmethodcaller\ntRh\x01R(" + OS + b"tR.",
     "operator.methodcaller('system')"),
    # The name given to partial itself.
    (b"cfunctools\npartial\n(coperator\nmethodcaller\nS'system'\ntR)R(" + OS + b"tR.",
     "operator.methodcaller('system')"),
    # partial(getattr, os) called with the attribute name.
    (b"cfunctools\npartial\n(cbuiltins\ngetattr\n" + OS + b"tR(S'system'\ntR" + CALL,
     "posixpath.os.system"),
    # The form Python writes: partial(func), then its arguments by BUILD.
    (b"\x80\x02cfunctools\npartial\ncoperator\nmethodcaller\n\x85R"
     b"(coperator\nmethodcaller\nU\x06system\x85}Ntb)R(" + OS + b"tR.",
     "operator.methodcaller('system')"),
    # NEWOBJ builds a partial as well as REDUCE does.
    (b"\x80\x02cfunctools\npartial\ncoperator\nmethodcaller\nU\x06system\x86\x81)R(" + OS + b"tR.",
     "operator.methodcaller('system')"),
], ids=["called later", "given to partial", "getattr", "BUILD", "NEWOBJ"])
def test_a_wrapped_dual_use_call_is_judged_by_its_arguments(stream, label, strict):
    assert labelled(label, strict) in scan_pickle_stream(stream, strict)


@BOTH_MODES
def test_a_wrapped_call_with_a_computed_name_is_unresolved(strict):
    stream = (b"cfunctools\npartial\n(coperator\nmethodcaller\ntR(" + computed("flfgrz")
              + b"tR(" + OS + b"tR.")
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)


@BOTH_MODES
@pytest.mark.parametrize("protocol", range(6))
@pytest.mark.parametrize("value", [
    functools.partial(len),
    functools.partial(int, base=2),
    functools.partial(operator.methodcaller("upper")),
    functools.partial(operator.methodcaller, "upper"),
    functools.partial(operator.attrgetter, "real"),
    functools.partial(getattr, "text"),
    operator.methodcaller("upper"),
    operator.attrgetter("a.b"),
], ids=["len", "int", "of a methodcaller", "methodcaller upper", "attrgetter", "getattr",
        "methodcaller", "attrgetter direct"])
def test_ordinary_partials_stay_clean(value, protocol, strict):
    threats = scan_pickle_stream(pickle.dumps(value, protocol), strict)
    assert (new_kinds(threats) if strict else threats) == []


# --- partial state kept in step with the memo, and bounded ------------------

def _memoized_partial_then_build(name):
    """partial(getattr) memoized, restored by BUILD, then fetched and called."""
    return (b"\x80\x02cfunctools\npartial\ncbuiltins\ngetattr\n\x85Rq\x01"
            b"(cbuiltins\ngetattr\n" + OS + b"U" + bytes([len(name)]) + name + b"\x86}Ntb0"
            b"h\x01)R")


@BOTH_MODES
def test_build_updates_a_partial_also_held_in_the_memo(strict):
    stream = _memoized_partial_then_build(b"system") + CALL
    assert labelled("posixpath.os.system", strict) in scan_pickle_stream(stream, strict)


def test_the_memo_and_build_stream_really_reaches_the_attribute():
    """Harmless twin of the stream above, loaded with Python's own pickle."""
    import os

    assert pickle.loads(_memoized_partial_then_build(b"getcwd") + b")R.") == os.getcwd()


def _nested_partials(depth):
    """partial(partial(...(methodcaller), None)...), each level kept in the memo."""
    out = [b"\x80\x02cfunctools\npartial\nq\x00coperator\nmethodcaller\n\x85Rr\x01\x00\x00\x00"]
    for level in range(1, depth):
        out.append(b"h\x00j" + level.to_bytes(4, "little") + b"N\x86Rr"
                   + (level + 1).to_bytes(4, "little"))
    return b"".join(out)


def test_nested_partials_cost_stays_bounded():
    import time
    import tracemalloc

    stream = _nested_partials(4000) + b"(" + OS + b"tR."
    tracemalloc.start()
    started = time.process_time()
    threats = scan_pickle_stream(stream)
    elapsed = time.process_time() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 8_000_000
    assert elapsed < 5
    # Past the limit the call is reported as unexamined, not passed as clean.
    assert "PICKLE_SCAN_INCOMPLETE" in threats


@BOTH_MODES
def test_a_shallow_nest_of_partials_is_still_judged(strict):
    stream = (b"cfunctools\npartial\n(cfunctools\npartial\n(coperator\nmethodcaller\ntR"
              b"tR(S'system'\ntR(" + OS + b"tR.")
    assert labelled("operator.methodcaller('system')", strict) in scan_pickle_stream(stream, strict)


# --- what an object built by NEWOBJ can be ---------------------------------

def _wrapper_then_inner_pickle(cls_module, cls_name):
    """The layout joblib 1.5 and later write for an object array.

    A wrapper object is built with NEWOBJ and memoized, and a second pickle
    follows inline without a STOP. joblib reads that part with a fresh
    unpickler, so its memo numbers start again from zero; walked as one
    stream, memo slot 3 is the wrapper.
    """
    return (
        b"\x80\x04" + u("collections") + b"\x94" + u("OrderedDict") + b"\x94\x93\x94"
        + u(cls_module) + u(cls_name) + b"\x93)\x81\x94"
        + b"0\x80\x05" + u("numpy") + b"\x94" + u("ndarray") + b"\x94\x93\x94"
        + u("tail") + b"\x94h\x03" + u("dtype") + b"\x94\x93."
    )


@BOTH_MODES
def test_an_object_built_by_newobj_is_not_a_computed_name(strict):
    stream = _wrapper_then_inner_pickle("joblib.numpy_pickle", "NumpyArrayWrapper")
    assert UNRESOLVED_IMPORT not in scan_pickle_stream(stream, strict)


@BOTH_MODES
@pytest.mark.parametrize("cls", [
    ("builtins", "str"), ("__builtin__", "str"), ("__builtin__", "unicode"), ("typing", "Text"),
    # ast.Index.__new__ returns its argument unchanged.
    ("ast", "Index"),
    # A class from outside the allowlist could do the same.
    ("some_library", "Thing"),
    # So could a dotted path, which can lead anywhere.
    ("collections", "abc.Thing"),
    # An allowlisted package can hold str under another name (NumPy 1.26).
    ("numpy.compat.py3k", "unicode"), ("numpy.compat", "basestring"),
    # So any class not checked one by one still counts.
    ("collections", "OrderedDict"),
])
def test_newobj_that_may_return_a_string_is_still_a_computed_name(cls, strict):
    # str.__new__(str, "posix") is the string "posix", and so is ast.Index's.
    stream = (b"\x80\x04" + u(cls[0]) + u(cls[1]) + b"\x93" + u("posix") + b"\x85\x81"
              + u("system") + b"\x93" + CALL)
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)


@BOTH_MODES
@pytest.mark.parametrize("opcode", ["REDUCE", "OBJ", "INST"])
def test_a_function_called_by_any_other_opcode_still_counts(opcode, strict):
    # Each of these can call a function, and a function can return a string.
    decode = {
        "REDUCE": b"c_codecs\ndecode\n(Vbf\nVrot13\ntR",
        "OBJ": b"(c_codecs\ndecode\nVbf\nVrot13\no",
        "INST": b"(Vbf\nVrot13\ni_codecs\ndecode\n",
    }[opcode]
    stream = b"\x80\x04" + decode + u("system") + b"\x93" + CALL
    assert UNRESOLVED_IMPORT in scan_pickle_stream(stream, strict)

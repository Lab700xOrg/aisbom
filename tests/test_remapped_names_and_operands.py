"""Names the unpickler rewrites, string operands of every spelling, and codecs
that fail late. Nothing here is ever loaded.
"""

import _compat_pickle
import bz2
import gzip
import lzma
import pickle
import random
import time
import zlib

import pytest

from aisbom import pickle_containers as pc
from aisbom.safety import salvage_globals, scan_pickle_stream
from aisbom.scanner import DeepScanner

NOT_A_PICKLE = b"\x00\x01\x02\xff"
BOTH_MODES = pytest.mark.parametrize("strict", [False, True])

PUSHES = {
    "STRING": lambda s: b"S'" + s + b"'\n",
    "STRING, double quotes": lambda s: b'S"' + s + b'"\n',
    "BINSTRING": lambda s: b"T" + len(s).to_bytes(4, "little") + s,
    "SHORT_BINSTRING": lambda s: b"U" + bytes([len(s)]) + s,
    "UNICODE": lambda s: b"V" + s + b"\n",
    "BINUNICODE": lambda s: b"X" + len(s).to_bytes(4, "little") + s,
    "SHORT_BINUNICODE": lambda s: b"\x8c" + bytes([len(s)]) + s,
    "BINUNICODE8": lambda s: b"\x8d" + len(s).to_bytes(8, "little") + s,
}
EVERY_PUSH = pytest.mark.parametrize("push", PUSHES.values(), ids=PUSHES)


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def scan_file(tmp_path, filename, blob, strict=False):
    (tmp_path / filename).write_bytes(blob)
    results = DeepScanner(str(tmp_path), strict_mode=strict).scan()
    assert len(results["artifacts"]) == 1
    return results["artifacts"][0]


# --- names the unpickler rewrites below protocol 3 -----------------------

ALIASES = [("__builtin__", "eval"), ("__builtin__", "__import__"),
           ("commands", "getoutput"), ("commands", "getstatusoutput")]
EVERY_ALIAS = pytest.mark.parametrize("module,name", ALIASES)


def spell(opcode, module, name):
    module, name = module.encode(), name.encode()
    if opcode == "STACK_GLOBAL":
        return b"V" + module + b"\nV" + name + b"\n\x93."
    return (b"c" if opcode == "GLOBAL" else b"(i") + module + b"\n" + name + b"\n."


EVERY_IMPORT = pytest.mark.parametrize("opcode", ["GLOBAL", "INST", "STACK_GLOBAL"])


@BOTH_MODES
@EVERY_IMPORT
@pytest.mark.parametrize("header", [b"", b"\x80\x00", b"\x80\x01", b"\x80\x02"])
@EVERY_ALIAS
def test_a_rewritten_sink_is_reported_as_written(module, name, header, opcode, strict):
    stream = header + spell(opcode, module, name)
    assert scan_pickle_stream(stream, strict) == [labelled(f"{module}.{name}", strict)]


@EVERY_IMPORT
@pytest.mark.parametrize("header", [b"\x80\x03", b"\x80\x04", b"\x80\x05"])
def test_names_are_not_rewritten_from_protocol_3(header, opcode):
    assert scan_pickle_stream(header + spell(opcode, "commands", "getoutput")) == []


@pytest.mark.parametrize("stream", [
    b"\x80\x04N0\x80\x02ccommands\ngetoutput\n.",      # a later PROTO wins
    b"\x80\x04N.ccommands\ngetoutput\n.",              # each stream starts at zero
])
def test_the_protocol_in_force_is_the_one_that_counts(stream):
    assert scan_pickle_stream(stream) == ["commands.getoutput"]


@BOTH_MODES
@pytest.mark.parametrize("module,name", [("__builtin__", "set"), ("collections", "OrderedDict")])
def test_ordinary_names_are_still_clean(module, name, strict):
    assert scan_pickle_stream(spell("GLOBAL", module, name), strict) == []


@pytest.mark.parametrize("module,name", [
    ("copy_reg", "_reconstructor"), ("__builtin__", "xrange"), ("cStringIO", "StringIO"),
])
def test_a_rewritten_harmless_name_is_not_a_blocklist_finding(module, name):
    assert scan_pickle_stream(spell("GLOBAL", module, name)) == []


@BOTH_MODES
@pytest.mark.parametrize("protocol", range(6))
@pytest.mark.parametrize("kind", [map, zip, filter])
def test_lazy_iterators_gain_no_finding(kind, protocol, strict):
    """`pickle` writes these as `itertools` names below protocol 3."""
    flagged = strict and protocol >= 3   # not on the list of allowed builtins
    stream = pickle.dumps(kind, protocol)
    expected = [f"UNSAFE_IMPORT: builtins.{kind.__name__}"] if flagged else []
    assert scan_pickle_stream(stream, strict) == expected


def test_strict_judges_what_an_allowlisted_name_becomes(monkeypatch):
    monkeypatch.setitem(_compat_pickle.NAME_MAPPING, ("itertools", "old"), ("os", "system"))
    stream = b"citertools\nold\n."
    assert scan_pickle_stream(stream, True) == ["UNSAFE_IMPORT: itertools.old"]
    assert scan_pickle_stream(b"\x80\x03" + stream, True) == []


@BOTH_MODES
@EVERY_IMPORT
@EVERY_ALIAS
def test_salvage_finds_a_rewritten_sink(module, name, opcode, strict):
    data = NOT_A_PICKLE + spell(opcode, module, name)
    assert scan_pickle_stream(data, strict) == [labelled(f"{module}.{name}", strict)]


def test_salvage_does_not_report_a_harmless_rewritten_name():
    for opcode in ("GLOBAL", "INST", "STACK_GLOBAL"):
        assert salvage_globals(NOT_A_PICKLE + spell(opcode, "__builtin__", "xrange")) == []
        assert salvage_globals(NOT_A_PICKLE + spell(opcode, "commands", "run_it")) == []


@BOTH_MODES
@pytest.mark.parametrize("ext", ["pkl", "pt", "bin", "joblib"])
def test_a_rewritten_sink_is_critical_in_every_extension(tmp_path, ext, strict):
    artifact = scan_file(tmp_path, f"m.{ext}", b"c__builtin__\neval\n(S'1'\ntR.", strict)
    assert artifact["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('__builtin__.eval', strict)})"
    )


# --- STACK_GLOBAL operands -------------------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("name_push", PUSHES.values(), ids=PUSHES)
@EVERY_PUSH
def test_stack_global_reads_every_string_spelling(push, name_push, strict):
    stream = b"\x80\x02" + push(b"os") + name_push(b"system") + b"\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


@BOTH_MODES
def test_string_escapes_are_resolved(strict):
    stream = b"S'\\x6fs'\nS'sys\\x74em'\n\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


MEMO = {
    "PUT/GET": (b"p0\n0", b"p1\n0", b"g0\ng1\n"),
    "BINPUT/BINGET": (b"q\x000", b"q\x010", b"h\x00h\x01"),
    "LONG_BINPUT/LONG_BINGET": (b"r\x00\x00\x00\x000", b"r\x01\x00\x00\x000",
                                b"j\x00\x00\x00\x00j\x01\x00\x00\x00"),
    "MEMOIZE/BINGET": (b"\x940", b"\x940", b"h\x00h\x01"),
    "a decoy before PUT": (b"Vx\n0p0\n0", b"Vx\n0p1\n0", b"g0\ng1\n"),
    "MEMOIZE again": (b"\x94\x940", b"\x940", b"h\x00h\x02"),
}


@BOTH_MODES
@pytest.mark.parametrize("put_module,put_name,get", MEMO.values(), ids=MEMO)
@EVERY_PUSH
def test_stack_global_operands_from_the_memo(push, put_module, put_name, get, strict):
    stream = push(b"os") + put_module + push(b"system") + put_name + get + b"\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


@BOTH_MODES
def test_memoize_counts_the_slots_put_filled(strict):
    # One slot is taken, so the next two are 1 and 2 whatever its number.
    stream = b"\x80\x04Nq\x070\x8c\x02os\x940\x8c\x06system\x940h\x01h\x02\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


DECOYS = {
    "POP": b"0", "POP after DUP": b"200",
    "POP_MARK": b"(Vx\nVy\n1" + b"0",
    "POP of the MARK": b"(00",
    "POP of a list": b"](Vx\nVy\ne00",
    "POP of a dict": b"}(Vx\nVy\nu00",
    "POP of a tuple": b"Vy\n\x86" + b"0",
}


@BOTH_MODES
@pytest.mark.parametrize("decoy", DECOYS.values(), ids=DECOYS)
@EVERY_PUSH
def test_a_string_that_was_popped_is_not_an_operand(push, decoy, strict):
    stream = b"Vos\nVsystem\n" + push(b"x") + decoy + b"\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


@BOTH_MODES
@pytest.mark.parametrize("no_op", [b"}b", b"(e", b"(u", b"\x98"])
def test_opcodes_that_leave_the_operand_in_place(no_op, strict):
    stream = b"S'os'\n" + no_op + b"S'system'\n" + no_op + b"\x93."
    assert scan_pickle_stream(stream, strict) == [labelled("os.system", strict)]


@BOTH_MODES
def test_operands_computed_by_a_call_still_fall_back_to_the_strings_seen(strict):
    # The computed operands are reported themselves, and the strings seen are
    # still judged as the likely import.
    stream = b"cbuiltins\nstr\n(S'os'\ntRcbuiltins\nstr\n(S'system'\ntR\x93."
    assert scan_pickle_stream(stream, strict) == [
        "UNRESOLVED_IMPORT", labelled("os.system", strict),
    ]


@BOTH_MODES
@pytest.mark.parametrize("stream", [
    b"\x93.", b"0\x93.", b"1.", b"t.", b"N\x93.", b"h\x05\x93.", b"p0\n.", b"\x94.",
    b"VOrderedDict\n\x93.", b"2.", b"R.", b"o.", b"(o.", b"\x92.", b"e.", b"b.",
    b"(\x93.", b"\x80\x04(\x94.",
])
def test_a_stream_that_underflows_is_survived(stream, strict):
    assert scan_pickle_stream(stream, strict) == []


@BOTH_MODES
@EVERY_PUSH
def test_a_benign_stack_global_is_clean(push, strict):
    stream = (push(b"dtype") + b"0" + push(b"numpy") + push(b"dtype") + b"\x93.")
    assert scan_pickle_stream(stream, strict) == []


# --- dual-use constructors -------------------------------------------------

def calls(push, word=b"system"):
    word = push(word)
    ctor = b"coperator\nmethodcaller\n"
    return {
        "tuple": ctor + b"(" + word + b"tR.",
        "TUPLE1": ctor + word + b"\x85R.",
        "TUPLE2": ctor + word + b"Vx\n\x86R.",
        "TUPLE3": ctor + word + b"Vx\nVy\n\x87R.",
        "memoized name": word + b"p0\n0" + ctor + b"(g0\ntR.",
        "memoized arguments": b"(" + word + b"tp0\n0" + ctor + b"g0\nR.",
        "memoized constructor": ctor + b"p0\n0Nccollections\nOrderedDict\n)R00g0\n("
                                + word + b"tR.",
        "a call among the arguments": ctor + b"(ccollections\nOrderedDict\n)R0" + word + b"tR.",
        "BUILD in between": ctor + b"}b(" + word + b"tR.",
        "NEWOBJ": ctor + b"(" + word + b"t\x81.",
        "NEWOBJ_EX": b"(" + word + b"tp0\n0" + ctor + b"g0\n}\x92.",
        "OBJ": b"(" + ctor + word + b"o.",
        "STACK_GLOBAL": b"Voperator\nVmethodcaller\n\x93(" + word + b"tR.",
        "memoized arguments, STACK_GLOBAL":
            b"(" + word + b"tp0\n0Voperator\nVmethodcaller\n\x93g0\nR.",
    }


@BOTH_MODES
@pytest.mark.parametrize("shape", calls(PUSHES["UNICODE"]))
@EVERY_PUSH
def test_a_constructor_given_a_sink_is_reported_once(push, shape, strict):
    assert scan_pickle_stream(calls(push)[shape], strict) == [
        labelled("operator.methodcaller('system')", strict)
    ]


@BOTH_MODES
@pytest.mark.parametrize("shape", calls(PUSHES["UNICODE"]))
@EVERY_PUSH
def test_a_constructor_given_an_ordinary_name_is_clean(push, shape, strict):
    assert scan_pickle_stream(calls(push, b"weight")[shape], strict) == []


@BOTH_MODES
def test_a_sink_name_that_is_not_an_argument_is_clean(strict):
    # A dict key that happens to be a sink name, before and after the call.
    stream = b"}Vrun\nK\x01scoperator\nattrgetter\n(Vweight\ntR0}Vrun\nK\x01s0."
    assert scan_pickle_stream(stream, strict) == []


def test_nested_tuples_do_not_cost_exponential_time():
    stream = b"S'a'\n" + b"2\x86" * 100_000 + b"."
    started = time.process_time()
    assert scan_pickle_stream(stream) == []
    assert time.process_time() - started < 10


# --- operands in salvage ---------------------------------------------------

@pytest.mark.parametrize("memo", [b"", b"\x94", b"q\x00", b"q\x93", b"p7\n", b"p123\n",
                                  b"r\x00\x01\x00\x00"])
@pytest.mark.parametrize("name_push", PUSHES.values(), ids=PUSHES)
@EVERY_PUSH
def test_salvage_reads_every_string_spelling(push, name_push, memo):
    data = NOT_A_PICKLE + push(b"os") + memo + name_push(b"system") + memo + b"\x93"
    assert salvage_globals(data) == [("os", "system")]


@EVERY_PUSH
def test_salvage_tells_a_name_from_its_prefix(push):
    data = NOT_A_PICKLE + push(b"bdb") + push(b"runctx") + b"\x93"
    assert salvage_globals(data) == [("bdb", "runctx")]
    data = NOT_A_PICKLE + push(b"bdb") + push(b"runctxs") + b"\x93"
    assert salvage_globals(data) == []


@pytest.mark.parametrize("unit", [
    b"S'os'\n", b"S'os", b"Vos\n", b"Vos", b"U\x02os", b"T\x02\x00\x00\x00os",
    b"U\x02osU\x02os", b"S'os'\nS'run'\n", b"Vos\nS'", b"c__builtin__\neval",
    b"U\x02os\x93", b"Vos\nVos\nN\x93", b"S'" + b"a" * 250, b"Vos" + b"a" * 300,
])
def test_salvage_cost_stays_linear(unit):
    data = unit * (1_000_000 // len(unit))
    started = time.process_time()
    salvage_globals(data)
    assert time.process_time() - started < 5


# --- codecs that fail late -------------------------------------------------

PAYLOAD = b"cos\nsystem\n(S'x'\ntR."
CODECS = {
    "zlib": zlib.compress,
    "gzip": gzip.compress,
    "bz2": bz2.compress,
    "xz": lzma.compress,
    "lzma": lambda d: lzma.compress(d, format=lzma.FORMAT_ALONE),
}
EVERY_CODEC = pytest.mark.parametrize("label", CODECS)

_rng = random.Random(7)
BODIES = {
    "short": PAYLOAD,
    "compressible": PAYLOAD + b"N" * 300_000 + b".",
    "incompressible": PAYLOAD + _rng.randbytes(300_000),
}
EVERY_BODY = pytest.mark.parametrize("body", BODIES.values(), ids=BODIES)


def flip(data, at):
    data = bytearray(data)
    data[at] ^= 0xFF
    return bytes(data)


# Where each codec keeps the checksum of the data it has just handed over.
# `.lzma` has none, so its range coder is damaged near the end instead.
def damaged(label, body):
    packed = CODECS[label](body)
    if label == "zlib":
        return flip(packed, -1)
    if label == "gzip":
        return flip(packed, -8)
    if label == "bz2":
        return flip(packed, -6)
    if label == "xz":
        # The index and its footer follow the block's own checksum.
        return flip(packed, -1)
    return packed


@EVERY_CODEC
@EVERY_BODY
def test_an_undamaged_stream_is_complete(label, body):
    assert pc.decompress(CODECS[label](body), label) == (body, True)


@pytest.mark.parametrize("label", ["zlib", "gzip", "bz2", "xz"])
@EVERY_BODY
def test_a_bad_checksum_costs_at_most_the_last_byte(label, body):
    # bz2 and lzma can check it in the call that yields that byte. A pickle's
    # last byte is STOP, so no import is ever lost with it.
    out, complete = pc.decompress(damaged(label, body), label)
    assert complete is False
    assert out in (body, body[:-1])


@EVERY_CODEC
def test_damage_anywhere_never_raises_and_never_reads_as_complete_wrong_data(label):
    packed = CODECS[label](PAYLOAD)
    for at in range(len(packed)):
        out, complete = pc.decompress(flip(packed, at), label)
        assert out is None or isinstance(out, bytes)
        if complete and label != "lzma":   # the only codec with no checksum
            assert out == PAYLOAD


# Stored blocks keep the payload's bytes at a known place, so damage after it is
# damage the codec had not reached when it produced the payload.
@pytest.mark.parametrize("label,wbits", [("zlib", 15), ("gzip", 31)])
@pytest.mark.parametrize("size", [100, 70_000, 400_000])
def test_damage_in_the_middle_keeps_the_front(label, wbits, size):
    engine = zlib.compressobj(0, zlib.DEFLATED, wbits)
    front = PAYLOAD + b"." * size
    head = engine.compress(front) + engine.flush(zlib.Z_FULL_FLUSH)
    out, complete = pc.decompress(head + b"\xff" * 400, label)  # no such block type
    assert (out, complete) == (front, False)


@EVERY_CODEC
def test_a_cut_stream_keeps_the_front(label):
    body = PAYLOAD + random.Random(3).randbytes(2_000_000)
    out, complete = pc.decompress(CODECS[label](body)[:-200], label)
    assert complete is False
    assert out and body.startswith(out) and out.startswith(PAYLOAD)


@EVERY_CODEC
@pytest.mark.parametrize("spare", [0, 1])
def test_the_limit_is_exact(label, spare):
    body = random.Random(5).randbytes(200_000)
    packed = CODECS[label](body)
    assert pc.decompress(packed, label, limit=len(body) + spare) == (body, True)
    assert pc.decompress(packed, label, limit=len(body) - 1) == (body[:-1], False)
    assert pc.decompress(packed, label, limit=0) == (None, False)


@EVERY_CODEC
def test_a_bomb_costs_no_more_than_the_limit(label):
    packed = CODECS[label](b"\x00" * 50_000_000)
    started = time.process_time()
    out, complete = pc.decompress(packed, label, limit=1_000_000)
    assert (len(out), complete) == (1_000_000, False)
    assert time.process_time() - started < 5


@EVERY_CODEC
def test_a_damaged_stream_costs_about_two_reads_of_it(label):
    body = random.Random(9).randbytes(2_000_000) + b"\x00" * 6_000_000
    packed = damaged(label, body)[:-9] + b"\xff" * 9
    started = time.process_time()
    pc.decompress(packed, label)
    assert time.process_time() - started < 20


@BOTH_MODES
@pytest.mark.parametrize("label", ["zlib", "gzip", "bz2", "xz"])
@EVERY_BODY
def test_a_flipped_checksum_byte_does_not_hide_the_payload(tmp_path, label, body, strict):
    artifact = scan_file(tmp_path, "m.joblib", damaged(label, body), strict)
    assert labelled("os.system", strict) in artifact["details"]["threats"]
    assert artifact["details"]["decompression_truncated"] is True
    assert artifact["risk_level"].startswith("CRITICAL")


@BOTH_MODES
def test_the_legacy_joblib_container_too(tmp_path, strict):
    blob = b"ZF" + b"21".ljust(19) + damaged("zlib", PAYLOAD)
    artifact = scan_file(tmp_path, "m.joblib", blob, strict)
    assert labelled("os.system", strict) in artifact["details"]["threats"]


@pytest.mark.parametrize("label", ["zlib", "gzip", "bz2", "xz"])
def test_harmless_recovered_output_is_incomplete_rather_than_clean(tmp_path, label):
    artifact = scan_file(tmp_path, "m.joblib", damaged(label, b"]."))
    assert artifact["risk_level"] == "MEDIUM (Pickle Scan Incomplete)"
    assert artifact["details"]["scan_incomplete"] is True
    assert artifact["details"]["compression"] == label


@BOTH_MODES
def test_a_pickle_that_inflates_to_a_fragment_is_still_a_pickle(tmp_path, monkeypatch, strict):
    """A protocol 0 pickle can pass zlib's two-byte test and inflate a few
    bytes before the codec gives up. It is an ordinary pickle."""
    monkeypatch.setattr(pc, "decompress", lambda *a, **k: (b"\x07\x00", False))
    artifact = scan_file(tmp_path, "m.pkl", b"(S'hello'\nl.", strict)
    assert artifact["risk_level"] == "MEDIUM (Pickle Present)"
    assert artifact["details"]["container"] == "bare"


@BOTH_MODES
def test_the_fragment_is_judged_as_well(tmp_path, monkeypatch, strict):
    monkeypatch.setattr(pc, "decompress", lambda *a, **k: (PAYLOAD, False))
    artifact = scan_file(tmp_path, "m.pkl", b"(S'hello'\nl.", strict)
    assert artifact["details"]["threats"] == [labelled("os.system", strict)]


def test_an_ambiguous_container_cut_at_the_limit_is_not_called_a_pickle(tmp_path, monkeypatch):
    monkeypatch.setattr("aisbom.scanner.PICKLE_VARIANT_MAX_SCAN_BYTES", 64)
    monkeypatch.setattr(pc, "decompress", lambda *a, **k: (b"N" * 64, False))
    artifact = scan_file(tmp_path, "m.pkl", b"(S'hello'\nl.")
    assert artifact["risk_level"] == "MEDIUM (Pickle Scan Incomplete)"


# --- a raw binary is only cleared when no import is spelled in it ---------

@BOTH_MODES
@pytest.mark.parametrize("name_push", PUSHES.values(), ids=PUSHES)
@EVERY_PUSH
def test_operands_behind_a_prefix_keep_the_strict_rating(tmp_path, push, name_push, strict):
    blob = NOT_A_PICKLE + push(b"some_module") + b"q\x00" + name_push(b"thing") + b"q\x01\x93."
    artifact = scan_file(tmp_path, "m.bin", blob, strict)
    assert artifact["risk_level"] == "CRITICAL (Legacy Binary)"


@BOTH_MODES
@pytest.mark.parametrize("operands", [
    b"S'\\x6fs'\nS'sys\\x74em'\n", b'S"\\157s"\nU\x06system', b"V\\u006fs\nVsys\\u0074em\n",
])
def test_escaped_operands_behind_a_prefix_keep_the_strict_rating(tmp_path, operands, strict):
    artifact = scan_file(tmp_path, "m.bin", NOT_A_PICKLE + operands + b"\x93.", strict)
    assert artifact["risk_level"] == "CRITICAL (Legacy Binary)"


def test_random_tensor_bytes_do_not_spell_newline_ended_operands():
    # The length-prefixed pushes do match noise now and then.
    from aisbom.load_reach import _SPELLED_STACK_GLOBAL
    for seed in range(4):
        noise = random.Random(seed).randbytes(4_000_000)
        for match in _SPELLED_STACK_GLOBAL.finditer(noise):
            assert match.group()[:1] not in b"VS"


@pytest.mark.parametrize("unit", [b"S'", b"Va", b"S'" + b"a" * 250, b"Vaa\n", b"S'aa'\n"])
def test_looking_for_spelled_operands_stays_linear(unit):
    from aisbom.load_reach import _SPELLED_STACK_GLOBAL
    data = unit * (1_000_000 // len(unit))
    started = time.process_time()
    assert _SPELLED_STACK_GLOBAL.search(data) is None
    assert time.process_time() - started < 10


@pytest.mark.parametrize("prefix", [b"", b"\xff"], ids=["walk", "salvage"])
@pytest.mark.parametrize("unit", [
    b"\x93", b"N\x93", b"(\x93", b"N\x85", b"N2", b"Vos\n", b"U\x02os", b"(", b"(t",
    b"Vos\nVrun\n\x93", b"U\x02osU\x03run\x93", b"cm\nn\n", b"}b",
])
def test_the_whole_scan_stays_linear(unit, prefix):
    data = prefix + unit * (2_000_000 // len(unit))
    started = time.process_time()
    scan_pickle_stream(data)
    # Under two seconds on a laptop. The margin is for slow CI under coverage.
    assert time.process_time() - started < 30

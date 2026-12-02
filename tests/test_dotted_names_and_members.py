"""Dotted names, which protocol 4 resolves attribute by attribute, and files
made of several compressed streams. Nothing here is ever loaded.
"""

import bz2
import gzip
import io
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


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def scan_file(tmp_path, filename, blob, strict=False):
    (tmp_path / filename).write_bytes(blob)
    results = DeepScanner(str(tmp_path), strict_mode=strict).scan()
    assert len(results["artifacts"]) == 1
    return results["artifacts"][0]


def spell(opcode, module, name):
    module, name = module.encode(), name.encode()
    if opcode == "STACK_GLOBAL":
        return (b"\x8c" + bytes([len(module)]) + module + b"\x94"
                + b"\x8c" + bytes([len(name)]) + name + b"\x94\x93.")
    return (b"c" if opcode == "GLOBAL" else b"(i") + module + b"\n" + name + b"\n."


EVERY_IMPORT = pytest.mark.parametrize("opcode", ["GLOBAL", "INST", "STACK_GLOBAL"])
NEW_PROTOCOLS = pytest.mark.parametrize("header", [b"\x80\x04", b"\x80\x05"])

SINK_PATHS = [
    ("posixpath", "os.system"), ("posixpath", "genericpath.os.system"),
    ("os", "system.__call__"), ("posixpath", "os.system.__call__"),
    ("tempfile", "_os.system"), ("random", "_os.popen"),
    ("collections", "abc.sys.modules"), ("platform", "subprocess.Popen"),
    ("asyncio", "base_events.BaseEventLoop"), ("torch", "os.system"),
    ("asyncio", "subprocess.create_subprocess_shell"),
    ("importlib", "util.spec_from_file_location"),
    ("my.package", "helpers.importlib.util.spec_from_file_location"),
    ("__main__", "__builtins__.eval"), ("enum", "bltns.sys._getframe"),
    ("enum", "bltns.eval"), ("dill", "_dill.__builtin__.eval"),
]


@BOTH_MODES
@EVERY_IMPORT
@NEW_PROTOCOLS
@pytest.mark.parametrize("module,name", SINK_PATHS)
def test_a_dotted_path_to_a_sink_is_reported_as_written(module, name, header, opcode, strict):
    assert scan_pickle_stream(header + spell(opcode, module, name), strict) == [
        labelled(f"{module}.{name}", strict)
    ]


@EVERY_IMPORT
@pytest.mark.parametrize("header", [b"", b"\x80\x02", b"\x80\x03"])
def test_dots_are_part_of_the_name_below_protocol_4(header, opcode):
    assert scan_pickle_stream(header + spell(opcode, "posixpath", "os.system")) == []


@BOTH_MODES
@EVERY_IMPORT
@pytest.mark.parametrize("module,name", [
    ("torch.nn", "Outer.Inner"), ("collections", "OrderedDict.fromkeys"),
    ("datetime", "datetime.fromtimestamp"), ("datetime", "time.fromisoformat"), ("numpy", "ufunc.reduce"),
])
def test_an_ordinary_dotted_name_is_clean(module, name, opcode, strict):
    assert scan_pickle_stream(b"\x80\x04" + spell(opcode, module, name), strict) == []


@pytest.mark.parametrize("module,name", [
    ("my.module", "Trainer.run"), ("torch.nn.modules.module", "Module.eval"),
    ("pandas", "DataFrame.eval"), ("my.module", "Codec.compile"), ("my.module", "Phone.call"),
    ("builtins", "dict.fromkeys"), ("my.module", "Platform.system"),
])
def test_a_method_that_shares_a_sinks_name_is_not_a_blocklist_finding(module, name):
    assert scan_pickle_stream(b"\x80\x04" + spell("STACK_GLOBAL", module, name)) == []


@pytest.mark.parametrize("module,name", [
    ("posixpath", "os.remove"), ("torch", "os.remove"), ("pathlib", "_abc.shutil.rmtree"),
    ("collections", "_sys.exit"), ("torch.nn", "Thing.run"), ("torch", "x.popen.y"),
])
def test_strict_does_not_let_a_path_leave_an_allowlisted_module(module, name):
    stream = b"\x80\x04" + spell("STACK_GLOBAL", module, name)
    assert scan_pickle_stream(stream, True) == [f"UNSAFE_IMPORT: {module}.{name}"]


@BOTH_MODES
@EVERY_IMPORT
def test_a_dotted_path_to_a_dual_use_constructor_is_judged_by_its_argument(opcode, strict):
    def stream(word):
        head = b"\x80\x04(V" + word + b"\ntp0\n0"
        if opcode == "INST":
            return (b"\x80\x04(V" + word + b"\nicollections\noperator.methodcaller\n.")
        return head + spell(opcode, "collections", "operator.methodcaller")[:-1] + b"g0\nR."
    assert scan_pickle_stream(stream(b"system"), strict) == [
        labelled("collections.operator.methodcaller('system')", strict)
    ]
    assert scan_pickle_stream(stream(b"upper"), strict) == []


def call(opcode, module, name, word):
    if opcode == "INST":
        return (b"\x80\x04(V" + word + b"\ni" + module.encode() + b"\n" + name.encode() + b"\n.")
    return (b"\x80\x04(V" + word + b"\ntp0\n0" + spell(opcode, module, name)[:-1] + b"g0\nR.")


DUAL_PATHS = pytest.mark.parametrize("name", [
    "operator.methodcaller", "operator.attrgetter", "x._operator.methodcaller",
])


@EVERY_IMPORT
@DUAL_PATHS
@pytest.mark.parametrize("module", ["evil_module", "evil.operator"])
def test_a_path_to_a_dual_use_constructor_still_needs_an_allowed_module(module, name, opcode):
    imported = f"{module}.{name}"
    assert scan_pickle_stream(call(opcode, module, name, b"upper"), True) == [
        f"UNSAFE_IMPORT: {imported}"
    ]
    assert scan_pickle_stream(call(opcode, module, name, b"upper")) == []
    assert scan_pickle_stream(call(opcode, module, name, b"system"), True) == [
        f"UNSAFE_IMPORT: {imported}", f"UNSAFE_IMPORT: {imported}('system')",
    ]
    assert scan_pickle_stream(call(opcode, module, name, b"system")) == [f"{imported}('system')"]


@BOTH_MODES
@EVERY_IMPORT
def test_a_path_through_a_sink_to_a_dual_use_constructor_is_reported(opcode, strict):
    name = "system.operator.methodcaller"
    assert scan_pickle_stream(call(opcode, "os", name, b"upper"), strict) == [
        labelled(f"os.{name}", strict)
    ]


@BOTH_MODES
@pytest.mark.parametrize("protocol", range(6))
def test_real_nested_names_gain_no_blocklist_finding(protocol, strict):
    objects = [dict.fromkeys, str.upper, pickle.Pickler.dump, random.Random.seed]
    for value in objects:
        threats = scan_pickle_stream(pickle.dumps(value, protocol), strict)
        assert strict or threats == []


@BOTH_MODES
@pytest.mark.parametrize("ext", ["pkl", "pt", "bin", "joblib"])
def test_a_dotted_sink_is_critical_in_every_extension(tmp_path, ext, strict):
    blob = b"\x80\x04cposixpath\nos.system\n(S'echo hi'\ntR."
    assert scan_file(tmp_path, f"m.{ext}", blob, strict)["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('posixpath.os.system', strict)})"
    )


# --- salvage ---------------------------------------------------------------

@BOTH_MODES
@EVERY_IMPORT
@pytest.mark.parametrize("module,name", SINK_PATHS)
def test_salvage_finds_a_dotted_path_behind_raw_bytes(module, name, opcode, strict):
    data = b"\x80\x04" + NOT_A_PICKLE + spell(opcode, module, name)
    assert scan_pickle_stream(data, strict)


@pytest.mark.parametrize("data", [
    b"basic\nos.system\n", b"icc\nsubprocess.Popen\n", b"import\nos.system\n" * 5,
    b"\xffcposixpath\nos.system\n.", b"\xff\x80\x03cposixpath\nos.system\n.",
])
def test_salvage_needs_a_protocol_4_header_for_a_dotted_path(data):
    assert salvage_globals(data) == []


def test_salvage_ignores_an_ordinary_dotted_name():
    for opcode in ("GLOBAL", "INST", "STACK_GLOBAL"):
        data = b"\x80\x04\xff" + spell(opcode, "my.module", "Trainer.run")
        assert salvage_globals(data) == []


@pytest.mark.parametrize("unit", [
    b"ca\na.b\n", b"ca\n" + b"a." * 60, b"a.b.", b"\x8c\x09os.system", b"\x8c\x09os.systen\x93",
    b"cos\n", b"os.run", b"\x8c\x05a.run\x93", b"Va.run\n\x93", b"c" + b"a" * 200,
])
def test_salvage_of_dotted_paths_stays_linear(unit):
    data = b"\x80\x04\xff" + unit * (1_000_000 // len(unit))
    started = time.process_time()
    salvage_globals(data)
    assert time.process_time() - started < 8


# --- several compressed streams in one file --------------------------------

CODECS = {
    "gzip": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress,
    "lzma": lambda d: lzma.compress(d, format=lzma.FORMAT_ALONE),
    "zlib": zlib.compress,
}
EVERY_CODEC = pytest.mark.parametrize("label", CODECS)
PAYLOAD = b"cos\nsystem\n(S'echo hi'\ntR."


@EVERY_CODEC
@pytest.mark.parametrize("parts", [
    [b"\x80\x02", PAYLOAD], [b"", PAYLOAD], [b"]0", b"", b"]0", PAYLOAD],
    [b"N0" * 100_000, PAYLOAD], [PAYLOAD[:5], PAYLOAD[5:]],
])
def test_every_member_is_read(label, parts):
    packed = b"".join(map(CODECS[label], parts))
    assert pc.decompress(packed, label) == (b"".join(parts), True)


@pytest.mark.parametrize("first,second", [("xz", "lzma"), ("lzma", "xz")])
def test_lzma_framings_can_be_mixed(first, second):
    packed = CODECS[first](b"]0") + CODECS[second](PAYLOAD)
    assert pc.decompress(packed, first) == (b"]0" + PAYLOAD, True)


@EVERY_CODEC
@pytest.mark.parametrize("gap", [1, 4, 5000, 20_000])
def test_zero_padding_between_members_is_skipped(label, gap):
    packed = CODECS[label](b"]0") + b"\x00" * gap + CODECS[label](PAYLOAD)
    assert pc.decompress(packed, label) == (b"]0" + PAYLOAD, True)


@EVERY_CODEC
def test_a_member_boundary_at_a_read_boundary(label):
    # Sweep the first member's size across the end of the first 16 KB read.
    noise = random.Random(1).randbytes(20_000)
    for size in range(15_900, 16_500, 3):
        packed = CODECS[label](noise[:size]) + CODECS[label](PAYLOAD)
        assert pc.decompress(packed, label) == (noise[:size] + PAYLOAD, True)


TAILS = [
    b"trailing", b"\x00" * 9, b"\x1f", b"BZ", b"\xfd7zX", b"\x5d", b"\xff" * 64, b"x",
    b"xyz", PAYLOAD, bytes(range(1, 256)),
]
MAGIC = {
    "gzip": [b"\x1f\x8b"], "bz2": [b"BZh"], "zlib": [b"\x78\x9c", b"\x78\x01"],
    "xz": [b"\xfd7zXZ\x00", b"\x5d\x00\x00"], "lzma": [b"\xfd7zXZ\x00", b"\x5d\x00\x00"],
}


@EVERY_CODEC
@pytest.mark.parametrize("tail", TAILS)
def test_stray_bytes_after_a_complete_stream_change_nothing(label, tail):
    assert pc.decompress(CODECS[label](b"].") + tail, label) == (b"].", True)


@EVERY_CODEC
@pytest.mark.parametrize("rest", [b"", b"\xff" * 64, b"\x00" * 64, b"trailing"])
@pytest.mark.parametrize("padding", [b"", b"\x00" * 4])
def test_bytes_that_open_like_a_stream_but_cannot_be_read_are_incomplete(label, rest, padding):
    for magic in MAGIC[label]:
        if magic == b"\x5d\x00\x00" and not rest.strip(b"\x00") and rest:
            continue   # a valid, empty `.lzma` stream
        packed = CODECS[label](b"].") + padding + magic + rest
        out, complete = pc.decompress(packed, label)
        assert (out[:2], complete) == (b"].", False)


def test_the_magic_of_another_codec_is_stray(tmp_path):
    for label, other in [("gzip", "bz2"), ("bz2", "gzip"), ("xz", "gzip"), ("zlib", "bz2")]:
        for magic in MAGIC[other]:
            assert pc.decompress(CODECS[label](b"].") + magic, label) == (b"].", True)


# --- `.lzma` streams whose header opens with zero ---------------------------

def alone(body, **props):
    return lzma.compress(body, format=lzma.FORMAT_ALONE,
                         filters=[dict(id=lzma.FILTER_LZMA1, **props)])


PROPS = [(lc, lp, pb) for lc in range(5) for lp in range(5) for pb in (0, 2, 4) if lc + lp <= 4]
EVERY_PROPS = pytest.mark.parametrize("lc,lp,pb", PROPS)
FIRST = {"xz": lzma.compress(b"]0"), "lzma": CODECS["lzma"](b"]0"), "empty": lzma.compress(b"")}


@EVERY_PROPS
@pytest.mark.parametrize("first", FIRST.values(), ids=FIRST)
@pytest.mark.parametrize("dict_size", [4096, 6144, 65536, 1 << 24, 3 << 23])
def test_a_later_lzma_stream_is_read_whatever_its_header(first, dict_size, lc, lp, pb):
    packed = first + alone(PAYLOAD, lc=lc, lp=lp, pb=pb, dict_size=dict_size)
    assert pc.decompress(packed, "xz") == (lzma.decompress(packed), True)


@pytest.mark.parametrize("parts", [
    [b"", PAYLOAD], [b"", b"", PAYLOAD], [PAYLOAD[:6], PAYLOAD[6:]], [b"N0" * 100_000, PAYLOAD],
])
def test_several_streams_that_open_with_zero(parts):
    packed = FIRST["xz"] + b"".join(alone(p, lc=0, lp=0, pb=0) for p in parts)
    assert pc.decompress(packed, "xz") == (b"]0" + b"".join(parts), True)


@pytest.mark.parametrize("gap", [1, 2, 4, 11, 12, 13, 17, 18, 19, 36, 100, 5000, 200_000])
@pytest.mark.parametrize("second", [
    lzma.compress(PAYLOAD), alone(PAYLOAD), alone(PAYLOAD, lc=0, lp=0, pb=0),
    alone(PAYLOAD, lc=0, lp=0, pb=0, dict_size=1 << 24),
], ids=["xz", "lzma", "zero", "zero, large dictionary"])
def test_padding_before_a_stream_that_may_open_with_zero(second, gap):
    packed = FIRST["xz"] + b"\x00" * gap + second
    assert pc.decompress(packed, "xz") == (b"]0" + PAYLOAD, True)


@BOTH_MODES
def test_a_payload_in_a_stream_that_opens_with_zero_is_critical(tmp_path, strict):
    blob = lzma.compress(b"\x80\x02") + alone(PAYLOAD, lc=0, lp=0, pb=0)
    assert scan_file(tmp_path, "m.joblib", blob, strict)["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('os.system', strict)})"
    )


@pytest.mark.parametrize("zeros", [1, 12, 13, 17, 18, 19, 100, 5000, 1_000_000])
@pytest.mark.parametrize("label", ["xz", "lzma"])
def test_padding_after_the_last_stream_changes_nothing(label, zeros):
    assert pc.decompress(CODECS[label](b"].") + b"\x00" * zeros, label) == (b"].", True)


# --- gzip headers, which Python reads more loosely than zlib ---------------

def gzip_member(body, flags=0, extra=b"", tail=b"", method=8):
    engine = zlib.compressobj(9, zlib.DEFLATED, -15)
    return (b"\x1f\x8b" + bytes([method, flags]) + b"\x00" * 4 + b"\x00\xff" + extra
            + engine.compress(body) + engine.flush()
            + zlib.crc32(body).to_bytes(4, "little") + len(body).to_bytes(4, "little") + tail)


HEADERS = {
    "reserved 0x20": (0x20, b""), "reserved 0x40": (0x40, b""), "reserved 0x80": (0x80, b""),
    "reserved all": (0xE0, b""), "text": (0x01, b""),
    "wrong header crc": (0x02, b"\xde\xad"),
    "extra": (0x04, b"\x03\x00abc"), "empty extra": (0x04, b"\x00\x00"),
    "name": (0x08, b"name\x00"), "comment": (0x10, b"note\x00"),
    "everything": (0xFF, b"\x02\x00ab" + b"name\x00" + b"note\x00" + b"\x00\x00"),
    "long name": (0x08, b"n" * 40_000 + b"\x00"),
}
EVERY_HEADER = pytest.mark.parametrize("flags,extra", HEADERS.values(), ids=HEADERS)


@EVERY_HEADER
@pytest.mark.parametrize("first", [b"", gzip.compress(b"]0"), gzip.compress(b"]0") + b"\x00" * 7])
def test_every_gzip_header_python_reads_is_read(first, flags, extra):
    packed = first + gzip_member(PAYLOAD, flags, extra)
    assert pc.decompress(packed, "gzip") == (gzip.decompress(packed), True)


@BOTH_MODES
@EVERY_HEADER
@pytest.mark.parametrize("first", [b"", gzip.compress(b"\x80\x02")])
def test_a_payload_behind_any_gzip_header_is_critical(tmp_path, first, flags, extra, strict):
    blob = first + gzip_member(PAYLOAD, flags, extra)
    assert scan_file(tmp_path, "m.joblib", blob, strict)["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('os.system', strict)})"
    )


@pytest.mark.parametrize("header", [
    b"\x1f\x8b", b"\x1f\x8b\x08", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00",
    b"\x1f\x8b\x07" + b"\x00" * 40, b"\x1f\x8b\x08\x08" + b"\x00" * 6 + b"name",
    b"\x1f\x8b\x08\x04" + b"\x00" * 6 + b"\xff\xff" + b"a" * 20,
    b"\x1f\x8b\x08\x10" + b"\x00" * 6 + b"note", b"\x1f\x8b\x08\x02" + b"\x00" * 6 + b"\x00",
])
def test_a_gzip_header_python_rejects_yields_nothing(header):
    assert pc.decompress(header, "gzip") == (None, False)
    assert pc.decompress(gzip.compress(b"].") + header, "gzip") == (b"].", False)


@pytest.mark.parametrize("body", [PAYLOAD, PAYLOAD + b"N" * 300_000, b""])
@pytest.mark.parametrize("first", [b"", gzip.compress(b"]0")])
@pytest.mark.parametrize("damage", ["crc", "size", "cut 1", "cut 8"])
def test_a_bad_gzip_trailer_keeps_every_byte_and_is_incomplete(first, body, damage):
    packed = bytearray(first + gzip_member(body))
    if damage == "crc":
        packed[-8] ^= 1
    elif damage == "size":
        packed[-1] ^= 1
    else:
        del packed[-int(damage[4:]):]
    expected = (gzip.decompress(first) if first else b"") + body
    assert pc.decompress(bytes(packed), "gzip") == (expected or None, False)


def test_a_flipped_bit_never_hides_what_python_would_read():
    packed = gzip.compress(b"]0", mtime=0) + gzip.compress(PAYLOAD, mtime=0)
    for at in range(len(packed) * 8):
        flipped = bytearray(packed)
        flipped[at // 8] ^= 1 << (at % 8)
        with gzip.GzipFile(fileobj=io.BytesIO(bytes(flipped))) as reader:
            read = b""
            try:
                while piece := reader.read(1):
                    read += piece
                finished = True
            except Exception:
                finished = False
        out, complete = pc.decompress(bytes(flipped), "gzip")
        assert (out or b"").startswith(read)
        # A second stream whose magic is broken is stray bytes. Python stops
        # there too, so nothing it would read is left out.
        second = len(gzip.compress(b"]0", mtime=0))
        if at // 8 not in (second, second + 1):
            assert finished or not complete or not read


def test_gzip_names_without_an_end_stay_linear():
    data = (b"\x1f\x8b\x08\x08" + b"a" * 60) * 60_000
    started = time.process_time()
    assert pc.decompress(gzip.compress(b"].") + data, "gzip") == (b"].", False)
    assert time.process_time() - started < 5


@EVERY_CODEC
def test_random_bytes_after_a_complete_stream_change_nothing(label):
    for seed in range(300):
        tail = random.Random(seed).randbytes(200)
        assert pc.decompress(CODECS[label](b"].") + tail, label) == (b"].", True)


@pytest.mark.parametrize("label", ["gzip", "bz2", "xz", "zlib"])
def test_a_damaged_second_member_keeps_its_output_and_is_incomplete(label):
    second = bytearray(CODECS[label](PAYLOAD))
    second[{"gzip": -8, "bz2": -6, "xz": -1, "zlib": -1}[label]] ^= 0xFF
    out, complete = pc.decompress(CODECS[label](b"]0") + bytes(second), label)
    assert complete is False
    assert out in (b"]0" + PAYLOAD, (b"]0" + PAYLOAD)[:-1])


@EVERY_CODEC
def test_a_cut_second_member_is_incomplete(label):
    body = PAYLOAD + random.Random(3).randbytes(2_000_000)
    out, complete = pc.decompress(CODECS[label](b"]0") + CODECS[label](body)[:-200], label)
    assert complete is False
    assert out.startswith(b"]0" + PAYLOAD)


@EVERY_CODEC
def test_the_limit_spans_members(label):
    packed = CODECS[label](b"a" * 100) + CODECS[label](b"b" * 100)
    assert pc.decompress(packed, label, limit=200) == (b"a" * 100 + b"b" * 100, True)
    assert pc.decompress(packed, label, limit=100) == (b"a" * 100, False)
    assert pc.decompress(packed, label, limit=150) == (b"a" * 100 + b"b" * 50, False)


@EVERY_CODEC
def test_a_file_of_tiny_members_is_bounded_and_says_so(label, monkeypatch):
    monkeypatch.setattr(pc, "MAX_MEMBERS", 50)
    tiny = CODECS[label](b"N0")
    assert pc.decompress(tiny * 50, label) == (b"N0" * 50, True)
    assert pc.decompress(tiny * 51, label)[1] is False


@EVERY_CODEC
def test_the_member_limit_keeps_the_cost_down(label):
    tiny = CODECS[label](b"")
    started = time.process_time()
    assert pc.decompress(tiny * (4_000_000 // len(tiny)), label)[1] is False
    assert time.process_time() - started < 10


@BOTH_MODES
@EVERY_CODEC
def test_a_payload_in_a_later_member_is_critical(tmp_path, label, strict):
    packed = CODECS[label](b"\x80\x02") + CODECS[label](PAYLOAD)
    artifact = scan_file(tmp_path, "m.joblib", packed, strict)
    assert artifact["risk_level"] == (
        f"CRITICAL (RCE Detected: {labelled('os.system', strict)})"
    )


@pytest.mark.parametrize("label", ["gzip", "bz2", "xz"])
def test_what_is_scanned_is_what_python_reads(label):
    read = {"gzip": gzip.decompress, "bz2": bz2.decompress, "xz": lzma.decompress}[label]
    for seed in range(40):
        rng = random.Random(seed)
        parts = [rng.randbytes(rng.randint(0, 40_000)) for _ in range(rng.randint(1, 6))]
        packed = b"".join(map(CODECS[label], parts))
        assert pc.decompress(packed, label) == (read(packed), True)

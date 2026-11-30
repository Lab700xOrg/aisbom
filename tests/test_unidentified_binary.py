"""Raw binary data under a PyTorch extension, and what must not pass as it.

A headerless tensor dump carries no code that loading could run, so it is rated
MEDIUM rather than CRITICAL. The test for that is whether an unpickler could
get as far as importing something, not whether the file is a well-formed
pickle: an unpickler runs opcodes as it reads them, so a payload in a stream
that later fails has already run.

Nothing here is unpickled except where a test says so, and then only streams
that name a harmless function.
"""

import io
import pickle
import random
import struct
import tarfile
import time
import zlib

import pytest

import aisbom.scanner as scanner_module
from aisbom.load_reach import (
    CUT, DEAD, REACHES_EXTENSION, REACHES_IMPORT, REACHES_STOP, UNDECIDED,
    cannot_run_on_load, unpickler_outcome,
)
from aisbom.properties import build_component_properties
from aisbom.scanner import DeepScanner

UNIDENTIFIED = "MEDIUM (Unidentified Binary)"
CATCH_ALL = "CRITICAL (Legacy Binary)"

# On no blocklist, so only the new rule stands between it and MEDIUM.
_IMPORT = b"cplatform\nnode\n"
_CALL = _IMPORT + b"(tR"


def _floats(count=4096, seed=7) -> bytes:
    rng = random.Random(seed)
    return struct.pack(f"<{count}f", *(rng.gauss(0, 0.2) for _ in range(count)))


_RAW = _floats()
# Not valid UTF-8 and not an opcode: stops any unpickler dead.
_JUNK = b"\xff\xfe\xfd\xfc" * 8


def _scan(tmp_path, data, name="voice.bin", **kwargs):
    path = tmp_path / name
    path.write_bytes(data)
    results = DeepScanner(str(path), **kwargs).scan()
    (art,) = results["artifacts"]
    return art, results


# --- what becomes MEDIUM --------------------------------------------------

@pytest.mark.parametrize("name", ["voice.bin", "voice.pt", "voice.pth"])
@pytest.mark.parametrize("strict", [False, True])
def test_raw_floats_are_an_unidentified_binary(tmp_path, name, strict):
    art, results = _scan(tmp_path, _RAW, name, strict_mode=strict)

    assert art["risk_level"] == UNIDENTIFIED
    assert art["framework"] is None
    assert "unpickled" in art["details"]["unidentified_reason"]
    assert art["details"]["threats"] == []
    assert results["errors"] == []


def test_raw_int32_index_is_an_unidentified_binary(tmp_path):
    data = struct.pack("<4096i", *range(128000, 132096))
    assert _scan(tmp_path, data)[0]["risk_level"] == UNIDENTIFIED


def test_the_component_claims_no_pickle_format(tmp_path):
    art, _ = _scan(tmp_path, _RAW)
    names = dict(build_component_properties(art))
    assert "aisbom:format" not in names
    assert "aisbom:pickle:scan_incomplete" not in names


def test_a_file_longer_than_the_scan_window_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_module, "PICKLE_MAX_SCAN_BYTES", 4096)
    art, _ = _scan(tmp_path, _RAW)

    assert art["risk_level"] == UNIDENTIFIED
    assert art["details"]["scan_incomplete"] is True
    props = dict(build_component_properties(art))
    assert props["aisbom:pickle:scan_incomplete"] == "true"


# --- what must stay CRITICAL ----------------------------------------------

@pytest.mark.parametrize("data", [
    # Runs its import, and its call, before the stream breaks.
    _CALL + _JUNK,
    b"\x80\x02" + _CALL + _JUNK,
    b"\x80\x04\x95" + struct.pack("<Q", 40) + _CALL + _JUNK,
    # Ends without STOP.
    b"\x80\x02cplatform\nnode\n)R\xff",
    # INST.
    b"(iplatform\nnode\n" + _JUNK,
    # A non-ASCII module name is legal to an unpickler.
    "cmödule\nrun\n".encode() + _JUNK,
    # Python's unpickler accepts a name with no newline at end of file.
    b"\x80\x02\x8c\xffx" + b"\xff" * 254 + b"cplatform\nnode",
    # STACK_GLOBAL, from literals and through the memo.
    b"\x80\x04\x8c\x08platform\x8c\x04node\x93" + _JUNK,
    b"\x80\x04\x8c\x08platform\x94\x8c\x04node\x94h\x00h\x01\x93" + _JUNK,
    # Extension registry.
    b"\x80\x02\x82\x01" + _JUNK,
], ids=range(10))
def test_anything_that_imports_before_failing_stays_critical(tmp_path, data):
    assert _scan(tmp_path, data)[0]["risk_level"].startswith("CRITICAL")


@pytest.mark.parametrize("payload", [
    _CALL + b".",
    b"(iplatform\nnode\n.",
    b"\x80\x02" + _CALL + b".",
    b"\x80\x04\x8c\x08platform\x8c\x04node\x93)R.",
    b"\x8c\x08platform\x94\x8c\x04node\x94\x93)R.",   # no protocol header
    b"U\x08platformX\x04\x00\x00\x00node\x93)R.",
    b"\x80\x05\x94" + _CALL + b".",
    pickle.dumps(zlib.crc32, protocol=2),
    pickle.dumps(zlib.crc32, protocol=4),
], ids=range(9))
@pytest.mark.parametrize("prefix", [_JUNK, _RAW], ids=["junk", "floats"])
def test_a_pickle_behind_a_prefix_stays_critical(tmp_path, prefix, payload):
    art, _ = _scan(tmp_path, prefix + payload + _JUNK)
    if payload.startswith(b"\x80\x05\x94"):
        # MEMOIZE on an empty stack fails in every unpickler; the import
        # spelled after it is what keeps this one out.
        assert unpickler_outcome(payload)[0] == DEAD
    assert art["risk_level"].startswith("CRITICAL")


@pytest.mark.parametrize("head", [
    zlib.compress(_CALL + b"."),
    zlib.compress(_CALL + b".")[:-4] + _JUNK,   # corrupt after the payload
    b"ZF0x1f   " + zlib.compress(_CALL),        # joblib's old container
    b"\x5d\x00\x00\x80\x00" + _JUNK,            # lzma
    b"PK\x05\x06" + _JUNK,
    b"\x93NUMPY\x01\x00" + _JUNK,
    b"\x89HDF\r\n\x1a\n" + _JUNK,
    b"\x7fELF\x02\x01\x01" + _JUNK,
    b"MZ\x90\x00" + _JUNK,
    b"\xcf\xfa\xed\xfe" + _JUNK,
])
def test_recognised_containers_and_executables_stay_critical(tmp_path, head):
    art, results = _scan(tmp_path, head + b"\xff" * 64)
    # A zip that will not open is reported as unreadable, which fails the scan.
    assert art["risk_level"].startswith("CRITICAL") or results["errors"]


def test_hdf5_behind_a_user_block_stays_critical(tmp_path):
    art, _ = _scan(tmp_path, b"\xff" * 512 + b"\x89HDF\r\n\x1a\n" + _JUNK)
    assert art["risk_level"].startswith("CRITICAL")


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
@pytest.mark.parametrize("strip_magic", [False, True])
def test_a_tar_stays_critical(fmt, strip_magic):
    """`torch.load` still opens its oldest format, a tar of pickles."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tar:
        info = tarfile.TarInfo("\udcffpickle")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"\xff" * 4))
    data = bytearray(buf.getvalue())
    if strip_magic:
        # The v7 form: no magic, identified only by the header checksum.
        data[257:265] = bytes(8)
        data[148:156] = b" " * 8
        data[148:156] = b"%06o\0 " % sum(data[:512])
    assert not cannot_run_on_load(bytes(data))


def test_a_pickle_is_still_reported_as_a_pickle(tmp_path):
    data = pickle.dumps({"w": [1, 2]}, protocol=2)
    assert _scan(tmp_path, data)[0]["risk_level"] == "MEDIUM (Pickle Present)"


def test_a_known_payload_behind_raw_data_is_still_named(tmp_path):
    art, _ = _scan(tmp_path, _RAW + b"cos\nsystem\n(S'echo hi'\ntR.")
    assert "os.system" in art["risk_level"]


@pytest.mark.parametrize("stream", [
    b"\x80\x02\x82\x01)R.",
    b"\x80\x02\x83\x01\x00)\x81.",
    b"\x80\x02\x84\x01\x00\x00\x00}b.",
    b"\x80\x02(\x82\x01o.",
    b"\x80\x02\x82\x01q\x000h\x00)R.",        # through the memo
    b"\x80\x04\x82\x01))\x92.",
    b"\x80\x02\x82\x01Na.",
    b"\x80\x02\x82\x01(Ne.",
    b"\x80\x02\x82\x01cplatform\n\xc3\xa9\n.",
])
def test_a_prefixed_pickle_that_uses_an_extension_stays_critical(tmp_path, stream):
    assert _scan(tmp_path, _JUNK + stream)[0]["risk_level"] == CATCH_ALL


@pytest.mark.parametrize("stream", [
    b"\x80\x02\x82\x01", b"\x80\x02\x83\x01", b"\x80\x02\x82\x01\xff", b"\x80\x02\x82\x01.",
])
def test_a_prefixed_extension_lookup_nothing_uses_is_not_a_pickle(stream):
    """Two chance bytes are common in raw weights; a lookup then a call is not."""
    assert cannot_run_on_load(_JUNK + stream)


# --- the walk -------------------------------------------------------------

@pytest.mark.parametrize("data,outcome", [
    (b"", DEAD),
    (b"\xff", DEAD),
    (b".", DEAD),                       # STOP on an empty stack
    (b"N.", REACHES_STOP),
    (b"\x80\x06N.", DEAD),              # no such protocol
    (b"\x80", DEAD),
    (b"0", DEAD),                       # POP with nothing there
    (b"t", DEAD),                       # TUPLE without a MARK
    (b"(t.", REACHES_STOP),
    (b"(0N.", REACHES_STOP),            # POP may remove the MARK itself
    (b"ima\nna\n", REACHES_IMPORT),     # imports before looking for its MARK
    (b"o", DEAD),                       # OBJ without a MARK
    (b"\x82\x01", REACHES_EXTENSION),
    (b"\x95" + b"\xff" * 8 + b"N.", DEAD),
    (b"\x95" + b"\xff" * 7 + b"\x00N.", REACHES_STOP),
    (b"\x95" + bytes(8) + b"N.", UNDECIDED),
    (b"\x95abc", DEAD),
    (b"]e", DEAD), (b"(e", DEAD),       # APPENDS short of a MARK, or a list
    (b"](N1.", REACHES_STOP), (b"1", DEAD),
    (b"Np0\n0g0\n.", REACHES_STOP),
    (b"Np" + b"0" * 5000 + b"\n", UNDECIDED),
    (b"Np0", DEAD), (b"Nq", DEAD),
    (b"cma\n" + b"a" * 5000, UNDECIDED),
    (b"N\x93", DEAD),                   # STACK_GLOBAL short of two strings
    (b"h\x00", DEAD),                   # GET from an empty memo
    (b"c\xff\xfe\nx\n", DEAD),          # not a decodable module name
    (b"cma\nna\xff", REACHES_IMPORT),   # the last byte is dropped, not decoded
    (b"cma\xff", REACHES_IMPORT),
    (b"cx", DEAD),
    (b"c\nx\n", DEAD),                  # empty module name
    (b"T\xff\xff\xff\xff", DEAD),       # negative length
    (b"X\xff\x00\x00\x00abc", DEAD),    # runs past the end of the file
    (b"V" + b"a" * 5000 + b"\n.", UNDECIDED),
    (b"c" + b"a" * 5000 + b"\nx\n", UNDECIDED),
    (b"Vabc", DEAD),
])
def test_walk_outcomes(data, outcome):
    assert unpickler_outcome(data)[0] == outcome


@pytest.mark.parametrize("data", [
    b"N", b"\x80", b"X\xff\x00\x00\x00abc", b"X\xff", b"Vabc", b"cplat", b"cplatform\nno",
    b"\x95abc", b"Np0", b"Nq",
    b"\x95" + b"\xff" * 4 + bytes(4) + b"N",
])
def test_a_walk_that_meets_the_end_of_the_window_is_not_a_failure(data):
    assert unpickler_outcome(data, complete=False)[0] == CUT
    assert not cannot_run_on_load(data, complete=False)


def test_an_undecided_walk_is_not_proof(tmp_path):
    data = _JUNK + b"\x80\x02V" + b"\xe9" * 5000 + b"\n\x82\x01" + _JUNK
    assert not cannot_run_on_load(data)


class _Recorder(pickle._Unpickler):
    def __init__(self, data):
        super().__init__(io.BytesIO(data), encoding="latin1")
        self.reached = False

    def find_class(self, module, name):
        # An empty module name raises in every importer.
        self.reached = bool(module)
        raise pickle.UnpicklingError("stopped before any import")

    def get_extension(self, code):
        self.reached = True
        raise pickle.UnpicklingError("stopped before any import")

    def persistent_load(self, pid):
        return pid


class _CRecorder(pickle.Unpickler):
    def __init__(self, data):
        super().__init__(io.BytesIO(data), encoding="latin1")
        self.reached = False

    def find_class(self, module, name):
        # An empty module name raises in every importer.
        self.reached = bool(module)
        raise pickle.UnpicklingError("stopped before any import")

    def persistent_load(self, pid):
        return pid


@pytest.mark.parametrize("recorder", [_Recorder, _CRecorder])
def test_the_walk_never_calls_dead_what_a_real_unpickler_can_load(recorder):
    """Differential check: random opcode soup, both stdlib unpicklers.

    The recorders refuse every import, so nothing is ever resolved or called.
    """
    rng = random.Random(20261129)
    parts = [
        b"(", b"0", b"1", b"2", b"N", b"]", b")", b"}", b"t", b"l", b"d", b"a", b"e",
        b"s", b"u", b"\x85", b"\x86", b"\x87", b"\x88", b"\x8f", b"\x90", b"\x91",
        b"\x94", b"q\x00", b"p0\n", b"h\x00", b"g0\n", b"K\x01", b"I1\n", b"L1L\n",
        b"F1.5\n", b"S'a'\n", b"S'\xe9'\n", b"Va\n", b"U\x01a", b"\x8c\x01a", b"P1\n",
        b"Q", b"b", b"R", b"\x81", b"\x92", b"\x80\x02", b"\x80\x04",
        b"\x95\x02" + bytes(7), b"cma\nna\n", b"ima\nna\n", b"o", b"\x93", b".",
        b"\x8a\x01\x01", b"\x8e\x01" + bytes(7) + b"a", b"\x96\x01" + bytes(7) + b"a",
        b"\x98", b"G" + bytes(8), b"J" + bytes(4), b"M" + bytes(2),
        b"r" + bytes(4), b"j" + bytes(4), b"\x8d\x01" + bytes(7) + b"a", b"B\x01\0\0\0a",
        b"C\x01a", b"\x8b\x01\0\0\0a", b"T\x01\0\0\0a", b"X\x01\0\0\0a",
    ]
    if recorder is _CRecorder:
        # After a frame desync this can read a huge index and allocate for it.
        parts.remove(b"r" + bytes(4))
    reached = 0
    for _ in range(30000):
        data = b"".join(rng.choices(parts, k=rng.randint(1, 10)))
        real = recorder(data)
        try:
            real.load()
            loaded = True
        except RecursionError:  # pragma: no cover
            continue
        except Exception:
            loaded = False
        outcome, _ = unpickler_outcome(data)
        if real.reached:
            reached += 1
            assert outcome in (REACHES_IMPORT, REACHES_EXTENSION, UNDECIDED), data
        elif loaded:
            assert outcome in (REACHES_STOP, REACHES_IMPORT, REACHES_EXTENSION, UNDECIDED), data
    assert reached > 200


# --- cost and false CRITICALs ---------------------------------------------

@pytest.mark.parametrize("unit", [
    b"\x80\x02", b"\x80\x02V", b"\x80\x02N", b"\x80\x02(", b"\xff\x80\x04U\xff", b"c", b"cab\n", b"\x93",
])
def test_hostile_input_is_bounded(unit):
    data = _JUNK + unit * ((2 * 1024 * 1024) // len(unit))
    start = time.perf_counter()
    cannot_run_on_load(data)
    assert time.perf_counter() - start < 5


def test_random_data_is_almost_never_mistaken_for_a_pickle():
    """Chance opcodes are common in raw weights; chance imports are not."""
    cleared = sum(
        cannot_run_on_load(random.Random(seed).randbytes(128 * 1024)) for seed in range(100)
    )
    assert cleared >= 95

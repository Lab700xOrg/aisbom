"""`.lzma` files that do not open with the usual three bytes.

joblib knows the format by `5d 00`, and `lzma.open` by the whole header. Nothing
here is ever loaded.
"""

import gzip
import lzma
import pickle
import random
import struct
import time

import pytest

from aisbom import pickle_containers as pc
from aisbom.load_reach import cannot_run_on_load
from aisbom.scanner import DeepScanner

BOTH_MODES = pytest.mark.parametrize("strict", [False, True])
PAYLOAD = b"cos\nsystem\n(S'echo hi'\ntR."


def alone(body, **props):
    return lzma.compress(body, format=lzma.FORMAT_ALONE,
                         filters=[dict(id=lzma.FILTER_LZMA1, **props)])


def labelled(name, strict):
    return f"UNSAFE_IMPORT: {name}" if strict else name


def scan_file(tmp_path, filename, blob, strict=False):
    (tmp_path / filename).write_bytes(blob)
    results = DeepScanner(str(tmp_path), strict_mode=strict).scan()
    assert len(results["artifacts"]) == 1
    return results["artifacts"][0]


DICTIONARIES = [4096, 6144, 8192, 12288, 1 << 15, 1 << 16, 3 << 19, 1 << 23, 1 << 24]
PROPS = [(lc, lp, pb) for lc in range(5) for lp in range(5) for pb in (0, 2, 4) if lc + lp <= 4]
EVERY_PROPS = pytest.mark.parametrize("lc,lp,pb", PROPS)


# --- joblib's prefix ---------------------------------------------------------

@BOTH_MODES
@pytest.mark.parametrize("ext", ["joblib", "pkl"])
@pytest.mark.parametrize("dict_size", DICTIONARIES)
def test_every_dictionary_size_is_opened(tmp_path, dict_size, ext, strict):
    artifact = scan_file(tmp_path, f"m.{ext}", alone(PAYLOAD, dict_size=dict_size), strict)
    assert artifact["risk_level"] == f"CRITICAL (RCE Detected: {labelled('os.system', strict)})"
    assert artifact["details"]["compression"] == "lzma"


@pytest.mark.parametrize("dict_size", DICTIONARIES)
def test_a_harmless_one_is_a_pickle(tmp_path, dict_size):
    blob = alone(pickle.dumps([1, 2, 3], 4), dict_size=dict_size)
    assert scan_file(tmp_path, "m.joblib", blob)["risk_level"] == "MEDIUM (Pickle Present)"


@pytest.mark.parametrize("ext", ["joblib", "pkl"])
@pytest.mark.parametrize("rest", [b"", b"\x10", b"\x10\x00\x00" + b"\xff" * 8, b"\xff" * 64])
def test_the_prefix_with_nothing_readable_is_never_low(tmp_path, rest, ext):
    artifact = scan_file(tmp_path, f"m.{ext}", b"\x5d\x00" + rest)
    assert artifact["risk_level"] == "MEDIUM (Unscanned Container: lzma)"


# --- any other header --------------------------------------------------------

@BOTH_MODES
@EVERY_PROPS
@pytest.mark.parametrize("ext", ["joblib", "pkl"])
def test_every_set_of_properties_is_opened(tmp_path, lc, lp, pb, ext, strict):
    blob = alone(PAYLOAD, lc=lc, lp=lp, pb=pb, dict_size=4096)
    artifact = scan_file(tmp_path, f"m.{ext}", blob, strict)
    assert labelled("os.system", strict) in artifact["details"]["threats"]


BINARIES = pytest.mark.parametrize("ext", ["bin", "pt", "pth"])


@BOTH_MODES
@BINARIES
@EVERY_PROPS
def test_a_raw_binary_that_inflates_to_a_payload_is_not_cleared(tmp_path, lc, lp, pb, ext, strict):
    blob = alone(PAYLOAD, lc=lc, lp=lp, pb=pb, dict_size=8192)
    assert scan_file(tmp_path, f"m.{ext}", blob, strict)["risk_level"].startswith("CRITICAL")


ZERO = dict(lc=0, lp=0, pb=0)


@pytest.mark.parametrize("blob", [
    alone(b"", **ZERO) + alone(PAYLOAD, **ZERO),
    b"\x00" * 18 + alone(PAYLOAD, **ZERO), b"\x00" * 36 + lzma.compress(PAYLOAD),
    alone(b"B\x00\x00\x40\x00" + b"a" * (4 << 20) + b"0" + PAYLOAD, **ZERO),
    alone(gzip.compress(PAYLOAD), **ZERO), alone(PAYLOAD + b"a" * 5_000_000, **ZERO),
    alone(PAYLOAD + b"N" * 4000, **ZERO)[:-20],
], ids=["after an empty one", "after zeros", "xz after zeros", "past a large value",
        "compressed twice", "long", "cut"])
def test_a_payload_further_in_is_not_cleared(blob):
    assert not cannot_run_on_load(blob)


def test_a_harmless_payload_is_cleared():
    assert cannot_run_on_load(alone(b"\x00\x01\x02\xff" * 100, **ZERO))


# --- bytes that only look like a header --------------------------------------

_rng = random.Random(3)
TENSORS = {
    "zeros": b"\x00" * 100_000,
    "a few zeros": b"\x00" * 17 + _rng.randbytes(4000),
    "int64 range": struct.pack("<5000q", *range(5000)),
    "int32 range": struct.pack("<5000i", *range(5000)),
    "int64 tokens": struct.pack("<5000q", *(_rng.randrange(50_000) for _ in range(5000))),
    "int64 powers": struct.pack("<60q", *(1 << n for n in range(60))),
    "int64 256, 1": struct.pack("<4000q", 4096, 1, *([7] * 3998)),
    "int16 range": struct.pack("<5000h", *range(5000)),
    "float32 zeros then values": struct.pack("<5000f", *([0.0] * 40 + [0.5] * 4960)),
    "float64": struct.pack("<3000d", *(_rng.gauss(0, 1) for _ in range(3000))),
    "bool": bytes(_rng.choice([0, 0, 0, 1]) for _ in range(5000)),
    "truetype": b"\x00\x01\x00\x00\x00\x0f\x00\x80\x00\x03\x00\x70" + _rng.randbytes(4000),
}


@BOTH_MODES
@pytest.mark.parametrize("data", TENSORS.values(), ids=TENSORS)
def test_raw_tensors_are_still_medium(tmp_path, data, strict):
    artifact = scan_file(tmp_path, "m.bin", data, strict)
    assert artifact["risk_level"] == "MEDIUM (Unidentified Binary)"


@pytest.mark.parametrize("ext", ["pkl", "joblib"])
@pytest.mark.parametrize("data", TENSORS.values(), ids=TENSORS)
def test_noise_behind_a_lookalike_header_is_not_a_pickle(tmp_path, data, ext):
    assert "Pickle Present" not in scan_file(tmp_path, f"m.{ext}", data)["risk_level"]


@BOTH_MODES
@pytest.mark.parametrize("ext", ["pkl", "joblib"])
@pytest.mark.parametrize("protocol", range(6))
@pytest.mark.parametrize("value", [
    [], {}, b"x" * 4096, "x" * 4096, 4096, -4096, b"", (b"a" * 65536,), 0.0, None,
], ids=lambda v: repr(v)[:12])
def test_ordinary_pickles_are_not_taken_for_lzma(tmp_path, value, protocol, ext, strict):
    blob = pickle.dumps(value, protocol)
    assert pc.describe_container(blob)["compression"] is None
    assert scan_file(tmp_path, f"m.{ext}", blob, strict)["risk_level"] == "MEDIUM (Pickle Present)"


@BOTH_MODES
def test_a_pickle_that_is_also_an_lzma_header_is_read_both_ways(tmp_path, monkeypatch, strict):
    real = pc.describe_container
    monkeypatch.setattr(pc, "_lzma_by_header", lambda data, limit: (b"N.", True))
    assert real(PAYLOAD)["compression"] == "lzma"
    artifact = scan_file(tmp_path, "m.pkl", PAYLOAD, strict)
    assert artifact["details"]["threats"] == [labelled("os.system", strict)]


@pytest.mark.parametrize("head", [
    b"", b"\x00", b"\x00" * 12, b"\xe1" + b"\x00\x10\x00\x00" + b"\xff" * 8,
    b"\x08" + b"\x00\x10\x00\x00" + b"\xff" * 8, b"\x00\x03\x10\x00\x00" + b"\xff" * 8,
    b"\x00\x00\x10\x00\x00" + b"\x00" * 7 + b"\x01",
])
def test_headers_liblzma_refuses(head):
    assert not pc._is_lzma_header(head)


@EVERY_PROPS
@pytest.mark.parametrize("dict_size", DICTIONARIES)
def test_headers_liblzma_writes(lc, lp, pb, dict_size):
    assert pc._is_lzma_header(alone(b"a", lc=lc, lp=lp, pb=pb, dict_size=dict_size)[:13])


def test_the_header_check_refuses_nothing_liblzma_accepts():
    rng = random.Random(11)
    for _ in range(20_000):
        size = rng.choice([b"\xff" * 8, rng.randrange(1 << 39).to_bytes(8, "little"), b"\x00" * 8])
        dictionary = rng.choice([1 << rng.randrange(24), 3 << rng.randrange(22),
                                 rng.randrange(1 << 24), 0])
        header = bytes([rng.randrange(256)]) + dictionary.to_bytes(4, "little") + size
        try:
            lzma.LZMADecompressor().decompress(header, 1)
            accepted = not header.startswith(b"\xfd7zXZ\x00")
        except lzma.LZMAError:
            accepted = False
        assert pc._is_lzma_header(header) or not accepted, header.hex()


@pytest.mark.parametrize("unit", [
    b"\x00", alone(b"", **ZERO), b"\x00" * 18 + b"\x01", struct.pack("<2q", 0, 1),
    alone(b"\x00" * 1_000_000, **ZERO),
])
def test_the_cost_stays_bounded(unit):
    data = unit * (8_000_000 // len(unit))
    started = time.process_time()
    cannot_run_on_load(data)
    pc.describe_container(data)
    assert time.process_time() - started < 12

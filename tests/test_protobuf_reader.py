"""Wire-format edge cases a damaged or hostile ONNX file can present."""
import pytest

from aisbom.protobuf_reader import (
    TruncatedMessage,
    get_int,
    iter_fields,
    iter_stream_fields,
    parse_message,
    read_varint,
)


def stream(buf, end=None):
    return list(
        iter_stream_fields(lambda off, n: buf[off:off + n], 0, len(buf) if end is None else end)
    )


# Field 1 in each wire type: varint 150, eight bytes, "abc", four bytes.
VARINT = b"\x08\x96\x01"
FIXED64 = b"\x09" + b"12345678"
TEXT = b"\x0a\x03abc"
FIXED32 = b"\x0d" + b"1234"


def test_every_wire_type_is_read_and_framing_is_kept():
    assert list(iter_fields(VARINT + FIXED64 + TEXT + FIXED32)) == [
        (1, 0, 150),
        (1, 1, b"12345678"),
        (1, 2, b"abc"),
        (1, 5, b"1234"),
    ]


def test_every_wire_type_is_stepped_over_in_a_stream():
    buf = VARINT + FIXED64 + TEXT + FIXED32
    assert stream(buf) == [(1, 0, 1, 2), (1, 1, 4, 8), (1, 2, 14, 3), (1, 5, 18, 4)]


@pytest.mark.parametrize(
    "tail",
    [
        b"\x09" + b"1234567",  # fixed64, one byte short
        b"\x0d" + b"123",      # fixed32, one byte short
        b"\x08\x96",           # varint cut mid-value
        b"\x0a\x80",           # length cut mid-varint
        b"\x80",               # tag cut mid-varint
    ],
)
def test_a_cut_field_ends_iteration_after_the_whole_ones(tail):
    assert list(iter_fields(TEXT + tail)) == [(1, 2, b"abc")]


@pytest.mark.parametrize(
    "tail",
    [
        b"\x08\x96",     # varint cut mid-value
        b"\x0a\x80",     # length cut mid-varint
        b"\x80",         # tag cut mid-varint
        b"\x00\x01",     # field number 0
        b"\x0b\x01",     # wire type 3 (group)
    ],
)
def test_a_bad_field_ends_the_stream_after_the_whole_ones(tail):
    assert stream(TEXT + tail) == [(1, 2, 2, 3)]


def test_a_stream_payload_past_the_end_is_clamped():
    assert stream(b"\x0a\x40abc") == [(1, 2, 2, 3)]


def test_a_stream_that_returns_no_bytes_stops():
    assert stream(TEXT, end=100) == [(1, 2, 2, 3)]


def test_a_varint_that_never_terminates_is_refused():
    with pytest.raises(TruncatedMessage, match="longer than 10 bytes"):
        read_varint(b"\x80" * 11, 0)


def test_get_int_skips_values_of_other_wire_types():
    assert get_int(parse_message(TEXT + VARINT), 1) == 150
    assert get_int(parse_message(TEXT), 1) is None

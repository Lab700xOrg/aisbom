"""Locate the pickle stream inside the wrapper formats that carry one.

joblib, dill and numpy's object arrays are the everyday serialization formats of
scientific Python, and every one of them is pickle underneath — the same
arbitrary-code-execution risk as a bare ``.pkl``, wrapped in a container that
generic tooling does not open.

Nothing in this module imports joblib, numpy or dill. The compression is stdlib,
the ``.npy`` header is parsed by hand, and the payload is never unpickled — it is
handed back as bytes for the disassembler to read. That is deliberate twice over:
a scanner that loads the artifact to inspect it has already lost, and pulling a
scientific-Python stack into the package would put it into every install and
every standalone binary for the sake of reading bytes we can read ourselves.

Everything here is bounded. A container is an attacker-controlled input, so a
decompressor is never handed an unbounded output buffer and a declared header
length is never trusted far enough to allocate against it.
"""

from __future__ import annotations

import ast
import bz2
import lzma
import re
import zlib
from typing import Any, Dict, List, Tuple

# Fallback ceiling on any single decompressed payload: a compression bomb must
# cost the same as a large ordinary file, not more. The decompressors below are
# all incremental and take this as a `max_length`, so the bomb is never expanded
# in the first place.
#
# Callers pass their own budget — the scanner passes the same figure it used to
# read the file, so a remote scan that fetched 2MB does not then expand 16.
DECOMPRESS_MAX_BYTES = 16 * 1024 * 1024

# `.npy` declares its header length in the file. Cap what we will honour: the
# real headers are a few dozen bytes, and a declared length is exactly the field
# an attacker would inflate.
NPY_MAX_HEADER_BYTES = 1 * 1024 * 1024

NPY_MAGIC = b"\x93NUMPY"

# joblib's pre-0.10 container: a two-byte tag, a decimal length, then zlib data.
# Still readable today, and still a way to carry a pickle past a scanner that
# only knows the modern layout.
JOBLIB_ZFILE_MAGIC = b"ZF"

# Compression formats joblib writes that the standard library can open. The
# label is what gets reported, so it is the name a user would recognise.
_GZIP = "gzip"
_BZ2 = "bz2"
_LZMA = "lzma"
_XZ = "xz"
_ZLIB = "zlib"

SUPPORTED_COMPRESSION = (_ZLIB, _GZIP, _BZ2, _LZMA, _XZ)

# Formats joblib also supports whose decompressors are not in the standard
# library. Naming one is not the same as reading it — see `describe_container`.
_MAGIC_UNSUPPORTED = (
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
)

_MAGIC_SUPPORTED = (
    (b"\x1f\x8b", _GZIP),
    (b"BZh", _BZ2),
    (b"\xfd7zXZ\x00", _XZ),
    (b"\x5d\x00", _LZMA),  # what joblib looks for
)


def _looks_like_zlib(head: bytes) -> bool:
    """True for a zlib stream header (RFC 1950).

    zlib has no magic number, only a two-byte header with a checksum property:
    the low nibble of the first byte is the compression method (8 = deflate) and
    the 16-bit big-endian pair is a multiple of 31. Testing both is what keeps
    an ordinary binary file that happens to start with 0x78 from being mistaken
    for a compressed container.
    """
    if len(head) < 2:
        return False
    if head[0] & 0x0F != 8:
        return False
    return ((head[0] << 8) | head[1]) % 31 == 0


def detect_compression(head: bytes) -> Tuple[str | None, bool]:
    """Return ``(label, readable)`` for the compression ``head`` begins with.

    ``readable`` is False for a format we can name but not open, which is a
    materially different answer from "not compressed" and is reported as such
    rather than being quietly treated as a clean scan.
    """
    if not head:
        return None, False
    for magic, label in _MAGIC_SUPPORTED:
        if head.startswith(magic):
            return label, True
    for magic, label in _MAGIC_UNSUPPORTED:
        if head.startswith(magic):
            return label, False
    if _looks_like_zlib(head):
        return _ZLIB, True
    return None, False


# Compressed streams read from one file. An empty one can take under 20 bytes, and
# setting up a decompressor for each is the expensive part.
MAX_MEMBERS = 4096

# Step sizes for `decompress`: how much input is fed and output taken per call.
_FEED_BYTES = 16 * 1024
_TAKE_BYTES = 64 * 1024


def _decompressor(label: str):
    if label == _ZLIB:
        return zlib.decompressobj()
    if label == _GZIP:
        # The wrapper is read by `_Feed`: zlib refuses headers Python accepts.
        return zlib.decompressobj(-zlib.MAX_WBITS)
    if label == _BZ2:
        return bz2.BZ2Decompressor()
    # FORMAT_AUTO reads both the `.xz` container and the older standalone
    # `.lzma` framing joblib still emits.
    return lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)


_NOT_ZERO = re.compile(rb"[^\x00]")

# What a following stream of each codec opens with. Bytes that open like one and
# can't be read are unread data; any other bytes there are stray.
_FOLLOWING_MAGIC = {
    _GZIP: (b"\x1f\x8b",),
    _BZ2: (b"BZh",),
    _XZ: (b"\xfd7zXZ\x00", b"\x5d\x00"),
    _LZMA: (b"\xfd7zXZ\x00", b"\x5d\x00"),
}


# An `.lzma` header, the shortest stream there is, and enough of one to tell
# whether it yields anything.
_LZMA_HEADER_BYTES = 13
_LZMA_EMPTY_BYTES = 18
_LZMA_TRIAL_BYTES = 4096


class _TooManyMembers(Exception):
    pass


class _Unreadable(Exception):
    """A stream's wrapper is damaged."""


def _gzip_data_offset(data: bytes, at: int) -> int:
    """Where the deflate data starts in the gzip member at ``at``.

    Reads the header as Python's `gzip` does: reserved flag bits and the header
    checksum are ignored.
    """
    if data[at:at + 3] != b"\x1f\x8b\x08" or len(data) < at + 10:
        raise _Unreadable
    flags = data[at + 3]
    at += 10
    if flags & 0x04:  # FEXTRA
        at += 2 + int.from_bytes(data[at:at + 2], "little")
    for field in (0x08, 0x10):  # FNAME, FCOMMENT
        if flags & field:
            at = data.find(b"\x00", at) + 1
            if not at:
                raise _Unreadable
    if flags & 0x02:  # FHCRC
        at += 2
    if at > len(data):
        raise _Unreadable
    return at


class _Feed:
    """Runs a decompressor over ``data`` one bounded call at a time."""

    def __init__(self, label: str, data: bytes):
        self.label = label
        self.data = data
        self.members = 0
        self._start(0)

    def _start(self, at: int) -> None:
        """Begin on the stream at ``at``."""
        self.members += 1
        self.produced = False  # has this stream yielded anything?
        self.filled = False    # did the last call fill its output allowance?
        self.ended = False     # has this stream's own end been checked?
        self.crc = self.size = 0
        # Only matters for a stream that yields nothing.
        self.stray = self.members > 1 and not self._opens_like_a_stream(at)
        self.engine = _decompressor(self.label)
        self.at = at
        if self.label == _GZIP:
            self.at = _gzip_data_offset(self.data, at)

    def _opens_like_a_stream(self, at: int) -> bool:
        if self.label == _ZLIB:
            return _looks_like_zlib(self.data[at:at + 2])
        return self.data.startswith(_FOLLOWING_MAGIC[self.label], at)

    @property
    def complete(self) -> bool:
        """Did every stream end, leaving only stray bytes if anything?"""
        return self.ended or (self.stray and not self.produced)

    def _end(self) -> None:
        """The decompressor is done. Check what the codec keeps after the data."""
        self.at -= len(self.engine.unused_data)
        if self.label == _GZIP:
            trailer = self.crc.to_bytes(4, "little") + (self.size & 0xFFFFFFFF).to_bytes(4, "little")
            if self.data[self.at:self.at + 8] != trailer:
                # A stream that opened is not stray, even if it was empty.
                self.stray = False
                raise _Unreadable
            self.at += 8
        self.ended = True

    def next_member(self) -> bool:
        """Start on the stream that follows the one just ended, if there is one.

        Python's gzip, bz2 and lzma readers go on to it, so the pickle a loader
        sees can span several. Zero padding between them is allowed.
        """
        rest = _NOT_ZERO.search(self.data, self.at)
        if rest is None:
            return False
        at = rest.start()
        if self.label == _ZLIB and self.data[at:at + 1] != b"\x78":
            # zlib's header proves too little to tell a stream from stray bytes.
            return False
        if self.members >= MAX_MEMBERS:
            raise _TooManyMembers
        if self.label in (_XZ, _LZMA):
            at = self._lzma_start(at)
        self._start(at)
        return True

    def _lzma_start(self, not_zero: int) -> int:
        """Where the stream that holds the first non-zero byte begins.

        An `.lzma` header can open with zeros that look like padding: one byte
        of properties, four of dictionary size and eight of length.
        """
        starts = range(max(self.at, not_zero - _LZMA_HEADER_BYTES + 1), not_zero)
        # Python reads padding as empty streams of 18 zero bytes, so a start
        # that many bytes on is the one it would reach.
        for at in sorted(starts, key=lambda at: (at - self.at) % _LZMA_EMPTY_BYTES != 0):
            engine = _decompressor(self.label)
            try:
                out = engine.decompress(self.data[at:at + _LZMA_TRIAL_BYTES], 1)
            except Exception:
                continue
            if out or engine.eof:
                return at
        return not_zero

    def call(self, feed: int, take: int) -> bytes | None:
        """One call; None once there is nothing left to decompress."""
        if self.engine.eof:
            if not self.ended:
                self._end()
            if not self.next_member():
                return None
        engine = self.engine
        chunk = getattr(engine, "unconsumed_tail", b"")
        # Feed only when the engine has used what it was given and holds no
        # output back. bz2 and lzma say so; zlib shows it by its short output.
        if not chunk and getattr(engine, "needs_input", not self.filled):
            chunk = self.data[self.at:self.at + feed]
            if not chunk:
                return None
            self.at += len(chunk)
        out = engine.decompress(chunk[:feed], take)
        if len(chunk) > feed:
            # Only zlib gets here: hand back the part of its tail not offered.
            self.at -= len(chunk) - feed
        self.filled = len(out) == take
        self.produced = self.produced or bool(out)
        if self.label == _GZIP:
            self.crc = zlib.crc32(out, self.crc)
            self.size += len(out)
        return out


def decompress(data: bytes, label: str, limit: int = DECOMPRESS_MAX_BYTES) -> Tuple[bytes | None, bool]:
    """Inflate ``data`` with the named codec; return ``(payload, complete)``.

    ``complete`` is False when the decompressor stopped before the end of the
    stream — because it hit ``limit``, because the compressed data itself was
    cut short, or because it failed. That distinction has to reach the caller. A
    payload placed after a large compressible value would otherwise sit in the
    part we never expanded while the prefix scanned clean, and a cap nobody
    reports is somewhere to hide a payload rather than a safety measure.

    Returns whatever was recovered before an error. A loader reads the stream as
    it inflates, so it can act on the front of it before a bad checksum at the
    end is noticed. ``(None, False)`` means nothing at all could be read.
    """
    if not data or limit <= 0 or label not in SUPPORTED_COMPRESSION:
        return None, False

    # One byte past the limit is asked for, which tells a stream that ends
    # exactly there from one that goes on.
    cap = limit + 1
    out = bytearray()
    calls: List[int] = []  # output allowance of each call that succeeded
    complete = False
    try:
        feed = _Feed(label, data)
    except _Unreadable:
        return None, False
    try:
        while len(out) < cap:
            take = min(_TAKE_BYTES, cap - len(out))
            piece = feed.call(_FEED_BYTES, take)
            if piece is None:
                complete = feed.complete
                break
            calls.append(take)
            out += piece
    except _TooManyMembers:
        pass
    except Exception:
        # The call that fails takes its output with it, so get back to just
        # before it and go on a byte at a time.
        lost = _before_failure(label, data, calls, cap - len(out))
        out += lost
        # Stray bytes after a stream that ended well are not damage to it.
        complete = feed.stray and not feed.produced and not lost

    return bytes(out[:limit]) or None, complete and len(out) <= limit


def _before_failure(label: str, data: bytes, calls: List[int], room: int) -> bytes:
    """What the decompressor yields between ``calls`` and its failure.

    At most the last byte is missing: bz2 and lzma can check a block in the call
    that yields it. No import fits in one byte, and a pickle's last is STOP.
    """
    feed = _Feed(label, data)
    out = bytearray()
    try:
        for take in calls:
            feed.call(_FEED_BYTES, take)
        while len(out) < room:
            piece = feed.call(1, 1)
            if piece is None:
                break
            out += piece
    except Exception:
        pass
    return bytes(out)


def unwrap_zfile(data: bytes, limit: int = DECOMPRESS_MAX_BYTES) -> Tuple[bytes | None, bool]:
    """Inflate joblib's legacy ``ZF`` container; return ``(payload, complete)``.

    Layout is the tag, a space-padded decimal length, then a zlib stream. The
    declared length is read past rather than trusted — the decompressor stops at
    the real end of the stream, so a lie in that field buys nothing.
    """
    if not data.startswith(JOBLIB_ZFILE_MAGIC):
        return None, False
    # The length field is fixed-width ASCII in every version that wrote it.
    body = data[len(JOBLIB_ZFILE_MAGIC):]
    match = re.match(rb"\s*([0-9]+)\s*", body[:32])
    start = match.end() if match else 0
    return decompress(body[start:], _ZLIB, limit)


def _is_lzma_header(head: bytes) -> bool:
    """True for a header `lzma` would take for an `.lzma` stream.

    There is no magic number. These are liblzma's own checks: properties in
    range, a dictionary of 2^n or 2^n + 2^(n-1) bytes, and a length that is
    unknown or under 256 GiB.
    """
    if len(head) < _LZMA_HEADER_BYTES or head[0] >= 225:
        return False
    lc, lp = head[0] % 9, head[0] // 9 % 5
    if lc + lp > 4:
        return False
    size = int.from_bytes(head[5:13], "little")
    if size != (1 << 64) - 1 and size >= 1 << 38:
        return False
    dictionary = int.from_bytes(head[1:5], "little")
    if dictionary in (0, 0xFFFFFFFF):
        return True
    bits = bin(dictionary)[2:].rstrip("0")
    return bits in ("1", "11")


def _lzma_by_header(data: bytes, limit: int) -> Tuple[bytes | None, bool]:
    """Inflate ``data`` if it is an `.lzma` file with an unusual header.

    Plenty of other files pass the header check, and some inflate to noise, so
    a payload from here says nothing about what the file was meant to be.
    """
    if not _is_lzma_header(data[:_LZMA_HEADER_BYTES]):
        return None, False
    return decompress(data, _LZMA, limit)


def claim_is_ambiguous(data: bytes, label: str | None) -> bool:
    """True if bytes that match ``label`` could equally be a bare pickle.

    zlib has no magic number, so its two-byte test also passes for a protocol-0
    pickle opening `(S`, and a file can be built that is valid as both. Every
    zlib stream joblib writes uses the full 32K window and so begins 0x78, which
    is not a pickle opcode; the other window sizes get the second look. The
    remaining formats either start with a byte no pickle can start with or have
    a magic long enough that the codec opening is proof.
    """
    if label == _LZMA:
        return not data.startswith((b"\x5d\x00", b"\xfd7zXZ"))
    return label == _ZLIB and not data.startswith(b"\x78")


def describe_container(data: bytes, limit: int = DECOMPRESS_MAX_BYTES) -> Dict[str, Any]:
    """Unwrap one layer of compression, if any, and say what was found.

    Returns a dict with ``compression`` (label or None), ``readable`` (whether
    we could open it), ``payload`` (the inner bytes, or None), and ``truncated``
    (whether the decompressor stopped short of the stream's end). An unreadable
    container yields a payload of None with the format still named, so the
    caller can report "we did not read these bytes" instead of "clean" — and a
    truncated one says so rather than passing off a prefix as the whole file.
    """
    result: Dict[str, Any] = {
        "compression": None, "readable": True, "payload": data, "truncated": False,
    }

    if data.startswith(JOBLIB_ZFILE_MAGIC):
        payload, complete = unwrap_zfile(data, limit)
        result.update(compression="zfile", readable=payload is not None,
                      payload=payload, truncated=payload is not None and not complete)
        return result

    label, readable = detect_compression(data[:16])
    if label is None:
        payload, complete = _lzma_by_header(data, limit)
        if payload is not None:
            result.update(compression=_LZMA, payload=payload, truncated=not complete)
        return result

    result["compression"] = label
    if not readable:
        result.update(readable=False, payload=None)
        return result

    payload, complete = decompress(data, label, limit)
    result.update(readable=payload is not None, payload=payload,
                  truncated=payload is not None and not complete)
    return result


def parse_npy_header(data: bytes) -> Dict[str, Any] | None:
    """Read a ``.npy`` header, returning where the data section starts.

    The header is a Python dict *literal* — it is parsed with
    ``ast.literal_eval``, which builds values and cannot call anything, and only
    after the declared length has been bounds-checked. Nothing here evaluates
    the file's contents; a malformed header yields None rather than an
    exception, because a file we cannot parse still gets scanned by the caller.
    """
    if not data.startswith(NPY_MAGIC) or len(data) < 10:
        return None

    major = data[6]
    if major == 1:
        length_field, header_start = 2, 10
    else:
        # v2 and v3 widened the length field to four bytes.
        length_field, header_start = 4, 12
    if len(data) < header_start:
        return None

    header_len = int.from_bytes(data[8:8 + length_field], "little")
    if header_len <= 0 or header_len > NPY_MAX_HEADER_BYTES:
        return None

    raw_header = data[header_start:header_start + header_len]
    if len(raw_header) < header_len:
        # Truncated: the data offset is still known, which is what matters.
        raw_header = data[header_start:]

    descr: Any = None
    fortran_order = None
    shape = None
    try:
        parsed = ast.literal_eval(raw_header.decode("latin-1").strip())
        if isinstance(parsed, dict):
            descr = parsed.get("descr")
            fortran_order = parsed.get("fortran_order")
            shape = parsed.get("shape")
    except Exception:
        # A header we cannot parse is not a reason to stop: fall back to reading
        # the dtype string out of it, and failing that, carry on with the offset
        # alone. The data section is scanned either way.
        match = re.search(rb"'descr'\s*:\s*'([^']*)'", raw_header)
        if match:
            descr = match.group(1).decode("latin-1")

    return {
        "version": f"{major}.{data[7]}",
        "descr": descr,
        "fortran_order": fortran_order,
        "shape": shape,
        "data_offset": header_start + header_len,
        "object_dtype": _is_object_dtype(descr),
    }


def _is_object_dtype(descr: Any) -> bool:
    """True if a dtype descriptor carries Python objects anywhere inside it.

    ``'|O'`` is the plain object array. A structured dtype is a list of
    ``(name, format)`` or ``(name, format, shape)`` entries, and only the
    *format* element is a dtype — searching the whole entry reads field names as
    type codes, so an ordinary ``[('FOO', '<i4')]`` came back True on the
    strength of the letter O in its name.

    Note this only chooses the reported risk label, never whether to scan: the
    data section is disassembled whatever the header claims, because the header
    is attacker-supplied. Getting this wrong is noise, not a bypass.
    """
    if descr is None:
        return False
    if isinstance(descr, str):
        # Strip the byte-order/size prefix, leaving the type character.
        return "O" in descr.lstrip("|<>=")
    if isinstance(descr, list):
        # Structured: inspect each field's format, never its name or shape.
        return any(
            _is_object_dtype(field[1])
            for field in descr
            if isinstance(field, (list, tuple)) and len(field) >= 2
        )
    if isinstance(descr, tuple) and len(descr) == 2:
        # A subarray format, `(format, shape)` — the dtype is the first element.
        return _is_object_dtype(descr[0])
    return False


def npy_data_section(data: bytes, limit: int = DECOMPRESS_MAX_BYTES) -> Tuple[bytes | None, Dict[str, Any] | None]:
    """Return ``(data_section, header)`` for a ``.npy`` buffer.

    The data section is returned whatever the declared dtype says. Deciding by
    the header first would mean trusting an attacker-supplied field to tell us
    whether to look — and a pickle behind a header claiming ``'<f8'`` is exactly
    the shape that trick would take.
    """
    header = parse_npy_header(data)
    if header is None:
        return None, None
    offset = header["data_offset"]
    if offset >= len(data):
        return b"", header
    return data[offset:offset + limit], header

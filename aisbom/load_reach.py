"""Could loading these bytes run anything?

An unpickler executes opcodes as it reads them, so "this is not a valid pickle"
does not mean "this is safe to load": a stream can import and call something
and only then break. What a pickle cannot do is run foreign code without first
reaching an opcode that imports. So the question asked here is whether an
unpickler would fail *before* any such opcode.

The walk is deliberately not `pickletools.genops`. That is a disassembler with
its own rules about what an argument may contain, and where it is stricter than
a real unpickler it stops early and sees nothing. This walk errs the other way:
it fails a stream only where every unpickler must, and everything it cannot
decide counts against the file.

Nothing is executed, imported or unpickled.
"""

import re
import tarfile
from typing import Tuple

from . import pickle_containers as pc

# Every unpickler fails before importing anything.
DEAD = "dead"
# An opcode that imports is reached.
REACHES_IMPORT = "import"
# An extension-registry lookup. The registry is empty unless the loading
# program filled it.
REACHES_EXTENSION = "extension"
# A complete pickle that imports nothing.
REACHES_STOP = "stop"
# The bytes ran out, but the file did not.
CUT = "cut"
# A limit below was hit.
UNDECIDED = "undecided"

# Longest newline-terminated argument followed.
_MAX_LINE = 4096
# Opcodes walked across one whole file.
_MAX_STEPS = 400_000
# A newline search costs more than an opcode; this many bytes count as one.
_LINE_BYTES_PER_STEP = 64

_HIGHEST_PROTOCOL = 5
_MAX_FRAME = 2 ** 63 - 1

# opcode: (argument bytes, items needed, net change in stack height)
_FIXED = {
    b"0": (0, 1, -1), b"2": (0, 1, 1),
    b"N": (0, 0, 1), b"]": (0, 0, 1), b")": (0, 0, 1), b"}": (0, 0, 1),
    b"\x88": (0, 0, 1), b"\x89": (0, 0, 1), b"\x8f": (0, 0, 1),
    b"K": (1, 0, 1), b"M": (2, 0, 1), b"J": (4, 0, 1), b"G": (8, 0, 1),
    b"a": (0, 2, -1), b"s": (0, 3, -2),
    b"\x85": (0, 1, 0), b"\x86": (0, 2, -1), b"\x87": (0, 3, -2),
    b"b": (0, 2, -1), b"R": (0, 2, -1), b"\x81": (0, 2, -1), b"\x92": (0, 3, -2),
    b"Q": (0, 1, 0), b"\x97": (0, 0, 1), b"\x98": (0, 1, 0),
}
# Arguments prefixed by their length: opcode: (width, signed)
_SIZED = {
    b"U": (1, False), b"C": (1, False), b"\x8a": (1, False), b"\x8c": (1, False),
    b"T": (4, True), b"B": (4, False), b"X": (4, False), b"\x8b": (4, True),
    b"\x8d": (8, False), b"\x8e": (8, False), b"\x96": (8, False),
}
# Newline-terminated, pushing one item. The content is not validated: an
# unpickler that rejects it only makes the stream fail sooner.
_LINE_PUSH = frozenset((b"I", b"L", b"F", b"S", b"V", b"P"))
# Pop back to a MARK. The value is the net push once the MARK is gone.
_MARK_PUSH = frozenset((b"t", b"l", b"d", b"\x91"))
_MARK_APPEND = frozenset((b"e", b"u", b"\x90"))
# Memo opcodes and their argument width; None is newline-terminated.
_MEMO_PUT = {b"\x94": 0, b"q": 1, b"r": 4, b"p": None}
_MEMO_GET = {b"h": 1, b"j": 4, b"g": None}
# Extension lookups and the width of their code.
_EXTENSION = {b"\x82": 1, b"\x83": 2, b"\x84": 4}
# Opcodes that call something on the stack, or a method of it.
_ACTS_ON_STACK = frozenset((
    b"R", b"b", b"o", b"\x81", b"\x92", b"a", b"e", b"s", b"u", b"\x90",
))


def unpickler_outcome(data: bytes, start: int = 0, complete: bool = True,
                      max_steps: int = _MAX_STEPS,
                      through_extensions: bool = False) -> Tuple[str, int]:
    """Walk one pickle from ``start``; return ``(outcome, steps used)``.

    ``complete`` says whether ``data`` reaches the end of the file. The stack
    is tracked as an upper bound on its height, which is enough to know that
    an opcode needing more items than that must fail.

    ``through_extensions`` reports an extension lookup only once something acts
    on the stack after it. The lookup alone runs nothing the file chose.
    """
    size = len(data)
    ran_out = DEAD if complete else CUT
    pos = start
    steps = 0
    height = 0
    marked = False      # a MARK has been pushed at some point
    memoized = False
    extended = False

    def line(at: int):
        """``(text, next offset)``; None if too long; text to EOF if unended."""
        nonlocal steps
        end = data.find(b"\n", at, at + _MAX_LINE)
        if end == -1:
            stop = min(size, at + _MAX_LINE)
            steps += (stop - at) // _LINE_BYTES_PER_STEP
            return (data[at:stop], None) if stop == size else (None, None)
        steps += (end - at) // _LINE_BYTES_PER_STEP
        return data[at:end], end + 1

    while True:
        steps += 1
        if steps > max_steps:
            return UNDECIDED, steps
        if pos >= size:
            return ran_out, steps
        op = data[pos:pos + 1]
        pos += 1

        if extended and op in _ACTS_ON_STACK:
            return REACHES_EXTENSION, steps
        if op in _FIXED:
            width, need, change = _FIXED[op]
            if op == b"0" and marked:
                # May remove a MARK instead of an item.
                need = 0
            if height < need:
                return DEAD, steps
            # Past a MARK the height below it is unknown, so a pop no longer
            # lowers the bound.
            if change > 0 or not marked:
                height += change
            pos += width
            if pos > size:
                return ran_out, steps
        elif op == b"(":
            marked = True
        elif op in _SIZED:
            width, signed = _SIZED[op]
            if pos + width > size:
                return ran_out, steps
            length = int.from_bytes(data[pos:pos + width], "little", signed=signed)
            if length < 0:
                return DEAD, steps
            pos += width + length
            if pos > size:
                return ran_out, steps
            height += 1
        elif op in _LINE_PUSH:
            text, after = line(pos)
            if text is None:
                return UNDECIDED, steps
            if after is None:
                return ran_out, steps
            pos = after
            height += 1
        elif op in _MARK_PUSH or op in _MARK_APPEND:
            if not marked:
                return DEAD, steps
            if op in _MARK_PUSH:
                height += 1
            elif height < 1:
                return DEAD, steps
        elif op == b"1":
            if not marked:
                return DEAD, steps
        elif op in _MEMO_PUT or op in _MEMO_GET:
            putting = op in _MEMO_PUT
            width = _MEMO_PUT[op] if putting else _MEMO_GET[op]
            if (height < 1) if putting else (not memoized):
                return DEAD, steps
            if width is None:
                text, after = line(pos)
                if text is None:
                    return UNDECIDED, steps
                if after is None:
                    return ran_out, steps
                pos = after
            else:
                pos += width
                if pos > size:
                    return ran_out, steps
            if putting:
                memoized = True
            else:
                height += 1
        elif op == b"\x80":
            if pos >= size:
                return ran_out, steps
            if data[pos] > _HIGHEST_PROTOCOL:
                return DEAD, steps
            pos += 1
        elif op == b"\x95":
            if pos + 8 > size:
                return ran_out, steps
            length = int.from_bytes(data[pos:pos + 8], "little")
            pos += 8
            if length > _MAX_FRAME:
                return DEAD, steps
            if length <= size - pos:
                # The C unpickler drops bytes when an argument straddles the
                # end of a frame, so from here on two unpicklers can read two
                # different streams.
                return UNDECIDED, steps
        elif op == b"c" or op == b"i":
            # INST needs a MARK, but Python's unpickler imports before it looks
            # for one.
            return _import_outcome(line, pos, complete), steps
        elif op == b"\x93":
            return (REACHES_IMPORT if height >= 2 else DEAD), steps
        elif op == b"o":
            # OBJ calls a class already on the stack; nothing can have put
            # one there without an import.
            if not marked or height < 1:
                return DEAD, steps
        elif op in _EXTENSION:
            if not through_extensions:
                return REACHES_EXTENSION, steps
            pos += _EXTENSION[op]
            if pos > size:
                return ran_out, steps
            extended = True
            height += 1
        elif op == b".":
            return (REACHES_STOP if height >= 1 else DEAD), steps
        else:
            return DEAD, steps


def _import_outcome(line, pos: int, complete: bool) -> str:
    """Judge the two names that follow GLOBAL or INST.

    Both must decode as UTF-8 and the module must not be empty, or no
    unpickler gets as far as importing. A final line without its newline is
    accepted, because Python's own unpickler accepts it, dropping the last
    byte where it assumes the newline was.
    """
    module, after = line(pos)
    if module is None:
        return UNDECIDED
    if after is None and not complete:
        return CUT
    name, end = b"", None
    if after is not None:
        name, end = line(after)
        if name is None:
            return UNDECIDED
        if end is None and not complete:
            return CUT
    if after is None:
        module = module[:-1]
    elif end is None:
        name = name[:-1]
    if not module:
        return DEAD
    try:
        module.decode("utf-8")
        name.decode("utf-8")
    except UnicodeDecodeError:
        return DEAD
    return REACHES_IMPORT


# Anything whose own loader could run code, or that is code. `PK` in any form:
# a zip that would not open is not a tensor dump.
_RUNNABLE_MAGICS = (
    b"PK",
    pc.JOBLIB_ZFILE_MAGIC,
    b"\x5d\x00",                # joblib's lzma prefix, shorter than lzma's own
    pc.NPY_MAGIC,
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"#!",
)

# How much of an `.lzma` stream with no telling prefix is inflated to judge it.
_MAX_INFLATED = 1024 * 1024

_PROTOCOL_HEADER = re.compile(rb"\x80[\x02-\x05]")

# GLOBAL or INST spelled out anywhere. Protocols 0 and 1 have no header to
# search for, so this is how a pickle behind a prefix shows itself. Two
# characters at least, because one is common in random data.
_SPELLED_IMPORT = re.compile(
    rb"[ci][A-Za-z_][A-Za-z0-9_.]{1,255}\n[A-Za-z_][A-Za-z0-9_.]{1,255}\n"
)

# STACK_GLOBAL fed by two string literals, with room for memo opcodes between.
# The lengths are not checked: a near miss only keeps the stricter rating.
# STRING and UNICODE end at a newline and may spell any character as an escape.
_STRING_PUSH = (
    rb"(?:(?:[\x8cU].|[XT].\x00\x00\x00|\x8d.\x00{7})[A-Za-z_][A-Za-z0-9_.]{1,255}"
    rb"|V[A-Za-z_\\][A-Za-z0-9_.\\{}]{1,255}+\n"
    rb"|S['\"][A-Za-z_\\][A-Za-z0-9_.\\{}]{1,255}+['\"]\n).{0,6}?"
)
_SPELLED_STACK_GLOBAL = re.compile(_STRING_PUSH + _STRING_PUSH + rb"\x93", re.DOTALL)


def _starts_like_tar(data: bytes) -> bool:
    """A valid first tar header, judged by checksum: old tars have no magic."""
    if data[257:262] == b"ustar":
        return True
    try:
        tarfile.TarInfo.frombuf(data[:512], "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        return False
    return True


def cannot_run_on_load(data: bytes, complete: bool = True) -> bool:
    """True only if loading these bytes cannot reach an import.

    ``complete`` says whether ``data`` is the whole file. A pickle further in
    also counts, since some loaders seek before they read. False means "not
    shown", not "dangerous".
    """
    inflated, _ = pc._lzma_by_header(data, _MAX_INFLATED)
    if inflated is not None:
        # A loader gets nothing past the point where a stream is damaged, so
        # what came out is all there is unless it stopped at the limit.
        if not _is_inert(inflated, complete and len(inflated) < _MAX_INFLATED):
            return False
    return _is_inert(data, complete)


def _is_inert(data: bytes, complete: bool) -> bool:
    """`cannot_run_on_load`, for bytes whose wrapper has been dealt with."""
    if data.startswith(_RUNNABLE_MAGICS) or _starts_like_tar(data):
        return False
    # The header alone decides. Inflating to check would miss a stream that
    # yields its payload and is corrupt after it.
    if pc.detect_compression(data[:16])[0] is not None:
        return False

    outcome, used = unpickler_outcome(data, complete=complete)
    if outcome != DEAD:
        return False

    if _SPELLED_IMPORT.search(data) or _SPELLED_STACK_GLOBAL.search(data):
        return False

    budget = _MAX_STEPS - used
    for match in _PROTOCOL_HEADER.finditer(data):
        outcome, used = unpickler_outcome(data, match.start(), complete, budget,
                                          through_extensions=True)
        if outcome in (REACHES_IMPORT, REACHES_EXTENSION, UNDECIDED):
            return False
        budget -= used
    return True

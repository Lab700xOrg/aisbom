"""Read a requirements.txt in bounded time.

A requirements.txt is untrusted, and pip-requirements-parser has patterns whose
cost grows with the square of a line's length or worse. The limits are applied
inside the parser, because that is where a line has been decoded and joined: a
line over a limit is rejected there, and so reaches the caller in
`invalid_lines` with its line number like any other line that can't be read.
"""

import os
import re
import threading
from contextlib import contextmanager
from pathlib import Path

import pip_requirements_parser as prp

MAX_FILE_BYTES = 4 * 1024 * 1024
# Each line costs about 0.1 ms, however short it is.
MAX_LINES = 20_000
# A folded line with its hashes. Lock files reach tens of KB.
MAX_LINE_CHARS = 64 * 1024
# The option parser takes words off the front of a list, one at a time.
MAX_LINE_WORDS = 1500
# The part before the options: a name, path or URL.
MAX_REQUIREMENT_CHARS = 2048
# A wheel file name has at most five.
MAX_WHEEL_DASHES = 10

# The parser's own pattern, with a run of spaces tried once from its start
# instead of again from each of its characters. It splits a line identically.
COMMENT_RE = re.compile(r"(^|(?<!\s)\s+)(#.*)$")


class _BoundedWheelPattern:
    """The parser's wheel pattern, not tried on a name it would backtrack on."""

    def __init__(self, pattern):
        self._pattern = pattern

    def match(self, filename):
        if filename.count("-") > MAX_WHEEL_DASHES:
            return None
        return self._pattern.match(filename)


def _bounded_line_parser(parse_line):
    count = 0

    def parse(line):
        nonlocal count
        count += 1
        if count > MAX_LINES:
            raise ValueError("too many lines")
        if len(line) > MAX_LINE_CHARS or len(line.split()) > MAX_LINE_WORDS:
            raise ValueError("line too long")
        # The requirement ends where the options start. Checked before the
        # line is parsed, since splitting it is itself slow.
        if not line.startswith("-"):
            end = line.find(" -")
            if (len(line) if end < 0 else end) > MAX_REQUIREMENT_CHARS:
                raise ValueError("requirement too long")
        requirement, options, arguments = parse_line(line)
        if any(len(text) > MAX_REQUIREMENT_CHARS for text in options.editables or []):
            raise ValueError("requirement too long")
        return requirement, options, arguments

    return parse


_lock = threading.Lock()


@contextmanager
def _limits():
    with _lock:
        saved = prp.COMMENT_RE, prp.get_line_parser, prp.Wheel.wheel_file_re
        prp.COMMENT_RE = COMMENT_RE
        prp.get_line_parser = lambda: _bounded_line_parser(saved[1]())
        prp.Wheel.wheel_file_re = _BoundedWheelPattern(saved[2])
        try:
            yield
        finally:
            prp.COMMENT_RE, prp.get_line_parser, prp.Wheel.wheel_file_re = saved


def parse_file(path: Path) -> "prp.RequirementsFile":
    """Parse `path`, rejecting lines over a limit. Raises if the file is."""
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise ValueError(
            f"Not read: the file is over the {MAX_FILE_BYTES} byte limit"
        )
    with _limits():
        return prp.RequirementsFile.from_file(path)

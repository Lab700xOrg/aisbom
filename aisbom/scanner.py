import os
import json
import posixpath
import re
import zipfile
import zlib
import struct
import hashlib
from typing import List, Dict, Any, Optional
from pathlib import Path, PurePath, PurePosixPath
from pip_requirements_parser import IncorrectRequirementLine
from aisbom import pickle_containers as pc, requirements_limits
from aisbom import protobuf_reader as pb
from aisbom.load_reach import cannot_run_on_load
from aisbom.safety import (
    PICKLE_SCAN_INCOMPLETE,
    _threat_kind as _jinja_threat_kind,
    head_looks_like_pickle,
    jinja_threats_are_critical,
    looks_like_pickle_stream,
    pickle_content_opcode_count,
    onnx_domain_is_custom,
    scan_jinja_template,
    scan_keras_config,
    scan_keras_config_bytes,
    scan_onnx_model,
    scan_pickle_stream,
)

# Constants
PYTORCH_EXTENSIONS = {'.pt', '.pth', '.bin'}
SAFETENSORS_EXTENSION = '.safetensors'
# One shard of a sharded safetensors release: `model-00002-of-00004.safetensors`.
_SAFETENSORS_SHARD = re.compile(
    r"^(?P<stem>.+)-(?P<index>\d{5})-of-(?P<total>\d{5})\.safetensors$"
)
GGUF_EXTENSION = '.gguf'
# One file of a split GGUF release, as llama.cpp's gguf-split names them:
# `model-00002-of-00004.gguf`.
_GGUF_SHARD = re.compile(
    r"^(?P<stem>.+)-(?P<index>\d{5})-of-(?P<total>\d{5})\.gguf$"
)
KERAS_EXTENSIONS = {'.keras', '.h5', '.hdf5'}
ONNX_EXTENSION = '.onnx'

# The serialization formats of everyday scientific Python. Every one of them is
# a pickle stream under a wrapper, so each carries the same arbitrary-code
# -execution risk as a `.pt` — and generic SBOM tooling opens none of them.
#
# `.pkl`/`.pickle` are here because the bare pickle was never discovered at all:
# the README documents `aisbom scan model.pkl --strict`, and until now that
# scanned nothing and exited 0.
PICKLE_VARIANT_EXTENSIONS = {'.pkl', '.pickle', '.joblib', '.dill', '.npy', '.npz'}

# The subset whose format *is* a pickle stream. One of these that does not
# disassemble through to a STOP opcode is truncated or mislabelled, not a clean
# artifact — where a `.npy`/`.npz` of ordinary numbers legitimately
# carries no pickle at all and stays LOW.
PICKLE_STREAM_EXTENSIONS = {'.pkl', '.pickle', '.joblib', '.dill'}

# Local reads get the same budget as the other formats; a remote read pays one
# HTTP Range request per call and gets the tighter one.
PICKLE_VARIANT_MAX_SCAN_BYTES = 16 * 1024 * 1024
PICKLE_VARIANT_MAX_REMOTE_SCAN_BYTES = 2 * 1024 * 1024

# Discovery by content, for files no extension claims (CVE-2025-1889). The
# attacker names the file, so the suffix cannot be the thing that decides
# whether we look inside it. Every unclaimed file gets its head disassembled.
#
# The first read is small because it is paid on *every* unclaimed file in a
# tree — the READMEs, the parquet, the images. Non-pickles are rejected here
# for a few kilobytes: they hold no valid pickle and are never re-read.
PICKLE_SNIFF_BYTES = 64 * 1024
# A head that *did* parse opcodes cleanly and then ran out of data may be a
# real pickle whose STOP sits past the window, so it earns a larger read. The
# ceiling is the variant inspector's own budget on purpose: discovery is
# exactly as far-sighted as the inspection that follows it, never further.
PICKLE_SNIFF_MAX_BYTES = PICKLE_VARIANT_MAX_SCAN_BYTES

# How many members of an `.npz` are opened. An archive is attacker-controlled,
# so the member count is bounded like every other declared length.
NPZ_MAX_MEMBERS = 512

REQUIREMENTS_FILENAME = 'requirements.txt'

# A whole line that installs the scanned project itself: `-e .`, `.[dev]`. It
# names no package but is not a dependency either. A `-` in the marker doesn't
# match, since a second option there names something else.
_OWN_PROJECT_LINE = re.compile(
    r"""(?:(?:-e|--editable)[ =]*)?(["']?)\./?(?:\[[^\]'"]*\])?\1\s*(?:;[^-]*)?"""
)

# Why a local scan target was unusable. A closed set, chosen at the call
# site and never derived from the path, extension, or message: it rides into
# `cli_error` telemetry and the loop_state fingerprint, where anything
# path-derived would be unbounded cardinality and would leak the path by
# inference.
TARGET_ERROR_TYPES = frozenset({
    "MissingTarget",
    "UnsupportedFileType",
    "NotAFileOrDirectory",
    "ListingTruncated",
    "UnsupportedHFPageURL",
})

# Why a file carrying a model extension could not be read. Same closed
# -set discipline as TARGET_ERROR_TYPES and for the same reason: the subtype
# rides into `cli_error` telemetry, so it is chosen at the call site and never
# derived from the path or the exception text.
#
# The distinction these draw is the point of the slice. `LOW` asserts that a
# file was inspected and nothing dangerous was found; for a file no parser ever
# read, the honest answer is "could not read this". Collapsing the two let a
# truncated download pass a CI gate as a clean model.
UNREADABLE_TYPES = frozenset({
    # A git-LFS pointer stub, not the model: the common real-world unparseable
    # `.safetensors`, left behind by a clone without `git lfs pull`. Called out
    # separately because it is a configuration problem with a specific remedy,
    # and "could not parse" would send the reader hunting for corruption.
    "LfsPointer",
    "EmptyFile",
    # Opened and recognized, but the data ran out: a pickle that never reaches
    # STOP, a SafeTensors header shorter than its declared length.
    "TruncatedStream",
    # Nothing claimed it — no container magic, no parseable header, and not a
    # valid `.pth` path config either.
    "UnrecognizedFormat",
})

# Risk labels for unreadable files. `UNKNOWN (...)` follows the vocabulary the
# GGUF/Keras/ONNX inspectors already used for "couldn't read it"; the exit code
# comes from the errors list, not from this label.
_UNREADABLE_RISK_LABELS = {
    "LfsPointer": "UNKNOWN (Git LFS Pointer)",
    "EmptyFile": "UNKNOWN (Empty File)",
    "TruncatedStream": "UNKNOWN (Truncated)",
    "UnrecognizedFormat": "UNKNOWN (Unrecognized Format)",
}

# First line of a git-LFS pointer file. The spec fixes this as the first line of
# every pointer, so matching the prefix is exact rather than heuristic.
LFS_POINTER_MAGIC = b"version https://git-lfs.github.com/spec/v1"

# Named once because both the local precheck and the remote failure path report
# it. The remedy is the useful half: this is a configuration problem, not a
# corrupt artifact, and "could not parse" would send the reader hunting.
LFS_POINTER_MESSAGE = (
    "this is a git-LFS pointer file, not the model itself — run `git lfs pull` "
    "to fetch the real artifact, then re-scan"
)

# --- ONNX protobuf field numbers ---
# ONNX has no magic bytes — a .onnx file is a bare serialized ModelProto — so
# these field numbers are the schema. Confirmed against models serialized by the
# onnx library itself rather than read off the .proto by eye.
_ONNX_MODEL_IR_VERSION = 1
_ONNX_MODEL_PRODUCER_NAME = 2
_ONNX_MODEL_PRODUCER_VERSION = 3
_ONNX_MODEL_DOMAIN = 4
_ONNX_MODEL_VERSION = 5
_ONNX_MODEL_GRAPH = 7
_ONNX_MODEL_OPSET_IMPORT = 8

_ONNX_OPSET_DOMAIN = 1
_ONNX_OPSET_VERSION = 2

_ONNX_GRAPH_NODE = 1
_ONNX_GRAPH_NAME = 2
_ONNX_GRAPH_INITIALIZER = 5

_ONNX_NODE_OP_TYPE = 4
_ONNX_NODE_ATTRIBUTE = 5
_ONNX_NODE_DOMAIN = 7

# AttributeProto: `g` holds one nested graph, `graphs` holds several. These are
# how If / Loop / Scan carry the branches they execute. `t` / `tensors` hold
# tensors, which can themselves point at external data (a Constant node).
# Numbers read from the ONNX descriptor, not from memory — `graphs` is 11, and
# 10 is `tensors`, which is exactly the sort of confusion that turns a security
# walk into a parse of the wrong bytes.
_ONNX_ATTRIBUTE_TENSOR = 5
_ONNX_ATTRIBUTE_GRAPH = 6
_ONNX_ATTRIBUTE_TENSORS = 10
_ONNX_ATTRIBUTE_GRAPHS = 11

# Nested graphs may nest further; bound the recursion rather than trusting the
# file's own structure.
ONNX_MAX_GRAPH_DEPTH = 12

# When walking a large file by seeking, only sub-messages under this size are
# read. A tensor pointing at external data carries no inline payload and is
# therefore tiny, and nodes are small by construction — so what gets stepped
# over is inline weight data, which holds nothing this scan looks for.
ONNX_MAX_SUBMESSAGE_BYTES = 4 * 1024 * 1024

_ONNX_TENSOR_NAME = 8
_ONNX_TENSOR_EXTERNAL_DATA = 13
_ONNX_TENSOR_DATA_LOCATION = 14
_ONNX_DATA_LOCATION_EXTERNAL = 1

_ONNX_STRING_ENTRY_KEY = 1
_ONNX_STRING_ENTRY_VALUE = 2

# Bound on how much of a model is read. ONNX stores weights inline, so a real
# model runs to gigabytes while the graph structure sits at the head; reading a
# window keeps memory flat. A truncated read still yields every node it covers.
ONNX_MAX_SCAN_BYTES = 16 * 1024 * 1024

# Remote scans pay per byte over HTTP Range requests, so they read far less.
ONNX_MAX_REMOTE_SCAN_BYTES = 2 * 1024 * 1024

# Caps on how much graph inventory is retained, so a model with a million nodes
# cannot turn one SBOM component into an unbounded document.
ONNX_MAX_OP_TYPES = 200
ONNX_MAX_EXTERNAL_ENTRIES = 100

# HDF5 files start with this signature; a `.keras` file is a plain zip.
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"

# Keras stores the model architecture as a JSON string in the root group's
# `model_config` attribute. HDF5 writes attribute values as literal,
# uncompressed bytes, so the JSON can be recovered by locating the attribute
# name and brace-matching the object that follows — no HDF5 library needed,
# which keeps the PyInstaller bundle unchanged. Verified against files written
# by h5py (what Keras itself uses) with configs from 300 bytes to 300KB.
KERAS_H5_CONFIG_ATTR = b"model_config"
KERAS_H5_VERSION_ATTR = b"keras_version"

# Cap on how many bytes of a container are searched for the config. The
# attribute sits in the root group's object header near the start of the file,
# so this is generous; it exists to bound memory on a multi-GB weights file.
KERAS_MAX_SCAN_BYTES = 16 * 1024 * 1024

# Remote scans pay for every byte over HTTP Range requests, so they get a much
# tighter cap — the config is at the head of the file, and pulling 16MB per
# model would break the "scans complete in seconds" property of a remote scan.
KERAS_MAX_REMOTE_SCAN_BYTES = 2 * 1024 * 1024
# --- GGUF metadata value types ---
# Every scalar type with its struct format and byte width. Two of these matter
# more than they look: BOOL is one byte (not eight), and FLOAT32 is four. Both
# appear in essentially every real model — `add_bos_token` and the attention
# epsilon — so getting either width wrong desynchronises the whole key-value
# walk and silently loses every field after it.
GGUF_SCALAR_TYPES = {
    0: ('<B', 1),   # UINT8
    1: ('<b', 1),   # INT8
    2: ('<H', 2),   # UINT16
    3: ('<h', 2),   # INT16
    4: ('<I', 4),   # UINT32
    5: ('<i', 4),   # INT32
    6: ('<f', 4),   # FLOAT32
    7: ('<?', 1),   # BOOL
    10: ('<Q', 8),  # UINT64
    11: ('<q', 8),  # INT64
    12: ('<d', 8),  # FLOAT64
}
GGUF_TYPE_STRING = 8
GGUF_TYPE_ARRAY = 9

# The chat template lives here, after the tokenizer arrays.
GGUF_CHAT_TEMPLATE_KEY = "tokenizer.chat_template"

# How much of a GGUF file is read to cover its metadata block. The metadata sits
# at the head, but the token/merge arrays in front of the chat template run to
# megabytes on a large vocabulary, so the window has to clear them.
GGUF_METADATA_WINDOW = 16 * 1024 * 1024

# Remote reads are HTTP Range requests, so a remote scan starts with a small
# window and widens once if the metadata block, or the tensor-info block after
# it, did not fit. Two requests at worst, against one request per field if the
# stream were walked directly.
GGUF_REMOTE_FIRST_WINDOW = 1 * 1024 * 1024
GGUF_REMOTE_MAX_WINDOW = 16 * 1024 * 1024

# Array contents are never retained — only the element type and count — but a
# declared count still has to be sanity-bounded before it is trusted.
GGUF_MAX_ARRAY_ELEMENTS = 50_000_000
# ggml tensors have at most four dimensions (GGML_MAX_DIMS).
GGUF_MAX_TENSOR_DIMS = 4
# A tensor whose element count does not fit in int64 cannot be real.
GGUF_MAX_TENSOR_ELEMENTS = 2 ** 63 - 1
# How much of a bare (non-ZIP) candidate is disassembled. The same bound the
# ZIP path already uses for its pickle member.
PICKLE_MAX_SCAN_BYTES = 10 * 1024 * 1024

# Container formats that are not PyTorch's ZIP. A model wearing a .pt extension
# packed with one of these is the nullifAI shape: the alternative container kept
# scanners from opening the file at all while the model still loaded. Repacking
# a model in 7z is not something a normal toolchain does, so the container
# itself is the signal — the payload inside stays compressed and unread.
NONSTANDARD_CONTAINER_MAGICS = (
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"BZh", "bzip2"),
    (b"\x1f\x8b", "gzip"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x89LZO", "lzo"),
)

# --- Weights formats recognised by content ---
# Every one of these used to reach the `CRITICAL (Legacy Binary)` catch-all,
# which exists because an unknown binary cannot be proven safe. These are not
# unknown: each is matched on structure a real writer always produces, and
# matching only ever happens *after* the pickle scan has found nothing, so the
# header cannot be used to excuse a payload.

# A zip's local-file header. Every torch checkpoint starts with it.
ZIP_LOCAL_HEADER_MAGIC = b"PK\x03\x04"

# CTranslate2 `model.bin`: uint32 binary version, then (from version 2) a
# uint16-length, NUL-terminated spec name such as `WhisperSpec`, a uint32 spec
# revision and a uint32 variable count. Version 1 carries no spec name and is
# left in the catch-all rather than matched on a bare integer.
CT2_MIN_BINARY_VERSION = 2
CT2_MAX_BINARY_VERSION = 16
CT2_MAX_NAME_BYTES = 256
CT2_MAX_VARIABLES = 1_000_000
_CT2_SPEC_NAME = re.compile(rb"[A-Za-z][A-Za-z0-9_]*Spec")
_CT2_VARIABLE_NAME = re.compile(rb"[A-Za-z0-9_./\-]+")

# Core ML weight blob (`weight.bin` in an `.mlpackage` or compiled `.mlmodelc`):
# a 64-byte storage header of uint32 count, uint32 version 2 and 56 reserved
# zero bytes, then the first blob's metadata, which opens with 0xDEADBEEF.
# Checked against five files across four repos and both package layouts.
COREML_BLOB_VERSION = 2
COREML_HEADER_BYTES = 64
COREML_SENTINEL = struct.pack("<I", 0xDEADBEEF)

# OpenVINO IR: the `.bin` is bare tensor data with no header at all, so the
# only evidence is the same-stem `.xml` graph beside it, whose root is <net>.
OPENVINO_XML_SNIFF_BYTES = 4096
# Matched only after the prolog has been skipped by hand. A single regex that
# also skipped comments backtracked exponentially on a run of comments with no
# root after them, and the sibling `.xml` is attacker-supplied.
_OPENVINO_NET_ROOT = re.compile(r"<net[\s/>]")

# ModelProto's top-level fields and their wire types, for recognising ONNX
# under a PyTorch extension. ONNX has no magic number; what it does have is a
# fixed schema, and a serializer writes ir_version (field 1) first. A head is
# accepted only if every field in it belongs to that schema.
_ONNX_TOP_LEVEL_WIRE_TYPES = {
    1: 0, 2: 2, 3: 2, 4: 2, 5: 0, 6: 2, 7: 2, 8: 2, 14: 2, 20: 2, 25: 2, 26: 2,
}
ONNX_MAX_IR_VERSION = 32

# A tensor's shape is the file's own claim. No real model comes near this, and
# a count above it is not worth recording.
SAFETENSORS_MAX_PARAMETERS = 2**63 - 1

# Simple blocklist for license keywords that imply legal risk in commercial software
RESTRICTED_LICENSES = ["non-commercial", "cc-by-nc", "agpl", "commons clause"]

from aisbom.remote import (
    RemoteStream,
    fetch_huggingface_model_card,
    hf_repo_relative_path,
    resolve_huggingface_repo,
    rewrite_hf_web_url,
)
from urllib.parse import urlparse


class _GGUFTruncated(Exception):
    """The GGUF metadata block ran past the end of the buffer we read."""


def local_artifact_name(root: PurePath, path: PurePath) -> str:
    """Component name for a file found by walking the local directory ``root``.

    The file's path relative to ``root``, with forward slashes on every OS, so
    `a/model.pt` and `b/model.pt` are two components rather than two
    `model.pt`. A file directly inside ``root`` keeps its bare filename, so
    baselines made when every name was a basename still match it. Folders
    above ``root`` are never part of the name.
    """
    return path.relative_to(root).as_posix()


class DeepScanner:
    def __init__(self, root_path: str, strict_mode: bool = False, lint: bool = False):
        self.root_path = root_path
        self.strict_mode = strict_mode
        self.lint = lint
        self.artifacts = []
        self.dependencies = []
        self.errors = []
        # Lines of a requirements.txt the parser rejected, by file. Kept apart
        # from `errors` because those make the CLI exit 1.
        self.unparsed_requirements = []
        # Lines that were read but name no package, so nothing can be listed.
        self.unnamed_requirements = []
        # HF model-card metadata for an `hf://` target. Stays None for
        # every other target shape, which is what guarantees a local scan makes
        # no network call.
        self.hf_model_card = None
        # Where each local artifact was read from, by artifact index. Used only
        # to match a local file back to its HF repo; never serialized.
        self._local_paths: Dict[int, Path] = {}
        # A huggingface.co web-page URL is mapped onto its exact scannable
        # equivalent here, before anything reads root_path, so every command
        # that builds a scanner gets the same answer. `rewritten_from` keeps
        # what the user typed for the CLI's note; an unmappable page is held
        # as a problem and reported by scan() without a request.
        self.rewritten_from: Optional[str] = None
        new_target, self._target_problem = rewrite_hf_web_url(root_path)
        if new_target:
            self.rewritten_from = root_path
            self.root_path = root_path = new_target
        self.is_remote = isinstance(root_path, str) and (
            root_path.startswith("http://")
            or root_path.startswith("https://")
            or root_path.startswith("hf://")
        )

    def scan(self):
        """Orchestrates the scan of the directory."""
        if self.is_remote:
            # Resolving the repo is itself a network call; a 401/403/404 here
            # must surface as a structured error (not a swallowed empty list or
            # a raw traceback) so the CLI can render a status-aware hint.
            if self._target_problem:
                self._record_target_error(
                    self.root_path, self._target_problem, "UnsupportedHFPageURL"
                )
                targets = []
            else:
                try:
                    targets = self._resolve_remote_targets(self.root_path)
                except Exception as e:
                    self._record_fetch_error(self.root_path, e)
                    targets = []

            # Enrichment only, and only for hf:// — a plain https:// URL
            # is a single file with no repo to describe. Fetched once per scan
            # rather than per artifact, and never allowed to raise: see
            # fetch_huggingface_model_card for why this failure is swallowed
            # while the file-listing failure above is not.
            if targets and self.root_path.startswith("hf://"):
                self.hf_model_card = fetch_huggingface_model_card(self.root_path)

            # A listing that stopped at its page cap still had files left. What
            # was listed is scanned below, but the scan must not pass as
            # complete: this lands in errors, so the CLI exits 1.
            if getattr(targets, "truncated", False):
                self._record_target_error(
                    self.root_path,
                    f"File listing truncated after {targets.pages_read} pages; "
                    "files beyond that were not scanned",
                    "ListingTruncated",
                )

            for url in targets:
                # From the URL's path, so a query string (`?download=true`)
                # cannot hide the extension and skip the file.
                ext = Path(urlparse(url).path).suffix.lower()
                name = self._remote_artifact_name(url)
                inspect = self._remote_inspector(ext, url, name, targets)
                if inspect is None:
                    # Nothing claims this URL. Skipping it silently reported a
                    # `.zip` or a web page as a clean, empty scan; the user
                    # named this target, so declining it is a failure, as it
                    # is for a named local file.
                    self._record_target_error(
                        url,
                        f"Unsupported file type '{ext or name}' — no scanner claims this URL",
                        "UnsupportedFileType",
                    )
                    continue
                # Per-target isolation: one gated/missing file in a multi-file
                # repo records its error and continues, so the rest still scan.
                errors_before = len(self.errors)
                try:
                    with RemoteStream(url) as stream:
                        artifact = inspect(stream)
                    # The inspectors swallow exceptions while parsing, so a
                    # request that failed mid-file (a stall, a dropped
                    # connection) comes back as an unreadable verdict. The
                    # stream remembers the failure: drop that verdict and
                    # report the fetch failure it really was.
                    fetch_error = getattr(stream, "fetch_error", None)
                    if fetch_error is not None:
                        del self.errors[errors_before:]
                        raise fetch_error
                    self.artifacts.append(artifact)
                except Exception as e:
                    self._record_fetch_error(url, e)
                    continue
        else:
            root = Path(self.root_path)
            # Path.rglob only ever yields the *contents* of a directory, so
            # before unusable targets failed the scan, a file target (or a
            # path that did not exist) walked
            # nothing, recorded no error, and reported a clean scan — a
            # malicious .pt named directly on the command line exited 0.
            # Each local target shape is now handled explicitly.
            if root.is_dir():
                for full_path in root.rglob("*"):
                    if full_path.is_file():
                        # A tree legitimately contains non-model files; an
                        # unclaimed file here is normal and stays silent.
                        self._dispatch_local_file(
                            full_path, name=local_artifact_name(root, full_path)
                        )
            elif root.is_file():
                # A single file is a first-class target: README documents
                # `aisbom scan model.pkl --strict` and `aisbom scan model.pt
                # --lint`. Unlike the walk above, the user named this exact
                # file, so an inspector declining it is a failed instruction
                # rather than an empty result.
                if not self._dispatch_local_file(root):
                    self._record_target_error(
                        str(root),
                        f"Unsupported file type '{root.suffix or root.name}' — no scanner claimed this file",
                        "UnsupportedFileType",
                    )
            else:
                # Missing, a broken symlink, or not a regular file (fifo,
                # socket, device). is_dir()/is_file() both follow symlinks,
                # so a dangling link lands here and reads as missing.
                if not root.exists():
                    self._record_target_error(
                        str(root), "No such file or directory", "MissingTarget"
                    )
                else:
                    self._record_target_error(
                        str(root),
                        "Not a regular file or directory",
                        "NotAFileOrDirectory",
                    )

        self._mark_complete_safetensors_sets()
        self._mark_complete_gguf_sets()
        return {
            "artifacts": self.artifacts,
            "dependencies": self.dependencies,
            "errors": self.errors,
            "unparsed_requirements": self.unparsed_requirements,
            "unnamed_requirements": self.unnamed_requirements,
            "hf_model_card": self.hf_model_card,
            "artifact_paths": [self._local_paths.get(i) for i in range(len(self.artifacts))],
        }

    def _mark_complete_safetensors_sets(self) -> None:
        """Record a set-wide parameter count on every shard of a complete set.

        A set is the shards `<stem>-0000k-of-0000N.safetensors` for k = 1..N in
        one directory. Only the scanner can decide this: component names are
        basenames for local scans, so two unrelated model directories holding
        one half each would look complete to anything reading the SBOM. A
        shard missing, listed twice or without a count leaves the set unmarked.
        """
        self._mark_complete_sets("SafeTensors", _SAFETENSORS_SHARD)

    def _mark_complete_gguf_sets(self) -> None:
        """The same rule for llama.cpp split GGUF files.

        Each split also records its own position in its header (`split.no`,
        zero-based, and `split.count`). A shard whose header disagrees with
        its file name leaves the set unmarked rather than trusting either.
        """
        def header_agrees(art: Dict[str, Any], index: int, total: int) -> bool:
            details = art.get("details") or {}
            count, number = details.get("split_count"), details.get("split_no")
            return (count is None or count == total) and (number is None or number == index - 1)

        self._mark_complete_sets("GGUF", _GGUF_SHARD, header_agrees)

    def _mark_complete_sets(self, framework: str, pattern, agrees=None) -> None:
        """Mark every complete `<stem>-0000k-of-0000N` set of one framework.

        ``agrees(art, index, total)``, when given, vetoes a shard whose own
        header contradicts its name; a vetoed shard leaves its set unmarked.
        """
        groups: Dict[tuple, Dict[int, List[Dict[str, Any]]]] = {}
        rejected = set()
        for index, art in enumerate(self.artifacts):
            name = str(art.get("name") or "")
            shard = pattern.match(posixpath.basename(name))
            if art.get("framework") != framework or not shard:
                continue
            local = self._local_paths.get(index)
            directory = str(local.parent) if local is not None else posixpath.dirname(name)
            number, total = int(shard["index"]), int(shard["total"])
            key = (directory, shard["stem"], total)
            groups.setdefault(key, {}).setdefault(number, []).append(art)
            if agrees is not None and not agrees(art, number, total):
                rejected.add(key)
        for key, found in groups.items():
            total = key[2]
            arts = [a for listed in found.values() for a in listed]
            counts = [(a.get("details") or {}).get("parameters") for a in arts]
            if (
                key in rejected
                or total < 1
                or set(found) != set(range(1, total + 1))
                or any(len(listed) != 1 for listed in found.values())
                or any(c is None for c in counts)
            ):
                continue
            for art in arts:
                art["details"]["set_parameters"] = sum(counts)
                art["details"]["set_shards"] = total

    def _remote_artifact_name(self, url: str) -> str:
        """Component name for a remote artifact.

        For `hf://` it is the file's path inside the repo, because the listing
        reaches subfolders and two same-named files in different folders must
        not collide. A root-level file keeps its bare filename, as before.
        A plain URL target is a single file and keeps its basename.
        """
        if self.root_path.startswith("hf://"):
            rel = hf_repo_relative_path(url, self.root_path)
            if rel:
                return rel
        # The path's basename, so a query string stays out of the name. For a
        # URL without one this is exactly the old `Path(url).name`.
        return Path(urlparse(url).path).name or Path(url).name

    def _remote_inspector(self, ext: str, url: str, name: str, targets):
        """The inspector for a remote file, as a callable taking its stream.

        None when no scanner claims the extension. Chosen before the stream is
        opened, so a URL nothing claims costs no request.
        """
        if ext in PYTORCH_EXTENSIONS:
            return lambda s: self._inspect_pytorch(
                s, name, is_remote=True,
                sibling_head=self._remote_sibling_reader(url, targets),
            )
        if ext == SAFETENSORS_EXTENSION:
            return lambda s: self._inspect_safetensors(s, name, is_remote=True)
        if ext == GGUF_EXTENSION:
            return lambda s: self._inspect_gguf(s, name, is_remote=True)
        if ext in KERAS_EXTENSIONS:
            return lambda s: self._inspect_keras(s, name, is_remote=True)
        if ext == ONNX_EXTENSION:
            return lambda s: self._inspect_onnx(s, name, is_remote=True)
        if ext in PICKLE_VARIANT_EXTENSIONS:
            return lambda s: self._inspect_pickle_variant(s, name, is_remote=True)
        return None

    def _resolve_remote_targets(self, target: str):
        if target.startswith("hf://"):
            return resolve_huggingface_repo(target)
        if target.startswith("http://") or target.startswith("https://"):
            return [target]
        return []

    def _dispatch_local_file(self, full_path: Path, name: str | None = None) -> bool:
        """Inspect one local file by extension.

        Shared by the directory walk and the single-file target path so the
        two cannot drift apart. Returns True if an inspector claimed
        the file; callers decide whether declining it is noteworthy.

        ``name`` overrides the component name the inspector chose (the
        basename). The directory walk passes the path relative to the scan
        target; a single-file target keeps the basename.
        """
        before = len(self.artifacts)
        claimed = self._inspect_local_file(full_path)
        for index in range(before, len(self.artifacts)):
            self._local_paths[index] = full_path
            if name is not None:
                self.artifacts[index]["name"] = name
        return claimed

    def _inspect_local_file(self, full_path: Path) -> bool:
        ext = full_path.suffix.lower()

        if ext in PYTORCH_EXTENSIONS:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_pytorch))
        elif ext == SAFETENSORS_EXTENSION:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_safetensors))
        elif ext == GGUF_EXTENSION:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_gguf))
        elif ext in KERAS_EXTENSIONS:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_keras))
        elif ext == ONNX_EXTENSION:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_onnx))
        elif ext in PICKLE_VARIANT_EXTENSIONS:
            self.artifacts.append(self._inspect_claimed(full_path, self._inspect_pickle_variant))
        elif full_path.name == REQUIREMENTS_FILENAME:
            self._parse_requirements(full_path)
        elif self._sniff_is_pickle(full_path):
            # Nothing claimed this file by name, but its bytes read as a
            # pickle. This is the CVE-2025-1889 class: `config.p`, `weights.dat`,
            # a file with no extension at all. The inspector below already
            # decides what a file *is* from its contents rather than its
            # suffix — only discovery was still trusting the name.
            self.artifacts.append(self._inspect_pickle_variant(full_path))
        else:
            return False
        return True

    def _sniff_is_pickle(self, full_path: Path) -> bool:
        """Decide by content whether an unclaimed file is a pickle.

        Reads a small head first and re-reads with a larger budget only when
        that head looked like an unfinished pickle, which is what keeps a walk
        over a tree full of parquet and PNGs cheap: those settle on the first
        read and are never opened a second time.

        Two things can leave a head unfinished, and both must count. Opcodes
        may parse cleanly without reaching STOP — an ordinary large pickle. Or
        *no* opcode completes because the first one carries an argument running
        past the buffer; `_first_argument_overruns` recognizes that case. The
        original rule counted only the first, so one 64KB literal ahead of a
        payload hid it from discovery entirely while the documented limit
        claimed 16MB.

        Known limit, stated rather than hidden: past PICKLE_SNIFF_MAX_BYTES we
        stop looking, so a payload behind a literal larger than that is not
        discovered by content. Files carrying a recognized model extension are
        unaffected — they never reach this path.
        """
        try:
            size = full_path.stat().st_size
        except OSError:
            return False
        if not size:
            return False

        budget = PICKLE_SNIFF_BYTES
        while True:
            try:
                with open(full_path, "rb") as handle:
                    head = handle.read(min(budget, PICKLE_SNIFF_MAX_BYTES))
            except OSError:
                return False

            verdict, truncated = head_looks_like_pickle(head)
            if verdict:
                return True
            # Settled: either the head held a complete pickle and it failed
            # validation, or nothing parsed at all. Reading more cannot change
            # the answer. This is the branch nearly every file in a real
            # repository takes.
            if not truncated:
                return False
            # We saw the whole file, or spent the budget.
            if len(head) >= size or budget >= PICKLE_SNIFF_MAX_BYTES:
                return False
            budget *= 8

    def _record_target_error(self, target: str, message: str, error_type: str) -> None:
        """Record an unusable scan target as a structured, non-fatal error.

        Lands in results['errors'] so the CLI's `errors → exit 1` path fires.
        Tagged `target_error` to keep it out of both the fetch-failure
        rendering (which expects a live exception) and the "Could not parse"
        list — the target was never readable enough to parse. An empty
        directory is *not* this: that is a legitimate clean scan.

        `error_type` must be a member of TARGET_ERROR_TYPES; it is the only
        part of the error that reaches telemetry.
        """
        if error_type not in TARGET_ERROR_TYPES:
            raise ValueError(f"unknown target error type: {error_type!r}")
        self.errors.append({
            "file": target,
            "error": message,
            "target_error": True,
            "target_error_type": error_type,
        })

    def _mark_unreadable(
        self, meta: Dict[str, Any], path: Path | str, unreadable_type: str,
        message: str,
    ) -> Dict[str, Any]:
        """Record a file no parser could read, and strip its format claims.

        Two effects, deliberately paired. The error lands in results['errors']
        so the CLI's `errors → exit 1` path fires and `score` refuses to grade
        the scan (the score's partial-scan gate keys off the same list). And `meta` loses its
        format label and risk verdict: both were assertions about a file that
        was never successfully parsed, and dropping `framework` is what stops
        `aisbom:format` claiming 200 random bytes are SafeTensors.

        The component itself stays in the SBOM, carrying the marker instead of
        a verdict — an auditor still needs to see that the file was there and
        was not examined. `scan_incomplete` set the precedent.
        """
        if unreadable_type not in UNREADABLE_TYPES:
            raise ValueError(f"unknown unreadable type: {unreadable_type!r}")
        self.errors.append({
            "file": str(path),
            "error": message,
            "unreadable": True,
            "unreadable_type": unreadable_type,
        })
        meta["framework"] = None
        meta["risk_level"] = _UNREADABLE_RISK_LABELS[unreadable_type]
        meta["unreadable"] = True
        meta["unreadable_type"] = unreadable_type
        return meta

    def _finalize_inspection(
        self, meta: Dict[str, Any], ident, deferred: tuple[str, str] | None = None,
    ) -> Dict[str, Any]:
        """Route a failed inspection into results['errors'].

        Called at the tail of every inspector, local and remote alike, so a
        remote `.safetensors` of random bytes is reported the same way a local
        one is — the first cut guarded each call on `local_path`, which meant
        `hf://` and HTTPS scans, the flagship path, kept the old clean verdict
        (Codex review, PR #115).

        Two routes in. `deferred` is an inspector that decided for itself that
        it could not read the file. Otherwise a caught exception is picked up
        from ``meta["error"]``, which every inspector sets and, before this,
        nothing read — including the git-LFS case that sets it to the *empty
        string*, so membership is tested rather than truthiness.

        A verdict already reached is never overwritten. An inspector can find
        a CRITICAL payload and *then* throw; downgrading that to "unreadable"
        would lose the finding, which is the one outcome worse than the bug
        this fixes. Only the seeded placeholders give way.
        """
        if deferred is not None:
            return self._mark_unreadable(meta, ident, *deferred)
        if "error" not in meta:
            return meta
        if str(meta.get("risk_level", "")).split(" ")[0] not in ("UNKNOWN", "LOW"):
            return meta
        detail = meta["error"] or "the parser failed without reporting a reason"
        return self._mark_unreadable(
            meta, ident, "UnrecognizedFormat", f"could not be read: {detail}",
        )

    def _inspect_claimed(self, path: Path, inspector) -> Dict[str, Any]:
        """Run ``inspector`` on a file a model extension claimed, unless the
        file is disqualified before any parser is worth running.

        Wrapping the dispatch rather than each inspector keeps the precheck in
        one place: every format gets the empty-file and LFS-stub verdicts on
        the same terms, and a format added later inherits them.
        """
        precheck = self._unreadable_precheck(path)
        if precheck is not None:
            return self._unreadable_stub(path, *precheck)
        return inspector(path)

    def _unreadable_stub(
        self, path: Path, unreadable_type: str, message: str,
    ) -> Dict[str, Any]:
        """A component for a file rejected before any parser ran."""
        return self._mark_unreadable({
            "name": path.name,
            "type": "machine-learning-model",
            "license": "Unknown",
            "legal_status": "UNKNOWN",
            "hash": self._calculate_hash(path),
            "details": {},
        }, path, unreadable_type, message)

    @staticmethod
    def _peek_head(source, local_path: Path | None) -> bytes | None:
        """Read the first bytes of ``source`` without disturbing the caller.

        Used on failure paths only. Tolerates anything: a closed handle, a
        stream that will not seek, a vanished file — all of which mean "cannot
        classify further", not an error worth raising over.
        """
        try:
            if local_path is not None:
                with open(local_path, "rb") as handle:
                    return handle.read(len(LFS_POINTER_MAGIC))
            source.seek(0)
            return source.read(len(LFS_POINTER_MAGIC))
        except Exception:
            return None

    @staticmethod
    def _lfs_pointer_verdict(head: bytes | None) -> tuple[str, str] | None:
        """Classify ``head`` as a git-LFS pointer, if it is one.

        Shared by the local precheck and the remote failure paths. Remote is
        not hypothetical: `raw.githubusercontent.com` serves the pointer text,
        not the file, for anything LFS-tracked — so a plain HTTPS scan of a
        GitHub-hosted model hits exactly this.
        """
        if head and head.startswith(LFS_POINTER_MAGIC):
            return ("LfsPointer", LFS_POINTER_MESSAGE)
        return None

    @staticmethod
    def _unreadable_precheck(path: Path | None) -> tuple[str, str] | None:
        """Classify a file that cannot hold a model regardless of extension.

        Runs before any format parser because neither case is that format
        failing — an empty file and an LFS stub are the same whether they are
        named `.safetensors` or `.gguf`, and the LFS case wants its own remedy
        in the message rather than whatever error the header parse happens to
        raise. (The stub used to reach the SafeTensors parser and set
        `meta["error"]` to the empty string, which no truthiness check would
        have caught.)
        """
        if path is None:
            return None
        try:
            if path.stat().st_size == 0:
                return ("EmptyFile", "file is empty — 0 bytes, nothing to inspect")
            with open(path, "rb") as handle:
                head = handle.read(len(LFS_POINTER_MAGIC))
        except OSError:
            return None
        return DeepScanner._lfs_pointer_verdict(head)

    def _record_fetch_error(self, target: str, exc: Exception) -> None:
        """Record a remote fetch failure as a structured, non-fatal error.

        Lands in results['errors'] so the CLI's `errors → exit 1` path fires.
        Tagged `fetch_failure` (vs. a parse error) and carries the live
        exception so the CLI can render a status-aware, traceback-free message
        and emit the enriched cli_error telemetry. The exception object stays
        in-process — errors are never serialized into the SBOM.
        """
        self.errors.append({
            "file": target,
            "error": str(exc),
            "fetch_failure": True,
            "exception": exc,
        })

    def _calculate_hash(self, path: Path) -> str:
        sha256_hash = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for byte_block in iter(lambda: f.read(65536), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except Exception:
            return "hash_error"

    def _assess_legal_risk(self, license_name: str) -> str:
        """Checks if a license string contains restricted keywords."""
        if not license_name or license_name == "Unknown":
            return "UNKNOWN"
        
        normalized = license_name.lower()
        for restricted in RESTRICTED_LICENSES:
            if restricted in normalized:
                return f"LEGAL RISK ({license_name})"
        return "PASS"

    @staticmethod
    def _identify_container(head: bytes) -> str | None:
        """Name the archive format ``head`` begins with, if it is not ZIP."""
        for magic, label in NONSTANDARD_CONTAINER_MAGICS:
            if head.startswith(magic):
                return label
        return None

    @staticmethod
    def _has_zip_signature(stream) -> bool:
        stream.seek(0)
        return stream.read(len(ZIP_LOCAL_HEADER_MAGIC)) == ZIP_LOCAL_HEADER_MAGIC

    @staticmethod
    def _zip_open_error(stream) -> str:
        """Why ``stream`` will not open as a zip, in the library's own words.

        `is_zipfile` only answers yes or no; opening the archive directly is
        what surfaces the reason — a missing end-of-archive record, or the
        network error the first check swallowed.
        """
        try:
            stream.seek(0)
            with zipfile.ZipFile(stream):
                pass
        except Exception as e:
            # zipfile re-raises an OSError from its read as a bare
            # "File is not a zip file"; the read error is the useful part.
            cause = e.__cause__ or e.__context__
            if isinstance(cause, OSError):
                e = cause
            return f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
        return "the end-of-archive record could not be read"

    @staticmethod
    def _format_by_content(head: bytes) -> str | None:
        """Name the inspector for another format's bytes under a PyTorch name.

        Dispatch is by extension, and real ONNX models are published under a
        `.pt` name. The suffix is the author's claim; the bytes are the file.
        """
        if head.startswith(b"GGUF"):
            return "_inspect_gguf"
        if len(head) > 8:
            declared = struct.unpack("<Q", head[:8])[0]
            if 2 <= declared <= len(head) - 8 and head[8:9] == b"{":
                try:
                    if isinstance(json.loads(head[8:8 + declared]), dict):
                        return "_inspect_safetensors"
                except ValueError:
                    pass
        if DeepScanner._looks_like_onnx_head(head):
            return "_inspect_onnx"
        return None

    @staticmethod
    def _looks_like_onnx_head(head: bytes) -> bool:
        """True if ``head`` begins as a serialized ONNX ModelProto.

        Requires: ir_version first and in range, every top-level field one the
        schema defines with its declared wire type, and a graph or opset_import
        reached. A one-byte match on the leading 0x08 is not enough — plenty
        of binary data starts with it.
        """
        if not head.startswith(b"\x08"):
            return False
        for index, (number, wire_type, value) in enumerate(pb.iter_fields(head)):
            if _ONNX_TOP_LEVEL_WIRE_TYPES.get(number) != wire_type:
                return False
            if index == 0 and not (number == 1 and 1 <= value <= ONNX_MAX_IR_VERSION):
                return False
            if number in (_ONNX_MODEL_GRAPH, _ONNX_MODEL_OPSET_IMPORT):
                return True
        return False

    @staticmethod
    def _local_sibling_reader(local_path: Path):
        def read(suffix: str) -> bytes | None:
            sibling = local_path.with_suffix(suffix)
            if not sibling.is_file():
                return None
            with open(sibling, "rb") as handle:
                return handle.read(OPENVINO_XML_SNIFF_BYTES)
        return read

    def _remote_sibling_reader(self, url: str, listing):
        """A sibling reader for a remote file, backed by the repo listing.

        Only a file the listing names is ever fetched, so a `.bin` with no IR
        graph beside it costs no extra request. A plain URL target has no
        listing and therefore no siblings. A listed sibling that fails to
        fetch raises: "could not check" must not read as "unknown binary".
        """
        paths = getattr(listing, "paths", None)
        if not paths or not self.root_path.startswith("hf://"):
            return lambda suffix: None
        rel = hf_repo_relative_path(url, self.root_path)

        def read(suffix: str) -> bytes | None:
            if rel is None:
                return None
            # Repo paths are always `/`-separated, whatever the host OS.
            sibling_rel = str(PurePosixPath(rel).with_suffix(suffix))
            if sibling_rel not in paths:
                return None
            ext = PurePosixPath(rel).suffix
            sibling_url = url[: len(url) - len(ext)] + suffix
            with RemoteStream(sibling_url) as stream:
                return stream.read(OPENVINO_XML_SNIFF_BYTES)
        return read

    @classmethod
    def _identify_weights_format(cls, head: bytes, name: str, local_path: Path | None,
                                 sibling_head) -> tuple[str, Dict[str, Any]] | None:
        """Name a non-pickle weights format, or None to leave the catch-all."""
        ct2 = cls._ctranslate2_header(head)
        if ct2 is not None:
            return "CTranslate2", ct2

        location = (local_path.as_posix() if local_path is not None else name) or ""
        coreml = cls._coreml_header(head, location)
        if coreml is not None:
            return "Core ML", coreml

        if Path(location).suffix.lower() == ".bin" and sibling_head is not None:
            xml = sibling_head(".xml")
            if xml is not None and cls._is_openvino_ir_graph(xml):
                return "OpenVINO IR", {
                    "ir_graph": Path(location).with_suffix(".xml").name,
                    "threats": [],
                }
        return None

    @staticmethod
    def _ctranslate2_header(head: bytes) -> Dict[str, Any] | None:
        try:
            (version,) = struct.unpack_from("<I", head, 0)
            if not CT2_MIN_BINARY_VERSION <= version <= CT2_MAX_BINARY_VERSION:
                return None
            (name_len,) = struct.unpack_from("<H", head, 4)
            if not 2 <= name_len <= CT2_MAX_NAME_BYTES:
                return None
            raw_name = head[6:6 + name_len]
            if len(raw_name) != name_len or not raw_name.endswith(b"\x00"):
                return None
            spec = raw_name[:-1]
            if not _CT2_SPEC_NAME.fullmatch(spec):
                return None
            pos = 6 + name_len
            revision, variables = struct.unpack_from("<II", head, pos)
            if not 1 <= variables <= CT2_MAX_VARIABLES:
                return None
            pos += 8
            # The first variable's name, which every model has: one more
            # length-prefixed, NUL-terminated identifier.
            (var_len,) = struct.unpack_from("<H", head, pos)
            var_name = head[pos + 2:pos + 2 + var_len]
            if (var_len < 2 or len(var_name) != var_len
                    or not var_name.endswith(b"\x00")
                    or not _CT2_VARIABLE_NAME.fullmatch(var_name[:-1])):
                return None
        except struct.error:
            return None
        return {
            "binary_version": version,
            "spec": spec.decode("ascii"),
            "spec_revision": revision,
            "variable_count": variables,
            "threats": [],
        }

    @staticmethod
    def _coreml_header(head: bytes, location: str) -> Dict[str, Any] | None:
        parts = location.replace("\\", "/").split("/")
        in_weights_dir = len(parts) >= 3 and parts[-2] == "weights" and (
            parts[-3] == "com.apple.CoreML" or parts[-3].endswith(".mlmodelc")
        )
        if not in_weights_dir:
            return None
        if len(head) < COREML_HEADER_BYTES + len(COREML_SENTINEL):
            return None
        count, version = struct.unpack_from("<II", head, 0)
        if (version != COREML_BLOB_VERSION
                or head[8:COREML_HEADER_BYTES] != b"\x00" * (COREML_HEADER_BYTES - 8)
                or head[COREML_HEADER_BYTES:COREML_HEADER_BYTES + 4] != COREML_SENTINEL):
            return None
        return {"blob_version": version, "blob_count": count, "threats": []}

    @staticmethod
    def _is_openvino_ir_graph(xml_head: bytes) -> bool:
        """True if the XML's root element is <net>, OpenVINO IR's graph root.

        The prolog (XML declaration, then comments) is skipped with plain
        `find` calls, each starting past the last, so the cost is linear in
        the head size whatever the input.
        """
        # The head is cut at a fixed size, possibly mid-character.
        text = xml_head.decode("utf-8", errors="replace").lstrip("\ufeff").lstrip()
        if text.startswith("<?xml"):
            end = text.find("?>")
            if end < 0:
                return False
            text = text[end + 2:].lstrip()
        while text.startswith("<!--"):
            end = text.find("-->", 4)
            if end < 0:
                return False
            text = text[end + 3:].lstrip()
        return bool(_OPENVINO_NET_ROOT.match(text))

    @classmethod
    def _looks_like_pth_config(cls, content: bytes) -> bool:
        """True if ``content`` is a Python path-configuration file.

        `.pth` is the one model extension that is also a real text format:
        Python's `site` module reads every `.pth` in site-packages and treats
        each line as a directory to append to `sys.path`, or executes it when
        it starts with `import`. Those files are in every virtualenv, so they
        have to keep scanning clean.

        Being *text* was never evidence of being one of them — that is what let
        an HTML error page saved over a checkpoint score LOW. So this checks the
        actual shape: every meaningful line is an `import` statement or a single
        bare path, which prose, markup and LFS stubs all fail on whitespace.

        Validated against all 141 `.pth` files in this machine's virtualenvs.
        """
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            return False
        if not text.strip():
            return False
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("import ", "import\t")):
                continue
            if not cls._looks_like_path_entry(line):
                return False
        return True

    @staticmethod
    def _looks_like_path_entry(line: str) -> bool:
        """True if ``line`` could be a directory path in a `.pth` file.

        Interior spaces are legal — `site.addpackage` only `rstrip`s a line
        before joining it, so `/opt/My Models/site-packages` and the Windows
        `C:\\Program Files\\...` shape are both valid entries (Codex review,
        PR #115). Rejecting all whitespace would have called those corrupt.

        But accepting *any* spaced text would undo the fix this validator
        exists for: `totally not a model at all` would read as a path. So a
        line carrying whitespace additionally has to look addressed — it needs
        a path separator. Prose does not have one; a directory path does.
        """
        if any(ch in "<>" or not ch.isprintable() for ch in line):
            # Markup and control characters are in no directory path, and the
            # `<` is what rejects an HTML error page saved over a checkpoint.
            return False
        if any(ch.isspace() for ch in line):
            return "/" in line or "\\" in line
        return True

    @staticmethod
    def _looks_like_text(content: bytes) -> bool:
        """True if the first kilobyte decodes as UTF-8 and is mostly printable."""
        try:
            text = content[:1024].decode("utf-8")
        except (UnicodeDecodeError, AttributeError):
            return False
        if not text:
            return False
        printable = sum(ch.isprintable() for ch in text)
        return printable / len(text) > 0.9

    def _apply_lint(self, meta: Dict[str, Any], content: bytes) -> None:
        """Run the migration linter over a pickle stream, if linting is on."""
        if not self.lint:
            return
        try:
            from aisbom.linter import MigrationLinter
            lint_errors = MigrationLinter().lint_pickle(content)
            if lint_errors:
                meta["details"]["lint_report"] = [
                    {"msg": e.message, "hint": e.hint, "severity": e.severity}
                    for e in lint_errors
                ]
        except Exception as e:
            meta["details"]["lint_error"] = str(e)

    @staticmethod
    def _raw_member_bytes(stream, info) -> bytes | None:
        """Read a zip member from its local header, skipping every check.

        Bypasses the CRC validation and the directory/header name agreement
        that ``ZipFile.open`` enforces. Both are evasions precisely because the
        loaders that matter do not enforce them — PyTorch reads these archives
        with its own reader — so refusing to look at the bytes hides a payload
        that would still run. STORED members are returned as-is; DEFLATED ones
        are inflated as a raw stream, which needs no CRC and no trailer.
        """
        try:
            stream.seek(info.header_offset)
            header = stream.read(30)
            if len(header) < 30 or header[:4] != b"PK\x03\x04":
                return None
            name_len = struct.unpack("<H", header[26:28])[0]
            extra_len = struct.unpack("<H", header[28:30])[0]
            stream.seek(info.header_offset + 30 + name_len + extra_len)

            if info.compress_type == zipfile.ZIP_STORED:
                size = info.compress_size or info.file_size
                return stream.read(min(size or PICKLE_MAX_SCAN_BYTES, PICKLE_MAX_SCAN_BYTES))

            if info.compress_type == zipfile.ZIP_DEFLATED:
                # A tampered header can leave compress_size at zero, so read a
                # bounded window and let the decompressor stop at the stream end.
                raw = stream.read(min(info.compress_size or PICKLE_MAX_SCAN_BYTES,
                                      PICKLE_MAX_SCAN_BYTES))
                # -15 selects a raw deflate stream: no zlib wrapper, no checksum.
                return zlib.decompressobj(-15).decompress(raw, PICKLE_MAX_SCAN_BYTES)
        except Exception:
            return None
        return None

    def _read_zip_member(self, z, member: str, stream):
        """Return ``(bytes, note)`` for a zip member, working around corruption.

        A member that will not open cleanly is not the end of the inquiry: the
        bytes are read straight from the local header instead, so tampering
        with a CRC or with a filename does not buy silence.
        """
        try:
            with z.open(member) as f:
                return f.read(PICKLE_MAX_SCAN_BYTES), None
        except Exception as exc:
            try:
                info = z.getinfo(member)
            except Exception:
                return None, str(exc)
            data = self._raw_member_bytes(stream, info)
            if data:
                return data, f"container integrity check failed, read raw member: {exc}"
            return None, str(exc)

    @staticmethod
    def _split_scan_incomplete(threats):
        """Separate the "did not finish" marker from real findings.

        It is not a threat and must not be reported as one — but it must also
        not vanish, or an unfinished scan would read as a clean one.
        """
        incomplete = PICKLE_SCAN_INCOMPLETE in (threats or [])
        return [t for t in (threats or []) if t != PICKLE_SCAN_INCOMPLETE], incomplete

    def _inspect_pytorch(self, source, name: str | None = None, is_remote: bool = False,
                         sibling_head=None) -> Dict[str, Any]:
        """Peeks inside PyTorch.

        ``sibling_head(suffix)`` returns the head of the same-stem file with
        that suffix, or None when there is none. Only OpenVINO IR needs it: its
        `.bin` is raw tensor data, so the `.xml` graph beside it is the only
        evidence of what it is. Local scans read the neighbour from disk;
        remote scans pass a reader that consults the repo listing first.
        """
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
            if sibling_head is None:
                sibling_head = self._local_sibling_reader(local_path)
        name = name or getattr(source, "name", "unknown")

        meta = {
            "name": name,
            "type": "machine-learning-model",
            "framework": "PyTorch",
            "risk_level": "UNKNOWN",
            "license": "Unknown", # PyTorch files rarely store metadata natively
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {}
        }
        stream = None
        unreadable: tuple[str, str] | None = None
        try:
            # Choose stream
            if local_path:
                stream = open(local_path, "rb")
            else:
                stream = source

            # `zipfile.is_zipfile` swallows every OSError, and every `requests`
            # error is one. A single failed Range read of the end-of-archive
            # record therefore made a torch zip look like an unknown binary,
            # and that is how an ordinary 1.26 GB checkpoint was once rated
            # `CRITICAL (Legacy Binary)`. A file that *starts* like a
            # zip gets one more try, and if it still will not open, the scan
            # says it could not read it rather than delivering a verdict.
            is_zip = zipfile.is_zipfile(stream)
            zip_failure = None
            if not is_zip and self._has_zip_signature(stream):
                is_zip = zipfile.is_zipfile(stream)
                if not is_zip:
                    zip_failure = self._zip_open_error(stream)

            if zip_failure is not None:
                # Still disassembled first: a payload outranks a read failure.
                stream.seek(0)
                content = stream.read(PICKLE_MAX_SCAN_BYTES)
                threats, _ = self._split_scan_incomplete(
                    scan_pickle_stream(bytes(content), strict_mode=self.strict_mode)
                )
                meta["details"]["threats"] = threats
                if threats:
                    meta["risk_level"] = f"CRITICAL (RCE Detected: {', '.join(threats)})"
                else:
                    unreadable = (
                        "TruncatedStream",
                        "starts with a ZIP header but the archive could not be "
                        f"opened ({zip_failure}) — a truncated download or an "
                        "incomplete read; re-scan once the file is complete",
                    )
            elif is_zip:
                stream.seek(0)
                with zipfile.ZipFile(stream, 'r') as z:
                    files = z.namelist()
                    pickle_files = [f for f in files if f.endswith('.pkl')]

                    threats = []
                    content = None
                    if pickle_files:
                        main_pkl = pickle_files[0]
                        content, read_note = self._read_zip_member(z, main_pkl, stream)
                        if read_note:
                            meta["details"]["member_read"] = read_note
                        if content is not None:
                            threats = scan_pickle_stream(content, strict_mode=self.strict_mode)
                            self._apply_lint(meta, content)

                    threats, incomplete = self._split_scan_incomplete(threats)
                    if threats:
                        meta["risk_level"] = f"CRITICAL (RCE Detected: {', '.join(threats)})"
                    elif incomplete:
                        meta["details"]["scan_incomplete"] = True
                        meta["risk_level"] = "MEDIUM (Pickle Scan Incomplete)"
                    elif content is None and pickle_files:
                        # The member is there but could not be read at all. A
                        # loader that does not verify integrity the way we do
                        # would still run it, so this is not a clean bill.
                        # The structured marker matters as much as the label:
                        # without it a consumer reading properties rather than
                        # prose (the VEX emitter) sees an empty threat
                        # list and concludes the member was inspected and clean.
                        meta["details"]["scan_incomplete"] = True
                        meta["risk_level"] = "MEDIUM (Unreadable Pickle Member)"
                    elif pickle_files:
                        meta["risk_level"] = "MEDIUM (Pickle Present)"
                    else:
                        meta["risk_level"] = "LOW"

                    meta["details"].update({"internal_files": len(files), "threats": threats})
            else:
                stream.seek(0)
                content = stream.read(PICKLE_MAX_SCAN_BYTES)
                if not isinstance(content, bytes):
                    content = bytes(content)

                # A read that filled the window may have left bytes behind it.
                window_full = len(content) >= PICKLE_MAX_SCAN_BYTES

                container = self._identify_container(content)
                if container:
                    # Deliberately not unpacked: doing so would put a 7z
                    # implementation and its native dependencies into every
                    # install and every standalone binary. The container choice
                    # is itself the finding, and it is named rather than
                    # reported as a generic unreadable blob.
                    meta["details"]["container_format"] = container
                    meta["details"]["threats"] = []
                    meta["risk_level"] = (
                        f"CRITICAL (Non-Standard Container: {container})"
                    )
                else:
                    # Disassemble *before* deciding what the file is. Judging
                    # by shape first is what let a printable protocol-0 pickle
                    # pass as a text config file and be reported safe.
                    threats = scan_pickle_stream(content, strict_mode=self.strict_mode)
                    threats, incomplete = self._split_scan_incomplete(threats)
                    meta["details"]["threats"] = threats
                    if incomplete:
                        meta["details"]["scan_incomplete"] = True
                    self._apply_lint(meta, content)

                    rerouted = None
                    identified = None
                    if not threats and not incomplete and not looks_like_pickle_stream(content):
                        rerouted = self._format_by_content(content)
                        if rerouted is None:
                            identified = self._identify_weights_format(
                                content, name, local_path, sibling_head,
                            )

                    if threats:
                        meta["risk_level"] = f"CRITICAL (RCE Detected: {', '.join(threats)})"
                    elif incomplete:
                        meta["risk_level"] = "MEDIUM (Pickle Scan Incomplete)"
                    elif looks_like_pickle_stream(content):
                        meta["risk_level"] = "MEDIUM (Pickle Present)"
                    elif rerouted is not None:
                        # Another format's bytes under a PyTorch name. Its own
                        # inspector reads it — including its own failure modes
                        # — and the result says the extension was not trusted.
                        inspector = getattr(self, rerouted)
                        if local_path is None:
                            stream.seek(0)
                        result = (
                            inspector(local_path) if local_path is not None
                            else inspector(stream, name, is_remote=True)
                        )
                        result["name"] = name
                        result.setdefault("details", {})["identified_by_content"] = True
                        return result
                    elif identified is not None:
                        framework, details = identified
                        # A format named by structural evidence, holding no
                        # pickle (the scan above ran first and found none),
                        # whose loader does not deserialize code: graded like
                        # SafeTensors and GGUF.
                        meta["framework"] = framework
                        meta["risk_level"] = "LOW"
                        meta["details"].update(details)
                    elif (
                        Path(name).suffix.lower() == ".pth"
                        and self._looks_like_pth_config(content)
                    ):
                        meta["risk_level"] = "LOW"
                        meta["type"] = "configuration"
                        meta["framework"] = "Python Path Config"
                    elif self._looks_like_text(content):
                        # Text, but not a path config — and nothing produces a
                        # text `.pt`/`.bin` at all. A corrupt download, an HTML
                        # error page saved to disk, or a checkpoint that never
                        # finished writing; all were once graded LOW.
                        unreadable = (
                            "UnrecognizedFormat",
                            "no model format could read this file — not a zip "
                            "archive, not a pickle stream, and not a valid "
                            "`.pth` path configuration",
                        )
                    elif (
                        self._hdf5_signature_offset(content) is None
                        and cannot_run_on_load(content, complete=not window_full)
                    ):
                        # Raw data in no format we know. Nothing that loads it
                        # could get as far as running code, so it is not an
                        # incident, but it has not been identified either.
                        meta["risk_level"] = "MEDIUM (Unidentified Binary)"
                        # Claiming PyTorch would emit `aisbom:format = pickle`
                        # for a file shown not to be one.
                        meta["framework"] = None
                        meta["details"]["unidentified_reason"] = (
                            "no recognised model format, and the bytes cannot be "
                            "unpickled far enough to import anything"
                        )
                        if window_full:
                            meta["details"]["scan_incomplete"] = True
                    else:
                        # Binary, and not shown to be harmless to load.
                        meta["risk_level"] = "CRITICAL (Legacy Binary)"
        except Exception as e:
            meta["error"] = str(e)
        finally:
            if local_path and stream:
                try:
                    stream.close()
                except Exception:
                    pass
        return self._finalize_inspection(meta, local_path or name, unreadable)

    def _npy_member_threats(self, blob: bytes, details: Dict[str, Any]):
        """Scan one `.npy` buffer; return ``(threats, carries_pickle)``.

        The data section is disassembled whatever the declared dtype says. The
        header is an attacker-supplied field, so using it to decide *whether* to
        look would make `descr: '<f8'` a one-line way to hide a pickle.

        Whether the file *carries* one is a separate question, answered from the
        bytes: an array of ordinary numbers is a real, fully-read file with no
        pickle in it, and reporting it as "pickle present" would be noise on
        every checkpoint directory that holds one.
        """
        section, header = pc.npy_data_section(blob)
        if header is not None:
            details["npy_version"] = header["version"]
            details["dtype"] = str(header["descr"]) if header["descr"] is not None else None
            details["object_dtype"] = header["object_dtype"]
            if header["shape"] is not None:
                details["shape"] = str(header["shape"])
        if section is None:
            # Not a `.npy` after all — scan the whole buffer as a pickle rather
            # than declining, since the extension is not what decides here.
            section = blob
        threats = scan_pickle_stream(section, strict_mode=self.strict_mode)
        carries_pickle = bool(
            threats
            or (header or {}).get("object_dtype")
            or looks_like_pickle_stream(section)
        )
        return threats, carries_pickle

    def _inspect_pickle_variant(self, source, name: str | None = None,
                                is_remote: bool = False) -> Dict[str, Any]:
        """Scan the pickle-bearing serialization formats that are not `.pt`.

        joblib (plain, compressed, and the legacy `ZF` container), dill, bare
        `.pkl`, and numpy's `.npy`/`.npz` object arrays all reduce to the same
        question — what does the pickle stream inside import — so they share one
        inspector and the disassembler the rest of the scanner uses.

        What the file *is* comes from its bytes, not its extension. A `.npy`
        holding a bare pickle is reported as a pickle, and a `.joblib` that is
        really a zip is opened as one, because the attacker picks the extension.
        """
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
        name = name or getattr(source, "name", "unknown")

        meta = {
            "name": name,
            "type": "machine-learning-model",
            "framework": "Pickle",
            "risk_level": "UNKNOWN",
            "license": "Unknown",  # none of these containers carry license metadata
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {},
        }
        details = meta["details"]

        stream = None
        variant_unreadable: tuple[str, str] | None = None
        try:
            stream = open(local_path, "rb") if local_path else source
            budget = (PICKLE_VARIANT_MAX_SCAN_BYTES if local_path
                      else PICKLE_VARIANT_MAX_REMOTE_SCAN_BYTES)

            threats: List[str] = []
            carries_pickle = False
            unreadable = None   # a container we could name but not open
            # Set whenever bytes went unexamined for a reason other than the
            # disassembler's own stream budget. Every one of these is a place a
            # payload could sit, so none of them may end in a clean verdict.
            unexamined = False

            if zipfile.is_zipfile(stream):
                # `.npz` is a zip of `.npy` members. Compressed or stored, and
                # damaged either way, it goes through the same reader the
                # PyTorch path uses, so tampering with a CRC or a member name
                # does not buy silence here either.
                meta["framework"] = "NumPy"
                details["container"] = "npz"
                stream.seek(0)
                with zipfile.ZipFile(stream, "r") as z:
                    all_members = z.namelist()
                    members = all_members[:NPZ_MAX_MEMBERS]
                    details["internal_files"] = len(all_members)
                    if len(all_members) > NPZ_MAX_MEMBERS:
                        # 512 benign numeric arrays followed by an object array
                        # would otherwise leave every later member unopened and
                        # the archive reported LOW.
                        details["members_capped"] = NPZ_MAX_MEMBERS
                        unexamined = True
                    read_notes = []
                    for member in members:
                        blob, note = self._read_zip_member(z, member, stream)
                        if note:
                            read_notes.append(f"{member}: {note}")
                        if blob is None:
                            unreadable = unreadable or "npz member"
                            continue
                        member_threats, member_pickle = self._npy_member_threats(blob, details)
                        threats.extend(member_threats)
                        carries_pickle = carries_pickle or member_pickle
                    if read_notes:
                        details["member_read"] = read_notes
            else:
                stream.seek(0)
                blob = stream.read(budget)
                if not isinstance(blob, bytes):
                    blob = bytes(blob)
                if len(blob) >= budget:
                    # The read stopped at the budget with bytes still on disk.
                    # A valid pickle can carry a large BINBYTES value ahead of
                    # its payload, so the prefix can disassemble clean while the
                    # part that matters was never read.
                    details["truncated"] = True
                    unexamined = True
                else:
                    details["truncated"] = False

                if blob.startswith(pc.NPY_MAGIC):
                    meta["framework"] = "NumPy"
                    details["container"] = "npy"
                    threats, carries_pickle = self._npy_member_threats(blob, details)
                else:
                    # The decompression budget is the read budget: a remote
                    # scan pays per byte and must not expand 16MB after
                    # fetching 2. Passed explicitly rather than left to the
                    # default, which binds once at import and so ignores both
                    # the remote case and any override.
                    wrapper = pc.describe_container(blob, limit=budget)
                    if (wrapper["compression"] == "lzma" and wrapper["payload"]
                            and pc.claim_is_ambiguous(blob, "lzma")
                            and cannot_run_on_load(
                                wrapper["payload"],
                                len(blob) < budget and len(wrapper["payload"]) < budget)):
                        # Other files pass for an `.lzma` header too, and what
                        # comes out of them is noise.
                        wrapper.update(compression=None, payload=blob, truncated=False)
                    # A codec is claimed by the first bytes, and the attacker
                    # picks those. When the claim does not hold up, or proves
                    # nothing because a pickle could begin the same way, the
                    # bytes are read as the pickle a loader may take them for.
                    doubtful = bool(wrapper["compression"]) and (
                        wrapper["payload"] is None
                        or pc.claim_is_ambiguous(blob, wrapper["compression"])
                    )
                    if doubtful:
                        threats = scan_pickle_stream(blob, strict_mode=self.strict_mode)
                        # Opened and failed, as opposed to cut at the budget.
                        damaged = wrapper["truncated"] and len(wrapper["payload"]) < budget
                        if looks_like_pickle_stream(blob):
                            if damaged:
                                # A pickle by mistake for a codec. The fragment
                                # that came out of it is still judged.
                                threats = threats + scan_pickle_stream(
                                    wrapper["payload"], strict_mode=self.strict_mode
                                )
                            if damaged or wrapper["payload"] is None:
                                wrapper["compression"] = None
                    if wrapper["compression"]:
                        meta["framework"] = "Joblib"
                        details["container"] = wrapper["compression"]
                        details["compression"] = wrapper["compression"]
                        if wrapper["payload"] is None:
                            # Named, not opened. lz4 and zstd are the joblib
                            # codecs with no standard-library decompressor, and
                            # pulling one in would put it into every install and
                            # every standalone binary. Reporting the limit is
                            # the honest answer; claiming a clean scan is not.
                            unreadable = wrapper["compression"]
                        else:
                            carries_pickle = True
                            threats = threats + scan_pickle_stream(
                                wrapper["payload"], strict_mode=self.strict_mode
                            )
                            details["decompressed_bytes"] = len(wrapper["payload"])
                            if wrapper["truncated"]:
                                # The decompressor stopped before the stream's
                                # end marker: it hit the output cap, or the
                                # compressed data was cut short or damaged.
                                details["decompression_truncated"] = True
                                unexamined = True
                    else:
                        details["container"] = "bare"
                        if not doubtful:
                            threats = scan_pickle_stream(blob, strict_mode=self.strict_mode)
                        carries_pickle = looks_like_pickle_stream(blob) or bool(threats)
                        self._apply_lint(meta, blob)

            threats, incomplete = self._split_scan_incomplete(threats)
            # De-duplicate across `.npz` members while keeping the order, so one
            # payload repeated in every array is reported once.
            threats = list(dict.fromkeys(threats))
            details["threats"] = threats
            if any(t.startswith("dill.") or t.startswith("UNSAFE_IMPORT: dill.")
                   for t in threats):
                # dill puts a marshalled code object in the stream and rebuilds
                # it on load. Worth naming: "RCE detected" reads very
                # differently once you know the file is a serialized function.
                details["dill_code_objects"] = True

            if threats:
                meta["risk_level"] = f"CRITICAL (RCE Detected: {', '.join(threats)})"
            elif incomplete or unexamined:
                details["scan_incomplete"] = True
                meta["risk_level"] = "MEDIUM (Pickle Scan Incomplete)"
            elif unreadable:
                # Named but never opened — no standard-library decompressor
                # exists for lz4/zstd. Carries the same structured marker as a
                # truncated stream: nothing in this container was inspected, so
                # a consumer reading properties must not read the empty threat
                # list as a clean result.
                details["scan_incomplete"] = True
                meta["risk_level"] = f"MEDIUM (Unscanned Container: {unreadable})"
            elif carries_pickle:
                meta["risk_level"] = "MEDIUM (Pickle Present)"
            elif (
                Path(name).suffix.lower() in PICKLE_STREAM_EXTENSIONS
                and details.get("container") == "bare"
                and pickle_content_opcode_count(blob) == 0
            ):
                # The extension says the whole file is a pickle, and the
                # disassembler found nothing past the protocol header.
                # `\x80\x05` — a bare header with no stream behind it — used to
                # land in the LOW branch below, which exists for numeric `.npy`
                # arrays that carry no pickle by design. A `.pkl` carrying no
                # pickle at all is a different thing.
                #
                # "No content opcodes" rather than "never reached STOP": a real
                # pickle need not be the whole file. joblib appends its arrays
                # as raw bytes after STOP, and a STOP-based rule called 75
                # valid files from its own test corpus unreadable.
                variant_unreadable = (
                    "TruncatedStream",
                    "declared a pickle by its extension, but nothing past the "
                    "protocol header could be disassembled — truncated or not "
                    "a pickle at all",
                )
            else:
                # A `.npy` of ordinary numbers reaches here: a real file, fully
                # read, carrying no pickle at all.
                meta["risk_level"] = "LOW"
        except Exception as e:
            meta["error"] = str(e)
        finally:
            if local_path and stream:
                try:
                    stream.close()
                except Exception:
                    pass
        return self._finalize_inspection(meta, local_path or name, variant_unreadable)

    def _inspect_safetensors(self, source, name: str | None = None, is_remote: bool = False) -> Dict[str, Any]:
        """Reads Safetensors header for Metadata/License."""
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
        name = name or getattr(source, "name", "unknown")
        meta = {
            "name": name,
            "type": "machine-learning-model", 
            "framework": "SafeTensors",
            "risk_level": "LOW", 
            "license": "Unknown",
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {}
        }
        f = None
        # Only a completed header parse earns the SafeTensors label and the LOW
        # verdict seeded above. 200 bytes of noise used to keep both.
        parsed = False
        try:
            f = open(local_path, "rb") if local_path else source
            f.seek(0)
            length_bytes = f.read(8)
            if len(length_bytes) == 8:
                header_len = struct.unpack('<Q', length_bytes)[0]
                # Random bytes decode to an astronomical length. Bounding the
                # read by what is actually on disk both keeps the allocation
                # honest and replaces the raw OverflowError ("cannot fit 'int'
                # into an index-sized integer") with a message that says what
                # is wrong with the file.
                available = (
                    local_path.stat().st_size - 8 if local_path is not None
                    else header_len
                )
                if header_len > max(available, 0):
                    raise ValueError(
                        f"header declares {header_len} bytes but only "
                        f"{max(available, 0)} follow the length prefix"
                    )
                raw_header = f.read(header_len)
                if len(raw_header) < header_len:
                    raise ValueError(
                        f"header declares {header_len} bytes, file holds "
                        f"{len(raw_header)}"
                    )
                header_json = json.loads(raw_header)
                if not isinstance(header_json, dict):
                    raise ValueError("header is not a JSON object")
                parsed = True

                # EXTRACT METADATA
                metadata = header_json.get("__metadata__", {})
                
                # Try to find license key (HuggingFace standard)
                license_info = metadata.get("license", "Unknown")
                # Refused before it is stored: every output reads the license as
                # text, so a list or a number would stop the whole run. `null`
                # is an absent license.
                if license_info is not None and not isinstance(license_info, str):
                    kind = {list: "a list", dict: "an object", bool: "a boolean"}.get(
                        type(license_info), "a number")
                    raise ValueError(f"the header's license is {kind}, not text")
                meta["license"] = license_info
                meta["legal_status"] = self._assess_legal_risk(license_info)

                # Structured per-format findings (consumed by the platform's
                # artifact drawer as CycloneDX properties). "__metadata__" is a
                # header key but not a tensor, so exclude it from the count.
                tensor_entries = {
                    k: v for k, v in header_json.items() if k != "__metadata__"
                }
                dtypes = sorted({
                    v.get("dtype")
                    for v in tensor_entries.values()
                    if isinstance(v, dict) and v.get("dtype")
                })
                meta["details"] = {
                    "tensors": len(tensor_entries),
                    "metadata": metadata,
                    "dtypes": dtypes,
                    "header_keys": list(header_json.keys()),
                }
                parameters = self._safetensors_parameters(tensor_entries)
                if parameters is not None:
                    meta["details"]["parameters"] = parameters
        except Exception as e:
            meta["error"] = str(e)
        finally:
            if local_path and f:
                try:
                    f.close()
                except Exception:
                    pass
        if not parsed:
            # Re-read the head only now that the parse has already failed, so
            # the extra Range request a remote scan pays for it is never paid
            # by a healthy file. It buys the LFS-pointer subtype and its
            # remedy on the remote path, where the precheck cannot run.
            verdict = self._lfs_pointer_verdict(self._peek_head(source, local_path))
            return self._finalize_inspection(meta, local_path or name, verdict or (
                "TruncatedStream",
                f"SafeTensors header could not be read: "
                f"{meta.get('error') or 'header shorter than 8 bytes'}",
            ))
        return self._finalize_inspection(meta, local_path or name)

    @staticmethod
    def _safetensors_parameters(tensor_entries: Dict[str, Any]) -> Optional[int]:
        """Sum of every tensor's shape product, or None if any shape is unusable.

        All-or-nothing on purpose: skipping one malformed entry would record a
        count that is silently low, and `aisbom comply` pre-fills the Annex XI
        parameter count from this.
        """
        if not tensor_entries:
            return None
        total = 0
        for entry in tensor_entries.values():
            shape = entry.get("shape") if isinstance(entry, dict) else None
            if not isinstance(shape, list):
                return None
            product = 1
            for dim in shape:
                if isinstance(dim, bool) or not isinstance(dim, int) or dim < 0:
                    return None
                product *= dim
                # Checked per step: the header can name dimensions whose
                # product is too long to print.
                if product > SAFETENSORS_MAX_PARAMETERS:
                    return None
            total += product
            if total > SAFETENSORS_MAX_PARAMETERS:
                return None
        return total

    @staticmethod
    def _read_gguf_window(f, is_remote: bool) -> bytes:
        """Read enough of the file to cover its metadata block.

        Local files get one generous read. A remote scan starts small and widens
        once, because the chat template sits behind the tokenizer arrays and a
        window that stops short of them would systematically miss it — while
        always pulling the full window would make every remote GGUF scan
        expensive. Each attempt is a single Range request.
        """
        f.seek(0)
        if not is_remote:
            return f.read(GGUF_METADATA_WINDOW)

        buf = f.read(GGUF_REMOTE_FIRST_WINDOW)
        if len(buf) < GGUF_REMOTE_FIRST_WINDOW:
            return buf  # the whole file already fits

        probe = DeepScanner._parse_gguf_metadata(buf)
        if not DeepScanner._gguf_tensor_info(buf, probe)["truncated"]:
            return buf

        f.seek(0)
        return f.read(GGUF_REMOTE_MAX_WINDOW)

    @staticmethod
    def _parse_gguf_metadata(buf: bytes) -> Dict[str, Any]:
        """Walk a GGUF metadata block into ``{key: value}``.

        Operates on the buffer rather than the stream, and treats running out of
        buffer as an ordinary outcome: ``truncated`` says the block did not fit,
        and the keys read so far are still returned. Array *contents* are never
        retained — a token array holds hundreds of thousands of strings — only
        the element type and count, but the bytes are still stepped over exactly
        so that every key after an array is read from the right offset.

        Every declared length comes from the file, so each one is checked
        against the bytes actually present before being used.
        """
        result: Dict[str, Any] = {
            "values": {},
            "metadata_keys": [],
            "kv_count": 0,
            "pairs_read": 0,
            "truncated": False,
            "version": None,
        }

        # Magic (4) | version (4) | tensor count (8) | kv count (8)
        if len(buf) < 24:
            result["truncated"] = True
            return result

        result["version"] = struct.unpack('<I', buf[4:8])[0]
        result["tensor_count"] = struct.unpack('<Q', buf[8:16])[0]
        kv_count = struct.unpack('<Q', buf[16:24])[0]
        result["kv_count"] = kv_count

        pos = 24

        def read_scalar(offset: int, val_type: int):
            fmt, width = GGUF_SCALAR_TYPES[val_type]
            if offset + width > len(buf):
                raise _GGUFTruncated()
            return struct.unpack(fmt, buf[offset:offset + width])[0], offset + width

        def read_string(offset: int):
            if offset + 8 > len(buf):
                raise _GGUFTruncated()
            length = struct.unpack('<Q', buf[offset:offset + 8])[0]
            offset += 8
            if length > len(buf) - offset:
                raise _GGUFTruncated()
            return buf[offset:offset + length].decode('utf-8', errors='replace'), offset + length

        def skip_value(offset: int, val_type: int, depth: int = 0):
            """Step over one value, returning the offset just past it."""
            if val_type in GGUF_SCALAR_TYPES:
                _value, offset = read_scalar(offset, val_type)
                return offset
            if val_type == GGUF_TYPE_STRING:
                _value, offset = read_string(offset)
                return offset
            if val_type == GGUF_TYPE_ARRAY:
                # Arrays may nest; bound the recursion rather than trusting the
                # file's structure.
                if depth > 8:
                    raise _GGUFTruncated()
                if offset + 12 > len(buf):
                    raise _GGUFTruncated()
                elem_type = struct.unpack('<I', buf[offset:offset + 4])[0]
                count = struct.unpack('<Q', buf[offset + 4:offset + 12])[0]
                offset += 12
                if count > GGUF_MAX_ARRAY_ELEMENTS:
                    raise _GGUFTruncated()
                if elem_type in GGUF_SCALAR_TYPES:
                    # Fixed-width elements step in one jump.
                    width = GGUF_SCALAR_TYPES[elem_type][1]
                    end = offset + width * count
                    if end > len(buf):
                        raise _GGUFTruncated()
                    return end
                for _ in range(count):
                    offset = skip_value(offset, elem_type, depth + 1)
                return offset
            # An unknown type means the framing is lost; there is no safe width
            # to skip, so stop rather than guess and read garbage as keys.
            raise _GGUFTruncated()

        for _ in range(kv_count):
            try:
                key, pos = read_string(pos)
                if pos + 4 > len(buf):
                    raise _GGUFTruncated()
                val_type = struct.unpack('<I', buf[pos:pos + 4])[0]
                pos += 4

                if val_type == GGUF_TYPE_STRING:
                    value, pos = read_string(pos)
                    result["values"][key] = value
                elif val_type in GGUF_SCALAR_TYPES:
                    value, pos = read_scalar(pos, val_type)
                    result["values"][key] = value
                elif val_type == GGUF_TYPE_ARRAY:
                    before = pos
                    pos = skip_value(pos, GGUF_TYPE_ARRAY)
                    elem_type = struct.unpack('<I', buf[before:before + 4])[0]
                    count = struct.unpack('<Q', buf[before + 4:before + 12])[0]
                    result["values"][key] = {
                        "array_type": elem_type,
                        "array_count": count,
                    }
                else:
                    raise _GGUFTruncated()

                result["metadata_keys"].append(key)
                result["pairs_read"] += 1
            except (_GGUFTruncated, struct.error):
                result["truncated"] = True
                return result

        # Where the tensor-info block starts; only known once every pair was read.
        result["end"] = pos
        return result

    @staticmethod
    def _parse_gguf_tensor_info(buf: bytes, offset: int, tensor_count: int) -> Dict[str, Any]:
        """Sum the element counts of the tensor-info records starting at ``offset``.

        Each record is name (string) | n_dims (u32) | dims (u64 x n_dims) |
        ggml type (u32) | data offset (u64). The dims are logical element
        counts, so a quantised file still gives the model's parameter count.

        All-or-nothing, like the safetensors count: ``parameters`` is None
        unless every declared record was read and well-formed, because
        `aisbom comply` pre-fills Annex XI 1(d) from it and a partial sum
        would understate the model. ``truncated`` says the records ran past
        the buffer, so a remote read knows whether a wider window could help.
        """
        result: Dict[str, Any] = {"parameters": None, "truncated": False}
        if tensor_count < 1:
            return result
        total = 0
        pos = offset
        try:
            for _ in range(tensor_count):
                if pos + 8 > len(buf):
                    raise _GGUFTruncated()
                name_len = struct.unpack('<Q', buf[pos:pos + 8])[0]
                pos += 8
                if name_len > len(buf) - pos:
                    raise _GGUFTruncated()
                pos += name_len
                if pos + 4 > len(buf):
                    raise _GGUFTruncated()
                n_dims = struct.unpack('<I', buf[pos:pos + 4])[0]
                pos += 4
                if n_dims > GGUF_MAX_TENSOR_DIMS:
                    return result  # malformed, not truncated
                if pos + 8 * n_dims + 12 > len(buf):
                    raise _GGUFTruncated()
                elements = 1
                for dim in struct.unpack(f'<{n_dims}Q', buf[pos:pos + 8 * n_dims]):
                    elements *= dim
                if elements > GGUF_MAX_TENSOR_ELEMENTS:
                    return result
                total += elements
                pos += 8 * n_dims + 12  # dims, then ggml type and data offset
        except (_GGUFTruncated, struct.error):
            result["truncated"] = True
            return result
        result["parameters"] = total
        return result

    @staticmethod
    def _gguf_tensor_info(buf: bytes, parsed: Dict[str, Any]) -> Dict[str, Any]:
        """Tensor-info result for a parsed metadata block, or a truncated one."""
        if parsed["truncated"] or "end" not in parsed:
            return {"parameters": None, "truncated": True}
        return DeepScanner._parse_gguf_tensor_info(
            buf, parsed["end"], parsed.get("tensor_count", 0)
        )

    @staticmethod
    def _gguf_template_risk_label(threats: List[str]) -> str:
        """Summarize chat-template findings for the risk column.

        Full findings stay in ``details``; this stays short because the terminal
        table truncates. "CRITICAL" and "MEDIUM" are the substrings the CLI's
        exit-code mapping reads, so the wording is load-bearing.
        """
        # Findings may carry a leading "[template key] " tag on a model that
        # ships several templates; severity does not depend on which one.
        kinds = [_jinja_threat_kind(t) for t in threats]
        escapes = [k.split(": ", 1)[-1] for k in kinds if k.startswith("JINJA_SANDBOX_ESCAPE:")]
        calls = [k.split(": ", 1)[-1] for k in kinds if k.startswith("JINJA_DANGEROUS_CALL:")]

        if jinja_threats_are_critical(threats):
            named = ", ".join((escapes + calls)[:3]) or "sandbox escape"
            return f"CRITICAL (Chat Template Code Execution: {named})"
        return f"MEDIUM (Chat Template: {len(threats)} anomalous construct(s))"

    def _inspect_gguf(self, source, name: str | None = None, is_remote: bool = False) -> Dict[str, Any]:
        """
        Parses GGUF header to extract metadata/licenses and inspect the
        embedded Jinja chat template.

        GGUF format: Magic (4b) | Version (4b) | TensorCount (8b) | KVCount (8b) | KV Pairs...
        """
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
        name = name or getattr(source, "name", "unknown")
        meta = {
            "name": name,
            "type": "machine-learning-model",
            "framework": "GGUF",
            "risk_level": "LOW", # GGUF is binary-safe (no pickle)
            "license": "Unknown",
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {}
        }

        f = None
        try:
            f = open(local_path, "rb") if local_path else source
            f.seek(0)
            # 1. Check Magic "GGUF"
            magic = f.read(4)
            if magic != b'GGUF':
                # Honest before unreadable files became errors, but
                # consequence-free: an `UNKNOWN` label
                # scores 0 in the CLI's `_risk_score`, below LOW, so the scan
                # exited 0 and the file rated safer than a clean model.
                return self._finalize_inspection(
                    meta, local_path or name,
                    self._lfs_pointer_verdict(self._peek_head(source, local_path))
                    or (
                        "UnrecognizedFormat",
                        "not a GGUF file — the header does not start with the "
                        "GGUF magic bytes",
                    ),
                )

            # 2. Read the metadata block in as few reads as possible.
            # Walking the stream field by field costs one HTTP Range request per
            # field on a remote scan, so the block is buffered and parsed from
            # memory instead.
            buf = self._read_gguf_window(f, is_remote)
            parsed = self._parse_gguf_metadata(buf)
            kv = parsed["values"]
            metadata_keys = parsed["metadata_keys"]

            extracted_meta: Dict[str, Any] = {}

            # 3. License. GGUF usually stores it as "general.license".
            lic = "Unknown"
            for key in ("general.license", "license"):
                candidate = kv.get(key)
                if isinstance(candidate, str) and candidate:
                    lic = candidate
                    extracted_meta[key] = candidate
                    break
            meta["license"] = lic
            meta["legal_status"] = self._assess_legal_risk(lic)

            # 4. Structured per-format findings for CycloneDX properties.
            arch = kv.get("general.architecture")
            if not isinstance(arch, str):
                arch = next(
                    (v for k, v in kv.items() if "architecture" in k and isinstance(v, str)),
                    None,
                )
            extracted_meta["arch"] = arch
            extracted_meta["architecture"] = arch

            quantization = None
            for key, value in kv.items():
                if ("file_type" in key or "quantization" in key) and isinstance(value, int):
                    quantization = value
                    break
            if quantization is not None:
                extracted_meta["quantization"] = quantization

            extracted_meta["metadata_keys"] = metadata_keys
            extracted_meta["kv_count"] = parsed["kv_count"]
            extracted_meta["kv_parsed"] = parsed["pairs_read"]
            if parsed["truncated"]:
                extracted_meta["metadata_truncated"] = True

            # Parameter count from the tensor-info block, and the split facts
            # that decide whether this file alone is the whole model.
            parameters = self._gguf_tensor_info(buf, parsed)["parameters"]
            if parameters is not None:
                extracted_meta["parameters"] = parameters
            for key, field in (("split.count", "split_count"), ("split.no", "split_no")):
                value = kv.get(key)
                if isinstance(value, int) and not isinstance(value, bool):
                    extracted_meta[field] = value

            # 5. The chat templates. These are Jinja templates that run on every
            # inference request, so they are inspected as strings — never
            # rendered. A model may ship several: llama.cpp stores named variants
            # under `tokenizer.chat_template.default`, `.tool_use` and friends,
            # so an exact-key lookup would miss every one of them.
            templates = {
                key: value
                for key, value in kv.items()
                if isinstance(value, str)
                and value
                and (
                    key == GGUF_CHAT_TEMPLATE_KEY
                    or key.startswith(GGUF_CHAT_TEMPLATE_KEY + ".")
                )
            }

            template_threats: List[str] = []
            template_digests = {}
            for key in sorted(templates):
                body = templates[key]
                template_digests[key] = hashlib.sha256(
                    body.encode("utf-8", errors="replace")
                ).hexdigest()
                for threat in scan_jinja_template(body):
                    # Name the variant when there is more than one, so a finding
                    # points at the template it came from.
                    tagged = threat if len(templates) == 1 else f"[{key}] {threat}"
                    if tagged not in template_threats:
                        template_threats.append(tagged)

            extracted_meta["chat_template_present"] = bool(templates)
            if templates:
                extracted_meta["chat_template_keys"] = sorted(templates)
                extracted_meta["chat_template_length"] = sum(
                    len(v) for v in templates.values()
                )
                extracted_meta["chat_template_sha256"] = template_digests[
                    sorted(templates)[0]
                ]
                extracted_meta["chat_template_digests"] = template_digests
            extracted_meta["chat_template_threats"] = template_threats

            meta["details"] = extracted_meta

            if template_threats:
                meta["risk_level"] = self._gguf_template_risk_label(template_threats)
            elif parsed["truncated"]:
                # The metadata block did not fit the window, so the chat
                # template may simply not have been reached. Reporting LOW here
                # would let a hostile template hide behind a large vocabulary
                # array; "we did not finish looking" is not "nothing is there".
                meta["risk_level"] = (
                    "MEDIUM (GGUF metadata incomplete: "
                    f"{parsed['pairs_read']}/{parsed['kv_count']} keys read)"
                )

        except Exception as e:
            meta['details']['error'] = str(e)
        finally:
            if local_path and f:
                try:
                    f.close()
                except Exception:
                    pass
            
        return meta

    @staticmethod
    def _brace_match(blob: bytes, start: int) -> bytes | None:
        """Return the JSON object beginning at ``start``, or None if unbalanced.

        String-aware: a ``{`` or ``}`` inside a JSON string literal is skipped,
        so a config that embeds braces in a layer name (or does so deliberately
        to break a naive matcher) still delimits correctly.
        """
        depth = 0
        in_string = False
        escaped = False
        for i in range(start, len(blob)):
            ch = blob[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == 0x5C:  # backslash
                    escaped = True
                elif ch == 0x22:  # closing quote
                    in_string = False
                continue
            if ch == 0x22:
                in_string = True
            elif ch == 0x7B:  # {
                depth += 1
            elif ch == 0x7D:  # }
                depth -= 1
                if depth == 0:
                    return blob[start:i + 1]
        return None

    @staticmethod
    def _recover_zip_members(blob: bytes, limit: int = 32) -> bytes:
        """Rebuild member contents from local headers alone.

        A `.keras` archive whose central directory is truncated or damaged is
        rejected by ``zipfile``, but its local file headers — and the member
        data behind them — are usually intact. Reading those directly means a
        wrecked container is not a way to hide a Lambda layer, whether the
        member was stored or deflated.

        Returns the concatenated recovered members, for signature scanning.
        """
        recovered = []
        offset = 0
        for _ in range(limit):
            offset = blob.find(b"PK\x03\x04", offset)
            if offset == -1:
                break
            header = blob[offset:offset + 30]
            if len(header) < 30:
                break
            try:
                method = struct.unpack("<H", header[8:10])[0]
                compressed_size = struct.unpack("<I", header[18:22])[0]
                name_len = struct.unpack("<H", header[26:28])[0]
                extra_len = struct.unpack("<H", header[28:30])[0]
            except struct.error:
                break

            start = offset + 30 + name_len + extra_len
            # A damaged header can carry a zero size; take what remains.
            end = start + compressed_size if compressed_size else len(blob)
            payload = blob[start:min(end, len(blob))]

            if method == zipfile.ZIP_STORED:
                recovered.append(payload)
            elif method == zipfile.ZIP_DEFLATED:
                try:
                    # -15 selects raw deflate: no wrapper, no checksum, so a
                    # damaged trailer does not prevent reading the front.
                    recovered.append(zlib.decompressobj(-15).decompress(payload))
                except zlib.error:
                    pass
            offset = start + max(compressed_size, 1)

        return b"".join(recovered)

    @staticmethod
    def _hdf5_signature_offset(blob: bytes) -> int | None:
        """Find the HDF5 superblock, which need not sit at offset zero.

        The format permits a *user block* before the superblock, whose size is
        512 bytes or any larger power of two. h5py opens such files normally, so
        requiring the signature at offset 0 would let a Keras model with a user
        block — Lambda layer and all — be dismissed as an unrecognized container.
        """
        offset = 0
        while offset < len(blob):
            if blob[offset:offset + len(HDF5_MAGIC)] == HDF5_MAGIC:
                return offset
            offset = 512 if offset == 0 else offset * 2
        return None

    def _extract_h5_config(self, blob: bytes) -> bytes | None:
        """Recover the `model_config` JSON from raw HDF5 bytes.

        HDF5 stores attribute values uncompressed and contiguous, so the JSON
        is located by finding the attribute name and brace-matching the first
        object that parses after it. Several candidates are tried because other
        attribute data can sit between the name and its value.
        """
        search_from = 0
        while True:
            attr_at = blob.find(KERAS_H5_CONFIG_ATTR, search_from)
            if attr_at == -1:
                return None
            cursor = attr_at
            for _ in range(5):
                brace_at = blob.find(b"{", cursor)
                if brace_at == -1:
                    break
                candidate = self._brace_match(blob, brace_at)
                if candidate is not None:
                    try:
                        if isinstance(json.loads(candidate), dict):
                            return candidate
                    except (ValueError, UnicodeDecodeError):
                        pass
                cursor = brace_at + 1
            search_from = attr_at + len(KERAS_H5_CONFIG_ATTR)

    @staticmethod
    def _extract_h5_keras_version(blob: bytes) -> str | None:
        """Read the `keras_version` attribute value, if it is present."""
        attr_at = blob.find(KERAS_H5_VERSION_ATTR)
        if attr_at == -1:
            return None
        window = blob[attr_at:attr_at + 128]
        match = re.search(rb"\d+\.\d+(?:\.\d+)?", window)
        return match.group(0).decode("ascii") if match else None

    @staticmethod
    def _keras_risk_label(threats: List[str], lambda_layers: List[str]) -> str:
        """Summarize Keras findings for the risk column.

        The full threat list stays in ``details``; this is the one-line version,
        so it names the Lambda layers (the part a user acts on) and counts the
        embedded code objects rather than pasting every JSON path into the
        terminal table. Must contain "CRITICAL" — that substring is what the
        CLI's ``--fail-on-risk`` exit-code check matches on.
        """
        parts = []
        named = list(dict.fromkeys(lambda_layers))  # de-duplicated, order kept
        if named:
            parts.append(f"Lambda layer(s): {', '.join(named)}")
        code_objects = sum(1 for t in threats if t.startswith("KERAS_MARSHALLED_CODE:"))
        if code_objects:
            parts.append(f"{code_objects} embedded code object(s)")
        serialized = sum(1 for t in threats if t.startswith("KERAS_SERIALIZED_LAMBDA:"))
        if serialized and not named:
            parts.append(f"{serialized} serialized callable(s)")
        detail = "; ".join(parts) if parts else "; ".join(threats)
        return f"CRITICAL (Keras Lambda Code Execution — {detail})"

    def _inspect_keras(self, source, name: str | None = None, is_remote: bool = False) -> Dict[str, Any]:
        """Scans a Keras model for Lambda-layer code execution.

        Handles both containers Keras writes: the newer `.keras` zip (config as
        a `config.json` member) and the legacy HDF5 `.h5` (config as the root
        group's `model_config` attribute). Neither path loads the model, and an
        embedded code object is identified from its header bytes without ever
        being unmarshalled.

        A container that cannot be parsed is still scanned: the raw bytes go
        through a signature check, so truncating or corrupting a file is not a
        way to hide a Lambda layer.
        """
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
        name = name or getattr(source, "name", "unknown")

        meta = {
            "name": name,
            "type": "machine-learning-model",
            "framework": "Keras",
            "risk_level": "LOW",
            "license": "Unknown",  # Keras containers carry no license metadata
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {},
        }

        f = None
        try:
            f = open(local_path, "rb") if local_path else source

            # A remote scan pays per byte, so it reads a smaller window.
            budget = KERAS_MAX_SCAN_BYTES if local_path else KERAS_MAX_REMOTE_SCAN_BYTES

            container = None
            config_bytes = None      # the config JSON, if we could isolate it
            fallback_bytes = b""     # what the signature scan reads if JSON fails
            keras_version = None
            truncated = False        # did the read stop at the budget?

            if zipfile.is_zipfile(f):
                container = "keras-zip"
                f.seek(0)
                with zipfile.ZipFile(f, "r") as z:
                    members = z.namelist()
                    meta["details"]["internal_files"] = len(members)
                    if "config.json" in members:
                        with z.open("config.json") as cfg:
                            config_bytes = cfg.read(budget)
                            fallback_bytes = config_bytes
                            truncated = len(config_bytes) >= budget
                    if "metadata.json" in members:
                        try:
                            with z.open("metadata.json") as md:
                                keras_version = json.loads(md.read(65536)).get("keras_version")
                        except Exception:
                            pass
            else:
                f.seek(0)
                blob = f.read(budget)
                fallback_bytes = blob
                truncated = len(blob) >= budget
                if self._hdf5_signature_offset(blob) is not None:
                    container = "hdf5"
                    config_bytes = self._extract_h5_config(blob)
                    keras_version = self._extract_h5_keras_version(blob)

            if container is None:
                # Not a readable ZIP and no HDF5 signature — but a damaged
                # archive lands here too, and a truncated `.keras` can still
                # carry an intact Lambda signature in its bytes. Refusing to
                # look would make corrupting the container an evasion.
                salvage = scan_keras_config_bytes(fallback_bytes)
                if not salvage and fallback_bytes.startswith(b"PK\x03\x04"):
                    # A damaged archive: its directory is unusable but the
                    # member data behind the local headers usually is not.
                    salvage = scan_keras_config_bytes(
                        self._recover_zip_members(fallback_bytes)
                    )
                meta["details"]["container"] = None
                meta["details"]["config_found"] = bool(salvage)
                meta["details"]["config_parsed"] = False
                meta["details"]["threats"] = salvage
                meta["details"]["lambda_layers"] = [
                    t.split(": ", 1)[1] for t in salvage if t.startswith("KERAS_LAMBDA:")
                ]
                if salvage:
                    meta["risk_level"] = self._keras_risk_label(
                        salvage, meta["details"]["lambda_layers"]
                    )
                else:
                    # Same consequence-free-UNKNOWN fix as GGUF above.
                    return self._finalize_inspection(
                        meta, local_path or name,
                        self._lfs_pointer_verdict(self._peek_head(source, local_path))
                        or (
                            "UnrecognizedFormat",
                            "not a recognized Keras container — no HDF5 or zip "
                            "signature found",
                        ),
                    )
                return meta

            parsed = None
            if config_bytes:
                try:
                    parsed = json.loads(config_bytes)
                except (ValueError, UnicodeDecodeError):
                    parsed = None

            if parsed is not None:
                threats = scan_keras_config(parsed)
                config_parsed = True
            else:
                # No usable JSON — fall back to the coarse signature scan
                # rather than declining to report on a file we can't fully read.
                threats = scan_keras_config_bytes(fallback_bytes)
                config_parsed = False

            layer_count = None
            if isinstance(parsed, dict):
                layers = (parsed.get("config") or {}).get("layers")
                if isinstance(layers, list):
                    layer_count = len(layers)
                keras_version = keras_version or parsed.get("keras_version")

            lambda_layers = [
                t.split(": ", 1)[1] for t in threats if t.startswith("KERAS_LAMBDA:")
            ]

            meta["details"].update({
                "container": container,
                "config_found": parsed is not None or bool(threats),
                "config_parsed": config_parsed,
                "threats": threats,
                "lambda_layers": lambda_layers,
                "layer_count": layer_count,
                "keras_version": keras_version,
                "truncated": truncated,
            })

            if threats:
                meta["risk_level"] = self._keras_risk_label(threats, lambda_layers)
            elif truncated:
                # The config did not fit the read window, so a Lambda layer
                # after the cut would not have been seen. Padding a config with
                # harmless layers is cheap, and the archive stays small and
                # loadable — so "nothing found" here is not a clean bill.
                meta["risk_level"] = (
                    "MEDIUM (Keras config incomplete: read limit reached)"
                )
            elif parsed is None:
                meta["risk_level"] = "LOW"
        except Exception as e:
            meta["error"] = str(e)
        finally:
            if local_path and f:
                try:
                    f.close()
                except Exception:
                    pass
        return meta

    @staticmethod
    def _parse_onnx_model(blob: bytes) -> Dict[str, Any]:
        """Walk a serialized ONNX ModelProto into a plain dict.

        Structure only — the security judgement lives in ``scan_onnx_model``.
        The walk is total: a field that is absent, empty or truncated yields
        ``None`` or an empty list rather than raising, because the input is an
        untrusted file that may well be none of the things it claims to be.
        """
        model = pb.parse_message(blob)

        opsets = []
        for entry in pb.get_messages(model, _ONNX_MODEL_OPSET_IMPORT):
            opsets.append({
                "domain": pb.get_str(entry, _ONNX_OPSET_DOMAIN) or "",
                "version": pb.get_int(entry, _ONNX_OPSET_VERSION),
            })

        graph_name = None
        op_types: List[str] = []
        custom_ops: List[Dict[str, Any]] = []
        external_data: List[Dict[str, Any]] = []
        node_count = 0

        # `If`, `Loop` and `Scan` carry whole GraphProtos in their node
        # attributes, and those subgraphs execute. A walk covering only the top
        # level would miss a custom operator or an escaping external-data path
        # hidden one branch down.
        acc: Dict[str, Any] = {
            "op_types": op_types,
            "custom_ops": custom_ops,
            "external_data": external_data,
            "nodes": 0,
            "subgraphs": 0,
        }

        graph_blob = pb.get_bytes(model, _ONNX_MODEL_GRAPH)
        if graph_blob:
            graph = pb.parse_message(graph_blob)
            graph_name = pb.get_str(graph, _ONNX_GRAPH_NAME)
            DeepScanner._walk_onnx_graph_message(graph, acc, 0)
        node_count = acc["nodes"]
        subgraph_count = acc["subgraphs"]

        return {
            "subgraph_count": subgraph_count,
            "ir_version": pb.get_int(model, _ONNX_MODEL_IR_VERSION),
            "producer_name": pb.get_str(model, _ONNX_MODEL_PRODUCER_NAME),
            "producer_version": pb.get_str(model, _ONNX_MODEL_PRODUCER_VERSION),
            "model_domain": pb.get_str(model, _ONNX_MODEL_DOMAIN),
            "model_version": pb.get_int(model, _ONNX_MODEL_VERSION),
            "graph_name": graph_name,
            "opsets": opsets,
            "op_types": op_types,
            "custom_ops": custom_ops,
            "external_data": external_data,
            "node_count": node_count,
        }

    def _parse_onnx_model_streamed(self, f, local_path: Path):
        """Re-walk a large ONNX file, seeking past bulk tensor payloads.

        Only sub-messages below ``ONNX_MAX_SUBMESSAGE_BYTES`` are read. That is
        safe for the questions being asked: a tensor that points at *external*
        data carries no inline payload and is therefore tiny, and nodes are
        small by construction. What gets skipped is inline weight data, which
        holds nothing this scan is looking for.

        Returns ``None`` if the file does not walk cleanly, so the caller keeps
        the buffered result rather than losing findings it already had.
        """
        try:
            size = local_path.stat().st_size

            def read_at(offset: int, count: int) -> bytes:
                f.seek(offset)
                return f.read(count)

            graph_range = None
            header_fields: Dict[int, List[Any]] = {}
            for fn, wt, off, length in pb.iter_stream_fields(read_at, 0, size):
                if fn == _ONNX_MODEL_GRAPH and wt == pb.WIRE_LENGTH_DELIMITED:
                    graph_range = (off, off + length)
                elif length <= ONNX_MAX_SUBMESSAGE_BYTES:
                    header_fields.setdefault(fn, []).append(
                        read_at(off, length) if wt == pb.WIRE_LENGTH_DELIMITED
                        else pb.read_varint(read_at(off, length), 0)[0]
                    )
            if graph_range is None:
                return None

            acc: Dict[str, Any] = {
                "op_types": [],
                "custom_ops": [],
                "external_data": [],
                "nodes": 0,
                "subgraphs": 0,
            }
            graph_name = None

            for fn, wt, off, length in pb.iter_stream_fields(read_at, *graph_range):
                if wt != pb.WIRE_LENGTH_DELIMITED:
                    continue
                if fn == _ONNX_GRAPH_NAME and graph_name is None:
                    graph_name = read_at(off, length).decode("utf-8", "replace")
                elif fn == _ONNX_GRAPH_NODE and length <= ONNX_MAX_SUBMESSAGE_BYTES:
                    acc["nodes"] += 1
                    node = pb.parse_message(read_at(off, length))
                    op_type = pb.get_str(node, _ONNX_NODE_OP_TYPE)
                    domain = pb.get_str(node, _ONNX_NODE_DOMAIN) or ""
                    if (op_type and op_type not in acc["op_types"]
                            and len(acc["op_types"]) < ONNX_MAX_OP_TYPES):
                        acc["op_types"].append(op_type)
                    if onnx_domain_is_custom(domain):
                        acc["custom_ops"].append({"op_type": op_type, "domain": domain})
                    self._collect_onnx_node_payloads(node, acc, 0)
                elif fn == _ONNX_GRAPH_INITIALIZER and length <= ONNX_MAX_SUBMESSAGE_BYTES:
                    # A tensor with external data has no inline payload, so
                    # anything large here is weights and can be stepped over.
                    self._collect_onnx_external(
                        pb.parse_message(read_at(off, length)), acc["external_data"]
                    )

            op_types = acc["op_types"]
            custom_ops = acc["custom_ops"]
            external_data = acc["external_data"]
            counters = {"nodes": acc["nodes"], "subgraphs": acc["subgraphs"]}

            model = pb.parse_message(read_at(0, min(size, 4096)))
            return {
                "ir_version": pb.get_int(model, _ONNX_MODEL_IR_VERSION),
                "producer_name": pb.get_str(model, _ONNX_MODEL_PRODUCER_NAME),
                "producer_version": pb.get_str(model, _ONNX_MODEL_PRODUCER_VERSION),
                "model_domain": pb.get_str(model, _ONNX_MODEL_DOMAIN),
                "model_version": pb.get_int(model, _ONNX_MODEL_VERSION),
                "graph_name": graph_name,
                "opsets": [
                    {
                        "domain": pb.get_str(e, _ONNX_OPSET_DOMAIN) or "",
                        "version": pb.get_int(e, _ONNX_OPSET_VERSION),
                    }
                    for e in pb.get_messages(model, _ONNX_MODEL_OPSET_IMPORT)
                ],
                "op_types": op_types,
                "custom_ops": custom_ops,
                "external_data": external_data,
                "node_count": counters["nodes"],
                "subgraph_count": counters["subgraphs"],
            }
        except Exception:
            return None

    @staticmethod
    def _collect_onnx_external(tensor, external_data: List[Dict[str, Any]]) -> None:
        if pb.get_int(tensor, _ONNX_TENSOR_DATA_LOCATION) != _ONNX_DATA_LOCATION_EXTERNAL:
            return
        if len(external_data) >= ONNX_MAX_EXTERNAL_ENTRIES:
            return
        entry: Dict[str, Any] = {"tensor": pb.get_str(tensor, _ONNX_TENSOR_NAME)}
        for kv in pb.get_messages(tensor, _ONNX_TENSOR_EXTERNAL_DATA):
            key = pb.get_str(kv, _ONNX_STRING_ENTRY_KEY)
            if key:
                entry[key] = pb.get_str(kv, _ONNX_STRING_ENTRY_VALUE)
        external_data.append(entry)

    @classmethod
    def _collect_onnx_node_payloads(cls, node, acc: Dict[str, Any], depth: int) -> None:
        """Inspect a node's attributes: nested graphs, and tensors."""
        for attribute in pb.get_messages(node, _ONNX_NODE_ATTRIBUTE):
            for field in (_ONNX_ATTRIBUTE_GRAPH, _ONNX_ATTRIBUTE_GRAPHS):
                for nested in attribute.get(field, []):
                    if isinstance(nested, bytes):
                        acc["subgraphs"] += 1
                        cls._walk_onnx_graph_message(
                            pb.parse_message(nested), acc, depth + 1
                        )
            for field in (_ONNX_ATTRIBUTE_TENSOR, _ONNX_ATTRIBUTE_TENSORS):
                for blob_bytes in attribute.get(field, []):
                    if isinstance(blob_bytes, bytes):
                        cls._collect_onnx_external(
                            pb.parse_message(blob_bytes), acc["external_data"]
                        )

    @classmethod
    def _walk_onnx_graph_message(cls, graph, acc: Dict[str, Any], depth: int) -> None:
        """Walk a buffered graph message, recursing into nested graphs."""
        if depth > ONNX_MAX_GRAPH_DEPTH:
            return
        for node in pb.get_messages(graph, _ONNX_GRAPH_NODE):
            acc["nodes"] += 1
            op_type = pb.get_str(node, _ONNX_NODE_OP_TYPE)
            domain = pb.get_str(node, _ONNX_NODE_DOMAIN) or ""
            if (op_type and op_type not in acc["op_types"]
                    and len(acc["op_types"]) < ONNX_MAX_OP_TYPES):
                acc["op_types"].append(op_type)
            if onnx_domain_is_custom(domain):
                acc["custom_ops"].append({"op_type": op_type, "domain": domain})
            cls._collect_onnx_node_payloads(node, acc, depth)
        for tensor in pb.get_messages(graph, _ONNX_GRAPH_INITIALIZER):
            cls._collect_onnx_external(tensor, acc["external_data"])

    @staticmethod
    def _onnx_risk_label(threats: List[str]) -> str:
        """Map ONNX findings to a risk label.

        Only an external-data path that leaves the model directory is CRITICAL:
        that one turns loading the model into a read of a file the author chose.
        A custom operator, or external data that stays put, is a MEDIUM — real
        signal, but it needs something else (a registered op library, a swapped
        weights file) before it becomes an attack.

        The substring in the returned label is what the CLI's exit-code check
        reads, so the wording is load-bearing: "CRITICAL" exits 2, "MEDIUM"
        does not. ("HIGH" is deliberately unused — it is not one of the levels
        the exit-code mapping recognises.)
        """
        escapes = [t for t in threats if t.startswith("ONNX_EXTERNAL_DATA_ESCAPE:")]
        if escapes:
            paths = ", ".join(t.split(": ", 1)[1] for t in escapes)
            return f"CRITICAL (ONNX External Data Escapes Model Directory: {paths})"

        custom = sum(1 for t in threats if t.startswith("ONNX_CUSTOM_OP:"))
        external = sum(1 for t in threats if t.startswith("ONNX_EXTERNAL_DATA:"))
        parts = []
        if custom:
            parts.append(f"{custom} custom operator(s)")
        if external:
            parts.append(f"{external} external tensor(s)")
        if parts:
            return f"MEDIUM (ONNX: {'; '.join(parts)})"
        return "LOW"

    def _inspect_onnx(self, source, name: str | None = None, is_remote: bool = False) -> Dict[str, Any]:
        """Statically inspects an ONNX model's protobuf structure.

        No ONNX runtime is loaded and the graph is never executed — the file is
        walked as protobuf to recover its metadata and to surface two signals:
        operators outside the standard domains, and tensors stored outside the
        model file. Only the head of the file is read, so a multi-gigabyte model
        costs the same as a small one.
        """
        local_path = None
        if isinstance(source, (str, Path)):
            local_path = Path(source)
            name = name or local_path.name
            is_remote = False
        name = name or getattr(source, "name", "unknown")

        meta = {
            "name": name,
            "type": "machine-learning-model",
            "framework": "ONNX",
            "risk_level": "LOW",
            "license": "Unknown",  # ONNX has no standard license field
            "legal_status": "UNKNOWN",
            "hash": "remote_unhashed" if is_remote else self._calculate_hash(local_path),
            "details": {},
        }

        f = None
        onnx_unreadable: tuple[str, str] | None = None
        try:
            f = open(local_path, "rb") if local_path else source
            budget = ONNX_MAX_SCAN_BYTES if local_path else ONNX_MAX_REMOTE_SCAN_BYTES
            f.seek(0)
            blob = f.read(budget)

            parsed = self._parse_onnx_model(blob)

            # ONNX stores weights inline, so a real model is far larger than any
            # window worth buffering — and a single big tensor early in the
            # graph would otherwise hide every external-data entry behind it.
            # For a local file, seeking is free, so the graph is re-walked by
            # stepping over bulk payloads instead of reading them.
            truncated = len(blob) >= budget
            if truncated and local_path is not None:
                streamed = self._parse_onnx_model_streamed(f, local_path)
                if streamed is not None:
                    parsed = streamed
                    truncated = False

            threats = scan_onnx_model(parsed)

            # A .onnx file has no magic number, so "did this parse as ONNX?" is
            # judged by whether the walk recovered anything a ModelProto has.
            looks_like_onnx = any((
                parsed["ir_version"] is not None,
                parsed["producer_name"],
                parsed["graph_name"],
                parsed["opsets"],
                parsed["node_count"],
            ))

            meta["details"] = {
                "ir_version": parsed["ir_version"],
                "producer_name": parsed["producer_name"],
                "producer_version": parsed["producer_version"],
                "graph_name": parsed["graph_name"],
                "opsets": parsed["opsets"],
                "op_types": parsed["op_types"],
                "custom_ops": parsed["custom_ops"],
                "external_data": parsed["external_data"],
                "node_count": parsed["node_count"],
                "subgraph_count": parsed.get("subgraph_count", 0),
                "threats": threats,
                "parsed": looks_like_onnx,
                "truncated": len(blob) >= budget,
            }

            if not looks_like_onnx:
                # Same consequence-free-UNKNOWN fix as GGUF/Keras.
                onnx_unreadable = self._lfs_pointer_verdict(blob) or (
                    "UnrecognizedFormat",
                    "not a parseable ONNX model — the bytes do not "
                    "deserialize as a ModelProto",
                )
            else:
                meta["risk_level"] = self._onnx_risk_label(threats)
        except Exception as e:
            meta["error"] = str(e)
        finally:
            if local_path and f:
                try:
                    f.close()
                except Exception:
                    pass
        return self._finalize_inspection(meta, local_path or name, onnx_unreadable)

    def _parse_requirements(self, path: Path):
        try:
            req_file = requirements_limits.parse_file(path)
            # A rejected line contributes no dependency. Only its number is
            # kept: the text, and the parser's message quoting it, is untrusted
            # and can hold a URL's credentials. An IncorrectRequirementLine is
            # a remark on an option line that was read, so nothing is missing.
            rejected = [
                line.line_number for line in req_file.invalid_lines
                if not isinstance(line, IncorrectRequirementLine)
            ]
            if rejected:
                self.unparsed_requirements.append(
                    {"file": str(path), "lines": rejected}
                )
            unnamed = [
                req.line_number for req in req_file.requirements
                if not req.name and not _OWN_PROJECT_LINE.fullmatch(req.line)
            ]
            if unnamed:
                self.unnamed_requirements.append(
                    {"file": str(path), "lines": unnamed}
                )
            for req in req_file.requirements:
                if req.name:
                    specs = list(req.specifier) if req.specifier else []
                    # Only a single `==`/`===` without a wildcard names the
                    # version actually installed. A range such as `>=2.0`
                    # names no version at all, so it is kept as `specifier`
                    # rather than having its bound recorded as the version.
                    pinned = (
                        len(specs) == 1
                        and specs[0].operator in ("==", "===")
                        and "*" not in specs[0].version
                    )
                    dep = {
                        "name": req.name,
                        "version": specs[0].version if pinned else "unknown",
                        "type": "library",
                        "pinned": pinned,
                    }
                    if specs and not pinned:
                        dep["specifier"] = str(req.specifier)
                    self.dependencies.append(dep)
        except Exception as e:
            self.errors.append({"file": str(path), "error": str(e)})

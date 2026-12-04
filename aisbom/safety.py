import _compat_pickle
import base64
import binascii
import io
import json
import pickletools
import re
import sys
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple

# The "Blocklist" of dangerous modules and functions
# If a model tries to import these, it is trying to break out of the sandbox.
#
# The entries below the original six close the *indirect* paths: reaching an
# executable sink through a module nobody thinks to blocklist. A debugger's
# `run`, an event loop's subprocess transport and a package installer's entry
# point all execute attacker-chosen code just as surely as `os.system` does,
# and each has been used in a published picklescan bypass.
#
# Every addition was checked against the globals a genuine checkpoint carries —
# `torch._utils._rebuild_tensor_v2`, `torch.FloatStorage`,
# `torch.storage._load_from_bytes`, `collections.OrderedDict`,
# `numpy.core.multiarray._reconstruct`, `numpy.dtype`, `numpy.ndarray`,
# `builtins.complex` — because a scanner that flags ordinary models is a
# scanner people switch off, and that is a worse outcome than a missed case.
DANGEROUS_GLOBALS = {
    "os": {"system", "popen", "execl", "execvp", "execv", "execve", "spawnl", "spawnv"},
    "subprocess": {"Popen", "call", "check_call", "check_output", "run", "getoutput", "getstatusoutput"},
    # `vars`, `globals` and `locals` return a namespace that holds
    # `__builtins__`, so `operator.getitem` can fetch `eval` from it by key.
    "builtins": {
        "eval", "exec", "compile", "open", "__import__", "breakpoint", "input",
        "vars", "globals", "locals",
    },
    "posix": {"system", "popen", "execv", "spawnv"},
    "nt": {"system", "popen", "execv", "spawnv"},
    "webbrowser": {"open", "open_new", "open_new_tab", "get"},
    "socket": {"socket", "connect", "create_connection"},

    # Debugger gadgets. `Bdb.run` and friends compile and execute a string;
    # the debugger module itself is the "benign-looking" part.
    "bdb": {"Bdb", "run", "runeval", "runcall", "runctx"},
    "pdb": {"Pdb", "run", "runeval", "runcall", "set_trace", "post_mortem"},

    # Event-loop gadgets: the subprocess transports spawn a process, and the
    # loop's own run methods execute a supplied coroutine.
    "asyncio": {
        "create_subprocess_shell", "create_subprocess_exec", "run",
        "get_event_loop", "new_event_loop", "SelectorEventLoop",
    },
    "asyncio.unix_events": {
        "_UnixSubprocessTransport", "_UnixDefaultEventLoopPolicy", "SelectorEventLoop",
    },
    "asyncio.base_events": {"BaseEventLoop"},
    "asyncio.base_subprocess": {"BaseSubprocessTransport"},
    "asyncio.subprocess": {"create_subprocess_shell", "create_subprocess_exec"},
    "asyncio.events": {"get_event_loop", "new_event_loop"},

    # Package installation as code execution.
    "pip": {"main"},
    "pip._internal": {"main"},
    "pip._internal.cli.main": {"main"},
    "setuptools": {"setup"},

    # Terminal / process spawning.
    "pty": {"spawn", "fork", "openpty"},
    "platform": {"popen", "_syscmd_ver"},
    "multiprocessing": {"Process", "Pool"},

    # Import-mechanism abuse — the primitive a shadowing attack needs before it
    # can make an allowlisted name resolve somewhere else.
    "importlib": {"import_module", "reload", "__import__"},
    "importlib.util": {"spec_from_file_location", "module_from_spec"},
    "importlib.machinery": {"SourceFileLoader", "ExtensionFileLoader"},
    "imp": {"load_source", "load_module", "load_dynamic", "load_compiled"},
    "runpy": {"run_path", "run_module", "_run_code", "_run_module_code"},
    "pkgutil": {"get_loader", "find_loader"},
    "sys": {"modules", "settrace", "setprofile", "_getframe", "exit"},

    # Interactive interpretation and timing helpers that take code as a string.
    "code": {"interact", "InteractiveInterpreter", "InteractiveConsole", "compile_command"},
    "codeop": {"compile_command", "Compile", "CommandCompiler"},
    "timeit": {"timeit", "repeat", "Timer"},
    "cProfile": {"run", "runctx", "Profile"},
    "profile": {"run", "runctx", "Profile"},

    # Native code loading.
    "ctypes": {"CDLL", "cdll", "WinDLL", "windll", "PyDLL", "LibraryLoader", "CFUNCTYPE"},

    # dill extends pickle to serialize things pickle cannot: functions, lambdas,
    # classes defined at the prompt. It does that by putting a *marshalled code
    # object* in the stream and rebuilding it on load — the same construct that
    # makes a Keras `Lambda` layer an execution vector, and executable without
    # any further precondition. The names below are the ones that reconstruct or
    # import code.
    #
    # `_create_type`, `_load_type` and `_create_array` are deliberately absent:
    # they name a type or rebuild an array and execute nothing on their own. A
    # dill file holding only data emits none of these entries at all, which is
    # what keeps an ordinary `.dill` scanning clean.
    "dill._dill": {"_create_function", "_create_code", "_import_module", "_get_attr"},
    "dill": {"loads", "load"},
}

# Callable-construction helpers that are genuinely dual-use. `methodcaller` and
# `attrgetter` build a callable from a *name given as a string*, so
# `methodcaller("system")` reaches a sink without ever naming it as a global —
# but `attrgetter("name")` is an ordinary helper that real code serializes.
#
# Listing them unconditionally would flag every checkpoint that stores one, so
# the argument decides: these are reported only when the name they fetch is
# itself an execution sink or an introspection primitive. `functools.reduce` is
# deliberately absent — the dangerous callable it is handed appears as its own
# global and is caught on its own merits.
DUAL_USE_CONSTRUCTORS = {
    ("operator", "methodcaller"),
    ("operator", "attrgetter"),
    ("_operator", "methodcaller"),
    ("_operator", "attrgetter"),
}

# `getattr(obj, name)` fetches an attribute by a name given as a string, as
# `attrgetter` does, but the name is its second argument. Python writes it for
# every pickled bound method, so it is judged by that name, never listed as a
# sink. Both spellings: protocols below 3 write `__builtin__`.
ATTRIBUTE_GETTERS = {
    ("builtins", "getattr"),
    ("__builtin__", "getattr"),
}

# Introspection primitives that make an attribute fetch an escape chain.
_ESCAPE_ATTRIBUTE_NAMES = {
    "__class__", "__bases__", "__base__", "__mro__", "__subclasses__",
    "__globals__", "__builtins__", "__import__", "__init__", "__code__",
    "__reduce__", "__getattribute__", "__dict__", "__func__", "__self__",
    "__module__", "__loader__", "__spec__",
}

# Modules whose *whole family* is dangerous: a dotted submodule inherits the
# parent's entry, so `asyncio.unix_events.X` is judged against `asyncio` too.
# Without this a new submodule name sidesteps the table by not being listed.
DANGEROUS_MODULE_FAMILIES = ("asyncio", "importlib", "pip", "ctypes", "multiprocessing")

# Attribute names that execute something, whatever module they are reached
# through. This is the generalization of the table above: it catches the next
# "benign module, dangerous method" pair without waiting for it to be listed.
#
# Matched exactly, never as a substring — `torch.storage._load_from_bytes` must
# not match `load`, and it does not.
EXECUTION_ATTRIBUTE_NAMES = {
    "system", "popen", "spawn", "spawnl", "spawnv", "fork", "forkpty",
    "exec", "execv", "execl", "execfile", "eval", "compile",
    "run", "runeval", "runcall", "runctx", "run_path", "run_module",
    "call", "check_call", "check_output", "getoutput", "getstatusoutput",
    "Popen", "check_response",
    "import_module", "__import__", "load_module", "load_source", "load_dynamic",
    "interact", "compile_command",
}

# Strict allowlist mode: only these modules/functions are permitted
SAFE_MODULES = {
    "torch",
    "numpy",
    "collections",
    "builtins",
    "copyreg",
    "__builtin__",
    "typing",
    "datetime",
    # Expanded Safe List
    "pathlib",
    "posixpath",
    "ntpath",
    "re",
    "copy",
    "functools",
    "operator",
    "warnings",
    "contextlib",
    "abc",
    "enum",
    "dataclasses",
    "types",
    "_operator",
    "complex",
    # Ordinary value types that turn up in model metadata and configs. Strict
    # mode flagged these before, purely for being unrecognized; none of them
    # carries an execution-shaped attribute, and the attribute check above
    # still governs them.
    "decimal",
    "fractions",
    "uuid",
    "numbers",
    "array",
    "struct",
    "math",
    "itertools",
    "string",
    # Serialization wrappers whose own globals are structural, not executable.
    # A joblib file records its arrays through `joblib.numpy_pickle`, and a dill
    # file records types through `dill._dill`; strict mode flagged both purely
    # for being unrecognized, which made every benign artifact in those formats
    # unscannable in the mode that is supposed to be the careful one.
    #
    # Scoped precisely: `joblib.numpy_pickle`, not `joblib`, so `joblib.parallel`
    # and anything else in the package stays unknown and stays flagged. `dill`
    # is allowlisted as a package, but the DANGEROUS_GLOBALS entries above are
    # checked first and still win — an allowlisted module cannot launder a sink.
    "joblib.numpy_pickle",
    "dill",
}

SAFE_BUILTINS = {
    "getattr", "setattr", "bytearray", "dict", "list", "set", "tuple",
    # Expanded Builtins
    "slice", "frozenset", "range", "complex",
    "bool", "int", "float", "str", "bytes", "object",
}

def _module_roots(module: str):
    """Yield a dotted module and each of its ancestors, longest first.

    ``asyncio.unix_events`` yields ``asyncio.unix_events`` then ``asyncio``, so
    a rule written against a package also governs its submodules.
    """
    parts = (module or "").split(".")
    for cut in range(len(parts), 0, -1):
        yield ".".join(parts[:cut])


def is_dangerous_global(module: str, name: str) -> bool:
    """True if ``module.name`` is a known execution sink, direct or indirect.

    Checks the exact pair, then the module's ancestors for the families where a
    submodule inherits the parent's entry, then the attribute name on its own —
    so a sink reached through an unlisted submodule is still caught.
    """
    if not module or not name:
        return False

    for candidate in _module_roots(module):
        listed = DANGEROUS_GLOBALS.get(candidate)
        if listed and name in listed:
            return True
        # For a dangerous family, any attribute that executes something counts,
        # even one nobody has enumerated yet.
        if candidate in DANGEROUS_MODULE_FAMILIES and name in EXECUTION_ATTRIBUTE_NAMES:
            return True

    return False


def _is_safe_import(module: str, name: str) -> bool:
    """Validate an import against strict (allowlist) mode.

    Strict mode answers "is this recognized as safe", but a name being reached
    through a recognized module is not enough on its own: the attribute has to
    be innocuous too. An allowlisted package with an execution-shaped attribute
    (`.run`, `.system`, `.popen`) is exactly the "benign prefix" shape this is
    meant to close, so that check runs before the module allowlist.
    """
    if not module:
        return False

    # 0. A known sink is never safe, whatever its module looks like.
    if is_dangerous_global(module, name):
        return False

    # 1. An execution-shaped attribute is not safe even on an allowlisted
    #    module. Builtins are exempted here because SAFE_BUILTINS is an explicit
    #    allowlist of names, checked below, and it is narrower than this rule.
    if module not in ("builtins", "__builtin__") and name in EXECUTION_ATTRIBUTE_NAMES:
        return False

    # 2. Exact-match safe modules, and their submodules. Real checkpoints carry
    #    globals like `torch.nn.modules.linear.Linear` and
    #    `numpy.core.multiarray._reconstruct`, so submodules of an allowlisted
    #    package have to be permitted — with step 1 above as the guard rail.
    for candidate in _module_roots(module):
        if candidate in SAFE_MODULES:
            if candidate in ("builtins", "__builtin__"):
                return name in SAFE_BUILTINS
            return True

    # 3. Codecs (explicitly allow encode/decode only).
    if module == "_codecs" and name in ("encode", "decode"):
        return True

    return False

def dual_use_argument_is_dangerous(argument) -> bool:
    """True if a name handed to `attrgetter`/`methodcaller` reaches a sink.

    ``methodcaller("upper")`` builds an ordinary callable; ``methodcaller(
    "system")`` builds one that runs a command. Dotted forms count too, since
    ``attrgetter("__class__.__mro__")`` walks the chain in a single call.
    """
    if not isinstance(argument, str) or not argument:
        return False
    for part in argument.split("."):
        if part in EXECUTION_ATTRIBUTE_NAMES or part in _ESCAPE_ATTRIBUTE_NAMES:
            return True
    return False

# A legacy `torch.save` file is several pickles laid end to end, so a scan that
# stops at the first STOP never reaches the object.
#
# Walking them needs a work limit, because the smallest valid pickle is two
# bytes (`N.`) and a 10MB file of them would otherwise mean five million
# disassembly calls — seconds of CPU per file, multiplied across a directory.
#
# But a silent limit is itself an evasion: pad a file with that many trivial
# pickles and the payload sits past the last stream examined, while the file is
# reported as though fully scanned. So the limit is generous — five orders of
# magnitude above the five streams a real legacy checkpoint carries — and
# reaching it is *reported*, never silently swallowed. "We stopped looking" and
# "there is nothing there" are different answers.
PICKLE_MAX_STREAMS = 50_000

# Emitted when the walk stops with bytes still unexamined. Callers must treat a
# result carrying this as "not fully scanned" rather than as a clean bill.
PICKLE_SCAN_INCOMPLETE = "PICKLE_SCAN_INCOMPLETE"

# Reported when an import's module or name, or the name handed to `getattr` or
# a dual-use constructor, is the result of a call made during the load. No
# ordinary pickler writes one: names are spelled out, or fetched from the memo.
UNRESOLVED_IMPORT = "UNRESOLVED_IMPORT"


def _resolved_import(module: str, name: str, protocol: int) -> Tuple[str, str]:
    """The import the unpickler makes when a pickle names ``module.name``.

    Below protocol 3 it rewrites Python 2 names to their Python 3 equivalents,
    so ``__builtin__.eval`` and ``commands.getoutput`` are real imports. The
    tables are the interpreter's own.
    """
    if protocol >= 3:
        return module, name
    renamed = _compat_pickle.NAME_MAPPING.get((module, name))
    if renamed:
        return renamed
    return _compat_pickle.IMPORT_MAPPING.get(module, module), name


def _path_steps(module: str, name: str):
    """Yield ``(owner, attribute)`` for each step of a dotted import.

    From protocol 4 the unpickler resolves ``posixpath`` / ``os.system`` one
    attribute at a time, and an attribute can be another module. What each step
    reaches can't be known without importing it, so the owner is taken to be
    whatever the path calls it. Underscores are dropped because modules import
    others as ``_os``, and because ``__builtins__`` is one.
    """
    parts = name.split(".")[:_MAX_PATH_STEPS]
    roots = _sink_roots()
    # Where a module that matters could begin. Usually nowhere, and then there
    # is nothing to judge.
    plain = [part.strip("_") for part in parts]
    # `enum` and `dill` import builtins under these names.
    plain = ["builtins" if part in ("bltns", "builtin") else part for part in plain]
    begins = [at for at, part in enumerate(plain) if part in roots]
    if module.partition(".")[0].strip("_") in roots:
        yield module, parts[0]
        owner = module
        for at in range(1, len(parts)):
            owner = f"{owner}.{parts[at - 1]}"
            yield owner, parts[at]
    for first in begins:
        owner = plain[first]
        for at in range(first + 1, len(parts)):
            yield owner, parts[at]
            owner = f"{owner}.{plain[at]}"


@lru_cache(maxsize=1)
def _sink_roots() -> frozenset:
    """The top-level packages that hold a sink or a dual-use constructor."""
    return frozenset(
        module.partition(".")[0].strip("_")
        for module in {*DANGEROUS_GLOBALS, *DANGEROUS_MODULE_FAMILIES,
                       *(owner for owner, _ in DUAL_USE_CONSTRUCTORS)}
    )


# Steps of one path that are judged. A real path has two or three.
_MAX_PATH_STEPS = 8


def _is_path(name: str, protocol: int) -> bool:
    return protocol >= 4 and "." in name


def _reaches_a_namespace(name: str, protocol: int) -> bool:
    """True if an import hands over a namespace that holds the builtins.

    `operator.getitem` on ``functools.__builtins__`` is `eval`, with no sink
    named anywhere. A bare ``__dict__`` is left to `_is_module_dict`.
    """
    if not _is_path(name, protocol):
        return name in ("__builtins__", "__globals__")
    return not {"__builtins__", "__globals__", "__dict__"}.isdisjoint(name.split("."))


def _is_module_dict(name: str) -> bool:
    """True for a module's ``__dict__``, which dill writes to save one.

    Getting anything out of it takes a call, so that is what decides.
    """
    return name == "__dict__"


def _imports_a_sink(module: str, name: str, protocol: int) -> bool:
    """`is_dangerous_global`, for the name as written and as it is resolved."""
    if is_dangerous_global(module, name) or _reaches_a_namespace(name, protocol):
        return True
    if _is_path(name, protocol):
        # A path too long to judge in full is not a name any pickler writes.
        return name.count(".") >= _MAX_PATH_STEPS or any(
            is_dangerous_global(*step) for step in _path_steps(module, name)
        )
    return is_dangerous_global(*_resolved_import(module, name, protocol))


def _dual_use_import(module: str, name: str, protocol: int) -> bool:
    """True if an import reaches one of the dual-use constructors."""
    if (module, name) in DUAL_USE_CONSTRUCTORS:
        return True
    return _is_path(name, protocol) and any(
        step in DUAL_USE_CONSTRUCTORS for step in _path_steps(module, name)
    )


def _path_leaves_the_allowlist(name: str) -> bool:
    """True if a dotted name runs something, or passes through another module.

    Strict mode's question for protocol 4 and up. ``posixpath`` is allowlisted,
    but ``os.remove`` reached through it is `os`.
    """
    parts = name.split(".")
    if len(parts) > _MAX_PATH_STEPS or not EXECUTION_ATTRIBUTE_NAMES.isdisjoint(parts):
        return True
    for part in parts[:-1]:
        for owner in (part, part.strip("_")):
            # `time` is also a class of `datetime`, and runs nothing either way.
            if (owner in sys.stdlib_module_names and owner not in SAFE_MODULES
                    and owner != "time"):
                return True
    return False


# Protocol to assume for bytes whose header is out of reach: the one that
# rewrites names, so that a rewritten sink is not missed.
_UNKNOWN_PROTOCOL = 0


def _pushes_str(opcode_name: str) -> bool:
    """True for an opcode that pushes a `str`.

    The last three are the Python 2 spellings, which the unpickler decodes.
    """
    return opcode_name in (
        "SHORT_BINUNICODE", "UNICODE", "BINUNICODE", "BINUNICODE8",
        "STRING", "BINSTRING", "SHORT_BINSTRING",
    )


class _Opaque:
    """A value on the simulated stack that matters for what is inside it.

    ``import_`` is the ``(module, name)`` it was imported by. ``sink`` is the
    first sink-shaped string in it, settled when the value is built so that a
    deeply shared tuple is never walked. ``items`` holds a short tuple's own
    values, which is all a call's arguments need. ``wraps`` is set on a
    `functools.partial`: the constructor it wraps, or None, and the arguments
    given so far.
    """

    __slots__ = ("import_", "sink", "items", "wraps")

    def __init__(self, import_=None, sink=None, items=None, wraps=None):
        self.import_ = import_
        self.sink = sink
        self.items = items
        self.wraps = wraps


class _Computed:
    """A value made by a call during the load, so what it holds is unknown."""

    __slots__ = ()


_COMPUTED = _Computed()

# Shared by every EMPTY_TUPLE: nothing ever changes an empty tuple.
_EMPTY_TUPLE = _Opaque(items=())

def _newobj_result(cls) -> Any:
    """What NEWOBJ leaves on the stack: `_COMPUTED`, or None for an ordinary object.

    NEWOBJ calls ``cls.__new__(cls, ...)``, and an unpickler takes an import
    name only if it is exactly a `str`. For most classes that call builds an
    instance of the class, which can never be a name. joblib 1.5 and later
    rely on that: they memoize such a wrapper and then, in a second pickle read
    with a fresh memo, reuse its slot number for a module name.

    Not every class does, though. `ast.Index.__new__` hands back its argument,
    so ``NEWOBJ(ast.Index, ("posix",))`` is the string ``"posix"``. So only a
    class from strict mode's allowlist counts as building an ordinary object,
    and not `str` or an alias of it. Those modules hold no class whose
    `__new__` returns a plain string. A dotted name could lead anywhere, so it
    counts as unknown. REDUCE, OBJ and INST keep `_COMPUTED`, because they call
    whatever they are given, and a function can return a string.
    """
    imported = cls.import_ if isinstance(cls, _Opaque) else None
    if not imported or not all(imported) or "." in imported[1]:
        return _COMPUTED
    # Python 2's `unicode` is read as `str`.
    if imported in {("builtins", "str"), ("__builtin__", "str"), ("__builtin__", "unicode"),
                    ("typing", "Text")}:
        return _COMPUTED
    if not _is_safe_import(*imported):
        return _COMPUTED
    return None

# The longest tuple whose values are kept: a call's arguments, and the
# four-field state Python writes for a `functools.partial`.
_KEPT_TUPLE = 4

_PARTIAL = ("functools", "partial")

# Arguments kept for a partial that wraps a constructor worth judging. A real
# one holds one or two; past this, a call through it is reported unexamined.
_KEPT_PARTIAL_ARGS = 8

# `getattr` on an import is judged as the dotted import it amounts to, which is
# how protocol 4 and later resolve names.
_PATH_PROTOCOL = 4

# Names that reach a namespace or a class's internals, whatever `getattr` is
# given. The escape names left out are what Python writes when it pickles a
# class's own functions below protocol 4 (`getattr(Cls, "__init__")`), and
# reach nothing further without another lookup that is judged in its turn.
_GETATTR_WALKS = frozenset(_ESCAPE_ATTRIBUTE_NAMES - {
    "__init__", "__reduce__", "__getattribute__", "__func__", "__self__", "__module__",
})


def _sink_inside(values) -> Optional[str]:
    """The first sink-shaped string among stack values, or inside one."""
    for value in values:
        if isinstance(value, _Opaque):
            if value.sink is not None:
                return value.sink
        elif dual_use_argument_is_dangerous(value):
            return value
    return None


# How the walk handles an opcode. Small integers, because every opcode of every
# file is dispatched on one.
(_OP_PUSH, _OP_NOTHING, _OP_STRING, _OP_GET, _OP_PUT, _OP_MEMOIZE, _OP_MARK, _OP_DUP,
 _OP_POP, _OP_TUPLE, _OP_KEEP, _OP_OTHER, _OP_IMPORT, _OP_STACK_GLOBAL, _OP_CALL,
 _OP_STOP, _OP_PROTO) = range(17)


@lru_cache(maxsize=None)
def _opcode_kinds() -> Dict[str, Tuple[int, int, bool, int]]:
    """``{name: (kind, pops, pops_to_mark, pushes)}``, from `pickletools`."""
    named = {
        "GET": _OP_GET, "BINGET": _OP_GET, "LONG_BINGET": _OP_GET,
        "PUT": _OP_PUT, "BINPUT": _OP_PUT, "LONG_BINPUT": _OP_PUT,
        "MEMOIZE": _OP_MEMOIZE, "MARK": _OP_MARK, "DUP": _OP_DUP, "POP": _OP_POP,
        "TUPLE": _OP_TUPLE, "TUPLE1": _OP_TUPLE, "TUPLE2": _OP_TUPLE, "TUPLE3": _OP_TUPLE,
        # These change the value under their arguments and leave it there.
        "BUILD": _OP_KEEP, "APPEND": _OP_KEEP, "APPENDS": _OP_KEEP, "SETITEM": _OP_KEEP,
        "SETITEMS": _OP_KEEP, "READONLY_BUFFER": _OP_KEEP,
        "GLOBAL": _OP_IMPORT, "INST": _OP_IMPORT, "STACK_GLOBAL": _OP_STACK_GLOBAL,
        "REDUCE": _OP_CALL, "NEWOBJ": _OP_CALL, "NEWOBJ_EX": _OP_CALL, "OBJ": _OP_CALL,
        "STOP": _OP_STOP, "PROTO": _OP_PROTO,
    }
    kinds = {}
    for opcode in pickletools.opcodes:
        before, after = opcode.stack_before, opcode.stack_after
        to_mark = pickletools.markobject in before
        # What lies under the MARK is popped one by one, the rest as a slice.
        pops = before.index(pickletools.markobject) if to_mark else len(before)
        if _pushes_str(opcode.name):
            kind = _OP_STRING
        elif opcode.name in named:
            kind = named[opcode.name]
        elif before:
            kind = _OP_OTHER
        else:
            kind = _OP_PUSH if after else _OP_NOTHING
        kinds[opcode.name] = (kind, pops, to_mark, len(after))
    return kinds


class _PickleStack:
    """The unpickler's stack and memo, tracking strings, tuples and imports.

    Strings are kept as ``str``, tuples and imports as `_Opaque`, and any other
    value is None. It is a simulation of which value is where, never of what a
    call returns. An underflow, which ends a real load, is read as an unknown
    value so that the rest of the stream is still examined.
    """

    def __init__(self):
        self.values: List[Any] = []
        self.marks: List[int] = []
        self.memo: Dict[int, Any] = {}

    def top(self):
        return self.values[-1] if self.values else None

    def pop(self):
        if self.marks and self.marks[-1] >= len(self.values):
            # Only POP may remove a MARK. Nothing may take a value from under one.
            return None
        return self.values.pop() if self.values else None

    def pop_to_mark(self) -> List[Any]:
        height = self.marks.pop() if self.marks else 0
        items = self.values[height:]
        del self.values[height:]
        return items

    def step(self, effect, import_=None) -> List[Any]:
        """Apply an opcode that consumes values; return them, lowest first."""
        kind, pops, to_mark, pushes = effect
        values = self.values
        # With no MARK, or values above the last one, pops are a plain slice.
        if not to_mark and len(values) - (self.marks[-1] if self.marks else 0) >= pops:
            at = len(values) - pops
            used = values[at:]
            del values[at:]
        else:
            used = self.pop_to_mark() if to_mark else []
            if pops:
                used = [self.pop() for _ in range(pops)][::-1] + used

        if not pushes:
            return used
        result = None
        if kind == _OP_KEEP:
            result = used[0]
        elif import_ is not None:
            result = _Opaque(import_=import_)
        elif kind == _OP_TUPLE:
            sink = _sink_inside(used)
            # A tuple of values all unknown says nothing about a call, and is
            # what filler is made of, so it is not kept.
            items = (tuple(used) if len(used) <= _KEPT_TUPLE
                     and any(value is not None for value in used) else None)
            if sink is not None or items is not None:
                result = _Opaque(sink=sink, items=items)
        values.append(result)
        return used

    def pop_value_or_mark(self) -> None:
        if self.marks and self.marks[-1] >= len(self.values):
            self.marks.pop()
        elif self.values:
            self.values.pop()


def _scan_single_stream(data: bytes, start: int, strict_mode: bool, threats: List[str],
                        stream=None):
    """Disassemble one pickle from ``start``; return the offset past its STOP.

    Returns ``None`` when the stream ends without a STOP (truncated or not a
    pickle at all), which is the signal to stop looking for another one. Any
    threats found before that point are still recorded — a corrupt tail must not
    discard what the front of the stream already revealed.
    """
    # `STACK_GLOBAL` takes its module and name from the stack, and either can get
    # there from the pickle's *memo table* rather than from a literal immediately
    # before it. A real joblib file does exactly that:
    #
    #     SHORT_BINUNICODE 'dtype'   <- a dict key
    #     BINGET 8                   <- pushes 'numpy', memoized much earlier
    #     SHORT_BINUNICODE 'dtype'
    #     STACK_GLOBAL               <- numpy.dtype
    #
    # Watching only the literals resolves that as `dtype.dtype`, which is both a
    # false positive (the real global is allowlisted) and, on other shapes, a
    # false negative. A literal can also be popped again before it is used, so
    # the operands are read from a simulated stack.
    stack = _PickleStack()
    # The last two strings pushed stand in for an operand the stack can't know,
    # such as the result of a call.
    recent: List[str] = []
    protocol = 0  # until a PROTO says otherwise
    # One buffer is reused across the whole walk; allocating a fresh view per
    # stream is what made a file of tiny pickles expensive.
    if stream is None:
        stream = io.BytesIO(data)
    stream.seek(start)

    # A dual-use constructor is judged by the name it is given, so the decision
    # waits for the arguments between the global and its REDUCE.
    pending = {"ctor": None, "args": []}
    # INST imports *and* calls, so its arguments precede it and waiting for a
    # REDUCE would miss them. Any sink-shaped string earlier in the stream
    # counts, and ordinary picklers do not emit INST for these constructors.
    earlier_sink_name = None

    module_dicts: List[str] = []
    called = False

    def resolve(module, name):
        if not module or not name:
            return
        if _is_module_dict(name):
            module_dicts.append(module)
        if (module, name) not in DUAL_USE_CONSTRUCTORS:
            judge_import(module, name)
        if _dual_use_import(module, name, protocol):
            # Defer: the argument decides. Recorded even in strict mode, where
            # the module is allowlisted and would otherwise pass unexamined.
            # A constructor still waiting is judged on what it has so far, not
            # forgotten because another one followed it.
            settle_dual()
            pending["ctor"] = (module, name)
            pending["args"] = []

    def judge_import(module, name, protocol_used=None):
        # Reported as the file spells it, judged also by what it becomes.
        used_protocol = protocol if protocol_used is None else protocol_used
        # An import spelled in the file is recorded each time, as it always
        # was; a path built by `getattr` only once.
        record = threats.append if protocol_used is None else add
        if strict_mode:
            # The allowlist is applied to the spelling only: it accepts
            # `itertools.imap`, and what that becomes (`map`) is no sink.
            if (not _is_safe_import(module, name)
                    or _imports_a_sink(module, name, used_protocol)
                    or (_is_path(name, used_protocol) and _path_leaves_the_allowlist(name))):
                record(f"UNSAFE_IMPORT: {module}.{name}")
        elif _imports_a_sink(module, name, used_protocol):
            record(f"{module}.{name}")

    def dual_label(ctor, argument):
        module, name = ctor
        label = f"{module}.{name}({argument!r})"
        return f"UNSAFE_IMPORT: {label}" if strict_mode else label

    def settle():
        settle_dual()
        if called:
            for module in module_dicts:
                label = f"UNSAFE_IMPORT: {module}.__dict__" if strict_mode else f"{module}.__dict__"
                if label not in threats:
                    threats.append(label)

    def settle_dual():
        ctor, args = pending["ctor"], pending["args"]
        if ctor and any(dual_use_argument_is_dangerous(a) for a in args):
            bad = next(a for a in args if dual_use_argument_is_dangerous(a))
            threats.append(dual_label(ctor, bad))
        pending["ctor"] = None
        pending["args"] = []

    def judge_call(used):
        # The same judgement from the stack, which also knows arguments that
        # were built before the constructor and fetched from the memo.
        called = used[0] if used else None
        if not isinstance(called, _Opaque) or called.import_ is None or not all(called.import_):
            return
        if not _dual_use_import(*called.import_, protocol):
            return
        sink = _sink_inside(used[1:])
        if sink is not None:
            add(dual_label(called.import_, sink))

    def add(label):
        if label not in threats:
            threats.append(label)

    def arguments(op_name, used):
        """The positional arguments a call passes: a list, `_COMPUTED`, or None."""
        if op_name in ("OBJ", "INST"):
            return list(used[1:])
        given = used[1] if len(used) > 1 else None
        if given is _COMPUTED:
            return _COMPUTED
        if isinstance(given, _Opaque) and given.items is not None:
            return list(given.items)
        return None

    def wrapped(target):
        """``(constructor, arguments so far)`` for what a partial may wrap, or None."""
        if not isinstance(target, _Opaque):
            return None
        if target.wraps is not None:
            return target.wraps
        imported = target.import_
        if imported is None or not all(imported):
            return None
        if imported in ATTRIBUTE_GETTERS or _dual_use_import(*imported, protocol):
            return imported, ()
        return None

    def judge_getattr(constructor, args):
        """Judge ``getattr(obj, name)``; return what the call leaves on the stack.

        On something imported, the result is the dotted import it amounts to,
        judged as a protocol 4 path is: ``getattr(posixpath.os, "system")`` is
        ``posixpath.os.system``. The value stays an import, so a second
        `getattr` on it is judged the same way. On anything else, which is
        what Python writes for every bound method, only a name that reaches a
        namespace or a class's internals counts.
        """
        target = args[0] if args else None
        name = args[1] if len(args) > 1 else None
        if name is _COMPUTED:
            add(UNRESOLVED_IMPORT)
            return _COMPUTED
        if not isinstance(name, str) or not name:
            return _COMPUTED
        if name in _GETATTR_WALKS:
            add(dual_label(constructor, name))
        imported = target.import_ if isinstance(target, _Opaque) else None
        if imported and all(imported):
            path = (imported[0], f"{imported[1]}.{name}")
            judge_import(*path, protocol_used=_PATH_PROTOCOL)
            return _Opaque(import_=path)
        return _COMPUTED

    def judge_arguments(constructor, args):
        """Judge a call of `getattr` or a dual-use constructor; return its result."""
        if args is _COMPUTED:
            add(UNRESOLVED_IMPORT)
            return _COMPUTED
        if args is None:
            return _COMPUTED
        if constructor in ATTRIBUTE_GETTERS:
            return judge_getattr(constructor, args)
        if args and args[0] is _COMPUTED:
            add(UNRESOLVED_IMPORT)
        sink = _sink_inside(args)
        if sink is not None:
            add(dual_label(constructor, sink))
        return _COMPUTED

    def partial_of(inner, given):
        """The ``wraps`` of a partial around ``inner``, given ``given`` arguments.

        A partial of nothing that matters keeps no arguments at all. Otherwise
        they are kept up to a limit, past which they are None: "not tracked".
        Without the limit, nested partials copy a longer tuple at every level.
        """
        if inner is None or inner[0] is None:
            return (None, ())
        constructor, before = inner
        if before is None or given is None or len(before) + len(given) > _KEPT_PARTIAL_ARGS:
            return (constructor, None)
        return (constructor, before + tuple(given))

    def call_result(op_name, used):
        """Judge a call and return what the simulated stack holds after it."""
        target = used[0] if used else None
        args = arguments(op_name, used)
        if isinstance(target, _Opaque):
            if target.import_ == _PARTIAL:
                if isinstance(args, list) and args:
                    return _Opaque(wraps=partial_of(wrapped(args[0]), args[1:]))
                return _Opaque(wraps=(None, ()))
            if target.wraps is not None:
                constructor, before = target.wraps
                if constructor is None:
                    return _COMPUTED
                if before is None:
                    # Too many arguments were kept to say what this call does.
                    add(PICKLE_SCAN_INCOMPLETE)
                    return _COMPUTED
                return judge_arguments(
                    constructor, args if args is _COMPUTED or args is None
                    else list(before) + args,
                )
            inner = wrapped(target)
            if inner is not None:
                return judge_arguments(inner[0], args)
        return _COMPUTED

    def rebuild(used):
        """BUILD: Python restores a partial's function and arguments this way.

        The tracked partial is changed in place, as the real one is: a copy in
        the memo, fetched later, has to see the restored state too.
        """
        target = used[0] if used else None
        state = used[1] if len(used) > 1 else None
        if (not isinstance(target, _Opaque) or target.wraps is None
                or not isinstance(state, _Opaque) or not state.items):
            return target
        inner = wrapped(state.items[0])
        given = state.items[1] if len(state.items) > 1 else None
        if given is _COMPUTED:
            target.wraps = partial_of(inner, (_COMPUTED,))
        elif isinstance(given, _Opaque) and given.items is not None:
            target.wraps = partial_of(inner, given.items)
        elif given is None or given == ():
            target.wraps = partial_of(inner, ())
        else:
            # Arguments of a shape not tracked, such as a long tuple.
            target.wraps = partial_of(inner, None)
        return target

    kinds = _opcode_kinds()
    values, marks, memo = stack.values, stack.marks, stack.memo

    try:
        for opcode, arg, pos in pickletools.genops(stream):
            effect = kinds[opcode.name]
            kind = effect[0]

            if kind == _OP_STRING or kind == _OP_GET:
                if kind == _OP_STRING:
                    pushed = arg
                    if earlier_sink_name is None and dual_use_argument_is_dangerous(arg):
                        earlier_sink_name = arg
                else:
                    pushed = memo.get(arg)
                values.append(pushed)
                if type(pushed) is str:
                    recent.append(pushed)
                    if len(recent) > 2:
                        del recent[0]
                    if pending["ctor"] is not None:
                        pending["args"].append(pushed)

            elif kind == _OP_PUSH:
                # An empty tuple is a call's whole argument list: known, and empty.
                values.append(_EMPTY_TUPLE if opcode.name == "EMPTY_TUPLE" else None)
            elif kind == _OP_MARK:
                marks.append(len(values))
            elif kind == _OP_DUP:
                values.append(values[-1] if values else None)
            elif kind == _OP_POP:
                stack.pop_value_or_mark()
            elif kind == _OP_PUT:
                memo[arg] = stack.top()
            elif kind == _OP_MEMOIZE:
                # The unpickler's index is the number of slots in use, whatever
                # their numbers.
                memo[len(memo)] = stack.top()
            elif kind == _OP_PROTO:
                protocol = arg

            elif kind == _OP_STACK_GLOBAL:
                # An operand made by a call can be any string, and no pickler
                # writes one. Anything else that is not a string makes every
                # unpickler refuse the import, and so does a short stack.
                if (len(values) - (marks[-1] if marks else 0) >= 2
                        and (values[-1] is _COMPUTED or values[-2] is _COMPUTED)):
                    add(UNRESOLVED_IMPORT)
                if not recent and (not values or (values[-1] is None and len(values) == 1)):
                    # Nothing to import. Such runs are cheap filler.
                    values[:] = (None,)
                    continue
                used = values[-2:]
                stack.step(effect)
                if not (len(used) == 2 and type(used[0]) is str and type(used[1]) is str):
                    used = recent
                if len(used) == 2:
                    module, name = used
                    values[-1] = _Opaque(import_=(module, name))
                    # The module/name pair is not an argument to a pending
                    # constructor; drop it from whatever was collected.
                    for operand in (module, name):
                        if pending["args"] and pending["args"][-1] == operand:
                            pending["args"].pop()
                    resolve(module, name)
                # Cleared after use to avoid false positives
                if recent:
                    recent.clear()

            elif kind == _OP_IMPORT:
                # Arg is "module\nname"
                if isinstance(arg, str) and "\n" in arg:
                    module, name = arg.split("\n", 1)
                elif isinstance(arg, str) and " " in arg:
                    # Some protocols encode as "module name" (space-separated)
                    module, name = arg.split(" ", 1)
                else:
                    module, name = None, None
                inst = opcode.name == "INST"
                called = called or inst
                # What INST leaves on the stack is an instance, not the import.
                used = stack.step(effect, None if inst else (module, name))
                if inst and module and _dual_use_import(module, name, protocol):
                    if (module, name) not in DUAL_USE_CONSTRUCTORS:
                        judge_import(module, name)
                    if earlier_sink_name is not None:
                        add(dual_label((module, name), earlier_sink_name))
                elif not (strict_mode and inst and module == "mport" and " " in name):
                    # (Excluded: `import x` lines, which spell INST in a `.pth`
                    # path configuration. No real module is called `mport x`,
                    # and an allowlist would flag every such file.)
                    #
                    # The unpickler imports before it looks for INST's MARK, so
                    # this does not depend on one being there.
                    resolve(module, name)
                if inst and module and name:
                    # Then the call it makes, judged on the arguments above its MARK.
                    values[-1] = call_result(
                        "INST", [_Opaque(import_=(module, name))] + used,
                    )

            elif kind == _OP_CALL:
                # Not INST: it calls its own import, never one already on the
                # stack, so settling here would discard arguments still to come.
                called = True
                used = stack.step(effect)
                if opcode.name != "NEWOBJ_EX":
                    settle_dual()
                judge_call(used)
                result = call_result(opcode.name, used)
                if result is _COMPUTED and opcode.name in ("NEWOBJ", "NEWOBJ_EX"):
                    result = _newobj_result(used[0] if used else None)
                values[-1] = result

            elif opcode.name == "BUILD":
                values[-1:] = [rebuild(stack.step(effect))]

            elif kind == _OP_STOP:
                settle()
                # `pos` is an absolute offset into the buffer.
                return pos + 1

            elif kind != _OP_NOTHING:
                stack.step(effect)
    except Exception:
        # Malformed downstream; keep whatever was found before the break.
        settle()
        return None

    settle()
    return None


# --- SALVAGE PASS: globals in bytes the structural walk could not reach ---
#
# A structural disassembly stops dead at the first byte it cannot account for,
# and joblib guarantees that happens: it writes the pickle up to an array
# wrapper, then dumps the raw array buffer inline, then resumes pickling. On a
# real model file `pickletools.genops` therefore dies a couple of hundred bytes
# in, and everything after the first array — which is where a payload would
# naturally sit — was never examined. It was not reported as unexamined either:
# the walk simply returned what it had, and the file read as clean.
#
# So the remaining bytes get a second, non-structural pass that looks for the
# ways an import can be spelled. It is strictly additive: it can only find
# globals the structural walk never saw, and it runs only when that walk stopped
# early.
#
# What it deliberately cannot do is judge a dual-use constructor, because the
# argument that decides is a stack relationship and this pass has no stack.
# `operator.methodcaller("system")` hidden behind a raw array block is therefore
# out of reach; there is a test that says so.

# The pass searches only for names the blocklist knows, because nothing else it
# could recover is ever reported (see `_judge_salvaged`). That is what makes it
# both cheap and hard to exhaust: the search runs in the regex engine, and a
# buffer full of other names or of stray opcode bytes uses up no limit.

def _alternation(values) -> bytes:
    return b"|".join(re.escape(v.encode("ascii")) for v in sorted(values))


def _sink_modules() -> Set[str]:
    """Modules a sink can be reached through, by either of their names."""
    modules = set(DANGEROUS_GLOBALS) | set(DANGEROUS_MODULE_FAMILIES)
    return modules.union(
        (old for old, new in _compat_pickle.IMPORT_MAPPING.items()
         if not modules.isdisjoint(_module_roots(new))),
        (module for (module, _), new in _compat_pickle.NAME_MAPPING.items()
         if is_dangerous_global(*new)),
    )


def _sink_names() -> Set[str]:
    return EXECUTION_ATTRIBUTE_NAMES.union(
        *DANGEROUS_GLOBALS.values(),
        (name for (_, name), new in _compat_pickle.NAME_MAPPING.items()
         if is_dangerous_global(*new)),
    )


# A sink module, or a submodule of one.
_SINK_MODULE = rb"(?:" + _alternation(_sink_modules()) + rb")(?:\.[A-Za-z0-9_.]{0,255}+)?"

# `c` (GLOBAL) or `i` (INST) + "module\nname\n". The body is a lookahead so that
# a match starting one byte early cannot consume the real opcode.
_NAMED_IMPORT = re.compile(
    rb"[ci](?=(" + _SINK_MODULE + rb")\n(" + _alternation(_sink_names()) + rb")\n)"
)


# A `MEMOIZE` (and, at lower protocols, a `BINPUT`, `LONG_BINPUT` or `PUT`) sits
# between a string and whatever consumes it, so the operands of a `STACK_GLOBAL`
# are rarely flush against it. Real bytes look like:
#
#     \x8c\x05posix  \x94  \x8c\x06system  \x94  \x93
#
# A few bytes of slack are allowed for that. The declared lengths still decide:
# each string has to end exactly where its push says it does.
_SALVAGE_SLACK = 5

# A quick look for the push of a sink name within the slack. It only compares a
# prefix, so `_string_push_at` still has to read the name itself.
_NAME_PUSH = (
    rb".{0,%d}?(?:[\x8cU].|[XT].\x00{3}|\x8d.\x00{7}|V|S['\"])"
    rb"(?:[A-Za-z0-9_]{1,32}+\.)?(?:" % _SALVAGE_SLACK
    + _alternation(_sink_names()) + rb")"
)
_NAME_PUSH_NEARBY = re.compile(_NAME_PUSH, re.DOTALL)

# From here on a dotted name is resolved attribute by attribute. Ordinary text
# never holds these two bytes, so it can't spell a path by accident.
_PROTOCOL_WITH_PATHS = re.compile(rb"\x80[\x04\x05]")

# GLOBAL or INST with a dotted name.
_DOTTED_IMPORT = re.compile(
    rb"[ci](?=([A-Za-z_][A-Za-z0-9_.]{0,99}+)\n([A-Za-z0-9_]{1,64}+\.[A-Za-z0-9_.]{1,127}+)\n)"
)

# A dotted name nearly flush against a STACK_GLOBAL, however it was pushed. The
# module is left out: a path that leads to a sink says so by itself, and the one
# that needs its module (`asyncio`, `subprocess.…`) is found from the module push.
_DOTTED_PUSH = re.compile(
    rb"([A-Za-z0-9_]{1,64}+\.[A-Za-z0-9_.]{1,127}+)(?=.{0,%d}?\x93)" % (_SALVAGE_SLACK + 2),
    re.DOTALL,
)

# A namespace import, whose module can be any. Only looked for in bytes that are
# not text: a list of attribute names spells these by accident.
_NAMESPACE_IMPORT = re.compile(
    rb"[ci](?=([A-Za-z_][A-Za-z0-9_.]{0,99}+)\n(__(?:builtins|globals|dict)__)\n)"
)

# The name flush against its STACK_GLOBAL, apart from its own memo opcode. Any
# more slack would take a dict key and a global fetched from the memo for one.
_NAMESPACE_PUSH = re.compile(
    rb"(__(?:builtins|globals|dict)__)(?:'?\"?\n)?(?:\x94|q.|r.{4}|p[0-9]{1,5}\n)?\x93", re.DOTALL
)

# Where a push of a sink module could begin, in any of the spellings a
# STACK_GLOBAL operand can have: SHORT_BINUNICODE, SHORT_BINSTRING, BINUNICODE,
# BINSTRING, BINUNICODE8, UNICODE and STRING. The last two end at a newline
# instead of declaring a length.
#
# It starts with a plain set of bytes, which the regex engine can skip to. As a
# bare lookahead it would be tried at every position, which costs twice as much.
_MODULE_PUSH = re.compile(
    rb"[\x8cUXTVS\x8d](?:(?:(?<=[\x8cU])(?=.(?:MODULE))|(?<=[XT])(?=..\x00\x00(?:MODULE))"
    rb"|(?<=\x8d)(?=..\x00{6}(?:MODULE)))"
    rb"|(?:(?<=V)(?=SUBMODULE\nNAME)|(?<=S)(?=(['\"])SUBMODULE\1\nNAME)))"
    .replace(b"SUBMODULE", _SINK_MODULE)
    .replace(b"MODULE", _alternation(_sink_modules()))
    .replace(b"NAME", _NAME_PUSH),
    re.DOTALL,
)

# A longer module name cannot be a real one.
_SALVAGE_MAX_MODULE = 320

# Bounds the output. Only sinks are counted, so reaching this is already a
# CRITICAL result and nothing benign can fill it.
_SALVAGE_MAX_FINDINGS = 50


def _string_push_at(data: bytes, at: int) -> Tuple[bytes, int] | None:
    """The string pushed by the opcode at ``at``, and where that opcode ends."""
    opcode = data[at:at + 1]
    if opcode in (b"V", b"S"):
        end = data.find(b"\n", at + 1, at + 4 + _SALVAGE_MAX_MODULE)
        if end < 0:
            return None
        text = data[at + 1:end]
        if opcode == b"S":
            if len(text) < 2 or text[:1] not in (b"'", b'"') or text[:1] != text[-1:]:
                return None
            text = text[1:-1]
        return text, end + 1

    if opcode in (b"\x8c", b"U"):
        width = 1
    elif opcode in (b"X", b"T"):
        width = 4
    elif opcode == b"\x8d":
        width = 8
    else:
        return None
    begin = at + 1 + width
    size = int.from_bytes(data[at + 1:begin], "little")
    if size > _SALVAGE_MAX_MODULE or begin + size > len(data):
        return None
    return data[begin:begin + size], begin + size


def _stack_global_at(data: bytes, at: int, paths: bool = False) -> Tuple[str, str] | None:
    """Resolve the STACK_GLOBAL whose module push begins at ``at``, if any."""
    pushed = _string_push_at(data, at)
    if pushed is None:
        return None
    raw_module, end = pushed
    if _NAME_PUSH_NEARBY.match(data, end) is None:
        return None
    for name_at in range(end, end + _SALVAGE_SLACK + 1):
        pushed = _string_push_at(data, name_at)
        if pushed is None:
            continue
        raw_name, after = pushed
        if data.find(b"\x93", after, after + _SALVAGE_SLACK + 1) < 0:
            continue
        try:
            module, name = raw_module.decode("utf-8"), raw_name.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _imports_a_sink(module, name, _UNKNOWN_PROTOCOL) or (
            paths and _imports_a_sink(module, name, 4)
        ):
            return module, name
    return None


def _is_text(data: bytes) -> bool:
    try:
        return data.isascii() or bool(data.decode("utf-8"))
    except UnicodeDecodeError:
        return False


def _salvage_namespaces(data: bytes, start: int):
    """Yield the namespace imports, for `salvage_globals`."""
    if _is_text(data):
        return
    seen_to = start
    for match in _NAMESPACE_IMPORT.finditer(data, start):
        # A `c` or an `i` inside the module's own name opens nothing.
        if match.start() < seen_to:
            continue
        seen_to = match.end(1)
        yield match.group(1).decode("ascii"), match.group(2).decode("ascii")
    for match in _NAMESPACE_PUSH.finditer(data, start):
        # Which module it came from makes no difference, and isn't looked for.
        yield "?", match.group(1).decode("ascii")


def _salvage_paths(data: bytes, start: int):
    """Yield the sinks that dotted names lead to, for `salvage_globals`."""
    for match in _DOTTED_IMPORT.finditer(data, start):
        module, name = match.group(1).decode("ascii"), match.group(2).decode("ascii")
        if _imports_a_sink(module, name, 4):
            yield module, name

    for match in _DOTTED_PUSH.finditer(data, start):
        # The byte before the text may be a length that reads as a letter, so
        # the path is also tried without its first character. Anything before
        # the sink's own module makes no difference.
        text = match.group(1).decode("ascii")
        if ".." in text:
            continue
        for path in (text, text[1:]):
            first, _, rest = path.partition(".")
            # Judged as a path on a module that matters to nothing.
            if rest and _imports_a_sink("?", path, 4):
                yield first, rest
                break


def salvage_globals(data: bytes, start: int = 0) -> List[Tuple[str, str]]:
    """Recover blocklisted ``(module, name)`` imports without disassembling.

    Used on the region a structural walk could not cross. All three spellings
    are handled: `GLOBAL` and `INST` with their newline-delimited pair, and
    `STACK_GLOBAL` preceded by two string pushes. Duplicates are kept out, so a
    repeating pattern in array data cannot flood the result.

    The protocol is out of reach here, so Python 2 names always count.
    """
    found: Dict[Tuple[str, str], None] = {}

    def add(module: str, name: str) -> bool:
        if _imports_a_sink(module, name, _UNKNOWN_PROTOCOL):
            found[(module, name)] = None
        return len(found) >= _SALVAGE_MAX_FINDINGS

    for match in _NAMED_IMPORT.finditer(data, start):
        if add(match.group(1).decode("ascii"), match.group(2).decode("ascii")):
            return list(found)

    header = _PROTOCOL_WITH_PATHS.search(data, start)
    paths_from = header.end() if header else len(data)

    for match in _MODULE_PUSH.finditer(data, start):
        pair = _stack_global_at(data, match.start(), match.start() >= paths_from)
        if pair:
            found[pair] = None
            if len(found) >= _SALVAGE_MAX_FINDINGS:
                return list(found)

    for pair in _salvage_namespaces(data, start):
        found[pair] = None
        if len(found) >= _SALVAGE_MAX_FINDINGS:
            return list(found)

    for pair in _salvage_paths(data, paths_from):
        found[pair] = None
        if len(found) >= _SALVAGE_MAX_FINDINGS:
            break

    return list(found)


def _judge_salvaged(pairs, strict_mode: bool, threats: List[str]) -> None:
    """Judge salvaged pairs against the blocklist only, in either mode.

    Strict mode's allowlist is deliberately not applied here. Its premise —
    "anything unrecognized is suspicious" — needs names resolved *exactly*, and
    this pass resolves them approximately: with no memo table it cannot see that
    the module operand of a `STACK_GLOBAL` arrived from a `BINGET`, so a real
    `numpy.dtype` reads as `dtype.dtype`. Handing an allowlist a garbled name
    manufactures a false positive on every ordinary joblib file.

    The blocklist has no such problem: it fires only on an exact match against a
    known sink, and a garbled name matches nothing. The cost is that an
    unrecognized-but-not-blocklisted import hidden behind a raw array block is
    not reported in strict mode; there is a test that says so.
    """
    already = set(threats)
    for module, name in pairs:
        label = f"UNSAFE_IMPORT: {module}.{name}" if strict_mode else f"{module}.{name}"
        if label not in already:
            already.add(label)
            threats.append(label)


def scan_pickle_stream(data: bytes, strict_mode: bool = False) -> List[str]:
    """
    Disassembles a pickle stream and checks for dangerous imports.
    Returns a list of detected threats (e.g., ["os.system"]).

    A file may hold several pickles end to end — this is exactly what
    ``torch.save`` writes in its legacy (non-ZIP) format, where a magic number,
    a protocol version and a sys-info dict all precede the object itself. Every
    stream is scanned, because stopping at the first STOP would mean never
    looking at the payload in such a file.

    The walk stops at ``PICKLE_MAX_STREAMS`` to bound work on a file made of
    minimal two-byte pickles. If that happens with bytes still unexamined, the
    returned list carries ``PICKLE_SCAN_INCOMPLETE`` so the caller cannot mistake
    an unfinished scan for a clean one — a silent limit would just be somewhere
    to hide a payload.
    """
    threats: List[str] = []
    offset = 0
    buffer = io.BytesIO(data)

    for _ in range(PICKLE_MAX_STREAMS):
        # Terminates because a stream is only followed when it ended strictly
        # further into the buffer than it began, and the buffer is finite.
        next_offset = _scan_single_stream(data, offset, strict_mode, threats, buffer)
        if next_offset is None or next_offset <= offset:
            # The walk stopped without reaching a STOP: either these bytes are
            # not a pickle at all, or one has raw data spliced into it. Both
            # leave the rest of the buffer unread, so it gets the salvage pass
            # rather than being reported as though it had been scanned.
            _judge_salvaged(salvage_globals(data, offset), strict_mode, threats)
            return threats
        offset = next_offset
        if offset >= len(data):
            return threats

    # Ran out of budget with bytes left over.
    threats.append(PICKLE_SCAN_INCOMPLETE)
    return threats


# --- KERAS LAMBDA-LAYER DETECTION ---
#
# A Keras `Lambda` layer serializes an arbitrary Python callable into the model
# config as a base64-encoded marshalled code object, and `load_model` executes
# it. That makes the model config itself an execution vector, in the same way a
# pickle stream is — so it gets the same treatment: read the serialized form,
# recognize the dangerous construct, never run it. Nothing here calls
# `marshal.loads`; a payload is identified from its header bytes alone.

# `Lambda` is the layer class. `__lambda__` is how Keras 3 tags the serialized
# callable *inside* that layer's config — a distinct finding, reported under its
# own prefix so one Lambda layer isn't counted twice. Keeping the second check
# is deliberate defence in depth: it still fires when the embedded blob is in a
# form the marshal header check below doesn't recognise.
KERAS_LAMBDA_LAYER_CLASS = "lambda"
KERAS_SERIALIZED_LAMBDA_CLASS = "__lambda__"
KERAS_LAMBDA_CLASS_NAMES = {KERAS_LAMBDA_LAYER_CLASS, KERAS_SERIALIZED_LAMBDA_CLASS}

# CPython marshal type code for a code object: TYPE_CODE ('c', 0x63), or the
# same with FLAG_REF set (0xE3), which is what `marshal.dumps` actually emits.
_MARSHAL_CODE_PREFIXES = (0x63, 0xE3)

# A marshalled code object is always far larger than this; the floor keeps
# short incidental base64 (flags, small blobs) out of the check.
_MIN_MARSHAL_B64_LEN = 24

_B64_CHARS = re.compile(r"\A[A-Za-z0-9+/=\s]+\Z")

# Signatures for the coarse byte-level fallback below.
_LAMBDA_BYTE_SIGNATURES = (
    b'"class_name": "Lambda"',
    b'"class_name":"Lambda"',
    b'"class_name": "__lambda__"',
    b'"class_name":"__lambda__"',
)

# Depth guard so a hostile deeply-nested config can't exhaust the stack.
_MAX_CONFIG_DEPTH = 200


def looks_like_marshalled_code(value: Any) -> bool:
    """True if ``value`` is base64 that decodes to a Python code object.

    The payload is *never* unmarshalled — only its header is inspected. After
    the type byte, marshal writes argcount as a little-endian uint32, so a
    genuine code object always has three zero bytes at offsets 2-4. Requiring
    that structure is what keeps ordinary text beginning with ``c`` (0x63) from
    reading as a code object.
    """
    if not isinstance(value, str) or not _B64_CHARS.match(value):
        return False

    # Keras 2's `func_dump` uses codecs base64, which wraps lines at 76 chars.
    candidate = "".join(value.split())
    if len(candidate) < _MIN_MARSHAL_B64_LEN:
        return False

    try:
        raw = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return False

    return (
        len(raw) > 8
        and raw[0] in _MARSHAL_CODE_PREFIXES
        and raw[2:5] == b"\x00\x00\x00"
    )


def _lambda_label(node: Dict[str, Any], path: str) -> str:
    """Prefer the layer's own name; fall back to its position in the config."""
    config = node.get("config")
    if isinstance(config, dict):
        name = config.get("name")
        if isinstance(name, str) and name:
            return name
    return path or "<root>"


def scan_keras_config(config: Any) -> List[str]:
    """Walk a parsed Keras model config and report code-execution vectors.

    Returns threat strings in the same spirit as ``scan_pickle_stream``:
    ``KERAS_LAMBDA: <layer name>`` for a Lambda layer,
    ``KERAS_SERIALIZED_LAMBDA: <json path>`` for a serialized callable nested
    inside one, and ``KERAS_MARSHALLED_CODE: <json path>`` for an embedded code
    object — the last reported wherever it appears, so a payload smuggled
    outside a Lambda layer is caught too.

    The walk is shape-agnostic on purpose: Keras 2 and Keras 3 nest Lambda
    layers differently, and matching on structure rather than on one expected
    layout means a new serialization shape does not silently stop being seen.
    """
    threats: List[str] = []
    seen: Set[int] = set()

    def visit(node: Any, path: str, depth: int) -> None:
        if depth > _MAX_CONFIG_DEPTH:
            return
        if isinstance(node, (dict, list)):
            # Guards against the self-referential configs a hostile file can
            # contain (and against shared subtrees being walked twice).
            if id(node) in seen:
                return
            seen.add(id(node))

        if isinstance(node, dict):
            class_name = node.get("class_name")
            if isinstance(class_name, str):
                normalized = class_name.strip().lower()
                if normalized == KERAS_LAMBDA_LAYER_CLASS:
                    threats.append(f"KERAS_LAMBDA: {_lambda_label(node, path)}")
                elif normalized == KERAS_SERIALIZED_LAMBDA_CLASS:
                    threats.append(f"KERAS_SERIALIZED_LAMBDA: {path or '<root>'}")
            for key, value in node.items():
                child = f"{path}.{key}" if path else str(key)
                visit(value, child, depth + 1)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                visit(value, f"{path}[{index}]", depth + 1)
        elif isinstance(node, str) and looks_like_marshalled_code(node):
            threats.append(f"KERAS_MARSHALLED_CODE: {path or '<root>'}")

    visit(config, "", 0)
    return threats


def scan_keras_config_bytes(raw: bytes) -> List[str]:
    """Coarse signature scan for a config that could not be parsed as JSON.

    A truncated or otherwise malformed container must not become a way to hide
    a payload: if the JSON cannot be recovered, the raw bytes are still
    searched for the Lambda signature. This is deliberately less precise than
    ``scan_keras_config`` — it reports that a Lambda layer is present without
    being able to name it — and it is a fallback, not the primary path.
    """
    if any(sig in raw for sig in _LAMBDA_BYTE_SIGNATURES):
        return ["KERAS_LAMBDA: <unparsed config>"]
    return []


# --- ONNX GRAPH INSPECTION ---
#
# ONNX carries no pickle, so the risk is not a payload inside the file — it is
# what loading the file makes the runtime reach for:
#
#   * **External data.** A tensor can live outside the model, addressed by a
#     relative path. A path that climbs out of the model directory (or names an
#     absolute path or a URL) turns `load_model` into an arbitrary-file read
#     against whatever the loading process can see. The ONNX specification
#     requires these paths to stay within the model directory, so one that does
#     not is a spec violation as well as a security signal.
#   * **Custom operators.** An operator in a non-standard domain cannot run
#     without a matching custom op library being registered, which is a
#     native-code load the model author chose and the model consumer inherits.

# Domains defined by the ONNX standard. Anything else is a custom operator set.
# The empty domain is the default (ai.onnx).
ONNX_STANDARD_DOMAINS = {
    "",
    "ai.onnx",
    "ai.onnx.ml",
    "ai.onnx.training",
    "ai.onnx.preview.training",
}

# A URL-ish scheme prefix: `http://`, `file://`, `s3://` …
_URL_SCHEME = re.compile(r"\A[A-Za-z][A-Za-z0-9+.\-]*://")

# A Windows drive-letter path: `C:\…` or `C:/…`
_WINDOWS_DRIVE = re.compile(r"\A[A-Za-z]:[\\/]")


def external_location_escapes(location: str) -> bool:
    """True if an external-data path leaves the model's own directory.

    Absolute paths, Windows drive paths, UNC paths and URLs escape by
    definition. Relative paths are resolved by tracking depth, so ``a/../b``
    (which stays put) is not reported while ``../secrets`` and ``a/../../etc``
    are. Resolution is textual on purpose — the point is to judge what the file
    *asks for*, without touching the filesystem it is asking about.
    """
    if not isinstance(location, str) or not location:
        return False
    if _URL_SCHEME.match(location) or _WINDOWS_DRIVE.match(location):
        return True
    if location.startswith("/") or location.startswith("\\"):
        return True

    depth = 0
    for part in re.split(r"[\\/]+", location):
        if part in ("", "."):
            continue
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def scan_onnx_model(model: Dict[str, Any]) -> List[str]:
    """Report security signals from an extracted ONNX model structure.

    Takes the dict produced by the scanner's protobuf walk (see
    ``DeepScanner._inspect_onnx``) rather than raw bytes, so the wire-format
    decoding and the security judgement stay separable and separately testable.

    Threat strings follow the convention of the other scanners in this module:

    * ``ONNX_EXTERNAL_DATA_ESCAPE: <path>`` — reaches outside the model directory
    * ``ONNX_EXTERNAL_DATA: <path>`` — external tensor within the directory; not
      an escape, but the model is not self-contained and the bytes it will load
      are not covered by the model's own hash
    * ``ONNX_CUSTOM_OP: <domain>.<op_type>`` — operator outside the standard set
    """
    threats: List[str] = []

    for entry in model.get("external_data") or []:
        location = (entry or {}).get("location")
        if not location:
            continue
        if external_location_escapes(location):
            threats.append(f"ONNX_EXTERNAL_DATA_ESCAPE: {location}")
        else:
            threats.append(f"ONNX_EXTERNAL_DATA: {location}")

    for op in model.get("custom_ops") or []:
        domain = (op or {}).get("domain") or ""
        op_type = (op or {}).get("op_type") or "?"
        threats.append(f"ONNX_CUSTOM_OP: {domain}.{op_type}")

    return threats


def onnx_domain_is_custom(domain: str | None) -> bool:
    """True if an operator domain lies outside the ONNX standard set."""
    return (domain or "") not in ONNX_STANDARD_DOMAINS


# --- CHAT-TEMPLATE (JINJA) INSPECTION ---
#
# A GGUF model can ship a Jinja chat template in its metadata. Unlike a pickle,
# that template is not run when the file is opened — it is run on every
# inference request, which is what makes it worth reading closely: the template
# executes as a matter of using the model for its intended purpose, not as the
# result of some further mistake by the user.
#
# What the template can reach depends on who renders it, and the range is wide:
#
#   * llama.cpp renders templates with minja, a C++ subset with no Python
#     objects to reach for.
#   * `transformers.apply_chat_template` uses Jinja's sandboxed environment,
#     which blocks unsafe attribute access — sandbox escapes are still
#     published against it.
#   * plenty of tooling renders chat templates with a plain `jinja2.Template`,
#     which is unsandboxed server-side template injection.
#
# So the constructs below are graded by whether they have *any* legitimate use
# in a chat template. An attribute chain reaching `__subclasses__` does not; it
# is the standard escape primitive and nothing else. Template inclusion has a
# plausible-but-anomalous reading, so it is graded lower.
#
# NOTHING HERE RENDERS, PARSES, OR COMPILES THE TEMPLATE. Jinja is never
# imported — the template is treated purely as a string, because handing a
# hostile template to a real template engine to find out whether it is hostile
# would be the vulnerability.

# Attribute-traversal and introspection primitives. These are the building
# blocks of every published Jinja/SSTI sandbox escape and have no business in a
# template that formats chat messages.
_JINJA_ESCAPE_TOKENS = (
    "__class__",
    "__bases__",
    "__base__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__import__",
    "__init__",
    "__code__",
    "__reduce__",
    "__getattribute__",
    "__dict__",
    "__loader__",
    "__spec__",
)

# Callables that execute code or reach the OS. `popen` covers os.popen and
# subprocess.Popen; the pattern is matched case-sensitively on purpose, since
# these are exact attribute names.
_JINJA_DANGEROUS_CALLS = (
    "eval",
    "exec",
    "compile",
    "getattr",
    "setattr",
    "system",
    "popen",
    "Popen",
    "check_output",
    "subprocess",
    "importlib",
    "marshal",
    "pickle",
    "breakpoint",
)

# Jinja's `attr` filter fetches an attribute by *name*, which is the documented
# way around a filter that blocks dotted attribute access.
_JINJA_ATTR_FILTER = re.compile(r"\|\s*attr\s*\(")

# Objects a template environment may expose that leak the application context.
_JINJA_CONTEXT_LEAKS = (
    "self._TemplateReference__context",
    "lipsum",
    "cycler",
    "joiner",
)

# Tags that pull in another template — a file read chosen by the model author.
_JINJA_INCLUSION = re.compile(r"\{%[-+]?\s*(include|extends|import|from)\b")

# Templates are metadata, not weights; anything past this is not a chat format.
JINJA_TEMPLATE_MAX_CHARS = 256 * 1024


def _word_pattern(token: str) -> re.Pattern:
    """Match ``token`` as a whole identifier, not as a substring.

    Without the boundary, ``eval`` would match inside ``evaluate`` and every
    template mentioning it would be reported.
    """
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])")


def _call_pattern(token: str) -> re.Pattern:
    """Match ``token`` only where it is *used*, not merely mentioned.

    Several of the dangerous names are ordinary English words — `system` above
    all — and chat templates compare against them as data constantly
    (``{% if message['role'] == 'system' %}``). Requiring one of the three
    shapes a real use takes keeps the mention from reading as a call:

    * ``name(``   — invoked
    * ``.name``   — reached as an attribute
    * ``name.``   — used as a module

    Combined with `_jinja_code` below, neither a role comparison nor prose matches.
    """
    escaped = re.escape(token)
    return re.compile(
        r"(?:\.\s*" + escaped + r"(?![A-Za-z0-9_]))"          # .name
        r"|(?<![A-Za-z0-9_.])" + escaped + r"\s*[(.]"          # name( or name.
    )


# Single- or double-quoted string literals.
_JINJA_STRING_LITERAL = re.compile(r"'[^'\\]*(?:\\.[^'\\]*)*'|\"[^\"\\]*(?:\\.[^\"\\]*)*\"", re.DOTALL)

_JINJA_OPENER = re.compile(r"\{[{%#]")
_JINJA_RAW_OPEN = re.compile(r"\{%[-+]?\s*raw\s*-?%\}")
_JINJA_RAW_CLOSE = re.compile(r"\{%[-+]?\s*endraw\s*[-+]?%\}")

# What matters inside a block: quotes, brackets, the end delimiters, and
# characters that no Jinja expression may contain outside a string.
_JINJA_BLOCK_POINT = re.compile(r"%\}|\}\}|['\"(){}\[\]\\`$?@&^#]")
_JINJA_CLOSERS = {"(": ")", "[": "]", "{": "}"}


# Stands in for the n-th string literal in extracted code. Private-use
# characters, removed from the template first, so no template can forge one.
_JINJA_LITERAL_MARK = "\ue000{}\ue001"
_JINJA_LITERAL_REF = re.compile("\ue000(\\d+)\ue001")

# Literals that Jinja joins into one string: adjacent, or with `~` or `+`.
_JINJA_JOINED = r"\ue000\d+\ue001(?:[\s()~+]*\ue000\d+\ue001)*"
_JINJA_JOINED_LITERALS = re.compile(_JINJA_JOINED)

# A string subscript, and whether its result is called.
_JINJA_SUBSCRIPT = re.compile(r"\[[\s(]*(" + _JINJA_JOINED + r")[\s)]*\](?:[\s)]*(\())?")

_JINJA_WHITESPACE = re.compile(r"\s+")
_JINJA_WORD_END = re.compile(r"\w$")
_JINJA_TAG_NAME_END = re.compile(r"\{%[-+]?\s*\w+$")
_JINJA_AFTER_OPERAND = re.compile(
    r"((?<!\w)\w+|[)\]}\ue001])\s*(?<![\w.])(?:not\s+in|in|and|or|if|else)$"
)
# A word after one of these is a test or a tag name, not an operand.
_JINJA_NOT_OPERAND = re.compile(
    r"(?:(?<!\w)is(?:\s+not)?\s*(?:\w+\s*\.\s*)*|\{%[-+]?\s*)$"
)
_JINJA_DOTTED_END = re.compile(r"(?:(?<!\w)\w+\s*\.\s*)+$")
_JINJA_KEYWORDS = frozenset({"in", "is", "and", "or", "if", "else", "not"})

_JINJA_IS_DEFINED = re.compile(
    r"(?<![\w.])(?<!\. )(?:lipsum|cycler|joiner) is (?:not )?(?:un)?defined(?!\w)(?! ?[.(\[])"
)
_JINJA_NS_FIELD = re.compile(
    r"(?<![\w.])(?<!\. )ns ?\. ?system(?!\w)(?![\s)\]]*\()"
)
# The whole statement: anything after the call could change the value.
_JINJA_NS_BINDING = re.compile(
    r"\{%[-+]? ?set ns ?= ?namespace ?\([^()]*\) ?[-+]?%\}"
)
_JINJA_NS_OTHER_USE = re.compile(r"(?<!\w)ns(?!\w)(?! ?\.)")
_JINJA_NAMESPACE_OTHER_USE = re.compile(
    r"(?<!\w)namespace(?!\w)(?! ?\()|(?<!\w)macro namespace(?!\w)"
)

# Names with no plausible use as a data key, reported without a call.
# `x['system']` is not one: templates look roles up that way.
_JINJA_SUBSCRIPT_NAMES = ("popen", "Popen", "check_output", "subprocess", "importlib")

# `attr` applied without a pipe in front of it.
_JINJA_FILTER_BLOCK_ATTR = re.compile(r"\{%[-+]?\s*filter\s+attr\b")
_JINJA_MAP_FILTER = re.compile(r"\|\s*map\s*\([\s(]*(" + _JINJA_JOINED + ")")

# A call on something other than a name: `x[y](...)` or `(x)(...)`. What it
# reaches can't be read off the template. Ordinary templates call functions,
# macros and methods by name, but a few pick a macro from a list, so this is
# worth a look and not evidence of an attack.
_JINJA_COMPUTED_CALL = re.compile(r"[\])]\s*\(")


def _read_jinja_block(
    template: str, start: int, literals: List[str]
) -> Optional[Tuple[str, int]]:
    """Read the ``{{ }}`` or ``{% %}`` block opening at ``start``.

    Returns the block's code and the position just past it, or ``None`` if the
    block is malformed or never closes. String literals are moved to
    ``literals``, each leaving a numbered mark behind.

    As in Jinja, an end delimiter only counts outside strings and brackets, so
    neither ``{{ '}}' ~ f() }}`` nor ``{{ {'a': {}} }}`` ends early.
    """
    end_delimiter = "}}" if template[start + 1] == "{" else "%}"
    parts = [template[start:start + 2]]
    expected: List[str] = []
    pos = start + 2
    while True:
        match = _JINJA_BLOCK_POINT.search(template, pos)
        if match is None:
            return None
        parts.append(template[pos:match.start()])
        point = match.group()
        pos = match.end()

        if point == end_delimiter and not expected:
            parts.append(point)
            return "".join(parts), pos
        if len(point) == 2:
            # Not the end here: step over one character and read on, so the
            # bracket in it is still counted.
            point = point[0]
            pos -= 1
            if point == "%":
                parts.append(point)
                continue

        if point in "'\"":
            literal = _JINJA_STRING_LITERAL.match(template, match.start())
            if literal is None:
                return None
            parts.append(_JINJA_LITERAL_MARK.format(len(literals)))
            literals.append(literal.group()[1:-1])
            pos = literal.end()
            continue
        if point in _JINJA_CLOSERS:
            expected.append(_JINJA_CLOSERS[point])
        elif not expected or expected.pop() != point:
            return None
        parts.append(point)


def _jinja_code(template: str) -> Tuple[str, List[str], bool]:
    """Return a template's executable parts, string literals, and if it is well formed.

    Output text, comments and ``raw`` sections are dropped, and string literals
    inside blocks are replaced by numbered marks. These have to be told apart in one pass: a quote
    in output text opens no string, and a ``{#`` inside a string opens no
    comment. Removing them one kind at a time lets a template hide a call.

    Where the structure can't be followed, the rest of the template is returned
    unstripped, so a malformed template is read more closely rather than less.

    Only used for the call, context and inclusion checks. The escape-token and
    ``attr`` checks run against the whole template. Their payloads hide inside
    string literals, and in output text too: ``{% set c %}__class__{% endset %}``
    captures that text, and ``{{ ''[c] }}`` then uses it as an attribute name.
    """
    template = template.replace("\ue000", " ").replace("\ue001", " ")
    parts: List[str] = []
    literals: List[str] = []
    pos = 0
    while True:
        opener = _JINJA_OPENER.search(template, pos)
        if opener is None:
            return " ".join(parts), literals, True
        start = opener.start()

        if opener.group() == "{#":
            end = template.find("#}", start + 2)
            if end >= 0:
                pos = end + 2
                continue
        elif raw := _JINJA_RAW_OPEN.match(template, start):
            close = _JINJA_RAW_CLOSE.search(template, raw.end())
            if close:
                pos = close.end()
                continue
        else:
            block = _read_jinja_block(template, start, literals)
            if block:
                code, pos = block
                parts.append(code)
                continue

        parts.append(template[start:])
        return " ".join(parts), literals, False


def _opens_jinja_list(code: str, start: int) -> bool:
    """True if the ``[`` at ``start`` plainly opens a list, not a lookup.

    It does after punctuation, after a tag's name, and after a keyword that
    follows a plain operand. Jinja lets a template name a variable ``in`` or
    ``else``, so a keyword anywhere else is taken as one, and anything unclear
    is taken as a lookup.
    """
    before = code[max(0, start - 128):start].rstrip()
    if not before:
        return False
    if before[-1] not in ")]}\ue001" and not _JINJA_WORD_END.search(before):
        return True
    if _JINJA_TAG_NAME_END.search(before):
        return True
    keyword = _JINJA_AFTER_OPERAND.search(before)
    if not keyword:
        return False
    # `x is y if[...]` passes the lookup to the test `y`.
    operand = keyword.group(1)
    head = _JINJA_DOTTED_END.sub("", before[:keyword.start()])
    if start > 128 and len(head) < 16:
        return False  # Too long to see what comes before the operand.
    return operand not in _JINJA_KEYWORDS and not _JINJA_NOT_OPERAND.search(
        before[:keyword.start()]
    )


def _without_ordinary_uses(code: str) -> str:
    """Remove two ordinary uses of a listed name. Expects single spaces.

    ``lipsum is defined`` asks which engine is rendering and yields a bool.

    ``ns.system`` is a field on the template's own namespace, read or assigned.
    The template controls every name it binds, even in a branch that never
    runs, so this is limited to the name ``ns`` and holds only if nothing else
    can be bound to ``ns`` or ``namespace``. A call is never removed.
    """
    code = _JINJA_IS_DEFINED.sub(" ", code)
    if not _JINJA_NS_FIELD.search(code):
        return code
    rest, bindings = _JINJA_NS_BINDING.subn(" ", code)
    if not bindings or _JINJA_NS_OTHER_USE.search(rest):
        return code
    if _JINJA_NAMESPACE_OTHER_USE.search(code):
        return code
    return _JINJA_NS_FIELD.sub(" ", code)


def _jinja_string(marks: str, literals: List[str]) -> str:
    """The value Jinja gives a run of joined literals, escapes decoded."""
    values = []
    for index in _JINJA_LITERAL_REF.findall(marks):
        text = literals[int(index)]
        if "\\" in text:
            try:
                text = text.encode("ascii", "backslashreplace").decode("unicode-escape")
            except UnicodeDecodeError:
                pass  # Jinja rejects the template.
        values.append(text)
    return "".join(values)


_JINJA_ESCAPE_PATTERNS = tuple((t, _word_pattern(t)) for t in _JINJA_ESCAPE_TOKENS)
_JINJA_CALL_PATTERNS = tuple((t, _call_pattern(t)) for t in _JINJA_DANGEROUS_CALLS)
_JINJA_LEAK_PATTERNS = tuple((t, _word_pattern(t.split(".")[-1])) for t in _JINJA_CONTEXT_LEAKS)


def scan_jinja_template(template: str) -> List[str]:
    """Statically report dangerous constructs in a chat template.

    The template is a string throughout — it is never rendered, parsed by a
    template engine, or compiled.

    Threat strings, in the convention used by the other scanners here:

    * ``JINJA_SANDBOX_ESCAPE: <token>`` — attribute-traversal / introspection
      primitive with no legitimate use in a chat template
    * ``JINJA_ATTR_FILTER`` — the ``|attr()`` filter, used to fetch attributes
      by name past a dotted-access filter
    * ``JINJA_DANGEROUS_CALL: <name>`` — names a code-execution or OS callable
    * ``JINJA_CONTEXT_LEAK: <token>`` — reaches for an environment-provided
      object that exposes application context
    * ``JINJA_TEMPLATE_INCLUSION: <tag>`` — pulls in another template
    * ``JINJA_COMPUTED_CALL`` — calls a value rather than a named function
    """
    if not isinstance(template, str) or not template:
        return []

    threats: List[str] = []

    # Bound the work, but never silently: padding a template past the limit
    # would otherwise be a way to hide an escape behind a wall of filler, so
    # the unread remainder is reported rather than assumed harmless.
    subject = template
    if len(template) > JINJA_TEMPLATE_MAX_CHARS:
        subject = template[:JINJA_TEMPLATE_MAX_CHARS]
        threats.append(
            f"JINJA_TEMPLATE_TRUNCATED: {len(template)} chars, "
            f"analyzed first {JINJA_TEMPLATE_MAX_CHARS}"
        )

    code, literals, well_formed = _jinja_code(subject)

    # Joining and escapes can spell a name that appears nowhere in the text.
    strings = "\n".join(
        _jinja_string(run, literals) for run in _JINJA_JOINED_LITERALS.findall(code)
    )

    # Escape tokens and the attr filter are searched in the whole text: string
    # literals and output text can both carry an attribute name.
    for token, pattern in _JINJA_ESCAPE_PATTERNS:
        if pattern.search(subject) or pattern.search(strings):
            threats.append(f"JINJA_SANDBOX_ESCAPE: {token}")

    if (
        _JINJA_ATTR_FILTER.search(subject)
        or _JINJA_FILTER_BLOCK_ATTR.search(code)
        or any(
            _jinja_string(run, literals) == "attr"
            for run in _JINJA_MAP_FILTER.findall(code)
        )
    ):
        threats.append("JINJA_ATTR_FILTER")

    # `x['system'](...)` is the same call as `x.system(...)`.
    subscripts = set()
    # Whitespace is collapsed so that padding can't push context out of view.
    compact = _JINJA_WHITESPACE.sub(" ", code)
    for match in _JINJA_SUBSCRIPT.finditer(compact):
        run, called = match.groups()
        name = _jinja_string(run, literals)
        if called or (
            name in _JINJA_SUBSCRIPT_NAMES and not _opens_jinja_list(compact, match.start())
        ):
            subscripts.add(name)

    # Call and context checks run against code only, so that neither prose about
    # a "system." nor comparing a role to 'system' is read as calling it.
    uses = _without_ordinary_uses(compact) if well_formed else compact
    for token, pattern in _JINJA_CALL_PATTERNS:
        if pattern.search(uses) or token in subscripts:
            threats.append(f"JINJA_DANGEROUS_CALL: {token}")

    for token, pattern in _JINJA_LEAK_PATTERNS:
        if pattern.search(uses):
            threats.append(f"JINJA_CONTEXT_LEAK: {token}")

    for match in _JINJA_INCLUSION.finditer(code):
        tag = f"JINJA_TEMPLATE_INCLUSION: {match.group(1)}"
        if tag not in threats:
            threats.append(tag)

    if _JINJA_COMPUTED_CALL.search(code):
        threats.append("JINJA_COMPUTED_CALL")

    return threats


def jinja_threats_are_critical(threats: List[str]) -> bool:
    """True if any finding is an escape rather than merely anomalous.

    Escape primitives, the ``attr`` filter, dangerous callables and context
    leaks are treated as CRITICAL: a chat template is rendered on every
    inference request, so "the template runs" is not an extra precondition, it
    is what using the model means. Template inclusion alone stays below that
    line — it needs a target template to exist before it does anything. So does
    a computed call, which a few ordinary templates make.
    """
    return any(
        _threat_kind(t).startswith(
            ("JINJA_SANDBOX_ESCAPE:", "JINJA_DANGEROUS_CALL:", "JINJA_CONTEXT_LEAK:")
        )
        or _threat_kind(t) == "JINJA_ATTR_FILTER"
        for t in threats
    )


def _threat_kind(threat: str) -> str:
    """Strip the optional ``[template key] `` tag a multi-template model adds.

    Findings are tagged with the variant they came from when a model ships more
    than one chat template. Severity is a property of the finding, not of which
    template carried it, so the tag is removed before classifying.
    """
    if threat.startswith("["):
        _, _, rest = threat.partition("] ")
        return rest or threat
    return threat


def jinja_threats_are_undetermined(threats: List[str]) -> bool:
    """True if the only finding is a call whose target can't be read."""
    return bool(threats) and all(_threat_kind(t) == "JINJA_COMPUTED_CALL" for t in threats)


def jinja_analysis_is_incomplete(threats: List[str]) -> bool:
    """True if part of the template went unread, so 'no findings' is not 'clean'."""
    return any(_threat_kind(t).startswith("JINJA_TEMPLATE_TRUNCATED:") for t in threats)
def looks_like_pickle_stream(data: bytes) -> bool:
    """True if ``data`` disassembles cleanly through to a pickle STOP opcode.

    Used to tell a legacy bare pickle apart from an ordinary text file, so the
    two can be reported honestly rather than lumped together. Deliberately
    strict — it requires reaching STOP — because a text file can begin with a
    byte that happens to be a valid opcode, and calling a config file a pickle
    is its own kind of wrong answer.

    Disassembly only. The stream is never unpickled.
    """
    if not data:
        return False
    try:
        for opcode, _arg, _pos in pickletools.genops(io.BytesIO(data)):
            if opcode.name == "STOP":
                return True
    except Exception:
        return False
    return False


def pickle_content_opcode_count(data: bytes) -> int:
    """How many opcodes past the protocol header ``data`` disassembles into.

    Answers a narrower question than `looks_like_pickle_stream`: not "is this a
    complete pickle" but "was there anything here to look at at all". Zero means
    the disassembler got nothing beyond a bare `PROTO` byte — the file is
    truncated or is not a pickle — which is what separates "could not read it"
    from "read it, found nothing dangerous".

    Reaching STOP is deliberately *not* required, because a real and complete
    pickle need not be the whole file. joblib writes its arrays as raw bytes
    directly after the pickle's STOP, so the opcode walk over a valid
    `.pkl` from joblib's own test corpus dies on that trailing data after 54
    content opcodes. Requiring STOP called 75 such files unreadable.

    Disassembly only. The stream is never unpickled.
    """
    count = 0
    try:
        for opcode, _arg, _pos in pickletools.genops(io.BytesIO(data)):
            if opcode.name == "PROTO":
                # The header says which protocol follows; it is not content.
                continue
            count += 1
    except Exception:
        # A walk that dies partway still examined everything it counted.
        pass
    return count


class _NullWriter:
    """Sink for `pickletools.dis`, which validates by writing a listing."""

    def write(self, _text: str) -> None:
        pass


# Opcodes whose argument runs to a newline and can plausibly *start* a real
# pickle while carrying a lot of bytes. Each maps to the characters its
# argument legitimately begins with, so a file is only re-read when its second
# byte is consistent with the opcode its first byte claims to be.
#
# This guard is why a parquet file is not re-read: it opens `PAR1`, and while
# `P` is the PERSID opcode, PERSID is not on this list — no real pickle starts
# with a persistent id, and accepting it would mean re-reading every parquet,
# ORC and arrow file in a tree up to the sniff cap.
_NEWLINE_ARG_STARTS = {
    "S": b"'\"",                  # STRING — always quoted
    "V": None,                    # UNICODE — raw text, no reliable lead byte
    "I": b"0123456789+-",         # INT
    "L": b"0123456789+-",         # LONG
    "F": b"0123456789+-.",        # FLOAT
}


def _first_argument_overruns(data: bytes) -> bool:
    """Does `data`'s first opcode declare an argument longer than `data`?

    Discovery reads a bounded head and only re-reads when the head looked like
    an unfinished pickle. "At least one opcode parsed" is the usual signal, but
    a pickle that opens with a single huge literal completes *no* opcodes — so
    without this check a payload hidden behind one 64KB literal is never found,
    while the documented limit claims 16MB. Measured before it was fixed: a
    65,000-byte pad was caught and a 70,000-byte pad was not.

    Length-prefixed arguments are read exactly. Newline-terminated ones cannot
    be measured without the newline, so they are admitted only for the handful
    of opcodes that can really begin a pickle, and only when the following byte
    matches what that opcode's argument must start with.
    """
    if not data:
        return False
    op = pickletools.code2op.get(chr(data[0]))
    if op is None or op.arg is None:
        return False

    n = op.arg.n
    if n >= 0:
        # A fixed-width argument. These are a handful of bytes; they cannot be
        # what overran a 64KB read.
        return False

    if n == pickletools.UP_TO_NEWLINE:
        if op.code not in _NEWLINE_ARG_STARTS:
            return False
        if b"\n" in data:
            # The terminator is already in view, so the argument is not what
            # ran off the end — something else failed, and re-reading will not
            # change that.
            return False
        lead = _NEWLINE_ARG_STARTS[op.code]
        return lead is None or (len(data) > 1 and data[1] in lead)

    # Length-prefixed: read the declared size and believe it only far enough to
    # decide whether a bigger read would reach the end of the argument.
    widths = {
        pickletools.TAKEN_FROM_ARGUMENT1: 1,
        pickletools.TAKEN_FROM_ARGUMENT4: 4,
        pickletools.TAKEN_FROM_ARGUMENT4U: 4,
        pickletools.TAKEN_FROM_ARGUMENT8U: 8,
    }
    width = widths.get(n)
    if width is None or len(data) < 1 + width:
        return False
    declared = int.from_bytes(data[1 : 1 + width], "little")
    return 1 + width + declared > len(data)


def head_looks_like_pickle(data: bytes) -> tuple[bool, bool]:
    """Does the head of a file begin with a genuinely valid pickle?

    Used by discovery on files no extension claimed, where the question is not
    "what does this pickle import" but the earlier one: is this a pickle at
    all? Getting that wrong in either direction is expensive — miss it and a
    payload is invisible, over-claim it and every SBOM fills with phantom
    components — so the bar here is deliberately higher than elsewhere.

    Parsing as opcodes is *not* enough, and assuming it was is a trap worth
    recording: `.` is the STOP opcode, so on a "reaches STOP" test every CSS
    file that opens with a class selector is a pickle. Measured against a real
    `node_modules`, that rule claimed JavaScript, stylesheets, TypeScript
    declarations and a man page.

    So the head must *validate*: `pickletools.dis` walks the stack, and a
    pickle that pops from an empty stack or ends holding anything other than
    one object is rejected. Validation runs against the prefix ending at the
    first STOP rather than the whole buffer, so a payload followed by a corrupt
    tail — the nullifAI shape — is still recognized instead of being thrown
    out along with its own garbage.

    Returns `(is_pickle, may_be_truncated)`. The second flag is the caller's
    escalation signal: opcodes parsed cleanly but no STOP appeared, which is
    what a real pickle larger than the read window looks like.

    Disassembly only. The stream is never unpickled.
    """
    if not data:
        return (False, False)

    stop_at = None
    parsed = 0
    try:
        for opcode, _arg, pos in pickletools.genops(io.BytesIO(data)):
            parsed += 1
            if opcode.name == "STOP":
                stop_at = pos + 1
                break
    except Exception:
        pass

    if stop_at is None:
        # No complete pickle in view. Worth a bigger read if something parsed
        # — or if nothing parsed *because* the very first opcode carries an
        # argument that runs off the end of the buffer, which is the one way a
        # genuine pickle yields no opcodes at all.
        return (False, parsed > 0 or _first_argument_overruns(data))

    try:
        pickletools.dis(io.BytesIO(data[:stop_at]), out=_NullWriter())
    except Exception:
        return (False, False)
    return (True, False)

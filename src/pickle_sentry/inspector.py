"""Inspect pickle byte streams WITHOUT executing them.

The analysis core is an abstract interpreter over ``pickletools.genops``
(a pure disassembler): it tracks a symbolic stack so it can resolve *which
callables a pickle actually invokes* through REDUCE / NEWOBJ / INST —
including callables hidden in the memo and retrieved with GET at call time —
instead of merely noticing which globals are mentioned. A malicious pickle's
__reduce__ payload is never run by this module.
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import pickletools
import tarfile
import zipfile
import zlib
from dataclasses import dataclass

from .model import Finding

# Globals that give a pickle direct code / command execution, file or network access.
DANGEROUS_GLOBALS = {
    "os.system", "os.popen", "os.execv", "os.execve", "os.execvp", "os.spawnl",
    "os.spawnle", "os.spawnlp", "os.spawnve", "os.spawnvp", "posix.system",
    "nt.system", "subprocess.Popen", "subprocess.run", "subprocess.call",
    "subprocess.check_output", "subprocess.check_call", "subprocess.getoutput",
    "builtins.eval", "builtins.exec", "builtins.__import__", "builtins.compile",
    "builtins.open", "builtins.input", "builtins.getattr", "builtins.setattr",
    "__builtin__.eval", "__builtin__.exec", "__builtin__.__import__",
    "pty.spawn", "commands.getoutput", "socket.socket", "urllib.request.urlopen",
    "http.client.HTTPConnection", "shutil.rmtree", "pathlib.Path.write_text",
    "pathlib.Path.write_bytes", "code.InteractiveConsole", "code.eval",
    "runpy.run_module", "runpy.run_path", "importlib.import_module",
    "ctypes.CDLL", "ctypes.cdll", "multiprocessing.Process",
}

# Command-execution-capable globals that look innocuous (GHSA-g38g-8gr9-h9xp
# class, per Wiz's analysis): stdlib helpers that run a shell command, spawn a
# pager subprocess, or open a command stream when *called*. They are only
# dangerous on invocation, so they are judged in _judge against the invoked
# set alone — a mere reference (GLOBAL / STACK_GLOBAL with no REDUCE /
# NEWOBJ / INST call) must not be flagged high. Several live under otherwise
# benign prefixes (uuid.*), which is exactly how they bypassed blocklists.
INVOKED_DANGEROUS_GLOBALS = {
    "uuid._get_command_stdout",
    "_osx_support._read_output", "_osx_support._find_build_tool",
    "_aix_support._read_cmd_output",
    "_pyrepl.pager.pipe_pager", "_pyrepl.pager.tempfile_pager",
    "imaplib.IMAP4_stream",
    "test.support.script_helper.assert_python_ok",
    "test.support.script_helper.assert_python_failure",
}

# ML-library globals (torch.* / numpy.*): routine ONLY when they are the
# standard data-reconstruction entry points below — the globals a legitimate
# tensor / array pickle invokes to rebuild its data (tensor storage, dtype,
# array reconstruction). Any OTHER torch/numpy global a pickle *invokes* via
# REDUCE / NEWOBJ / INST is code execution surface, not data reconstruction:
# the published bypass class (Picklescan GHSA fixtures) reaches command /
# code execution through exactly such entry points, e.g.
#   torch.utils.collect_env.run / .run_and_read_all   (runs shell commands)
#   torch.utils.bottleneck.__main__.run_cprofile / .run_autograd_prof
#   torch.jit.unsupported_tensor_ops.execWrapper      (exec)
#   torch._inductor.codecache.compile_file            (compiles code)
#   torch.utils._config_module.ConfigModule.load_config
#   torch.fx.experimental.symbolic_shapes.ShapeEnv.evaluate_guards_expression
#   torch._dynamo.guards.GuardBuilder.get
#   torch.utils.data.datapipes.utils.decoder.basichandlers
#   numpy.testing._private.utils.runstring            (evaluates a string)
#   numpy.f2py.crackfortran.getlincoef
# Like INVOKED_DANGEROUS_GLOBALS, these are judged against the invoked set
# alone — a mere reference to a torch/numpy global is never flagged.
ML_GLOBAL_PREFIXES = ("torch.", "numpy.")

ML_RECONSTRUCTION_GLOBALS = {
    # torch tensor / parameter reconstruction
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter",
    "torch._utils._rebuild_parameter_with_state",
    "torch._utils._rebuild_meta_tensor_no_storage",
    "torch._utils._rebuild_wrapper_subclass",
    "torch.storage.TypedStorage", "torch.TypedStorage",
    "torch.storage.UntypedStorage", "torch.UntypedStorage",
    "torch.jit._pickle.build_intlist",
    # numpy array reconstruction
    "numpy.dtype", "numpy.ndarray",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer",
}

# Modules whose mere import inside a pickle is a strong smell.
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "pty", "commands",
                      "socket", "shutil", "runpy", "ctypes"}

# Globals routinely used to reconstruct ordinary data (DataFrames, tensors,
# datetimes). A REDUCE invoking only these is normal pickle mechanics.
BENIGN_GLOBAL_PREFIXES = (
    "collections.", "copyreg.", "builtins.object", "__builtin__.object",
    "numpy.", "pandas.", "pyarrow.", "torch.", "datetime.", "dateutil.",
    "decimal.", "uuid.", "re.", "codecs.", "typing.", "enum.",
)

# Extensions routed to formats.inspect_artifact_bytes by inspect_bytes().
ARTIFACT_EXTS = {".npy", ".npz", ".keras", ".safetensors", ".gguf"}

_MAX_DEPTH = 3  # container peeling depth and nested-pickle recursion depth

_SEVEN_Z_MAGIC = b"7z\xbc\xaf'\x1c"

# --- Resource limits -------------------------------------------------------
# Inspection must stay bounded no matter how hostile the input is: a scanner
# that can be made to burn unbounded CPU or memory by the file it is checking
# is itself a denial-of-service surface. Every limit that stops an inspection
# short produces a low-severity SCAN-*-LIMIT finding instead of failing
# silently, so a partial result is always labelled as partial.

DEFAULT_MAX_OPCODES = 2_000_000          # pickle opcodes disassembled per stream
DEFAULT_MAX_INFLATED_BYTES = 512 * 1024 * 1024   # decompression output per wrapper
DEFAULT_MAX_ARCHIVE_ENTRY_BYTES = 256 * 1024 * 1024  # per archive member
DEFAULT_MAX_ARCHIVE_TOTAL_BYTES = 512 * 1024 * 1024  # per archive, all members
DEFAULT_MAX_ARCHIVE_RATIO = 100          # declared uncompressed : compressed


@dataclass(frozen=True)
class InspectionLimits:
    """Caps applied to every inspection; see the constants above."""

    max_opcodes: int = DEFAULT_MAX_OPCODES
    max_inflated_bytes: int = DEFAULT_MAX_INFLATED_BYTES
    max_archive_entry_bytes: int = DEFAULT_MAX_ARCHIVE_ENTRY_BYTES
    max_archive_total_bytes: int = DEFAULT_MAX_ARCHIVE_TOTAL_BYTES
    max_archive_ratio: int = DEFAULT_MAX_ARCHIVE_RATIO


DEFAULT_LIMITS = InspectionLimits()

# --- Symbolic values -------------------------------------------------------
# A symbol is a tuple: ("global", "module.name") | ("str", value) |
# ("bytes", value) | ("unknown",) | ("other",) | ("mark",) |
# ("dict", keys, str_values, global_values) — a dict whose string keys,
# string values and global values are tracked, so a BUILD that applies the
# dict as state to a module object (rebinding its attributes) is visible.
_UNKNOWN = ("unknown",)
_OTHER = ("other",)
_MARK = ("mark",)


def _global(name: str):
    return ("global", name)


def _dict_sym():
    return ("dict", frozenset(), frozenset(), frozenset())


def _dict_add(dsym, key, value):
    """Return a new dict symbol with one key/value pair folded in."""
    _tag, keys, str_values, global_values = dsym
    if key[0] == "str":
        keys = keys | {key[1]}
    if value[0] == "str":
        str_values = str_values | {value[1]}
    elif value[0] == "global":
        global_values = global_values | {value[1]}
    return ("dict", keys, str_values, global_values)


class _Analysis:
    """Everything collected from one pickle stream (plus its nested streams)."""

    def __init__(self) -> None:
        self.globals_referenced: list[str] = []
        self.invocations: list[str] = []
        self.unresolved_invocations: int = 0
        self.truncated: bool = False
        self.opcodes: int = 0
        self.opcode_limit_hit: bool = False
        self.nested_invocations: list[str] = []
        self.nested_globals: list[str] = []
        # (global, bound names) for each BUILD applied directly to a global
        # value — the module-attribute-rebinding shape.
        self.module_rebinds: list = []
        # Offset just past this stream's STOP opcode, or None if the stream
        # did not terminate cleanly. Used by the multi-stream driver.
        self.end_offset: int | None = None

    @property
    def anything_invoked(self) -> bool:
        return bool(self.invocations) or self.unresolved_invocations > 0

    def merge_stream(self, child: "_Analysis") -> None:
        """Merge a concatenated sibling stream (same level, not nested)."""
        self.globals_referenced.extend(child.globals_referenced)
        self.invocations.extend(child.invocations)
        self.unresolved_invocations += child.unresolved_invocations
        self.truncated = self.truncated or child.truncated
        self.opcodes += child.opcodes
        self.opcode_limit_hit = self.opcode_limit_hit or child.opcode_limit_hit
        self.module_rebinds.extend(child.module_rebinds)
        self.nested_globals.extend(child.nested_globals)
        self.nested_invocations.extend(child.nested_invocations)

    def merge_nested(self, child: "_Analysis") -> None:
        self.globals_referenced.extend(child.globals_referenced)
        self.invocations.extend(child.invocations)
        self.unresolved_invocations += child.unresolved_invocations
        self.opcode_limit_hit = self.opcode_limit_hit or child.opcode_limit_hit
        self.nested_globals.extend(child.globals_referenced)
        self.nested_invocations.extend(child.invocations)
        self.nested_globals.extend(child.nested_globals)
        self.nested_invocations.extend(child.nested_invocations)


def _memo_key(arg):
    if isinstance(arg, int):
        return arg
    try:
        return int(arg)
    except (TypeError, ValueError):
        return arg


def _analyze(data: bytes, depth: int = 0,
             limits: InspectionLimits = DEFAULT_LIMITS) -> _Analysis:
    """Abstractly interpret a pickle stream; never raises."""
    result = _Analysis()
    stack: list = []
    memo: dict = {}

    def push(sym) -> None:
        # A bytes constant that itself looks like a pickle stream is a nested
        # pickle (the classic smuggling shape): analyse and merge it.
        if sym[0] == "bytes" and depth < _MAX_DEPTH and sym[1][:1] == b"\x80":
            child = _analyze(sym[1], depth + 1, limits)
            if child.opcodes >= 1:
                result.merge_nested(child)
        stack.append(sym)

    def pop():
        return stack.pop() if stack else _UNKNOWN

    def pop_to_mark() -> list:
        items = []
        while stack:
            sym = stack.pop()
            if sym == _MARK:
                break
            items.append(sym)
        items.reverse()
        return items

    try:
        for opcode, arg, _pos in pickletools.genops(data):
            result.opcodes += 1
            if result.opcodes > limits.max_opcodes:
                # Opcode flood: stop disassembling this stream. What was
                # collected so far is still judged, and _judge labels the
                # result partial with SCAN-OPCODE-LIMIT.
                result.opcode_limit_hit = True
                break
            name = opcode.name

            if name in ("PROTO", "FRAME"):
                continue
            elif name == "STOP":
                result.end_offset = _pos + 1
                break
            elif name == "GLOBAL":
                if isinstance(arg, str) and " " in arg:
                    module, attr = arg.split(" ", 1)
                    full = f"{module}.{attr}"
                elif isinstance(arg, str):
                    full = arg
                else:
                    push(_UNKNOWN)
                    continue
                result.globals_referenced.append(full)
                push(_global(full))
            elif name == "STACK_GLOBAL":
                attr = pop()
                module = pop()
                if module[0] == "str" and attr[0] == "str":
                    full = f"{module[1]}.{attr[1]}"
                    result.globals_referenced.append(full)
                    push(_global(full))
                else:
                    push(_UNKNOWN)
            elif name == "REDUCE":
                args_sym = pop()      # top of stack: normally the args tuple
                callable_sym = pop()  # below it: normally the callable
                invoked_here = []
                if callable_sym[0] == "global":
                    invoked_here.append(callable_sym[1])
                if args_sym[0] == "global":
                    # Evasive / hand-written streams may place the callable
                    # ABOVE its argument tuple — e.g. build the args first,
                    # then fetch the callable from the memo (MEMOIZE/BINGET)
                    # as the last step before REDUCE. CPython's unpickler
                    # rejects that operand order, but it is never ordinary
                    # data either: in a well-formed pickle the top of stack
                    # at REDUCE is always the args tuple, never a bare
                    # global. A global in either operand slot of a REDUCE is
                    # an attempted invocation, so count it.
                    invoked_here.append(args_sym[1])
                if invoked_here:
                    result.invocations.extend(invoked_here)
                else:
                    result.unresolved_invocations += 1
                push(_UNKNOWN)
            elif name == "NEWOBJ":
                pop()  # args tuple
                cls_sym = pop()
                if cls_sym[0] == "global":
                    result.invocations.append(cls_sym[1])
                else:
                    result.unresolved_invocations += 1
                push(_UNKNOWN)
            elif name == "NEWOBJ_EX":
                pop()  # kwargs
                pop()  # args
                cls_sym = pop()
                if cls_sym[0] == "global":
                    result.invocations.append(cls_sym[1])
                else:
                    result.unresolved_invocations += 1
                push(_UNKNOWN)
            elif name == "INST":
                # arg is "module class"; arguments sit on the stack above a MARK.
                if isinstance(arg, str) and " " in arg:
                    module, attr = arg.split(" ", 1)
                    full = f"{module}.{attr}"
                    result.globals_referenced.append(full)
                    result.invocations.append(full)
                else:
                    result.unresolved_invocations += 1
                pop_to_mark()
                push(_UNKNOWN)
            elif name == "OBJ":
                items = pop_to_mark()
                if items and items[0][0] == "global":
                    result.invocations.append(items[0][1])
                else:
                    result.unresolved_invocations += 1
                push(_UNKNOWN)
            elif name == "BUILD":
                state = pop()  # the state; the object under it stays on the stack
                target = stack[-1] if stack else _UNKNOWN
                if target[0] == "global":
                    # BUILD applied directly to a global value. Legitimate
                    # pickles BUILD on instances they just constructed (via
                    # REDUCE / NEWOBJ / INST); applying state directly to a
                    # global — classically a module object fetched with
                    # GLOBAL / STACK_GLOBAL — rewrites that global's
                    # attribute dict in the victim's process (the
                    # sys-module-override shape: rebind a module attribute
                    # to 'eval' / 'builtins', then invoke through it).
                    bound = frozenset()
                    if state[0] == "dict":
                        bound = state[1] | state[2] | state[3]
                    result.module_rebinds.append((target[1], bound))
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if stack:
                    memo[_memo_key(arg)] = stack[-1]
            elif name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                push(memo.get(_memo_key(arg), _UNKNOWN))
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE",
                          "BINUNICODE8", "STRING"):
                push(("str", arg) if isinstance(arg, str) else _OTHER)
            elif name in ("SHORT_BINBYTES", "BINBYTES", "BINBYTES8", "BYTEARRAY8"):
                push(("bytes", arg) if isinstance(arg, (bytes, bytearray)) else _OTHER)
            elif name in ("BINSTRING", "SHORT_BINSTRING"):
                push(("bytes", arg) if isinstance(arg, (bytes, bytearray)) else _OTHER)
            elif name == "MARK":
                push(_MARK)
            elif name == "DICT":
                items = pop_to_mark()
                dsym = _dict_sym()
                for i in range(0, len(items) - 1, 2):
                    dsym = _dict_add(dsym, items[i], items[i + 1])
                push(dsym)
            elif name in ("TUPLE", "LIST", "FROZENSET"):
                pop_to_mark()
                push(_OTHER)
            elif name == "TUPLE1":
                pop()
                push(_OTHER)
            elif name == "TUPLE2":
                pop(); pop()
                push(_OTHER)
            elif name == "TUPLE3":
                pop(); pop(); pop()
                push(_OTHER)
            elif name == "EMPTY_DICT":
                push(_dict_sym())
            elif name in ("EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_SET",
                          "NONE", "INT", "BININT", "BININT1", "BININT2", "LONG",
                          "LONG1", "LONG4", "FLOAT", "BINFLOAT", "NEWTRUE",
                          "NEWFALSE", "PERSID"):
                push(_OTHER)
            elif name == "BINPERSID":
                pop()
                push(_OTHER)
            elif name in ("EXT1", "EXT2", "EXT4"):
                push(_UNKNOWN)
            elif name == "APPEND":
                pop()
            elif name == "SETITEMS":
                items = pop_to_mark()
                if stack and stack[-1][0] == "dict":
                    dsym = stack[-1]
                    for i in range(0, len(items) - 1, 2):
                        dsym = _dict_add(dsym, items[i], items[i + 1])
                    stack[-1] = dsym
            elif name in ("APPENDS", "ADDITEMS"):
                pop_to_mark()
            elif name == "SETITEM":
                value = pop()
                key = pop()
                if stack and stack[-1][0] == "dict":
                    stack[-1] = _dict_add(stack[-1], key, value)
            elif name == "POP":
                pop()
            elif name == "POP_MARK":
                pop_to_mark()
            elif name == "DUP":
                push(stack[-1] if stack else _UNKNOWN)
            elif name == "NEXT_BUFFER":
                push(_OTHER)
            elif name == "READONLY_BUFFER":
                if stack:
                    stack[-1] = _OTHER
            else:
                # Unmodelled opcode: degrade the top of stack to unknown
                # rather than guessing, and keep going.
                if stack and stack[-1] != _MARK:
                    stack[-1] = _UNKNOWN
    except Exception:
        # Truncated / corrupt stream: judge what was collected so far.
        result.truncated = True
    return result


_MAX_STREAMS = 8  # concatenated pickle streams analysed per byte string


def _analyze_all(data: bytes,
                 limits: InspectionLimits = DEFAULT_LIMITS) -> _Analysis:
    """Analyse a byte string that may hold several concatenated pickles.

    A pickle stream ends at its STOP opcode; anything after it is invisible
    to a single-stream analysis but NOT to a determined reader — and a
    second stream is a classic place to hide the payload behind a benign
    first stream (a list of short strings, say). Streams are followed while
    the remainder starts with the protocol marker b'\\x80' and the stream
    cap lasts; each stream is judged together with the first.
    """
    result = _analyze(data, limits=limits)
    offset = result.end_offset
    streams = 1
    while (offset is not None and streams < _MAX_STREAMS
           and 0 < offset < len(data) and data[offset:offset + 1] == b"\x80"):
        child = _analyze(data[offset:], limits=limits)
        if child.opcodes < 1:
            break
        result.merge_stream(child)
        streams += 1
        if child.end_offset is None:
            break
        offset += child.end_offset
    return result


# Names whose presence in a module-rebind state dict marks the rebind as an
# attempt to wire a code-execution primitive into a module's namespace.
_REBIND_DANGEROUS_NAMES = {
    "eval", "exec", "__import__", "compile", "open", "system", "popen",
    "getattr", "setattr", "builtins", "__builtins__", "__class__",
    "__dict__", "__globals__",
}


def _judge(analysis: _Analysis, path: str,
           limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Turn an _Analysis into findings (rule IDs / severities unchanged)."""
    referenced: list[str] = []
    for g in analysis.globals_referenced:
        if g not in referenced:
            referenced.append(g)
    invoked: list[str] = []
    for g in analysis.invocations:
        if g not in invoked:
            invoked.append(g)

    dangerous_invoked = sorted({g for g in invoked if g in DANGEROUS_GLOBALS})
    dangerous_referenced = sorted({g for g in referenced
                                   if g in DANGEROUS_GLOBALS and g not in dangerous_invoked})
    dangerous_mods = sorted({g for g in referenced
                             if g.split(".")[0] in DANGEROUS_MODULES
                             and g not in dangerous_invoked
                             and g not in dangerous_referenced})
    invoked_dangerous = sorted({g for g in invoked
                                if g in INVOKED_DANGEROUS_GLOBALS})
    ml_invoked = sorted({g for g in invoked
                         if g.startswith(ML_GLOBAL_PREFIXES)
                         and g not in ML_RECONSTRUCTION_GLOBALS})
    unknown_invoked = sorted({g for g in invoked
                              if g not in DANGEROUS_GLOBALS
                              and g not in INVOKED_DANGEROUS_GLOBALS
                              and not g.startswith(BENIGN_GLOBAL_PREFIXES)})

    findings: list[Finding] = []
    if dangerous_invoked:
        message = ("Pickle invokes dangerous callable(s) via REDUCE/NEWOBJ "
                   f"({', '.join(dangerous_invoked)}). Loading this file executes code. "
                   "Treat as malicious unless you created it yourself.")
        if any(g in analysis.nested_invocations for g in dangerous_invoked):
            message += (" The invocation occurs inside a nested pickle stream "
                        "embedded in a bytes constant.")
        if analysis.truncated:
            message += " The stream was truncated part-way; this analysis is partial."
        findings.append(Finding(
            rule_id="PICKLE-DANGEROUS-REDUCE",
            severity="critical",
            path=path, line=None,
            message=message,
            evidence=", ".join(dangerous_invoked),
            cve="CVE-2026-57845",
        ))
    elif dangerous_referenced:
        findings.append(Finding(
            rule_id="PICKLE-DANGEROUS-GLOBAL",
            severity="high",
            path=path, line=None,
            message=f"Pickle references dangerous callable(s): {', '.join(dangerous_referenced)}.",
            evidence=", ".join(dangerous_referenced),
            cve="CVE-2026-57845",
        ))

    if invoked_dangerous:
        findings.append(Finding(
            rule_id="PICKLE-INVOKED-DANGEROUS-GLOBAL",
            severity="critical",
            path=path, line=None,
            message=("Pickle invokes command-execution-capable global(s) via "
                     f"REDUCE/NEWOBJ ({', '.join(invoked_dangerous)}). These "
                     "stdlib helpers look innocuous but run commands when "
                     "called (the GHSA-g38g-8gr9-h9xp bypass class). Loading "
                     "this file executes code. Treat as malicious unless you "
                     "created it yourself."),
            evidence=", ".join(invoked_dangerous),
            cve="CVE-2026-57845",
        ))

    if ml_invoked:
        findings.append(Finding(
            rule_id="PICKLE-INVOKED-ML-GLOBAL",
            severity="critical",
            path=path, line=None,
            message=("Pickle invokes torch/numpy global(s) via REDUCE/NEWOBJ "
                     f"({', '.join(ml_invoked)}) that are not standard "
                     "tensor/array reconstruction entry points. Invoked ML "
                     "globals run library code paths — profilers, config "
                     "loaders, exec wrappers and string evaluators in this "
                     "class execute commands or code (the torch/numpy GHSA "
                     "bypass class). Loading this file executes code. Treat "
                     "as malicious unless you created it yourself."),
            evidence=", ".join(ml_invoked),
            cve="CVE-2026-57845",
        ))

    if unknown_invoked:
        findings.append(Finding(
            rule_id="PICKLE-REDUCE-CALLABLE",
            severity="high",
            path=path, line=None,
            message=("Pickle invokes non-standard callable(s) via REDUCE/NEWOBJ "
                     f"({', '.join(unknown_invoked)}). Loading it runs that code — "
                     "this is the shape of the CVE-2026-57845 PoC payload."),
            evidence=", ".join(unknown_invoked),
            cve="CVE-2026-57845",
        ))

    if analysis.module_rebinds:
        bound_names = sorted({n for _g, bound in analysis.module_rebinds
                              for n in bound})
        targets = sorted({g for g, _bound in analysis.module_rebinds})
        dangerous_bound = [n for n in bound_names
                           if n in _REBIND_DANGEROUS_NAMES
                           or n.rsplit(".", 1)[-1] in _REBIND_DANGEROUS_NAMES]
        findings.append(Finding(
            rule_id="PICKLE-MODULE-REBIND",
            severity="critical" if dangerous_bound else "high",
            path=path, line=None,
            message=("Pickle applies BUILD state directly to global(s) "
                     f"({', '.join(targets)}), rebinding their attributes "
                     "during unpickling (bound names: "
                     f"{', '.join(bound_names) or 'unknown'}). Legitimate "
                     "pickles BUILD on instances they constructed; rewriting "
                     "a module's namespace mid-load is the sys-module-"
                     "override shape, used to smuggle a callable such as "
                     "eval past scanners under a trusted module's name. "
                     "Treat as malicious unless you created it yourself."),
            evidence=", ".join(targets),
            cve="CVE-2026-57845",
        ))

    if dangerous_mods:
        findings.append(Finding(
            rule_id="PICKLE-SUSPICIOUS-MODULE",
            severity="high" if analysis.anything_invoked else "medium",
            path=path, line=None,
            message=f"Pickle references OS/subprocess-level module globals: {', '.join(dangerous_mods)}.",
            evidence=", ".join(dangerous_mods),
        ))

    if not findings:
        if analysis.opcodes == 0:
            findings.append(Finding(
                rule_id="PICKLE-UNPARSEABLE",
                severity="medium",
                path=path, line=None,
                message=("Pickle stream could not be disassembled (no valid pickle "
                         "opcodes could be parsed). The file may be corrupt, "
                         "truncated, or not a pickle at all; because it cannot be "
                         "inspected, do not load it from an untrusted source."),
            ))
        else:
            message = ("Pickle file present. Pickle is code, not data: never load it from an "
                       "untrusted source. Globals seen: "
                       + (", ".join(sorted(set(referenced))[:8]) or "none parsed"))
            if analysis.truncated:
                message += " The stream was truncated part-way; this analysis is partial."
            findings.append(Finding(
                rule_id="PICKLE-FILE-PRESENT",
                severity="medium",
                path=path, line=None,
                message=message,
                evidence=", ".join(sorted(set(referenced))[:8]),
            ))
    if analysis.opcode_limit_hit:
        findings.append(Finding(
            rule_id="SCAN-OPCODE-LIMIT",
            severity="low",
            path=path, line=None,
            message=(f"Disassembly stopped at the opcode ceiling: {analysis.opcodes} "
                     f"opcodes read (limit {limits.max_opcodes}). Inspection of this "
                     "stream is partial; content past the ceiling was not analysed."),
            evidence=f"{analysis.opcodes} opcodes",
        ))
    return findings


# --- Container peeling -----------------------------------------------------

def _decompress_capped(factory, data: bytes, cap: int):
    """Decompress via a file-object factory, reading at most cap+1 bytes.

    Returns (inner_bytes, capped) or None if the stream is not valid for
    that format. Reading through the streaming API means a decompression
    bomb is stopped at the cap instead of being materialised in memory.
    """
    try:
        with factory(io.BytesIO(data)) as fh:
            out = fh.read(cap + 1)
    except Exception:
        return None
    return out[:cap], len(out) > cap


def _try_peel_compression(data: bytes, cap: int):
    """Return (inner_bytes, suffix, capped) if data is a compression wrapper.

    Decompression output is capped at cap bytes; capped=True means the
    wrapper inflates past the cap and inner_bytes holds only the first cap
    bytes (the caller labels the inspection partial).
    """
    if data[:2] == b"\x1f\x8b":
        got = _decompress_capped(lambda bio: gzip.GzipFile(fileobj=bio), data, cap)
        return (got[0], "gzip", got[1]) if got is not None else None
    if data[:3] == b"BZh" and data[3:4].isdigit():
        got = _decompress_capped(lambda bio: bz2.BZ2File(bio), data, cap)
        return (got[0], "bz2", got[1]) if got is not None else None
    if data[:6] == b"\xfd7zXZ\x00":
        got = _decompress_capped(lambda bio: lzma.LZMAFile(bio), data, cap)
        if got is None:
            got = _decompress_capped(
                lambda bio: lzma.LZMAFile(bio, format=lzma.FORMAT_ALONE), data, cap)
        return (got[0], "xz", got[1]) if got is not None else None
    if data[:1] == b"\x78":
        try:
            out = zlib.decompressobj().decompress(data, cap + 1)
        except Exception:
            return None
        return out[:cap], "zlib", len(out) > cap
    return None


def zip_entry_skip_reason(info: zipfile.ZipInfo,
                          limits: InspectionLimits) -> str | None:
    """Why a zip entry must not be inflated, or None if it may be read.

    Judged from the central directory alone: the declared uncompressed size
    and the compression ratio expose a zip bomb before a single byte is
    inflated.
    """
    if info.file_size > limits.max_archive_entry_bytes:
        return (f"declared uncompressed size of {info.file_size} bytes exceeds "
                f"the {limits.max_archive_entry_bytes}-byte per-entry cap")
    if info.compress_size > 0 and info.file_size > 0:
        ratio = info.file_size / info.compress_size
        if ratio > limits.max_archive_ratio:
            return (f"compression ratio of {ratio:.0f}:1 exceeds the "
                    f"{limits.max_archive_ratio}:1 cap")
    return None


def read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                   limits: InspectionLimits) -> bytes | None:
    """Read one zip entry with a hard cap; None if it grows past the cap.

    The declared size can lie, so the read itself is capped too: at most
    per-entry-cap + 1 bytes are ever materialised for one entry.
    """
    cap = limits.max_archive_entry_bytes
    with zf.open(info) as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        return None
    return data


def archive_limit_finding(path: str, skipped: list) -> Finding:
    """One SCAN-ARCHIVE-LIMIT finding summarising entries skipped for limits.

    skipped: list of (entry_name, reason). A single summary finding per
    archive keeps a hostile archive with thousands of entries from flooding
    the report.
    """
    details = "; ".join(f"{name}: {reason}" for name, reason in skipped[:5])
    if len(skipped) > 5:
        details += f"; and {len(skipped) - 5} more entr(ies)"
    return Finding(
        "SCAN-ARCHIVE-LIMIT", "low", path, None,
        "Archive entries were NOT inflated because they exceed the scanner's "
        f"resource limits ({details}). Their contents were not inspected; "
        "extract and scan them separately before trusting this archive.",
        evidence=", ".join(name for name, _ in skipped[:5]))


def _member_findings(members, path: str, depth: int,
                     limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Analyse archive members that look like pickle streams.

    members: list of (name, bytes). A member qualifies if its name ends in
    .pkl or its bytes start with the pickle protocol marker b'\\x80'; a member
    matched only by the byte sniff whose contents turn out not to parse as a
    pickle at all is ignored (raw tensor shards can start with 0x80 by chance).
    """
    findings: list[Finding] = []
    for name, member in members:
        by_name = name.lower().endswith(".pkl")
        by_bytes = member[:1] == b"\x80"
        if not (by_name or by_bytes):
            continue
        sub = _inspect_stream(member, f"{path}!{name}", depth + 1, limits)
        if by_bytes and not by_name and sub and all(
                f.rule_id == "PICKLE-UNPARSEABLE" for f in sub):
            continue
        findings.extend(sub)
    return findings


def _walk_zip_local_headers(data: bytes,
                              limits: InspectionLimits = DEFAULT_LIMITS):
    """Extract zip entries by walking local file headers, ignoring the
    central directory entirely.

    The fallback for archives whose central directory is damaged or whose
    entries fail CRC checks: the local headers carry everything needed to
    inflate the deflate streams, and the CRC is never consulted (this
    scanner verifies content by analysing it, not by trusting checksums).
    Returns (members, uninspectable, skipped) — members holds only pickle
    candidates, uninspectable holds (name, reason) for entries that cannot
    be read at all (encrypted, unsupported compression), skipped holds
    (name, reason) for entries dropped by the resource limits.
    """
    import struct

    members: list = []
    uninspectable: list = []
    skipped: list = []
    inflated = 0
    offset = 0
    cap = limits.max_archive_entry_bytes
    while data[offset:offset + 4] == b"PK\x03\x04":
        if offset + 30 > len(data):
            break
        (_sig, _ver, flags, method, _mt, _md, _crc, csize, usize,
         nlen, elen) = struct.unpack_from("<IHHHHHIIIHH", data, offset)
        name_bytes = data[offset + 30: offset + 30 + nlen]
        name = name_bytes.decode("utf-8", "replace")
        start = offset + 30 + nlen + elen
        # Only pickle-bearing entries are this scanner's concern: an
        # encrypted text file in a zip is unremarkable, but an encrypted
        # pickle entry in a checkpoint archive is a payload no scanner
        # can verify — that distinction is what PICKLE-ARCHIVE-
        # UNINSPECTABLE is for.
        is_candidate = name.lower().endswith(
            (".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin"))
        if flags & 0x41:
            if is_candidate:
                uninspectable.append((name, "entry is encrypted"))
            break  # the data length is unknowable; cannot resynchronise
        if usize > cap:
            skipped.append((name, f"declared uncompressed size of {usize} "
                                  f"bytes exceeds the {cap}-byte per-entry cap"))
            if csize == 0 or flags & 0x8:
                break
            offset = start + csize
            continue
        if inflated + max(usize, 0) > limits.max_archive_total_bytes:
            skipped.append((name, "the archive inflation budget of "
                                  f"{limits.max_archive_total_bytes} bytes was "
                                  "already reached"))
            break
        blob = None
        if method == 0:
            if flags & 0x8 or csize == 0:
                nxt = data.find(b"PK\x03\x04", start)
                if nxt == -1:
                    nxt = data.find(b"PK\x01\x02", start)
                blob = data[start:] if nxt == -1 else data[start:nxt]
                offset = len(data) if nxt == -1 else nxt
            else:
                blob = data[start:start + csize]
                offset = start + csize
        elif method == 8:
            try:
                dobj = zlib.decompressobj(-15)
                if csize > 0 and not flags & 0x8:
                    blob = dobj.decompress(data[start:start + csize], cap + 1)
                    offset = start + csize
                else:
                    chunk = data[start:]
                    blob = dobj.decompress(chunk, cap + 1)
                    consumed = len(chunk) - len(dobj.unused_data)
                    offset = start + consumed
                    if data[offset:offset + 4] == b"PK\x07\x08":
                        offset += 16
                    elif dobj.eof:
                        offset += 12
            except zlib.error:
                if is_candidate:
                    uninspectable.append((name, "deflate stream is corrupt"))
                break
        else:
            if is_candidate:
                uninspectable.append((name, f"compression method {method} is "
                                            "not supported"))
            if csize == 0 or flags & 0x8:
                break
            offset = start + csize
            continue
        if blob is None:
            break
        if len(blob) > cap:
            skipped.append((name, f"entry grew past the {cap}-byte per-entry "
                                  "cap while being inflated"))
            continue
        inflated += len(blob)
        if name.lower().endswith(".pkl") or blob[:1] == b"\x80":
            members.append((name, blob))
    return members, uninspectable, skipped


def _inspect_zip(data: bytes, path: str, depth: int,
                 limits: InspectionLimits = DEFAULT_LIMITS):
    """Findings for a zip archive, or None if it is not a readable zip."""
    members: list = []
    skipped: list = []
    uninspectable: list = []
    cd_failed = False
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        zf = None
        cd_failed = True
    if zf is not None:
        inflated = 0
        with zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                reason = zip_entry_skip_reason(info, limits)
                if reason is None and inflated + info.file_size > limits.max_archive_total_bytes:
                    reason = (f"the archive inflation budget of "
                              f"{limits.max_archive_total_bytes} bytes was already reached")
                if reason is not None:
                    skipped.append((info.filename, reason))
                    continue
                try:
                    member = read_zip_entry(zf, info, limits)
                except Exception:
                    # Bad CRC, encrypted entry, unsupported method: the
                    # central-directory reader cannot produce this entry.
                    # Fall back to walking the local headers instead of
                    # silently waving the entry through.
                    cd_failed = True
                    break
                if member is None:
                    skipped.append((info.filename,
                                     "entry grew past the "
                                     f"{limits.max_archive_entry_bytes}-byte per-entry "
                                     "cap while being inflated"))
                    continue
                inflated += len(member)
                # Only pickle candidates are retained; other entries (raw
                # tensor shards) are dropped as soon as they are sniffed,
                # so a large archive's data payload is never held in
                # memory wholesale.
                if info.filename.lower().endswith(".pkl") or member[:1] == b"\x80":
                    members.append((info.filename, member))
    if cd_failed:
        members, uninspectable, skipped = _walk_zip_local_headers(data, limits)
    findings = _member_findings(members, path, depth, limits)
    if uninspectable:
        details = "; ".join(f"{name}: {reason}"
                            for name, reason in uninspectable[:5])
        findings.append(Finding(
            "PICKLE-ARCHIVE-UNINSPECTABLE", "high", path, None,
            "Archive contains entries that could not be inspected "
            f"({details}). Content a scanner cannot read inside a "
            "checkpoint archive is a known evasion shape: encrypted or "
            "damaged entries sail past central-directory scanners as "
            "'clean'. Extract the entries and scan them separately, or "
            "treat the archive as untrusted.",
            evidence=", ".join(name for name, _ in uninspectable[:5])))
    if skipped:
        findings.append(archive_limit_finding(path, skipped))
    if findings:
        return findings
    return [Finding("PICKLE-FILE-PRESENT", "medium", path, None,
                    "Zip-based checkpoint present; no pickle stream could be parsed. "
                    "Treat as untrusted code-bearing data until verified.")]


def _inspect_tar(data: bytes, path: str, depth: int,
                 limits: InspectionLimits = DEFAULT_LIMITS):
    """Findings for a tar archive, or None if it is not a readable tar."""
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError:
        return None
    members = []
    skipped = []
    inflated = 0
    cap = limits.max_archive_entry_bytes
    with tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            if member.size > cap:
                skipped.append((member.name,
                                 f"declared size of {member.size} bytes exceeds "
                                 f"the {cap}-byte per-entry cap"))
                continue
            if inflated + member.size > limits.max_archive_total_bytes:
                skipped.append((member.name,
                                 "the archive inflation budget of "
                                 f"{limits.max_archive_total_bytes} bytes was "
                                 "already reached"))
                continue
            try:
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                blob = fh.read(cap + 1)
            except Exception:
                continue
            if len(blob) > cap:
                skipped.append((member.name,
                                 f"entry grew past the {cap}-byte per-entry cap "
                                 "while being read"))
                continue
            inflated += len(blob)
            if member.name.lower().endswith(".pkl") or blob[:1] == b"\x80":
                members.append((member.name, blob))
    findings = _member_findings(members, path, depth, limits)
    if skipped:
        findings.append(archive_limit_finding(path, skipped))
    if findings:
        return findings
    return [Finding("PICKLE-FILE-PRESENT", "medium", path, None,
                    "Tar archive present; no pickle stream could be parsed inside it. "
                    "Treat as untrusted code-bearing data until verified.")]


def _inspect_stream(data: bytes, path: str, depth: int,
                    limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Peel containers (depth-capped), then analyse the pickle stream."""
    if depth < _MAX_DEPTH:
        # 7z cannot be read with the standard library; flag it as opaque
        # instead of waving it through — opaque containers are the known
        # Hub-scanner evasion route (the NullifAI bypass used 7z archives).
        if data[:6] == _SEVEN_Z_MAGIC:
            return [Finding(
                "PICKLE-CONTAINER-OPAQUE", "high", path, None,
                "7-Zip archive (7z magic bytes). pickle-sentry cannot inspect "
                "inside 7-Zip archives with the Python standard library, and "
                "opaque containers are the known evasion route against Hub "
                "pickle scanners (the NullifAI bypass hid payloads in a 7z "
                "archive). Extract the archive and scan its contents before "
                "loading anything from it.")]
        peeled = _try_peel_compression(data, limits.max_inflated_bytes)
        if peeled is not None:
            inner, suffix, capped = peeled
            findings = _inspect_stream(inner, f"{path}!{suffix}", depth + 1, limits)
            if capped:
                findings.insert(0, Finding(
                    "SCAN-ARCHIVE-LIMIT", "low", f"{path}!{suffix}", None,
                    f"Decompression of the {suffix} wrapper reached the "
                    f"{limits.max_inflated_bytes}-byte inflation cap; only the "
                    "bytes up to the cap were inspected, so this result is "
                    "partial. The uncompressed stream is larger than what was "
                    "analysed."))
            return findings
        if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
            zip_findings = _inspect_zip(data, path, depth, limits)
            if zip_findings is not None:
                return zip_findings
        if len(data) > 262 and data[257:262] == b"ustar":
            tar_findings = _inspect_tar(data, path, depth, limits)
            if tar_findings is not None:
                return tar_findings
    return _judge(_analyze_all(data, limits=limits), path, limits)


def inspect_pickle_bytes(data: bytes, path: str,
                         limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Inspect raw pickle-family bytes (containers are peeled first)."""
    return _inspect_stream(data, path, 0, limits)


def inspect_bytes(data: bytes, path: str,
                  limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Single bytes-level entry point: dispatch on the path's extension.

    Model-artifact extensions (.npy/.npz/.keras/.safetensors/.gguf) go to
    formats.inspect_artifact_bytes; everything else is treated as a pickle
    stream (with container peeling).
    """
    ext = os.path.splitext(path)[1].lower()
    if ext in ARTIFACT_EXTS:
        from .formats import inspect_artifact_bytes
        return inspect_artifact_bytes(data, path, limits)
    return inspect_pickle_bytes(data, path, limits)


def inspect_file(path: str,
                 limits: InspectionLimits = DEFAULT_LIMITS) -> list[Finding]:
    """Inspect a pickle-family or model-artifact file on disk."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return [Finding("PICKLE-UNREADABLE", "low", path, None, f"Could not read file: {exc}")]
    return inspect_bytes(data, path, limits)

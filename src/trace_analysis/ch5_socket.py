"""Source-proven socket output streams and application wrapper bindings.

Only a canonical Socket/SSLSocket.getOutputStream() origin creates a write
sink.  Stream types, directory names and method names never create a transport
relation. Canonical queues require a shared instance, record constructor/getter
bindings, and a consumer with a proven socket stream. Unknown queues and object
returns remain boundaries.
The public wrapper result is a path descriptor dictionary; unknown is {}.
"""
from __future__ import annotations

import json
import re
import time
from collections import deque
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace


_ID = r"[A-Za-z_$][\w$]*"
_NAME = _ID + r"(?:\." + _ID + r")*"
_ASSIGN = re.compile(
    r"(?<![.\w$])(?P<lhs>(?:this\.)?" + _ID + r")\s*=\s*(?!=)(?P<rhs>[^;\n]{1,6000});"
)
_DECL = re.compile(
    r"\b(?P<type>" + _NAME + r"(?:<[^;={}\n]{0,500}>)?(?:\[\])?)\s+"
    r"(?P<var>" + _ID + r")\s*(?=[=;,)])"
)
_CALL = re.compile(r"(?<![\w$])(?P<full>" + _NAME + r")\s*\(")
_SOCKET_TYPES = {"java.net.Socket", "javax.net.ssl.SSLSocket"}
_STREAM_WRAPPERS = {"java.io.DataOutputStream", "java.io.BufferedOutputStream"}
_WRITE_INPUT_TYPES = {
    "write": {"byte[]", "byte", "short", "char", "int"},
    "writeBoolean": {"boolean"},
    **{name: {"byte", "short", "char", "int"} for name in ("writeByte", "writeShort", "writeChar", "writeInt")},
    "writeLong": {"byte", "short", "char", "int", "long"},
    "writeFloat": {"byte", "short", "char", "int", "long", "float"},
    "writeDouble": {"byte", "short", "char", "int", "long", "float", "double"},
}
_QUEUE_TYPES = {"java.util.Queue", "java.util.concurrent.BlockingQueue", "java.util.concurrent.LinkedBlockingQueue",
                "java.util.concurrent.ArrayBlockingQueue", "java.util.concurrent.ConcurrentLinkedQueue"}
_LIMIT_BYTES = 4_000_000


def _helpers():
    # Import only at call time: backward is the consumer of this module.
    from . import ch5_backward as b
    return b


def _mask(text):
    from .interproc import _masked
    return _masked(text)


def _brace_ends(code):
    ends = {}
    stack = []
    for pos, char in enumerate(code):
        if char == "{":
            stack.append(pos)
        elif char == "}" and stack:
            ends[stack.pop()] = pos + 1
    return ends


@dataclass
class _Class:
    fqcn: str
    simple: str
    package: str
    path: Path
    rel: str
    text: str
    code: str
    start: int
    body_start: int
    end: int
    imports: dict
    wildcards: tuple
    bases: list
    fields: dict = field(default_factory=dict)
    methods: list = field(default_factory=list)


@dataclass
class _Method:
    owner: _Class
    block: object
    params: list
    param_types: dict

    @property
    def key(self):
        return (self.owner.fqcn, self.block.name, len(self.params), self.block.start)


class _SocketIndex:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.classes = {}
        self.simple_classes = {}
        self.methods = []
        self.field_proofs = {}
        self.initializer_defs = []
        self.summaries = {}
        self.stats = {"source_files_seen": 0, "sdk_files_excluded": 0, "application_files_considered": 0,
                      "application_files_loaded": 0, "oversized_files_skipped": 0, "source_read_failures": 0,
                      "source_size_limit_bytes": _LIMIT_BYTES, "resource_cap_hit": 0, "resource_cap_reasons": [],
                      "outside_artifact_paths_skipped": 0, "boundary_reasons": [], "skipped_source_examples": []}
        self._method_masks = {}
        self._declaration_cache = {}
        self._assignment_cache = {}
        self._field_cache = {}
        self._type_cache = {}
        self._write_cache = {}
        self._raw_call_cache = {}
        self._resolved_call_cache = {}
        self._callsite_name_index = None
        self._resolved_call_names = set()
        self._incoming_calls = {}
        self._param_env_cache = {}
        self._method_candidates = {}
        self._block_lookup = {}
        started = time.perf_counter()
        for name, stage in (("load", self._load), ("field", self._field_fixed_point),
                            ("queue", self._queue_bindings), ("wrapper", self._wrapper_fixed_point)):
            before = time.perf_counter()
            stage()
            self.stats[name + "_seconds"] = round(time.perf_counter() - before, 6)
        self.stats["total_index_seconds"] = round(time.perf_counter() - started, 6)
        self.stats.update(methods_indexed=len(self.methods), stream_field_bindings=len(self.field_proofs),
                          socket_write_sites_proven=sum(len(writes) for writes in self._write_cache.values()),
                          queue_parameter_bindings=sum(bool(path.get("queue_field")) for path in self.summaries.values()),
                          socket_parameter_bindings=len(self.summaries),
                          wrapper_call_sites_resolved=len(self._resolved_call_cache),
                          analysis_incomplete=bool(self.stats["resource_cap_hit"] or self.stats["source_read_failures"]
                                                   or self.stats["outside_artifact_paths_skipped"]))

    def _inside_artifact(self, path):
        try:
            return Path(path).resolve().is_relative_to(self.root)
        except (OSError, RuntimeError):
            return False

    def _outside_source(self, relative):
        self.stats["outside_artifact_paths_skipped"] += 1
        if "source_path_outside_artifact" not in self.stats["boundary_reasons"]:
            self.stats["boundary_reasons"].append("source_path_outside_artifact")
        if len(self.stats["skipped_source_examples"]) < 20:
            self.stats["skipped_source_examples"].append(relative)

    def _load(self):
        b = _helpers()
        # An artifact-local symlink must not enumerate an external source tree.
        # Individual source files are checked before stat/read/parser access too.
        if not self._inside_artifact(self.root / "sources"):
            self._outside_source("sources")
            return
        # SDK ordering must never spend an application-source budget. There is
        # no file-count truncation; every non-SDK application file is considered.
        for path in b._files(self.root):
            self.stats["source_files_seen"] += 1
            try:
                rel = str(path.relative_to(self.root)).replace("\\", "/")
            except ValueError:
                self._outside_source("<outside_artifact>")
                continue
            if not self._inside_artifact(path):
                self._outside_source(rel)
                continue
            if b._third_party_file(rel) or b._obvious_third_party_source(rel):
                self.stats["sdk_files_excluded"] += 1
                continue
            self.stats["application_files_considered"] += 1
            try:
                if path.stat().st_size > _LIMIT_BYTES:
                    self.stats["oversized_files_skipped"] += 1
                    self.stats["resource_cap_hit"] = 1
                    if "source_file_size_limit" not in self.stats["resource_cap_reasons"]:
                        self.stats["resource_cap_reasons"].append("source_file_size_limit")
                    if len(self.stats["skipped_source_examples"]) < 20:
                        self.stats["skipped_source_examples"].append(rel)
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                self.stats["source_read_failures"] += 1
                if len(self.stats["skipped_source_examples"]) < 20:
                    self.stats["skipped_source_examples"].append(rel)
                continue
            if not text:
                continue
            self.stats["application_files_loaded"] += 1
            code = _mask(text)
            pm = re.search(r"\bpackage\s+([\w.]+)\s*;?", code)
            package = pm.group(1) if pm else ""
            imports = {}
            wildcards = []
            for im in re.finditer(r"\bimport\s+(?!static\b)(" + _NAME + r"(?:\.\*)?)\s*;?", code):
                value = im.group(1)
                if value.endswith(".*"):
                    wildcards.append(value[:-2])
                else:
                    imports[value.rsplit(".", 1)[-1]] = value
            file_classes = []
            class_stack = []
            parents = {}
            children = {}
            brace_ends = _brace_ends(code)
            for cm in re.finditer(r"\b(?:class|interface|object)\s+(" + _ID + r")([^{};]*)\{", code):
                opening = cm.end() - 1
                while class_stack and cm.start() >= class_stack[-1].end:
                    class_stack.pop()
                parent = class_stack[-1] if class_stack else None
                simple = cm.group(1)
                fqcn = (parent.fqcn + "." + simple) if parent else ((package + ".") if package else "") + simple
                bm = re.search(r"\bextends\s+(" + _NAME + r")", cm.group(2))
                cls = _Class(fqcn, simple, package, path, rel, text, code, cm.start(), opening + 1,
                             brace_ends.get(opening, len(code)), imports, tuple(wildcards), [bm.group(1)] if bm else [])
                file_classes.append(cls)
                class_stack.append(cls)
                parents[cls.start] = parent
                if parent:
                    children.setdefault(parent.start, []).append(cls)
                self.classes.setdefault(fqcn, []).append(cls)
                self.simple_classes.setdefault(simple, []).append(cls)
            class_starts = [cls.start for cls in file_classes]
            for block in b._method_blocks(path, self.root):
                if block.name == "<file_scope>":
                    continue
                # Signature matcher starts at leading whitespace; ownership is
                # determined from the actual signature token inside that span.
                token = block.start + len(block.text) - len(block.text.lstrip())
                preceding = bisect_right(class_starts, token) - 1
                owner = file_classes[preceding] if preceding >= 0 else None
                while owner and not (owner.body_start <= token < block.end <= owner.end):
                    owner = parents[owner.start]
                if owner is None:
                    continue
                hm = re.search(r"\b" + re.escape(block.name) + r"\s*\(([^{};]*)\)", block.text)
                types = {}
                if hm:
                    for raw in b._split_args(hm.group(1)):
                        raw = re.sub(r"@[\w$.]+(?:\([^)]*\))?\s*", "", raw)
                        raw = re.sub(r"\bfinal\s+", "", raw).strip()
                        dm = re.fullmatch(r"(?P<type>[\w.$<>?,\[\] ]+)\s+(?P<var>" + _ID + r")", raw)
                        if dm:
                            types[dm.group("var")] = dm.group("type").strip()
                method = _Method(owner, block, block.params, types)
                self._method_masks[method.key] = code[block.start:block.end]
                self._block_lookup[(str(path.resolve()), block.start, block.name)] = method
                self._method_candidates.setdefault((owner.fqcn, block.name, len(method.params)), []).append(method)
                owner.methods.append(method)
                self.methods.append(method)
            # Field declarations only, excluding methods and nested classes.
            for cls in file_classes:
                chars = list(code[cls.body_start:cls.end - 1])
                for start, end in [(m.block.start, m.block.end) for m in cls.methods] + [
                    (c.start, c.end) for c in children.get(cls.start, ())
                ]:
                    for i in range(max(start, cls.body_start), min(end, cls.end - 1)):
                        chars[i - cls.body_start] = " "
                for dm in _DECL.finditer("".join(chars)):
                    if dm.group("type") not in {"return", "new", "throw"}:
                        cls.fields[dm.group("var")] = dm.group("type")
                field_code = " " * cls.body_start + "".join(chars)
                field_context = _Method(cls, SimpleNamespace(text=text, start=0, name="<field_initializer>"), [], {})
                self._method_masks[field_context.key] = field_code
                for assignment in _ASSIGN.finditer(field_code):
                    name = assignment.group("lhs")
                    if name in cls.fields:
                        self.initializer_defs.append(((cls.fqcn, name), field_context, assignment))

    def _class(self, name, owner=None):
        if not name:
            return None
        name = re.sub(r"<.*>", "", name).replace("[]", "").strip()
        direct = self.classes.get(name, [])
        if len(direct) == 1:
            return direct[0]
        if owner and "." not in name:
            for full in (owner.imports.get(name, ""), owner.package + "." + name):
                candidates = self.classes.get(full, [])
                if len(candidates) == 1:
                    return candidates[0]
        matches = self.simple_classes.get(name, [])
        return matches[0] if len(matches) == 1 else None

    def _canonical(self, raw, owner):
        raw = re.sub(r"<.*>", "", raw or "").replace("[]", "").strip()
        if raw in _SOCKET_TYPES | _STREAM_WRAPPERS | _QUEUE_TYPES:
            return raw
        if "." in raw:
            return ""
        if any(c.path == owner.path for c in self.simple_classes.get(raw, [])):
            return ""  # Current-file application declarations shadow APIs.
        if raw in owner.imports:
            return owner.imports[raw]
        if self.classes.get(owner.package + "." + raw):
            return ""
        matches = [p + "." + raw for p in owner.wildcards if p + "." + raw in _SOCKET_TYPES | _STREAM_WRAPPERS | _QUEUE_TYPES]
        return matches[0] if len(matches) == 1 else ""

    def _all_fields(self, owner, seen=None):
        if owner.fqcn in self._field_cache:
            return self._field_cache[owner.fqcn]
        top_level = seen is None
        seen = set() if seen is None else seen
        if owner.fqcn in seen:
            return {}
        seen.add(owner.fqcn)
        fields = {}
        for base in owner.bases:
            cls = self._class(base, owner)
            if cls:
                fields.update(self._all_fields(cls, seen))
        fields.update({name: (typ, owner) for name, typ in owner.fields.items()})
        if top_level:
            self._field_cache[owner.fqcn] = fields
        return fields

    def _code(self, method):
        if method.key not in self._method_masks:
            self._method_masks[method.key] = _mask(method.block.text)
        return self._method_masks[method.key]

    def _declarations(self, method, pos=None):
        if method.key not in self._declaration_cache:
            self._declaration_cache[method.key] = tuple(_DECL.finditer(self._code(method)))
        declarations = self._declaration_cache[method.key]
        return declarations if pos is None else (d for d in declarations if d.end() <= pos)

    def _assignment_matches(self, method, pos=None):
        if method.key not in self._assignment_cache:
            self._assignment_cache[method.key] = tuple(_ASSIGN.finditer(self._code(method)))
        assignments = self._assignment_cache[method.key]
        return assignments if pos is None else (a for a in assignments if a.end() <= pos)

    def _types(self, method, pos):
        key = (method.key, pos)
        if key in self._type_cache:
            return self._type_cache[key]
        types = {name: typ for name, (typ, _c) in self._all_fields(method.owner).items()}
        types.update(method.param_types)
        for dm in self._declarations(method, pos):
            if dm.group("type") not in {"return", "new", "throw"}:
                types[dm.group("var")] = dm.group("type")
        self._type_cache[key] = types
        return types

    def _canonical_var(self, var, method, pos):
        var = var.strip()
        if not re.fullmatch(r"(?:this\.)?" + _ID, var):
            return ""
        name = var.removeprefix("this.")
        # this.field uses the declaring class's imports, including inherited fields.
        fields = self._all_fields(method.owner)
        if var.startswith("this.") and name in fields:
            typ, owner = fields[name]
            return self._canonical(typ, owner)
        typ = self._types(method, pos).get(name, "")
        if name in fields and name not in method.param_types and not any(
            m.group("var") == name for m in self._declarations(method, pos)
        ):
            typ, owner = fields[name]
            return self._canonical(typ, owner)
        return self._canonical(typ, method.owner)

    def _assignments(self, method, pos, name):
        return [m for m in self._assignment_matches(method, pos) if m.group("lhs") == name]

    def _socket_transport(self, receiver, method, pos, seen=None):
        """A Socket static type alone cannot exclude an SSLSocket subclass."""
        typ = self._canonical_var(receiver, method, pos)
        if typ == "javax.net.ssl.SSLSocket":
            return "TLS"
        seen = set() if seen is None else set(seen)
        if receiver in seen or len(seen) > 12:
            return "Socket/TLS unresolved"
        seen.add(receiver)
        name = receiver.removeprefix("this.")
        definitions = []
        if not receiver.startswith("this."):
            definitions = [(method, d) for d in self._assignments(method, pos, name)]
        if not definitions and name not in method.params:
            field_info = self._all_fields(method.owner).get(name)
            if field_info:
                _typ, owner = field_info
                definitions = [(m, a) for key, m, a in self.initializer_defs if key == (owner.fqcn, name)] + [
                               (m, d) for m in owner.methods for d in self._assignment_matches(m)
                               if d.group("lhs") == "this." + name]
        if len(definitions) != 1:
            return "Socket/TLS unresolved"
        defining, assignment = definitions[0]
        rhs = defining.block.text[assignment.start("rhs"):assignment.end("rhs")].strip()
        cm = re.fullmatch(r"new\s+(" + _NAME + r")\s*\(.*\)", rhs, re.S)
        if cm and self._canonical(cm.group(1), defining.owner) == "java.net.Socket":
            return "Socket"
        if re.fullmatch(r"(?:this\.)?" + _ID, rhs):
            return self._socket_transport(rhs, defining, assignment.start(), seen)
        return "Socket/TLS unresolved"

    def _stream(self, expr, method, pos, seen=None):
        b = _helpers()
        expr = expr.strip()
        seen = set() if seen is None else set(seen)
        signature = (method.key, expr, pos)
        if signature in seen or len(seen) > 16:
            return {}
        seen.add(signature)
        # Explicit, canonical stream constructors wrap the same proven origin.
        cm = re.fullmatch(r"new\s+(" + _NAME + r")\s*\((.*)\)", expr, re.S)
        if cm and self._canonical(cm.group(1), method.owner) in _STREAM_WRAPPERS:
            args = b._split_args(cm.group(2))
            if not args:
                return {}
            proof = self._stream(args[0], method, pos, seen)
            if proof:
                stream_type = self._canonical(cm.group(1), method.owner)
                return {**proof, "steps": proof["steps"] + [stream_type + ".<init>"], "stream_type": stream_type,
                        "stream_identity": (method.key, pos, expr)}
            return {}
        sm = re.fullmatch(r"(?P<recv>(?:this\.)?" + _ID + r")\s*\.\s*getOutputStream\s*\(\s*\)", expr)
        if sm:
            typ = self._canonical_var(sm.group("recv"), method, pos)
            if typ in _SOCKET_TYPES:
                return {"steps": [typ + ".getOutputStream"], "socket_receiver": sm.group("recv"), "socket_type": typ,
                        "stream_type": "java.io.OutputStream", "stream_identity": (method.key, pos, expr),
                        "transport": self._socket_transport(sm.group("recv"), method, pos),
                        "relative_path": method.owner.rel, "origin_line": method.owner.text[:method.block.start + pos].count("\n") + 1}
            return {}
        if not re.fullmatch(r"(?:this\.)?" + _ID, expr):
            return {}
        if not expr.startswith("this."):
            assignments = self._assignments(method, pos, expr)
            if len(assignments) == 1:
                assignment = assignments[0]
                rhs = method.block.text[assignment.start("rhs"):assignment.end("rhs")]
                return self._stream(rhs, method, assignment.start(), seen)
            if assignments or expr in method.params or any(
                d.group("var") == expr for d in self._declarations(method, pos)
            ):
                return {}
        fields = self._all_fields(method.owner)
        name = expr.removeprefix("this.")
        if name in fields:
            _typ, declaring = fields[name]
            return dict(self.field_proofs.get((declaring.fqcn, name), {}))
        return {}

    def _field_fixed_point(self):
        definitions = {}
        for key, context, assignment in self.initializer_defs:
            definitions.setdefault(key, []).append((context, assignment))
        for method in self.methods:
            for assignment in self._assignment_matches(method):
                lhs = assignment.group("lhs")
                name = lhs.removeprefix("this.")
                fields = self._all_fields(method.owner)
                if name not in fields:
                    continue
                if not lhs.startswith("this.") and (name in method.params or any(
                    d.group("var") == name for d in self._declarations(method, assignment.start("rhs"))
                )):
                    continue
                _typ, owner = fields[name]
                definitions.setdefault((owner.fqcn, name), []).append((method, assignment))
        # A unique field write provides storage provenance. Multiple writes are
        # an object-lifecycle/control-flow boundary rather than last-write guesses.
        for _round in range(12):
            changed = False
            for key, writes in definitions.items():
                if key in self.field_proofs or len(writes) != 1:
                    continue
                method, assignment = writes[0]
                rhs = method.block.text[assignment.start("rhs"):assignment.end("rhs")]
                proof = self._stream(rhs, method, assignment.start())
                if proof:
                    self.field_proofs[key] = {**proof, "steps": proof["steps"] + ["field:" + key[0] + "." + key[1]]}
                    changed = True
            if not changed:
                break

    def _writes(self, method):
        if method.key in self._write_cache:
            yield from self._write_cache[method.key]
            return
        b = _helpers()
        text = method.block.text
        code = self._code(method)
        writes = []
        scopes = []
        cursor = 0
        for wm in re.finditer(r"\.\s*(?P<operation>write(?:Boolean|Byte|Short|Char|Int|Long|Float|Double)?)\s*\(", code):
            dot = wm.start()
            for offset in range(cursor, dot):
                if code[offset] == "{":
                    scopes.append(offset)
                elif code[offset] == "}" and scopes:
                    scopes.pop()
            cursor = dot
            left = dot - 1
            while left >= 0 and code[left].isspace():
                left -= 1
            if left < 0:
                continue
            if code[left] == ")":
                depth = 1
                left -= 1
                while left >= 0 and depth:
                    depth += (code[left] == ")") - (code[left] == "(")
                    left -= 1
            while left >= 0 and (code[left].isalnum() or code[left] in "_$." or code[left].isspace()):
                if code[left] in "\r\n":
                    break
                left -= 1
            receiver = text[left + 1:dot].strip()
            receiver = re.sub(r"^return\s+", "", receiver)
            opening = code.find("(", dot)
            raw, end = b._call_content(text, opening, 12000)
            args = b._split_args(raw)
            if not args:
                continue
            proof = self._stream(receiver, method, dot)
            operation = wm.group("operation")
            if proof and (operation == "write" or (len(args) == 1 and proof.get("stream_type") == "java.io.DataOutputStream")):
                writes.append((dot, end, receiver, args[0], {**proof, "write_method": operation, "write_scope": tuple(scopes)}))
        self._write_cache[method.key] = tuple(writes)
        yield from writes

    def _deps(self, expr, method, env, depth=0):
        if depth > 12:
            return set()
        expr = expr.strip()
        if expr in env:
            return set(env[expr])
        # Primitive byte extraction preserves a receiver dependency. Unknown
        # calls, including arbitrary functions that merely accept a parameter,
        # are return-value boundaries.
        mm = re.fullmatch(r"(?P<recv>" + _ID + r")\.(?P<name>getBytes|toByteArray)\s*\([^()]*\)", expr)
        if mm:
            if mm.group("name") == "getBytes":
                typ = self._types(method, len(method.block.text)).get(mm.group("recv"), "")
                if typ in {"String", "java.lang.String"}:
                    return set(env.get(mm.group("recv"), ()))
            return set()
        code = _mask(expr)
        if "(" in code or re.search(r"\bnew\b", code):
            return set()
        found = set()
        for var, deps in env.items():
            if re.search(r"(?<![.\w$])" + re.escape(var) + r"(?![\w$])", code):
                found.update(deps)
        return found

    def _param_env(self, method, pos):
        key = (method.key, pos)
        if key in self._param_env_cache:
            return self._param_env_cache[key]
        env = {p: {i} for i, p in enumerate(method.params)}
        counts = {}
        for assignment in self._assignment_matches(method, pos):
            lhs = assignment.group("lhs")
            if lhs.startswith("this."):
                continue
            counts[lhs] = counts.get(lhs, 0) + 1
            rhs = method.block.text[assignment.start("rhs"):assignment.end("rhs")]
            # Multiple reaching local definitions are deliberately not upgraded
            # into exact wrapper bindings.
            env[lhs] = self._deps(rhs, method, env) if counts[lhs] == 1 else set()
        self._param_env_cache[key] = env
        return env

    def _target(self, method, full, args, pos):
        name = full.rsplit(".", 1)[-1]
        receiver = full.rsplit(".", 1)[0] if "." in full else "this"
        if receiver == "this":
            owner = method.owner
        else:
            types = self._types(method, pos)
            variable = receiver.removeprefix("this.")
            owner = self._class(types.get(variable, ""), method.owner)
            if not owner:
                # Only actual class expressions may use static dispatch.
                owner = self._class(receiver, method.owner) if variable not in types else None
        if not owner:
            return None
        candidates = []
        pending = [owner]
        visited = set()
        while pending:
            cls = pending.pop()
            if cls.fqcn in visited:
                continue
            visited.add(cls.fqcn)
            candidates.extend(self._method_candidates.get((cls.fqcn, name, len(args)), ()))
            pending.extend(c for x in cls.bases if (c := self._class(x, cls)))
        return candidates[0] if len(candidates) == 1 else None

    def _incoming_calls_for(self, target_key):
        """Resolve an active method name once, then use exact typed targets.

        A name only selects candidates; it never proves dispatch. Each callsite
        is parsed once and indexed under its uniquely resolved method key.
        """
        b = _helpers()
        if self._callsite_name_index is None:
            self._callsite_name_index = {}
            for method in self.methods:
                if not method.params:
                    continue
                code = self._code(method)
                calls = tuple(_CALL.finditer(code))
                self._raw_call_cache[method.key] = calls
                for cm in calls:
                    name = cm.group("full").rsplit(".", 1)[-1]
                    if name in {"if", "while", "for", "switch", "catch", "synchronized"}:
                        continue
                    if re.search(r"\bnew\s*$", code[max(0, cm.start() - 8):cm.start()]):
                        continue
                    self._callsite_name_index.setdefault(name, []).append((method, cm))
        name = target_key[1]
        if name not in self._resolved_call_names:
            self._resolved_call_names.add(name)
            for method, cm in self._callsite_name_index.get(name, ()):
                key = (method.key, cm.start())
                raw, _end = b._call_content(method.block.text, cm.end() - 1, 12000)
                args = b._split_args(raw)
                target = self._target(method, cm.group("full"), args, cm.start())
                self._resolved_call_cache[key] = (args, target)
                if target and target.key != method.key:
                    self._incoming_calls.setdefault(target.key, []).append((method, cm.start(), args))
        return self._incoming_calls.get(target_key, ())

    def _return_field(self, method):
        """Accept only a flat getter that returns one exact instance field."""
        code = self._code(method)
        body = code[code.find("{") + 1:code.rfind("}")].strip()
        rm = re.fullmatch(r"return\s+(?:this\.)?(" + _ID + r")\s*;", body)
        fields = self._all_fields(method.owner)
        if not method.params and rm and rm.group(1) in fields:
            return rm.group(1), fields[rm.group(1)][1]
        return None

    def _constructor_fields(self, owner, arity, seen=None):
        """Constructor parameter -> stored member, including explicit super()."""
        b = _helpers()
        seen = set() if seen is None else set(seen)
        if owner.fqcn in seen:
            return {}
        seen.add(owner.fqcn)
        ctors = [m for m in owner.methods if m.block.name == owner.simple and len(m.params) == arity]
        if len(ctors) != 1:
            return {}
        ctor = ctors[0]
        mapping = {}
        writes = {}
        for assignment in self._assignment_matches(ctor):
            if not assignment.group("lhs").startswith("this."):
                continue
            name = assignment.group("lhs").removeprefix("this.")
            writes.setdefault(name, []).append(assignment)
        for name, defs in writes.items():
            if len(defs) != 1:
                continue
            assignment = defs[0]
            rhs = ctor.block.text[assignment.start("rhs"):assignment.end("rhs")].strip()
            if rhs in ctor.params:
                mapping[name] = ctor.params.index(rhs)
        sm = re.search(r"(?<![\w$.])super\s*\(", self._code(ctor))
        if sm and len(owner.bases) == 1:
            base = self._class(owner.bases[0], owner)
            raw, _end = b._call_content(ctor.block.text, ctor.block.text.find("(", sm.start()), 6000)
            args = b._split_args(raw)
            inherited = self._constructor_fields(base, len(args), seen) if base else {}
            for name, param in inherited.items():
                if param < len(args) and args[param].strip() in ctor.params:
                    mapping.setdefault(name, ctor.params.index(args[param].strip()))
        return mapping

    def _receiver_owner(self, receiver, method, pos):
        if receiver == "this":
            return method.owner, ""
        variable = receiver.removeprefix("this.")
        if not re.fullmatch(_ID, variable):
            return None, ""
        types = self._types(method, pos)
        return self._class(types.get(variable, ""), method.owner), variable

    def _queue_origin(self, expr, method, pos, seen=None):
        """Resolve a queue expression to its declaration and connection field."""
        b = _helpers()
        expr = expr.strip()
        seen = set() if seen is None else set(seen)
        if expr in seen or len(seen) > 12:
            return {}
        seen.add(expr)
        gm = re.fullmatch(r"(?P<receiver>(?:this\.)?" + _ID + r")\.(?P<getter>" + _ID + r")\s*\(\s*\)", expr)
        if gm:
            target = self._target(method, gm.group("receiver") + "." + gm.group("getter"), [], pos)
            returned = self._return_field(target) if target else None
            if returned:
                name, owner = returned
                typ, declaring = self._all_fields(owner)[name]
                if self._canonical(typ, declaring) in _QUEUE_TYPES:
                    _receiver_owner, connection = self._receiver_owner(gm.group("receiver"), method, pos)
                    return {"key": (declaring.fqcn, name), "owner": declaring, "connection": connection,
                            "steps": [target.owner.fqcn + "." + target.block.name, "queue_field:" + declaring.fqcn + "." + name]}
            return {}
        if re.fullmatch(r"(?:this\.)?" + _ID, expr):
            if not expr.startswith("this."):
                defs = self._assignments(method, pos, expr)
                if len(defs) == 1:
                    definition = defs[0]
                    rhs = method.block.text[definition.start("rhs"):definition.end("rhs")]
                    return self._queue_origin(rhs, method, definition.start(), seen)
                if defs or expr in method.params:
                    return {}
            name = expr.removeprefix("this.")
            fields = self._all_fields(method.owner)
            if name in fields:
                typ, declaring = fields[name]
                if self._canonical(typ, declaring) in _QUEUE_TYPES:
                    return {"key": (declaring.fqcn, name), "owner": declaring, "connection": "",
                            "steps": ["queue_field:" + declaring.fqcn + "." + name]}
        return {}

    def _queue_is_unique(self, queue):
        """Require a single concrete queue allocation for the shared field."""
        owner = queue["owner"]
        name = queue["key"][1]
        definitions = [(m, a) for key, m, a in self.initializer_defs if key == queue["key"]]
        for method in owner.methods:
            for assignment in self._assignment_matches(method):
                if assignment.group("lhs") == "this." + name:
                    definitions.append((method, assignment))
        if len(definitions) != 1:
            return False
        method, definition = definitions[0]
        rhs = method.block.text[definition.start("rhs"):definition.end("rhs")].strip()
        cm = re.fullmatch(r"new\s+(" + _NAME + r")(?:<[^>]*>)?\s*\(\s*\)", rhs)
        return bool(cm and self._canonical(cm.group(1), owner) in _QUEUE_TYPES)

    def _linked_consumer(self, queue, consumer):
        """Cross-class consumers must receive the same producer instance."""
        b = _helpers()
        producer = queue["owner"]
        if consumer.owner.fqcn == producer.fqcn and not queue["connection"]:
            return True
        connection = queue["connection"]
        if not connection:
            return False
        inherited = self._all_fields(consumer.owner)
        if connection not in inherited:
            return False
        _typ, declaring = inherited[connection]
        writes = [(m, a) for m in declaring.methods for a in self._assignment_matches(m)
                  if a.group("lhs") == "this." + connection]
        if len(writes) != 1:
            return False
        for method in producer.methods:
            for cm in re.finditer(r"\bnew\s+(" + _NAME + r")\s*\(", self._code(method)):
                cls = self._class(cm.group(1), producer)
                if not cls or cls.fqcn != consumer.owner.fqcn:
                    continue
                raw, _end = b._call_content(method.block.text, method.block.text.find("(", cm.start()), 6000)
                args = b._split_args(raw)
                mapping = self._constructor_fields(cls, len(args))
                index = mapping.get(connection)
                if index is not None and index < len(args) and args[index].strip() == "this":
                    return True
        return False

    def _record_payload(self, expr, method, pos, seen=None):
        """Resolve a record member/getter read after take() from a known queue."""
        expr = expr.strip()
        seen = set() if seen is None else set(seen)
        if expr in seen or len(seen) > 12:
            return {}
        seen.add(expr)
        length = re.fullmatch(r"(?P<value>.+)\.length(?:\s*(?P<operator>[+-])\s*(?P<offset>\d+))?", expr, re.S)
        if length:
            record = self._record_payload(length.group("value"), method, pos, seen)
            if record and record["member_type"] == "byte[]":
                relation = "byte_length" + ((length.group("operator") + length.group("offset")) if length.group("offset") else "")
                return {**record, "value_relation": relation}
            return {}
        if re.fullmatch(_ID, expr):
            defs = self._assignments(method, pos, expr)
            if len(defs) == 1:
                definition = defs[0]
                rhs = method.block.text[definition.start("rhs"):definition.end("rhs")]
                return self._record_payload(rhs, method, definition.start(), seen)
            return {}
        gm = re.fullmatch(r"(?P<record>" + _ID + r")\.(?P<field>" + _ID + r")(?P<call>\s*\(\s*\))?", expr)
        if not gm:
            return {}
        record = gm.group("record")
        owner = self._class(self._types(method, pos).get(record, ""), method.owner)
        if not owner:
            return {}
        member = gm.group("field")
        steps = []
        if gm.group("call"):
            target = self._target(method, record + "." + member, [], pos)
            returned = self._return_field(target) if target else None
            if not returned or returned[1].fqcn != owner.fqcn:
                return {}
            member = returned[0]
            steps.append(owner.fqcn + "." + gm.group("field"))
        elif member not in self._all_fields(owner):
            return {}
        defs = self._assignments(method, pos, record)
        if len(defs) != 1:
            return {}
        definition = defs[0]
        rhs = method.block.text[definition.start("rhs"):definition.end("rhs")].strip()
        tm = re.fullmatch(r"(?P<queue>.+)\.(?P<read>take|poll|remove)\s*\(\s*\)", rhs, re.S)
        if not tm:
            return {}
        queue = self._queue_origin(tm.group("queue"), method, definition.start())
        if not queue or not self._queue_is_unique(queue) or not self._linked_consumer(queue, method):
            return {}
        return {"queue": queue, "record_class": owner, "member": member,
                "member_type": self._all_fields(owner)[member][0].replace(" ", ""),
                "record_identity": (method.key, record, definition.start()), "value_relation": "direct",
                "steps": queue["steps"] + [method.owner.fqcn + "." + method.block.name + ":queue." + tm.group("read")] + steps}

    def _record_construction(self, expr, method, pos):
        b = _helpers()
        expr = expr.strip()
        seen = set()
        enqueue_pos = pos
        allocation_pos = pos
        while re.fullmatch(_ID, expr) and expr not in seen:
            seen.add(expr)
            defs = self._assignments(method, pos, expr)
            if len(defs) != 1:
                return None, []
            definition = defs[0]
            expr = method.block.text[definition.start("rhs"):definition.end("rhs")].strip()
            pos = definition.start()
            allocation_pos = definition.end()
        cm = re.fullmatch(r"new\s+(" + _NAME + r")\s*\((.*)\)", expr, re.S)
        if not cm:
            return None, []
        # An intervening unknown receiver call or member write can replace the
        # constructor-stored bytes. Do not silently assume record purity.
        for alias in seen:
            tail = self._code(method)[allocation_pos:enqueue_pos]
            if re.search(r"\b" + re.escape(alias) + r"\." + _ID + r"\s*=(?!=)", tail):
                return None, []
            for use in re.finditer(r"\b" + re.escape(alias) + r"\.(" + _ID + r")\s*\(", tail):
                target = self._target(method, alias + "." + use.group(1), [], allocation_pos + use.start())
                if not target or not self._return_field(target):
                    return None, []
        return self._class(cm.group(1), method.owner), b._split_args(cm.group(2))

    def _queue_bindings(self):
        """Queue field -> exact record member -> same-instance consumer -> write.

        This is structural and independent of application/vendor names. Any
        missing link leaves the queue producer without a socket summary.
        """
        b = _helpers()
        consumers = {}
        frames = {}
        for method in self.methods:
            for pos, _end, recv, payload, proof in self._writes(method):
                record = self._record_payload(payload, method, pos)
                if record:
                    input_type = "int" if record["value_relation"].startswith("byte_length") else record["member_type"]
                    if input_type not in _WRITE_INPUT_TYPES[proof["write_method"]]:
                        continue
                    key = (record["queue"]["key"], record["record_class"].fqcn)
                    consumers.setdefault(key, []).append((method, pos, recv, proof, record))
                    frame = (record["record_identity"], proof["stream_identity"], proof["write_scope"])
                    record["frame_identity"] = frame
                    frames.setdefault(frame, []).append({"write_method": proof["write_method"], "sink": recv + "." + proof["write_method"],
                                                        "expression": payload, "record_member": record["member"],
                                                        "member_type": record["member_type"], "value_relation": record["value_relation"],
                                                        "line": method.owner.text[:method.block.start + pos].count("\n") + 1})
        if not consumers:
            return
        for method in self.methods:
            code = self._code(method)
            for qm in re.finditer(r"(?P<queue>(?:this\.)?" + _ID + r")\.(?P<write>add|offer|put)\s*\(", code):
                queue = self._queue_origin(qm.group("queue"), method, qm.start())
                if not queue or queue["owner"].fqcn != method.owner.fqcn or not self._queue_is_unique(queue):
                    continue
                raw, _end = b._call_content(method.block.text, method.block.text.find("(", qm.start()), 12000)
                arguments = b._split_args(raw)
                if len(arguments) != 1:
                    continue
                owner, args = self._record_construction(arguments[0], method, qm.start())
                if not owner:
                    continue
                members = self._constructor_fields(owner, len(args))
                env = self._param_env(method, qm.start())
                for consumer, pos, recv, proof, record in consumers.get((queue["key"], owner.fqcn), ()):
                    # A length header describes bytes; it does not prove the
                    # byte-array contents were sent. Keep it as a frame component.
                    if record["value_relation"] != "direct":
                        continue
                    arg_index = members.get(record["member"])
                    if arg_index is None or arg_index >= len(args):
                        continue
                    for param in self._deps(args[arg_index], method, env):
                        sink = recv + "." + proof["write_method"]
                        components = [{**component, "order": order,
                                       "record_constructor_argument_index": members.get(component["record_member"])}
                                      for order, component in enumerate(frames[record["frame_identity"]])]
                        path = {"transport": proof["transport"], "steps": [method.owner.fqcn + "." + method.block.name,
                                "queue_field:" + queue["key"][0] + "." + queue["key"][1] + "." + qm.group("write"),
                                owner.fqcn + ".<init>:arg[" + str(arg_index) + "]->" + record["member"]] + record["steps"] + proof["steps"] + [sink],
                                "sink": sink, "network_sink": sink, "relative_path": consumer.owner.rel,
                                "line": consumer.owner.text[:consumer.block.start + pos].count("\n") + 1,
                                "hops": 3, "method_chain": [method.key, consumer.key], "stream_proof": proof,
                                "queue_field": ".".join(queue["key"]), "queue_semantics": "asynchronous_record_handoff",
                                "record_member": record["member"], "write_method": proof["write_method"], "frame_components": components,
                                "frame_claim_boundary": "source-ordered writes on one record and one stream in one lexical scope; guards, runtime coexecution and frame scheduling are not asserted",
                                "stop_boundary": ""}
                        self.summaries.setdefault((method.key, param), path)

    def _wrapper_fixed_point(self):
        for method in self.methods:
            if not method.params:
                continue
            for pos, _end, recv, payload, proof in self._writes(method):
                for param in self._deps(payload, method, self._param_env(method, pos)):
                    sink = recv + "." + proof["write_method"]
                    path = {"transport": proof["transport"], "steps": [method.owner.fqcn + "." + method.block.name] + proof["steps"] + [sink],
                            "sink": sink, "network_sink": sink, "relative_path": method.owner.rel,
                            "line": method.owner.text[:method.block.start + pos].count("\n") + 1,
                            "hops": 0, "method_chain": [method.key], "stream_proof": proof,
                            "stop_boundary": ""}
                    self.summaries.setdefault((method.key, param), path)
        # Each new proof visits only the exact typed incoming callsites. A long
        # reverse-order chain no longer rescans every method on each hop.
        # Path materialization still costs the total reported path length.
        pending = deque(self.summaries)
        events = 0
        while pending:
            target_key, index = pending.popleft()
            path = self.summaries[(target_key, index)]
            events += 1
            for method, pos, args in self._incoming_calls_for(target_key):
                if index >= len(args) or method.key in path["method_chain"]:
                    continue
                env = self._param_env(method, pos)
                for param in self._deps(args[index], method, env):
                    key = (method.key, param)
                    if key in self.summaries:
                        continue
                    self.summaries[key] = {**path, "steps": [method.owner.fqcn + "." + method.block.name] + path["steps"],
                                           "hops": path["hops"] + 1, "method_chain": [method.key] + path["method_chain"]}
                    pending.append(key)
        self.stats["wrapper_proof_events_processed"] = events

    def method_for_block(self, block):
        return self._block_lookup.get((str(Path(block.path).resolve()), block.start, block.name))


@lru_cache(maxsize=8)
def _cached_index(root):
    return _SocketIndex(root)


def socket_wrapper_binding(root, receiver_class, method_name, payload_index):
    """Return a uniquely resolved formal-parameter path to a socket stream.

    Queue-only methods, name-only receivers, overload ambiguity, overwritten
    stream origins and unknown transforms return an empty dictionary.
    """
    index = _cached_index(str(Path(root).resolve()))
    owner = index._class(str(receiver_class))
    if not owner:
        return {}
    methods = [m for m in owner.methods if m.block.name == method_name]
    if len(methods) != 1:
        return {}
    path = index.summaries.get((methods[0].key, int(payload_index)))
    if not path:
        return {}
    result = dict(path)
    result["steps"] = list(path["steps"])
    result["evidence"] = " -> ".join(result["steps"]) + " @ " + result["relative_path"] + ":" + str(result["line"])
    result["claim_boundary"] = "source-proven value relation; runtime initialization, scheduling and service contact are not asserted"
    return result


def socket_diagnostic_stats(root):
    """Expose application coverage and resource boundaries for failure taxonomy.

    A size/read boundary is never silently counted as absence of a socket flow.
    Counts describe this socket index, not the entire TRACE analysis pipeline.
    """
    index = _cached_index(str(Path(root).resolve()))
    return {**index.stats, "resource_cap_reasons": list(index.stats["resource_cap_reasons"]),
            "boundary_reasons": list(index.stats["boundary_reasons"]),
            "skipped_source_examples": list(index.stats["skipped_source_examples"]),
            "claim_boundary": "index coverage diagnostics; skipped source prevents an absence claim"}


def socket_write_rows(block, root, sample_id, set_name, category, route):
    """Return Chapter-5 rows only for writes with an explicit socket origin."""
    b = _helpers()
    root = Path(root)
    index = _cached_index(str(root.resolve()))
    method = index.method_for_block(block)
    if not method:
        return []
    rows = []
    for pos, end, recv, payload, proof in index._writes(method):
        prefix = block.text[:pos]
        fields, serializer, encoding, compression, crypto, chain, source_type, ambiguous, _trace = b._payload_trace(root, payload, prefix, block.path)
        has_transform = bool(serializer or encoding or compression or crypto)
        complete = bool(fields and has_transform and not ambiguous)
        sink = recv + "." + proof["write_method"]
        line = method.owner.text[:block.start + pos].count("\n") + 1
        row = b._row_base(sample_id, set_name, category, route, block.rel, line)
        names = [key for key, _value in fields]
        semantics = b._field_semantics(names, payload)
        row.update(
            transport=proof["transport"], payload_semantics=";".join(semantics),
            payload_source="; ".join(key + "=" + value for key, value in fields)[:5000] or payload[:1200],
            source_type=source_type, schema_fields=";".join(names), field_bindings_json=json.dumps(fields, ensure_ascii=False), serializer=serializer,
            encoding=encoding, compression=compression, crypto=crypto,
            transform_chain=" -> ".join(chain + proof["steps"] + [sink]), network_sink=sink,
            evidence_level="complete_chain" if complete else "bound_flow", interprocedural_hops=0,
            stop_boundary="" if complete else ("multiple_reaching_definitions" if ambiguous else "upstream_payload_source_not_fully_recovered"),
            recovery_depth="L5" if fields else "L4", artifact_provenance="decompiled_source+socket_stream_origin",
            evidence="socket origin: " + " -> ".join(proof["steps"]) + "; " + re.sub(r"\s+", " ", block.text[max(0, pos - 1000):min(len(block.text), end + 500)]),
        )
        rows.append(row)
    return rows

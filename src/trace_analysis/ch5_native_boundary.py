"""Actual source-level Java -> declared native calls, with bounded values.

This module does not read ELF binaries or reconstruct JNI implementation.
Its independent evidence/depth fields must not be counted as network recovery.
An argument can be proven handed to a native declaration while its source,
native library implementation, destination and delivery remain unknown.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field, replace
from typing import List, Optional

from .ch5_backward import Path, _call_content, _code_mask, _files, _method_blocks, _obvious_third_party_source, _safe_text, _split_args
from .ch5_receive import _Document, _brace_end, _brace_stack, _last_call, _strip_round
from .ch5_receiver import ReceiverCall, _receiver_start
from .ch5_types import canonical_type

_ID = r'[A-Za-z_$][\w$]*'
_TYPE = r'[A-Za-z_$][\w.$]*(?:\[\])?'
_API = {
    'AudioRecord': ('android.media.AudioRecord',), 'ImageReader': ('android.media.ImageReader',),
    'Image': ('android.media.Image',), 'ByteBuffer': ('java.nio.ByteBuffer',),
    'MediaCodec': ('android.media.MediaCodec',), 'ClipboardManager': ('android.content.ClipboardManager',),
    'Context': ('android.content.Context',), 'SharedPreferences': ('android.content.SharedPreferences',),
    'Editor': ('android.content.SharedPreferences.Editor',),
}


@dataclass(frozen=True)
class NativeBoundaryLimits:
    """Module-local limits; reaching one always reports incomplete coverage."""
    wall_seconds: float = 16.0
    declaration_seconds: float = 4.0
    max_file_bytes: int = 262_144
    max_probe_bytes: int = 16_777_216
    max_declaration_files: int = 4096
    max_candidate_files: int = 128
    max_calls: int = 256
    max_rows: int = 768
    max_method_chars: int = 32_768
    max_value_prefix_chars: int = 8192
    max_classes: int = 512
    max_methods: int = 4096
    max_fields: int = 4096
    max_documents: int = 2
    max_document_chars: int = 1_048_576
    max_type_chars: int = 1024
    max_type_component_bytes: int = 250


class _ResourceCap(Exception):
    def __init__(self, reason, path=None):
        self.reason, self.path = reason, path


class _Budget:
    def __init__(self, limits):
        self.limits = limits
        self.started = time.monotonic()
        self.deadline = self.started + limits.wall_seconds
        self.classes = self.methods = self.fields = self.calls = self.rows = 0

    def check(self, path=None):
        if time.monotonic() >= self.deadline:
            raise _ResourceCap('resource_cap_native_wall_time', path)

    def take(self, name, maximum, path=None):
        self.check(path)
        if getattr(self, name) >= maximum:
            raise _ResourceCap('resource_cap_native_' + name, path)
        setattr(self, name, getattr(self, name) + 1)


def _calls(text, names, budget, path=None):
    """Enumerate only requested dotted APIs, never every call in a file."""
    code = _code_mask(text)
    pattern = re.compile(r'\.\s*(?P<name>' + '|'.join(re.escape(n) for n in sorted(names)) + r')\s*\(')
    for match in pattern.finditer(code):
        budget.check(path)
        start = _receiver_start(code, match.start())
        if start is None:
            continue
        opening = match.end() - 1
        args, end = _call_content(text, opening, 8192)
        if end <= opening + 1:
            raise _ResourceCap('resource_cap_native_argument_parse_chars', path)
        if end > opening + 1:
            yield ReceiverCall(text[start:match.start()].strip(), match.group('name'), start,
                               match.start(), opening, end, args)


def _json(value):
    return json.dumps(value, ensure_ascii=False)


def _params(raw):
    result = []
    for parameter in _split_args(raw):
        parameter = re.sub(r'@[\w.$]+(?:\([^)]*\))?\s*', '', parameter)
        parameter = re.sub(r'\bfinal\s+', '', parameter).strip()
        match = re.fullmatch(r'([\w.$<>?\[\]]+)\s+(' + _ID + ')', parameter)
        if not match:
            return None
        result.append((match.group(1), match.group(2)))
    return result


@dataclass
class _Class:
    name: str
    path: object
    start: int
    end: int
    bases: tuple
    fields: list = field(default_factory=list)
    methods: list = field(default_factory=list)
    natives: list = field(default_factory=list)
    loads: list = field(default_factory=list)


class _Catalog:
    def __init__(self, root, budget):
        self.root = root
        self.budget = budget
        self.limits = budget.limits
        self.classes = {}
        self.by_path = {}
        self.native_names = set()
        self.native_owners = set()
        self._qualified_owner_pattern = None
        self.paths = _files(root)
        self._docs = {}
        self._loaded = set()
        self.boundaries = []
        self.type_boundaries = []
        self._type_boundary_keys = set()
        self.by_package = {}
        self.probe_bytes = 0
        self.unscanned_declaration_files = 0
        # Index native declarations first. Ordinary source metadata is loaded
        # only for actual call candidates and their explicitly owned helpers.
        # Ordering is a scheduling hint only: every emitted call still needs
        # this sample's real native declaration and actual receiver ownership.
        ordered = sorted(self.paths, key=lambda p: (not bool(re.search(r'(?i)(ffi|jni|native|bridge)', p.name)), str(p)))
        for index, path in enumerate(ordered):
            if (budget.classes >= max(1, self.limits.max_classes // 2) or
                    budget.fields >= max(1, self.limits.max_fields // 2) or
                    budget.methods >= max(1, self.limits.max_methods // 2)):
                self.boundaries.append((path, 'resource_cap_native_declaration_metadata_reserve'))
                self.unscanned_declaration_files = len(ordered) - index
                break
            if index >= self.limits.max_declaration_files or time.monotonic() - budget.started >= self.limits.declaration_seconds:
                self.boundaries.append((path, 'resource_cap_native_declaration_scan'))
                self.unscanned_declaration_files = len(ordered) - index
                break
            budget.check(path)
            try:
                size = path.stat().st_size
                if size > self.limits.max_file_bytes:
                    self.boundaries.append((path, 'resource_cap_native_source_file_size'))
                    continue
            except OSError:
                self.boundaries.append((path, 'source_read_error'))
                continue
            if self.probe_bytes + size > self.limits.max_probe_bytes:
                self.boundaries.append((path, 'resource_cap_native_declaration_bytes'))
                self.unscanned_declaration_files = len(ordered) - index
                break
            self.probe_bytes += size
            text = _safe_text(path, self.limits.max_file_bytes)
            if not text and path.stat().st_size:
                self.boundaries.append((path, 'source_read_error'))
                continue
            if re.search(r'\bnative\s+[A-Za-z_$]', text) and re.search(r'\bnative\s+[A-Za-z_$]', _code_mask(text)):
                try:
                    self._load(path, text)
                except _ResourceCap as exc:
                    self.boundaries.append((exc.path or path, exc.reason))
                    self.unscanned_declaration_files = len(ordered) - index
                    break

    def _load(self, path, text=None):
        self.budget.check(path)
        key = str(path)
        if key in self._loaded:
            return
        self._loaded.add(key)
        if path.stat().st_size > self.limits.max_file_bytes:
            raise _ResourceCap('resource_cap_native_source_file_size', path)
        text = _safe_text(path, self.limits.max_file_bytes) if text is None else text
        if not text:
            return
        doc = _Document(path, self.root, text)
        self._cache(doc)
        for scope in doc.scopes:
            if not scope.name:
                continue
            self.budget.take('classes', self.limits.max_classes, path)
            parents = sorted((s for s in doc.scopes if s.name and s.start < scope.start < scope.end < s.end), key=lambda s: s.start)
            name = '.'.join(x for x in (doc.package, *(s.name for s in parents), scope.name) if x)
            node = _Class(name, path, scope.start, scope.end, scope.bases)
            self.classes.setdefault(name, []).append(node)
            self.by_path.setdefault(str(path), []).append(node)
            self.by_package.setdefault(doc.package, []).append(node)
        nodes = self.nodes(path)
        method_ranges = []
        method_pattern = re.compile(r'\b(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?:throws\s+[^{}]+)?\{')
        for match in method_pattern.finditer(doc.code):
            if match.group('type') in {'new', 'return', 'throw'} or match.group('name') in {'if', 'for', 'while', 'catch', 'switch'}:
                continue
            params = _params(match.group('params'))
            if params is None:
                continue
            owner = self.owner(path, match.start())
            actual_scope = doc.containing_scope(match.start())
            if owner and actual_scope and actual_scope.start == owner.start:
                opening = match.end() - 1
                end = _brace_end(doc.code, opening)
                # Ordinary method bodies are useful only for the owned
                # AudioRecord -> returned-buffer summary in this adapter.
                if 'AudioRecord' in text or match.group('name') == 'getApplicationContext':
                    self.budget.take('methods', self.limits.max_methods, path)
                    owner.methods.append({'name': match.group('name'), 'return_type': match.group('type'), 'params': params,
                                          'start': match.start(), 'body': opening, 'end': end})
                method_ranges.append((opening, end))
        native_pattern = re.compile(r'\b(?P<mods>(?:(?:public|private|protected|static|final|synchronized|abstract)\s+)*)native\s+(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?:throws\s+[^;]+)?;')
        for match in native_pattern.finditer(doc.code):
            owner = self.owner(path, match.start())
            params = _params(match.group('params'))
            actual_scope = doc.containing_scope(match.start())
            if owner and params is not None and actual_scope and actual_scope.start == owner.start:
                owner.natives.append({'name': match.group('name'), 'return_type': match.group('type'), 'params': params,
                                     'static': bool(re.search(r'\bstatic\b', match.group('mods'))),
                                     'evidence': doc.evidence(match.start(), doc.clean[match.start():match.end()], 'actual_native_method_declaration')})
                self.native_names.add(match.group('name'))
                self.native_owners.add(owner.name)
                self._qualified_owner_pattern = None
        for match in re.finditer(r'\b(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*(?=[=;])', doc.code):
            if any(start < match.start() < end for start, end in method_ranges):
                continue
            owner = self.owner(path, match.start())
            actual_scope = doc.containing_scope(match.start())
            if owner and actual_scope and actual_scope.start == owner.start:
                self.budget.take('fields', self.limits.max_fields, path)
                before = doc.code[max(owner.start + 1, doc.code.rfind(';', owner.start, match.start()) + 1):match.start()]
                modifiers = re.search(r'(?P<mods>(?:(?:public|private|protected|static|final|transient|volatile)\s+)*)$', before)
                owner.fields.append({'name': match.group('name'), 'type': match.group('type'),
                                     'static': bool(modifiers and re.search(r'\bstatic\b', modifiers.group('mods'))),
                                     'evidence': doc.evidence(match.start(), match.group(0), 'receiver_declared_field_type')})
        for call in _calls(text, {'loadLibrary'}, self.budget, path) if 'loadLibrary' in text else ():
            if call.receiver == 'System' and call.name == 'loadLibrary':
                owner = self.owner(path, call.start)
                args = _split_args(call.raw_arguments)
                if owner and len(args) == 1 and re.fullmatch(r'"[^"\n]+"', args[0]):
                    owner.loads.append(doc.evidence(call.start, text[call.start:call.end], 'same_class_library_loading_declaration'))

    def nodes(self, path):
        return self.by_path.get(str(path), [])

    def owner(self, path, pos):
        nodes = [node for node in self.nodes(path) if node.start < pos < node.end]
        return min(nodes, key=lambda n: n.end - n.start) if nodes else None

    def doc(self, path):
        key = str(path)
        self._load(path)
        if key not in self._docs:
            self.budget.check(path)
            doc = _Document(path, self.root, _safe_text(path, self.limits.max_file_bytes))
            self._cache(doc)
        return self._docs[key]

    def _cache(self, doc):
        if len(doc.text) > self.limits.max_document_chars:
            raise _ResourceCap('resource_cap_native_document_chars', doc.path)
        while self._docs and (len(self._docs) >= self.limits.max_documents or
                              sum(len(d.text) for d in self._docs.values()) + len(doc.text) > self.limits.max_document_chars):
            self._docs.pop(next(iter(self._docs)))
        self._docs[str(doc.path)] = doc

    def caller_names(self, path, text):
        """Cheap owner prefilter before any caller document/metadata parsing."""
        imports = re.findall(r'\bimport\s+(?!static\b)([\w.$]+)(\.\*)?\s*;', text)
        package = re.search(r'\bpackage\s+([\w.]+)\s*;', text)
        owners = list(self.nodes(path))
        if package:
            owners.extend(self.by_package.get(package.group(1), ()))
        for raw, wildcard in imports:
            if wildcard:
                owners.extend(self.by_package.get(raw, ()))
            else:
                node = self.node(raw)
                if node:
                    owners.append(node)
        # Fully qualified direct references need no import.
        if self.native_owners:
            if self._qualified_owner_pattern is None:
                self._qualified_owner_pattern = re.compile(r'(?<![\w.$])(?:' + '|'.join(re.escape(name) for name in sorted(self.native_owners)) + r')(?=\.)')
            for match in self._qualified_owner_pattern.finditer(text):
                node = self.node(match.group(0))
                if node:
                    owners.append(node)
        return {spec['name'] for node in owners for spec in node.natives}

    def _type_boundary(self, doc, reason, evidence):
        key = (str(doc.path), reason)
        if key not in self._type_boundary_keys:
            self._type_boundary_keys.add(key)
            self.type_boundaries.append((doc.path, reason, evidence[:1200]))

    def _type_name(self, raw, doc):
        """Reject expressions before converting a supposed type into a path.

        A masked string receiver can include its preceding ``return`` token.
        It is a Java expression, not a class name, and must never become a
        filesystem probe. Limits apply to imports and qualified names too.
        """
        if not raw:
            return ''
        if len(raw) > self.limits.max_type_chars:
            self._type_boundary(doc, 'resource_cap_native_type_name',
                                'type lookup skipped; max_type_chars=' + str(self.limits.max_type_chars) + '; expression=' + raw[:1000])
            return ''
        raw = raw.strip()
        generic = r'(?:<[\w.$<>?, \t\[\]]+>)?'
        syntax = _ID + generic + r'(?:\.' + _ID + generic + r')*(?:\[\])*'
        if not re.fullmatch(syntax, raw) or raw.count('<') != raw.count('>'):
            self._type_boundary(doc, 'native_receiver_not_type_name',
                                'type lookup skipped for non-type receiver expression: ' + raw)
            return ''
        name = re.sub(r'<.*>', '', raw)
        name = re.sub(r'(?:\[\])+$', '', name)
        if not re.fullmatch(_ID + r'(?:\.' + _ID + r')*', name):
            self._type_boundary(doc, 'native_receiver_not_type_name',
                                'type lookup skipped for unsupported type syntax: ' + raw)
            return ''
        if any(len(part.encode('utf-8')) > self.limits.max_type_component_bytes for part in name.split('.')):
            self._type_boundary(doc, 'resource_cap_native_type_name',
                                'type lookup skipped; max_type_component_bytes=' + str(self.limits.max_type_component_bytes) + '; type=' + name)
            return ''
        return name

    def resolve(self, raw, doc):
        raw = self._type_name(raw, doc)
        if not raw:
            return ''
        self._ensure_type(raw, doc)
        if raw in self.classes:
            return raw if len(self.classes[raw]) == 1 else ''
        head, dot, tail = raw.partition('.')
        local = '.'.join(x for x in (doc.package, raw) if x)
        if head in doc.local_names:
            return local if len(self.classes.get(local, [])) == 1 else ''
        imports = doc.imports.get(head, set())
        if imports:
            candidates = {value + ('.' + tail if dot else '') for value in imports}
        elif len(self.classes.get(local, [])) == 1:
            return local
        else:
            candidates = {value + '.' + raw for value in doc.wildcards}
        candidates = {value for value in candidates if len(self.classes.get(value, [])) == 1}
        return next(iter(candidates)) if len(candidates) == 1 else ''

    def _ensure_type(self, raw, doc):
        head, dot, tail = raw.partition('.')
        imports = doc.imports.get(head, set())
        names = {raw} if '.' in raw else set()
        names.add('.'.join(x for x in (doc.package, raw) if x))
        names.update(imp + ('.' + tail if dot else '') for imp in imports)
        names.update(prefix + '.' + raw for prefix in doc.wildcards)
        for name in sorted(names):
            name = self._type_name(name, doc)
            if not name:
                continue
            if name in self.classes:
                continue
            path = self.root / 'sources' / (name.replace('.', '/') + '.java')
            try:
                if path.is_file():
                    self._load(path)
            except OSError as exc:
                self._type_boundary(doc, 'source_type_lookup_error',
                                    'type lookup failed; type=' + name + '; errno=' + str(exc.errno) + '; ownership remains unresolved')

    def node(self, name):
        return self.classes[name][0] if len(self.classes.get(name, [])) == 1 else None

    def api(self, raw, doc, name):
        raw = re.sub(r'<.*>', '', raw).removesuffix('[]').strip()
        head, dot, tail = raw.partition('.')
        if dot and head in doc.imports and len(doc.imports[head]) == 1 and head not in doc.local_names:
            raw = next(iter(doc.imports[head])) + '.' + tail
        return canonical_type(self.root, doc.path, name, raw, _API[name])


def _type_of(catalog, doc, block, expression, pos):
    """Return a declaration's raw type and owner document, never name hints."""
    expr = expression.strip()
    owner = catalog.owner(doc.path, block.start + pos)
    if expr == 'this' and owner:
        return owner.name, doc, []
    if re.fullmatch(r'(?:this\.)?' + _ID, expr):
        var = expr.rsplit('.', 1)[-1]
        code = _code_mask(block.text)
        stack = _brace_stack(code, pos)
        local = [] if expr.startswith('this.') else [m for m in re.finditer(r'\b(' + _TYPE + r')\s+' + re.escape(var) + r'\s*(?=[=;,)])', code[:pos])
                  if stack[:len(_brace_stack(code, m.start()))] == _brace_stack(code, m.start())]
        if local:
            match = local[-1]
            return match.group(1), doc, [doc.evidence(block.start + match.start(), match.group(0), 'receiver_local_or_parameter_declared_type')]
        fields = [f for f in owner.fields if f['name'] == var] if owner else []
        if len(fields) == 1:
            return fields[0]['type'], doc, [fields[0]['evidence']]
        # A type/class expression is handled separately by the caller.
        return '', doc, []
    member = re.fullmatch(r'(' + _ID + r')\.(' + _ID + ')', expr)
    if member:
        raw, declaring, evidence = _type_of(catalog, doc, block, member.group(1), pos)
        static = not raw
        class_name = catalog.resolve(raw or member.group(1), declaring)
        node = catalog.node(class_name)
        fields = [f for f in node.fields if f['name'] == member.group(2) and (not static or f['static'])] if node else []
        if len(fields) == 1:
            return fields[0]['type'], catalog.doc(node.path), evidence + [fields[0]['evidence']]
    return '', doc, []


@dataclass
class _Flow:
    kind: str
    expression: str
    evidence: tuple = ()
    transforms: tuple = ()
    fixed: bool = False
    role: str = 'unknown'
    namespace: str = ''
    key: str = ''
    origin: tuple = ()


class _Slice:
    def __init__(self, catalog, doc, block):
        self.catalog, self.doc, self.block = catalog, doc, block

    def evidence(self, pos, expression, rule):
        return self.doc.evidence(self.block.start + pos, expression, rule)

    def _api_receiver(self, expression, pos, name):
        raw, doc, _ = _type_of(self.catalog, self.doc, self.block, expression, pos)
        return bool(raw and self.catalog.api(raw, doc, name))

    def _context(self, receiver, pos):
        receiver = receiver.strip()
        if receiver == 'getApplicationContext()':
            node = self.catalog.owner(self.doc.path, self.block.start + pos)
            if node and any(m['name'] == 'getApplicationContext' for m in node.methods):
                return False
        else:
            raw, doc, _ = _type_of(self.catalog, self.doc, self.block, receiver, pos)
            if raw and self.catalog.api(raw, doc, 'Context'):
                return True
            node = self.catalog.node(self.catalog.resolve(raw, doc)) if raw else None
        seen = set()
        for _ in range(5):
            if not node or node.name in seen:
                return False
            seen.add(node.name)
            doc = self.catalog.doc(node.path)
            if any(canonical_type(self.catalog.root, doc.path, base.rsplit('.', 1)[-1], base,
                                  ('android.app.Service', 'android.app.Activity', 'android.content.ContextWrapper')) for base in node.bases):
                return True
            parents = [self.catalog.node(self.catalog.resolve(base, doc)) for base in node.bases]
            parents = [parent for parent in parents if parent]
            node = parents[0] if len(parents) == 1 else None
        return False

    def evaluate(self, expression, pos, depth=0):
        self.catalog.budget.check(self.doc.path)
        if depth > 9 or len(expression) > 10000:
            return None
        expr = _strip_round(expression).strip()
        expr = re.sub(r'^\([\w.$]+\)\s*', '', expr).strip()
        prefix = self.block.text[:pos]
        code = _code_mask(prefix)
        if re.fullmatch(r'"(?:\\.|[^"\\])*"|[-+]?\d+[lLfF]?|true|false|null', expr):
            return _Flow('constant', expr, (self.evidence(pos, expr, 'actual_literal_argument'),), fixed=True)
        if re.fullmatch(_ID, expr):
            matches = list(re.finditer(r'(?<![.\w$])' + re.escape(expr) + r'\s*=(?!=)([^;]+);', code))
            if len(matches) > 1:
                # Preserve the observed persisted value plus an exact null
                # fallback, without claiming which branch/value ran.
                if len(matches) == 2 and prefix[matches[1].start(1):matches[1].end(1)].strip() == '""' and re.search(r'if\s*\(\s*' + re.escape(expr) + r'\s*==\s*null\s*\)\s*\{?\s*' + re.escape(expr) + r'\s*=\s*""\s*;', prefix[matches[0].end():]):
                    first = matches[0]
                    flow = self.evaluate(prefix[first.start(1):first.end(1)], first.start(), depth + 1)
                    if flow and flow.kind == 'local_persisted':
                        return replace(flow, fixed=False, evidence=flow.evidence + (self.evidence(matches[1].start(), expr + ' = "" when null', 'exact_null_fallback'),))
                return None
            if matches:
                match = matches[0]
                source_stack = _brace_stack(code, match.start())
                if _brace_stack(_code_mask(self.block.text), pos)[:len(source_stack)] != source_stack:
                    return None
                rhs = prefix[match.start(1):match.end(1)]
                flow = self.evaluate(rhs, match.start(), depth + 1)
                if flow:
                    return replace(flow, origin=flow.origin or (expr, match.start()), evidence=flow.evidence + (self.evidence(match.start(), expr + '=' + rhs, 'unique_actual_argument_local_definition'),))
            for name, kind in (('AudioRecord', 'audio_record'), ('ImageReader', 'image_reader'), ('Image', 'image')):
                if self._api_receiver(expr, pos, name):
                    return _Flow(kind, expr, (self.evidence(pos, expr, 'canonical_capture_object_type'),))
            return None
        call = _last_call(expr)
        if not call:
            return _Flow('unknown', expr)
        receiver, name, args = call
        if name == 'getString' and len(args) == 2:
            prefs = _last_call(receiver)
            if prefs and prefs[1] == 'getSharedPreferences' and len(prefs[2]) == 2 and self._context(prefs[0], pos):
                namespace, key = prefs[2][0], args[0]
                if re.fullmatch(r'"[^"\n]*"', namespace) and re.fullmatch(r'"[^"\n]*"', key):
                    role = 'local_config_path' if key == '"KEY_APP_DIR_CONFIG_PATH"' else 'local_preference_value'
                    return _Flow('local_persisted', expr, (self.evidence(pos, expr, 'canonical_context_persisted_argument_source'),), role=role, namespace=namespace[1:-1], key=key[1:-1])
        if name == 'acquireLatestImage' and not args and self._api_receiver(receiver, pos, 'ImageReader'):
            return _Flow('image', expr, (self.evidence(pos, expr, 'canonical_image_reader_capture'),))
        plane = re.fullmatch(r'(' + _ID + r')\.getPlanes\s*\(\s*\)\s*\[[^\]]+\]', receiver)
        if name == 'getBuffer' and not args and plane:
            source = self.evaluate(plane.group(1), pos, depth + 1)
            if source and source.kind == 'image':
                return replace(source, kind='image_plane_buffer', expression=expr, transforms=source.transforms + ('Image.Plane.getBuffer',), evidence=source.evidence + (self.evidence(pos, expr, 'actual_image_plane_buffer'),))
        if name in {'allocateDirect', 'allocate', 'wrap'} and self.catalog.api(receiver, self.doc, 'ByteBuffer') and len(args) == 1:
            return _Flow('constructed_byte_buffer', expr, (self.evidence(pos, expr, 'canonical_byte_buffer_constructor'),), transforms=('ByteBuffer.' + name,))
        if name == 'getOutputBuffer' and len(args) == 1 and self._api_receiver(receiver, pos, 'MediaCodec'):
            return _Flow('media_codec_output_buffer', expr, (self.evidence(pos, expr, 'actual_canonical_codec_output'),))
        return self._audio_helper(receiver, name, args, pos) or _Flow('unknown', expr)

    def _audio_helper(self, receiver, name, args, pos):
        raw, doc, _ = _type_of(self.catalog, self.doc, self.block, receiver, pos)
        node = self.catalog.node(self.catalog.resolve(raw, doc)) if raw else None
        methods = [m for m in node.methods if m['name'] == name and len(m['params']) == len(args)] if node else []
        if len(methods) != 1:
            return None
        method = methods[0]
        target = self.catalog.doc(node.path)
        if not self.catalog.api(method['return_type'], target, 'ByteBuffer'):
            return None
        body = target.text[method['body'] + 1:method['end']]
        code = _code_mask(body)
        returns = re.findall(r'\breturn\s+(' + _ID + r'|null)\s*;', code)
        returned = set(returns) - {'null'}
        if len(returned) != 1:
            return None
        var = next(iter(returned))
        if len(body) > self.catalog.limits.max_method_chars:
            raise _ResourceCap('resource_cap_native_helper_method_chars', node.path)
        for call in _calls(body, {'read'}, self.catalog.budget, node.path):
            aa = _split_args(call.raw_arguments)
            positions = [i for i, (typ, parameter) in enumerate(method['params']) if parameter == call.receiver and self.catalog.api(typ, target, 'AudioRecord')]
            if call.name != 'read' or not aa or aa[0] != var or len(positions) != 1:
                continue
            index = positions[0]
            if not self._api_receiver(args[index], pos, 'AudioRecord'):
                continue
            if re.search(r'(?<![.\w$])' + re.escape(var) + r'\s*=(?!=)|\b' + re.escape(var) + r'\.put\s*\(', code[call.end:]):
                continue
            return _Flow('audio_record_buffer', receiver + '.' + name + '(' + ','.join(args) + ')',
                         (target.evidence(method['start'], name, 'unique_owned_audio_buffer_helper'),
                          target.evidence(method['body'] + 1 + call.start, body[call.start:call.end], 'canonical_audio_record_read_into_returned_buffer'),
                          self.evidence(pos, receiver + '.' + name + '(' + ','.join(args) + ')', 'actual_audio_helper_argument_mapping')),
                         ('AudioRecord.read(<returned_buffer>)',), role='captured_audio_buffer')
        return None

    def buffer_parts(self, flow, pos):
        if not flow or flow.kind != 'constructed_byte_buffer' or not flow.origin:
            return [], []
        var, origin = flow.origin
        parts, evidence = [], []
        for call in _calls(self.block.text[:pos], {'put', 'flip', 'rewind'}, self.catalog.budget, self.doc.path):
            if call.start <= origin or call.name not in {'put', 'flip', 'rewind'}:
                continue
            source = self.evaluate(call.receiver, call.start)
            if not source or source.origin != flow.origin:
                continue
            stack = _brace_stack(_code_mask(self.block.text), call.start)
            if _brace_stack(_code_mask(self.block.text), pos)[:len(stack)] != stack:
                continue
            args = _split_args(call.raw_arguments)
            if call.name == 'put' and args:
                value = self.evaluate(args[0], call.start)
                parts.append({'expression': args[0], 'resolved_expression': value.expression if value else '',
                              'source_type': value.kind if value else 'unknown', 'slice_arguments': args[1:]})
            evidence.append(self.evidence(call.start, self.block.text[call.start:call.end], 'actual_same_buffer_' + call.name))
        return parts, evidence


def native_boundary_rows(sample_id: str, set_name: str, category: str, root, technical_route: str = '', *, limits: Optional[NativeBoundaryLimits] = None) -> List[dict]:
    """Emit one row per executed-source native-call argument, or an empty call.

    ``value_bound=1`` proves the source expression occupies this actual call's
    argument position, including when source recovery stops at unknown. It is
    not network binding or observed runtime execution.
    """
    root = Path(root)
    budget = _Budget(limits or NativeBoundaryLimits())
    out = []
    def boundary(path, reason, evidence=''):
        return {'sample_id': sample_id, 'set_name': set_name, 'category': category,
                'technical_route': technical_route, 'relative_path': str(path.relative_to(root)).replace('\\', '/'),
                'line': 0, 'record_type': 'analysis_boundary', 'direction': 'unresolved', 'value_bound': 0,
                'source_type': 'unknown', 'boundary_evidence_level': 'analysis_incomplete',
                'boundary_recovery_depth': 'B0_analysis_boundary', 'network_evidence_level': 'unresolved',
                'network_destination': '', 'network_delivery': 'unknown', 'stop_boundary': reason,
                'coverage_status': 'remaining_not_scanned' if reason.startswith('resource_cap') else 'source_incomplete',
                'resource_policy_json': _json(vars(budget.limits)),
                'source_evidence_json': _json([{'relative_path': str(path.relative_to(root)), 'line': 0,
                                               'expression': evidence[:1200], 'rule': reason}]),
                'claims_json': _json({'scope': 'analysis_limit_only', 'native_call_proven': False, 'remaining_scope_absent': False,
                                      'native_network_flow': 'unknown', 'remote_recipient': 'unknown'})}
    try:
        catalog = _Catalog(root, budget)
    except _ResourceCap as exc:
        out.append(boundary(exc.path or root / 'sources', exc.reason, 'native declaration scan incomplete; remaining source has not been ruled out'))
        return out
    out.extend(boundary(path, reason, 'unscanned_declaration_files=' + str(catalog.unscanned_declaration_files)) for path, reason in catalog.boundaries)
    reported_file_caps = {str(path) for path, reason in catalog.boundaries if reason == 'resource_cap_native_source_file_size'}
    if not catalog.native_names:
        return out
    candidate_files = 0
    caller_probe_bytes = 0
    reported_value_cap = set()
    try:
        for path in catalog.paths:
            rel = str(path.relative_to(root)).replace('\\', '/')
            if _obvious_third_party_source(rel):
                continue
            budget.check(path)
            try:
                size = path.stat().st_size
            except OSError:
                out.append(boundary(path, 'source_read_error', 'caller source could not be inspected'))
                continue
            if size > budget.limits.max_file_bytes:
                if str(path) not in reported_file_caps:
                    out.append(boundary(path, 'resource_cap_native_source_file_size', 'caller file not scanned; calls anywhere in the file remain unresolved'))
                    reported_file_caps.add(str(path))
                continue
            if caller_probe_bytes + size > budget.limits.max_probe_bytes:
                raise _ResourceCap('resource_cap_native_caller_probe_bytes', path)
            caller_probe_bytes += size
            text = _safe_text(path, budget.limits.max_file_bytes)
            if size and not text:
                out.append(boundary(path, 'source_read_error', 'caller source could not be read'))
                continue
            if 'Method not decompiled:' in text:
                out.append(boundary(path, 'decompilation_loss', 'JADX Method not decompiled marker; missing method body is not evidence of a native call'))
            names = catalog.caller_names(path, text)
            if not names or not re.search(r'\.\s*(?:' + '|'.join(re.escape(name) for name in sorted(names)) + r')\s*\(', text):
                continue
            if candidate_files >= budget.limits.max_candidate_files:
                raise _ResourceCap('resource_cap_native_candidate_files', path)
            candidate_files += 1
            doc = catalog.doc(path)
            for block in _method_blocks(path, root):
                budget.check(path)
                if len(block.text) > budget.limits.max_method_chars:
                    out.append(boundary(path, 'resource_cap_native_method_chars', 'method=' + block.name + '; remaining method body not scanned'))
                    continue
                for call in _calls(block.text, names, budget, path):
                    if call.name not in catalog.native_names:
                        continue
                    args = _split_args(call.raw_arguments)
                    raw, declaring, receiver_evidence = _type_of(catalog, doc, block, call.receiver, call.start)
                    static_class = False
                    owner_name = catalog.resolve(raw, declaring) if raw else ''
                    if not raw:
                        owner_name = catalog.resolve(call.receiver, doc)
                        static_class = bool(owner_name)
                    node = catalog.node(owner_name)
                    specs = [s for s in node.natives if s['name'] == call.name and len(s['params']) == len(args) and (not static_class or s['static'])] if node else []
                    if len(specs) != 1:
                        continue
                    budget.take('calls', budget.limits.max_calls, path)
                    spec = specs[0]
                    call_evidence = doc.evidence(block.start + call.start, block.text[call.start:call.end], 'actual_owned_native_method_call')
                    slicer = _Slice(catalog, doc, block)
                    for index, expression in enumerate(args or ['']):
                        if budget.rows >= budget.limits.max_rows:
                            raise _ResourceCap('resource_cap_native_rows', path)
                        budget.rows += 1
                        trace_cap = None
                        trace_stop = ''
                        if call.start > budget.limits.max_value_prefix_chars:
                            flow, parts, buffer_evidence = None, [], []
                            trace_stop = 'resource_cap_native_value_prefix'
                            key = (rel, block.start)
                            if key not in reported_value_cap:
                                out.append(boundary(path, 'resource_cap_native_value_prefix', 'method=' + block.name + '; call preserved; value prefix not traced'))
                                reported_value_cap.add(key)
                        else:
                            try:
                                flow = slicer.evaluate(expression, call.start) if args else None
                                parts, buffer_evidence = slicer.buffer_parts(flow, call.start)
                            except _ResourceCap as exc:
                                flow, parts, buffer_evidence, trace_cap = None, [], [], exc
                                trace_stop = exc.reason
                        evidence = [spec['evidence']] + receiver_evidence + [call_evidence] + (list(flow.evidence) if flow else []) + buffer_evidence
                        parameter_type, parameter_name = spec['params'][index] if args else ('', '')
                        kind = flow.kind if flow else 'unknown'
                        source_known = flow is not None and kind != 'unknown'
                        depth = 'B3_local_source_flow' if source_known and kind not in {'constant', 'audio_record', 'image_reader', 'image'} else 'B2_argument_value'
                        out.append({
                            'sample_id': sample_id, 'set_name': set_name, 'category': category, 'technical_route': technical_route,
                            'record_type': 'actual_native_argument' if args else 'actual_native_call',
                            'relative_path': rel, 'line': call_evidence['line'], 'direction': 'java_to_native_boundary',
                            'native_owner': node.name, 'native_method': call.name,
                            'native_signature': node.name + '.' + call.name + '(' + ','.join(typ for typ, _ in spec['params']) + ')',
                            'receiver_expression': call.receiver, 'argument_index': index if args else '',
                            'parameter_type': parameter_type, 'parameter_name': parameter_name,
                            'argument_expression': expression, 'resolved_expression': flow.expression if flow else '',
                            'value_bound': 1 if args else 0, 'source_type': kind,
                            'value_role': flow.role if flow else 'unknown', 'is_fixed': int(bool(flow and flow.fixed)),
                            'fixed_value': flow.expression if flow and flow.fixed else '',
                            'preference_namespace': flow.namespace if flow else '', 'preference_key': flow.key if flow else '',
                            'buffer_parts_json': _json(parts), 'local_transform_chain': ' -> '.join(flow.transforms) if flow else '',
                            'native_loading_evidence_json': _json(node.loads), 'source_evidence_json': _json(evidence),
                            'boundary_evidence_level': 'bound_argument_source' if source_known else 'actual_native_call',
                            'boundary_recovery_depth': depth, 'network_evidence_level': 'unresolved',
                            'network_destination': '', 'network_delivery': 'unknown', 'business_role': 'business_role_unresolved',
                            'stop_boundary': trace_stop or ('native_implementation_not_reconstructed' if source_known or not args else 'argument_source_unknown_then_native_boundary'),
                            'claims_json': _json({'scope': 'actual_java_to_declared_native_call_only',
                                                 'runtime_execution': 'unknown', 'native_network_flow': 'unknown',
                                                 'remote_recipient': 'unknown', 'server_forwarding': 'unknown',
                                                 'library_implementation_binding': 'unknown'}),
                        })
                        if trace_cap:
                            raise trace_cap
    except _ResourceCap as exc:
        out.append(boundary(exc.path or root / 'sources', exc.reason, 'native analysis stopped after preserving proven rows; remaining files/calls are unscanned'))
    out.extend(boundary(path, reason, evidence) for path, reason, evidence in catalog.type_boundaries)
    return out

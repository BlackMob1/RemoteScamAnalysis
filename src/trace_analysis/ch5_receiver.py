from __future__ import annotations

"""Bounded receiver-expression ownership for Chapter-5 sink adapters.

Getter names never prove a network API. A zero-argument getter must belong to
the actual receiver class and have a uniquely declared canonical return type.
This helper proves source-level API ownership, not getter execution, object
identity across reconnects, or an endpoint. Use the actual sink arguments for
request/room/payload binding after this proof.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import List, Optional, Sequence

from .ch5_backward import _call_content, _code_mask, _safe_text, _split_args
from .ch5_receive import _Document
from .ch5_types import canonical_type


_ID = r'[A-Za-z_$][\w$]*'
_QUALIFIED = _ID + r'(?:\.' + _ID + ')*'


@dataclass
class ReceiverCall:
    receiver: str
    name: str
    start: int
    method_start: int
    open_paren: int
    end: int
    raw_arguments: str


def _receiver_start(code: str, dot: int) -> Optional[int]:
    """Walk a simple identifier/getter chain backwards, with balanced calls."""
    pos = dot - 1
    while pos >= 0 and code[pos].isspace():
        pos -= 1
    if pos < 0:
        return None
    end = pos + 1
    while pos >= 0:
        if code[pos] == ')':
            depth = 1
            pos -= 1
            while pos >= 0 and depth:
                depth += (code[pos] == ')') - (code[pos] == '(')
                pos -= 1
            if depth:
                return None
            group_start = pos + 1
            grouped = code[group_start + 1:end - 1]
            # Decompiled Java frequently writes stream calls through casts,
            # e.g. ``((DataOutputStream) value).write(...)`` or a conditional
            # selecting between two typed output streams. Preserve that
            # receiver expression so the sink adapter can prove its origin.
            cast = re.fullmatch(r'\s*\(\s*[\w.$<>?,\[\]]+\s*\)\s*(?:(?:this\.)?' + _ID + r')\s*', grouped)
            conditional = ('?' in grouped and ':' in grouped and
                           re.fullmatch(r'[\w$.:?()\s]+', grouped) is not None)
            if cast or conditional:
                return group_start
            while pos >= 0 and code[pos].isspace():
                pos -= 1
        match = re.search(r'(' + _ID + r')\s*$', code[:pos + 1])
        if match is None:
            return None
        start = match.start(1)
        pos = start - 1
        while pos >= 0 and code[pos].isspace():
            pos -= 1
        if pos >= 0 and code[pos] == '.':
            pos -= 1
            while pos >= 0 and code[pos].isspace():
                pos -= 1
            continue
        new = re.search(r'\bnew\s*$', code[:start])
        return new.start() if new else start
    return 0 if end else None


def receiver_calls(text: str) -> List[ReceiverCall]:
    """Enumerate actual dotted calls, including ``owner.getClient().send(...)``.

    Offsets refer to the supplied source text and remain compatible with the
    existing backward module's argument extraction and absolute-line mapping.
    Comments and literals cannot create candidate calls.
    """
    code = _code_mask(text)
    out = []
    for match in re.finditer(r'\.\s*(?P<name>' + _ID + r')\s*\(', code):
        start = _receiver_start(code, match.start())
        if start is None:
            continue
        opening = match.end() - 1
        raw, end = _call_content(text, opening, 18000)
        if end <= opening + 1:
            continue
        out.append(ReceiverCall(text[start:match.start()].strip(), match.group('name'), start,
                                match.start(), opening, end, raw))
    return out


def _root(block, supplied=None) -> Path:
    return Path(supplied) if supplied is not None else block.path.parents[len(Path(block.rel).parts) - 1]


def _file_key(path: Path) -> tuple:
    try:
        stat = path.stat()
        return str(path.resolve()), stat.st_mtime_ns, stat.st_size
    except OSError:
        return str(path.resolve()), 0, 0


@lru_cache(maxsize=128)
def _symbols(path_s: str, mtime: int, size: int, root_s: str) -> dict:
    """Keep small type/signature metadata, never full source in the cache."""
    path, root = Path(path_s), Path(root_s)
    text = _safe_text(path, 4_000_000)
    if not text:
        return {'classes': [], 'methods': [], 'fields': [], 'package': '', 'imports': []}
    doc = _Document(path, root, text)
    methods = []
    pattern = re.compile(r'\b(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?:throws\s+[^{}]+)?\{')
    for match in pattern.finditer(doc.code):
        if match.group('type') in {'new', 'return', 'throw', 'fun'} or match.group('name') in {'if', 'for', 'while', 'switch', 'catch'}:
            continue
        scope = doc.containing_scope(match.start())
        if scope is None:
            continue
        methods.append({'owner': scope.start, 'start': match.start(), 'name': match.group('name'),
                        'return_type': match.group('type'), 'arity': len(_split_args(match.group('params'))),
                        'evidence': doc.evidence(match.start(), doc.clean[match.start():match.end() - 1], 'declared_getter_return_type')})
    classes = [{'name': scope.name, 'start': scope.start, 'end': scope.end} for scope in doc.scopes]
    fields = []
    method_ranges = []
    # A declaration in a sibling method is not a class field/type for this call.
    for match in re.finditer(r'\b[\w.$<>?\[\]]+\s+' + _ID + r'\s*\([^;{}]{0,3000}\)\s*(?:throws\s+[^{}]+)?\{', doc.code):
        opening = match.end() - 1
        from .ch5_receive import _brace_end
        method_ranges.append((opening, _brace_end(doc.code, opening)))
    for match in re.finditer(r'\b(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*(?:=|;)', doc.code):
        if any(start < match.start() < end for start, end in method_ranges):
            continue
        scope = doc.containing_scope(match.start())
        if scope:
            fields.append({'owner': scope.start, 'name': match.group('name'), 'raw_type': match.group('type'),
                           'evidence': doc.evidence(match.start(), match.group(0), 'receiver_class_field_type')})
    imports = re.findall(r'\bimport\s+(?!static\b)(' + _QUALIFIED + r'(?:\.\*)?)', doc.code)
    return {'classes': classes, 'methods': methods, 'fields': fields,
            'package': doc.package, 'imports': imports}


def _index(path: Path, root: Path) -> dict:
    return _symbols(*_file_key(path), str(root.resolve()))


def _scope(index: dict, pos: int) -> Optional[dict]:
    scopes = [scope for scope in index['classes'] if scope['start'] < pos < scope['end']]
    return min(scopes, key=lambda s: s['end'] - s['start']) if scopes else None


def _type_path(raw: str, index: dict, root: Path, current: Path) -> Optional[Path]:
    short = re.sub(r'<.*>', '', raw).rsplit('.', 1)[-1]
    if ('.' not in raw or raw == index['package'] + '.' + short) and any(c['name'] == short for c in index['classes']):
        return current
    names = set()
    if '.' in raw:
        names.add(raw)
    else:
        imported = [imp for imp in index['imports'] if not imp.endswith('.*') and imp.rsplit('.', 1)[-1] == raw]
        if imported:
            names.update(imported)
        else:
            names.add('.'.join(x for x in (index['package'], raw) if x))
            names.update(imp[:-1] + raw for imp in index['imports'] if imp.endswith('.*'))
    paths = []
    for name in names:
        path = root / 'sources' / (name.replace('.', '/') + '.java')
        if path.is_file():
            paths.append(path)
    return paths[0] if len(paths) == 1 else None


def receiver_binding(block, expression: str, type_name: str, root=None, allowed: Sequence[str] = (), at: Optional[int] = None) -> dict:
    """Prove a canonical constructor/zero-argument getter receiver.

    A failure returns ``{}``; no guessed type or network role is emitted. The
    source body may remain opaque because a declared return type proves API
    ownership independently of request/payload provenance.
    """
    root = _root(block, root)
    if not allowed:
        from .ch5_backward import _NETWORK_TYPES
        allowed = _NETWORK_TYPES.get(type_name, ())
    if not allowed:
        return {}
    expr = expression.strip()
    constructor = re.fullmatch(r'new\s+(' + _QUALIFIED + r')\s*\(\s*\)', expr)
    if constructor:
        raw = constructor.group(1)
        if canonical_type(root, block.path, type_name, raw, allowed):
            return {'type_name': type_name, 'raw_type': raw, 'receiver_expression': expr,
                    'ownership_rule': 'canonical_constructor_receiver', 'source_evidence': [{
                        'relative_path': block.rel, 'line': _safe_text(block.path).count('\n', 0, block.start) + 1,
                        'expression': expr, 'rule': 'canonical_constructor_receiver'}]}
        return {}
    getter = re.match(r'(?:(?P<owner>' + _QUALIFIED + r')\s*\.\s*)?(?P<name>' + _ID + r')\s*\(', expr)
    if not getter:
        return {}
    raw_args, call_end = _call_content(expr, getter.end() - 1, 6000)
    if call_end != len(expr):
        return {}
    args = _split_args(raw_args)
    if raw_args.strip() and not args:
        return {}
    index = _index(block.path, root)
    code = _code_mask(block.text)
    found = code.find(expr)
    use = at if at is not None else (found if found >= 0 else 1)
    scope = _scope(index, block.start + use) or _scope(index, block.start + 1)
    if scope is None:
        return {}
    owner = getter.group('owner') or 'this'
    target_path = block.path
    target_scope = scope
    receiver_evidence = []
    if owner != 'this':
        parts = owner.split('.')
        direct_class = next((c for c in index['classes'] if c['name'] == parts[0]), None)
        if direct_class:
            if len(parts) == 1:
                target_scope = direct_class
            elif len(parts) == 2:
                fields = [f for f in index['fields'] if f['owner'] == direct_class['start'] and f['name'] == parts[1]]
                if len(fields) != 1 or fields[0]['raw_type'].rsplit('.', 1)[-1] != direct_class['name']:
                    return {}
                target_scope = direct_class
                receiver_evidence.append(fields[0]['evidence'])
            else:
                return {}
        else:
            if len(parts) > 2 or len(parts) == 2 and parts[0] != 'this':
                return {}
            var = parts[-1]
            from .ch5_receive import _brace_stack
            use_stack = _brace_stack(code, use)
            local = [m for m in re.finditer(r'\b([\w.$<>?\[\]]+)\s+' + re.escape(var) + r'\b(?=\s*(?:[=;,)\]]))', code[:use])
                     if use_stack[:len(_brace_stack(code, m.start()))] == _brace_stack(code, m.start())]
            if owner.startswith('this.'):
                local = []
            fields = [f for f in index['fields'] if f['owner'] == scope['start'] and f['name'] == var]
            if local:
                raw = local[-1].group(1)
            elif len(fields) == 1:
                raw = fields[0]['raw_type']
                receiver_evidence.append(fields[0]['evidence'])
            else:
                # Static SDK class factory, e.g. an actual declared
                # ZegoExpressEngine.getEngine() in its source file.
                raw = owner
            target_path = _type_path(raw, index, root, block.path)
            if target_path is None:
                return {}
            target_index = _index(target_path, root)
            candidates = [c for c in target_index['classes'] if c['name'] == raw.rsplit('.', 1)[-1]]
            if len(candidates) != 1:
                return {}
            index, target_scope = target_index, candidates[0]
    # Parameterized helpers are accepted only when their declaration is in
    # the call site's actual class. A statically qualified helper from another
    # class may be perfectly legitimate, but it is outside this bounded rule.
    if args and target_scope['start'] != scope['start']:
        return {}
    matches = [m for m in index['methods'] if m['owner'] == target_scope['start'] and m['name'] == getter.group('name') and m['arity'] == len(args)]
    if len(matches) != 1:
        return {}
    method = matches[0]
    raw = method['return_type']
    canonical_raw = raw
    local_fq = '.'.join(x for x in (index['package'], raw) if x)
    if local_fq in allowed and any(c['name'] == raw for c in index['classes']):
        canonical_raw = local_fq
    if not canonical_type(root, target_path, type_name, canonical_raw, allowed):
        return {}
    return {'type_name': type_name, 'raw_type': raw, 'receiver_expression': expr,
            'ownership_rule': ('unique_declared_canonical_getter_return' if not args
                               else 'unique_declared_canonical_helper_return'),
            'source_evidence': receiver_evidence + [method['evidence']]}


def receiver_typed(block, expression: str, type_name: str, root=None, allowed: Sequence[str] = (), at: Optional[int] = None) -> bool:
    """Boolean adapter for callers that already handle identifier receivers."""
    return bool(receiver_binding(block, expression, type_name, root, allowed, at))

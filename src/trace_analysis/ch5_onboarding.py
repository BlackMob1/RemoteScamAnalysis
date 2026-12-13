"""Evidence-bound client connection configuration for Chapter 5.

The report describes values that reach explicit client setup/join calls.  It
does not establish that a server is running, that a login succeeded, or that a
victim was instructed to perform an action.  Existing message-chain rows select
candidate files; their whole-row source labels and nearby URLs are not evidence
for an individual connection parameter.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Sequence
from urllib.parse import parse_qsl, urlsplit

from .ch5_backward import (
    _call_content, _files, _obvious_third_party_source, _receiver_call_matches,
    _safe_text, _split_args, _third_party_file, message_chain_rows,
)
from .source_lex import lexical_spans
from .ch5_types import canonical_type


_ID = r'[A-Za-z_$][\w$]*'
_VALUE = re.compile(r'^(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[-+]?\d+(?:\.\d+)?[fFdDlL]?|true|false|null)$', re.S)
_ROLES = {
    'room': 'room', 'roomid': 'room', 'strroomid': 'room', 'roomkey': 'room',
    'channel': 'channel', 'channelid': 'channel', 'channelname': 'channel',
    'server': 'server', 'serverurl': 'server', 'host': 'server', 'hostname': 'server',
    'broker': 'server', 'brokerurl': 'server', 'url': 'server', 'baseurl': 'server',
    'port': 'port', 'peer': 'peer', 'peerid': 'peer', 'targetid': 'peer',
    'topic': 'topic', 'session': 'session', 'sessionid': 'session',
    'token': 'token', 'accesstoken': 'token', 'usersig': 'token',
    'authorization': 'token', 'credential': 'token', 'password': 'token',
    'uid': 'uid', 'user': 'uid', 'userid': 'uid', 'useraccount': 'uid',
    'account': 'uid', 'username': 'uid', 'senderid': 'uid',
    'device': 'device', 'deviceid': 'device', 'clientid': 'client_id',
    'androidid': 'device', 'uuid': 'device', 'sdkappid': 'app_id', 'appid': 'app_id',
}
_SETUP_NAMES = {'createRTCRoom', 'joinRoom', 'joinChannel', 'joinChannelWithUserAccount', 'enterRoom', 'loginRoom'}
_INPUT_TYPES = {'EditText', 'TextInputEditText', 'AutoCompleteTextView'}
_PERSISTED_TYPES = {'SharedPreferences', 'MMKV', 'Preferences'}
_NETWORK_TYPES = {'Response', 'ResponseBody', 'HttpResponse'}
_MQTT_TYPES = {'MqttClient', 'MqttAsyncClient', 'MqttAndroidClient'}


def _role(name: str) -> str:
    return _ROLES.get(re.sub(r'[^a-z0-9]', '', name.lower()), '')


def _terminal_call(expression: str, match, response: bool = False) -> bool:
    if match is None:
        return False
    _raw, end = _call_content(expression, match.end() - 1)
    suffix = r'(?:toString|trim|string)' if response else r'(?:toString|trim)'
    return bool(re.fullmatch(r'\s*(?:\.\s*' + suffix + r'\s*\(\s*\)\s*)*', expression[end:]))


def _mask(text: str, literals: bool = False) -> str:
    chars = list(text)
    for a, b, kind in lexical_spans(text):
        if kind == 'comment' or (literals and kind == 'string'):
            for i in range(a, b):
                if chars[i] not in '\r\n':
                    chars[i] = ' '
    return ''.join(chars)


def _line(text: str, pos: int) -> int:
    return text.count('\n', 0, max(0, pos)) + 1


def _end_brace(code: str, start: int) -> int:
    depth = 1
    for pos in range(start + 1, len(code)):
        depth += (code[pos] == '{') - (code[pos] == '}')
        if not depth:
            return pos + 1
    return len(code)


def _stack(code: str, pos: int) -> tuple:
    out = []
    for i, char in enumerate(code[:pos]):
        if char == '{':
            out.append(i)
        elif char == '}' and out:
            out.pop()
    return tuple(out)


@dataclass
class _Method:
    doc: '_Document'
    name: str
    start: int
    body: int
    end: int
    params: dict


class _Document:
    def __init__(self, path: Path, root: Path):
        self.path = path
        self.rel = path.relative_to(root).as_posix()
        self.text = _safe_text(path, 4_000_000)
        self.clean = _mask(self.text)
        self.code = _mask(self.text, True)
        cls = re.search(r'\b(?:class|object|interface)\s+(' + _ID + ')', self.code)
        self.class_name = cls.group(1) if cls else path.stem
        self.named_classes = []
        for declared in re.finditer(r'\b(?:class|object|interface)\s+(' + _ID + r')\b[^;{}]*\{', self.code):
            body = declared.end() - 1
            self.named_classes.append((declared.group(1), body, _end_brace(self.code, body)))
        self.methods = []
        # Unanchored matching also handles JADX's one-line classes/methods.
        java = re.compile(r'\b(?P<type>[\w.$<>?\[\]]+)\s+(?P<name>' + _ID + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?:throws\s+[^\{]+)?\{')
        kotlin = re.compile(r'\bfun\s+(?P<name>' + _ID + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?::\s*[\w.$<>?\[\]]+\s*)?\{')
        for pattern in (java, kotlin):
            for match in pattern.finditer(self.code):
                if match.groupdict().get('type') in {'new', 'return', 'throw', 'fun'}:
                    continue
                if match.group('name') in {'if', 'for', 'while', 'switch', 'catch'}:
                    continue
                params = {}
                for raw in _split_args(match.group('params')):
                    raw = re.sub(r'@\w+(?:\([^)]*\))?\s*|\bfinal\s+', '', raw).strip()
                    km = re.fullmatch(r'(?:val\s+|var\s+)?(' + _ID + r')\s*:\s*([\w.$<>?\[\]]+)', raw)
                    jm = re.search(r'([\w.$<>?\[\]]+)\s+(' + _ID + r')$', raw)
                    if km:
                        params[km.group(1)] = km.group(2)
                    elif jm:
                        params[jm.group(2)] = jm.group(1)
                body = match.end() - 1
                self.methods.append(_Method(self, match.group('name'), match.start(), body, _end_brace(self.code, body), params))
        self.methods.sort(key=lambda m: m.start)

    def evidence(self, pos: int, expression: str, rule: str) -> dict:
        return {'relative_path': self.rel, 'line': _line(self.text, pos), 'expression': expression[:1500], 'rule': rule}

    def enclosing(self, pos: int) -> _Method | None:
        candidates = [m for m in self.methods if m.body < pos < m.end]
        return min(candidates, key=lambda m: m.end - m.body) if candidates else None

    def named_owner(self, pos: int) -> tuple:
        return tuple(name for name, body, end in self.named_classes if body < pos < end)


def _assignment_rhs(doc: _Document, equal: int, limit: int) -> tuple[str, int]:
    depth = 0
    for pos in range(equal + 1, min(limit, equal + 6000)):
        char = doc.code[pos]
        if char in '([{':
            depth += 1
        elif char in ')]}':
            if depth == 0:
                return '', equal
            depth -= 1
        elif char == ';' and depth == 0:
            return doc.clean[equal + 1:pos].strip(), pos
        elif char == '\n' and depth == 0 and doc.path.suffix == '.kt':
            return doc.clean[equal + 1:pos].strip(), pos
    return '', equal


def _assignments(doc: _Document, method: _Method, variable: str, before: int) -> list:
    explicit_this = variable.startswith('this.')
    variable = variable.removeprefix('this.')
    receiver = r'this\.' if explicit_this else r'(?:this\.)?'
    pattern = re.compile(r'(?<![\w$.])' + receiver + re.escape(variable) + r'\s*(?<![=!<>])=(?!=)')
    found = []
    for match in pattern.finditer(doc.code, method.body + 1, before):
        rhs, end = _assignment_rhs(doc, match.end() - 1, before)
        if rhs:
            found.append((match.start(), rhs, end))
    return found


def _dominates(doc: _Document, method: _Method, definition: int, use: int) -> bool:
    definition_stack, use_stack = _stack(doc.code, definition), _stack(doc.code, use)
    if use_stack[:len(definition_stack)] != definition_stack:
        return False
    preceding = doc.code[max(method.body, max(doc.code.rfind(';', method.body, definition), doc.code.rfind('{', method.body, definition), doc.code.rfind('}', method.body, definition))) + 1:definition]
    return not re.search(r'\b(?:if|else|for|while|switch|catch|try)\b|\?', preceding)


def _type(doc: _Document, method: _Method, expression: str, before: int) -> str:
    variable = expression.removeprefix('this.')
    if not re.fullmatch(_ID, variable):
        return ''
    if variable in method.params:
        return method.params[variable].split('<', 1)[0].rsplit('.', 1)[-1]
    prefix = doc.code[:before]
    matches = [m for m in re.finditer(r'\b([\w.$<>?\[\]]+)\s+' + re.escape(variable) + r'\s*(?:=|;)', prefix)
               if doc.enclosing(m.start()) in (None, method)]
    if matches:
        return matches[-1].group(1).split('<', 1)[0].rsplit('.', 1)[-1]
    km = [m for m in re.finditer(r'\b(?:val|var)\s+' + re.escape(variable) + r'\s*:\s*([\w.$<>?\[\]]+)', prefix)
          if doc.enclosing(m.start()) in (None, method)]
    if km:
        return km[-1].group(1).split('<', 1)[0].rsplit('.', 1)[-1]
    assignments = _assignments(doc, method, variable, before)
    if len(assignments) == 1:
        rhs = assignments[0][1]
        new = re.match(r'new\s+([\w.$]+)\s*\(', rhs)
        if new:
            return new.group(1).rsplit('.', 1)[-1]
    return ''


@dataclass
class _Origin:
    source_type: str = 'unknown'
    is_fixed: bool = False
    fixed_value: str = ''
    evidence: list | None = None
    stop_boundary: str = ''
    alternatives: list | None = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = []
        if self.alternatives is None:
            self.alternatives = []


class _Analysis:
    def __init__(self, root: Path, candidate_paths: Iterable[str], strict_whitelist: bool = False):
        self.root = root
        self.strict_whitelist = strict_whitelist
        self.docs = {}
        self.class_paths = {}
        self.intent_sources = {}
        self.parameter_calls = {}
        self.paths = _files(root)
        for path in self.paths:
            self.class_paths.setdefault(path.stem, []).append(path)
        for relative in sorted(set(candidate_paths)):
            path = root / relative
            try:
                path.resolve().relative_to(root.resolve())
            except (ValueError, OSError):
                continue
            if path.suffix in {'.java', '.kt'} and path.is_file():
                self.document(path)

    def document(self, path: Path) -> _Document:
        if path not in self.docs:
            self.docs[path] = _Document(path, self.root)
            name = self.docs[path].class_name
            if path not in self.class_paths.setdefault(name, []):
                self.class_paths[name].append(path)
        return self.docs[path]

    def class_document(self, name: str, from_doc: _Document | None = None) -> _Document | None:
        """Resolve a source class only when its package binding is unambiguous.

        Decompiled corpora commonly contain many unrelated classes named
        ``n`` or ``a``.  An explicit package or import must resolve exactly;
        it must never fall back to an unrelated class with the same short name.
        """
        requested = name.strip()
        short = requested.rsplit('.', 1)[-1]
        candidates = self.class_paths.get(short, [])

        def package_paths(package: str) -> list[Path]:
            package_dir = self.root / 'sources' / Path(*package.split('.')) if package else self.root / 'sources'
            return [path for path in candidates if path.parent == package_dir and path.is_file()]

        def unique(paths: list[Path]) -> _Document | None:
            paths = sorted(set(paths))
            if len(paths) != 1:
                return None
            document = self.document(paths[0])
            return document if document.class_name == short else None

        # A qualified type carries an exact package claim.  If it is absent,
        # return unknown instead of borrowing a same-named class elsewhere.
        if '.' in requested:
            package, _separator, _type_name = requested.rpartition('.')
            return unique(package_paths(package))

        if from_doc is not None:
            explicit_imports = []
            wildcard_imports = []
            for match in re.finditer(
                r'(?m)^\s*import\s+(?!static\b)([\w$]+(?:\.[\w$]+)*(?:\.\*)?)(?:\s+as\s+([\w$]+))?\s*;?',
                from_doc.code,
            ):
                imported, alias = match.group(1), match.group(2)
                if imported.endswith('.*'):
                    wildcard_imports.append(imported[:-2])
                elif (alias or imported.rsplit('.', 1)[-1]) == short:
                    explicit_imports.append(imported)
            if explicit_imports:
                # Conflicting imports (or a missing explicit target) are
                # unresolved; neither case authorizes a corpus-wide fallback.
                if len(set(explicit_imports)) != 1:
                    return None
                package, _separator, _type_name = explicit_imports[0].rpartition('.')
                return unique(package_paths(package))

            package_match = re.search(r'(?m)^\s*package\s+([\w.]+)\s*;?', from_doc.code)
            if package_match:
                same_package = package_match.group(1)
            else:
                # Some decompiler fixtures omit the package declaration while
                # retaining the normal sources/<package>/ path layout.
                try:
                    same_package = from_doc.path.parent.relative_to(self.root / 'sources').as_posix().replace('/', '.')
                    if same_package == '.':
                        same_package = ''
                except ValueError:
                    same_package = ''
            local = package_paths(same_package)
            if local:
                return unique(local)

            wildcard_candidates = [path for package in wildcard_imports for path in package_paths(package)]
            if wildcard_candidates:
                return unique(wildcard_candidates)
            # A source reference without an import or same-package source is
            # not enough to select an arbitrary class from a decompiled tree.
            return None

        return unique(candidates) if len(candidates) == 1 else None

    def application_class_paths(self, name: str) -> list[Path]:
        """Return same-named app classes without vendored SDK source collisions."""
        return [path for path in self.class_paths.get(name, [])
                if not _third_party_file(path.relative_to(self.root).as_posix())
                and not _obvious_third_party_source(path.relative_to(self.root).as_posix())]

    def unknown(self, doc, pos, expr, boundary):
        return _Origin(evidence=[doc.evidence(pos, expr, 'unresolved')], stop_boundary=boundary)

    def is_activity(self, doc: _Document, seen: frozenset = frozenset()) -> bool:
        doc_key = doc.path.as_posix()
        if doc_key in seen or len(seen) > 4:
            return False
        base = re.search(r'\bclass\s+' + re.escape(doc.class_name) + r'(?:\s*<[^{};]{0,500}>)?\s+extends\s+([\w.$]+)', doc.code)
        if not base:
            return False
        raw_name = base.group(1)
        name = raw_name.rsplit('.', 1)[-1]
        if name in {'Activity', 'AppCompatActivity', 'FragmentActivity', 'ComponentActivity'}:
            canonical = {'Activity': 'android.app.Activity', 'AppCompatActivity': 'androidx.appcompat.app.AppCompatActivity',
                         'FragmentActivity': 'androidx.fragment.app.FragmentActivity', 'ComponentActivity': 'androidx.activity.ComponentActivity'}
            return canonical_type(self.root, doc.path, name, raw_name, (canonical[name],))
        parent = self.class_document(raw_name, doc)
        return bool(parent and self.is_activity(parent, seen | {doc_key}))

    def is_fragment(self, doc: _Document, seen: frozenset = frozenset()) -> bool:
        """Prove that getArguments() belongs to an Android Fragment."""
        doc_key = doc.path.as_posix()
        if doc_key in seen or len(seen) > 4:
            return False
        base = re.search(r'\bclass\s+' + re.escape(doc.class_name) + r'(?:\s*<[^{};]{0,500}>)?\s+extends\s+([\w.$]+)', doc.code)
        if not base:
            return False
        raw_name = base.group(1)
        name = raw_name.rsplit('.', 1)[-1]
        canonical = {
            'Fragment': ('android.app.Fragment', 'androidx.fragment.app.Fragment', 'android.support.v4.app.Fragment'),
            'DialogFragment': ('android.app.DialogFragment', 'androidx.fragment.app.DialogFragment', 'android.support.v4.app.DialogFragment'),
        }
        if name in canonical:
            return canonical_type(self.root, doc.path, name, raw_name, canonical[name])
        parent = self.class_document(raw_name, doc)
        return bool(parent and self.is_fragment(parent, seen | {doc_key}))

    def fragment_argument_read(self, expression: str, method: _Method, before: int) -> _Origin | None:
        """Report a Fragment Bundle read as a component handoff, not human input."""
        match = re.match(r'(?P<recv>(?:this\.)?' + _ID + r')\s*\.\s*get(?:String|Int|Long|Boolean|Parcelable|Serializable)\s*\(', expression)
        if not match or not _terminal_call(expression, match):
            return None
        receiver = match.group('recv')
        raw_type = _type(method.doc, method, receiver, before)
        if not self.is_fragment(method.doc) or raw_type != 'Bundle' or not canonical_type(
                self.root, method.doc.path, 'Bundle', raw_type, ('android.os.Bundle',)):
            return None
        assignments = _assignments(method.doc, method, receiver, before)
        if len(assignments) != 1 or not _dominates(method.doc, method, assignments[0][0], before):
            return self.unknown(method.doc, before, expression, 'fragment_argument_bundle_origin_unresolved')
        assigned = assignments[0][1].removeprefix('this.').strip()
        if not re.fullmatch(r'(?:this\.)?getArguments\s*\(\s*\)', assigned):
            return None
        preceding = method.doc.code[assignments[0][0]:before]
        if re.search(r'\b' + re.escape(receiver) + r'\s*\.\s*put(?:String|Int|Long|Boolean|Parcelable|Serializable)\s*\(', preceding):
            return self.unknown(method.doc, before, expression, 'fragment_argument_bundle_mutated')
        return _Origin('component_handoff', evidence=[
            method.doc.evidence(before, expression, 'fragment_argument_value_read'),
            method.doc.evidence(assignments[0][0], receiver + '=getArguments()', 'fragment_arguments_bundle'),
        ])

    def field_type(self, method: _Method, expression: str, before: int) -> str:
        parts = expression.removeprefix('this.').split('.')
        typ = _type(method.doc, method, parts[0], before)
        for member in parts[1:]:
            target = self.class_document(typ, method.doc)
            if target is None:
                return ''
            definitions = [m for m in re.finditer(r'\b([\w.$<>?\[\]]+)\s+' + re.escape(member) + r'\s*(?:=|;)', target.code)
                           if target.enclosing(m.start()) is None]
            if len(definitions) != 1:
                return ''
            typ = definitions[0].group(1).split('<', 1)[0].rsplit('.', 1)[-1]
        return typ

    def callback_network_parameter(self, method: _Method, parameter: str) -> _Origin | None:
        """Prove an actual canonical Rx response Consumer, not a method name."""
        if method.name != 'accept' or parameter not in method.params:
            return None
        doc = method.doc
        if not canonical_type(self.root, doc.path, 'Consumer', 'Consumer', ('io.reactivex.rxjava3.functions.Consumer', 'io.reactivex.functions.Consumer')):
            return None
        if not canonical_type(self.root, doc.path, 'RxHttp', 'RxHttp', ('rxhttp.wrapper.param.RxHttp',)):
            return None
        bean = method.params[parameter].split('<', 1)[0].rsplit('.', 1)[-1]
        for call in _receiver_call_matches(doc.clean, {'subscribe'}):
            raw, end = _call_content(doc.clean, call.end() - 1)
            if not call.end() <= method.start < end:
                continue
            args = _split_args(raw)
            if not args or not re.match(r'new\s+(?:[\w$]+\.)*Consumer\s*\(\s*\)\s*\{', args[0]):
                continue
            first_start = call.end() + raw.find(args[0])
            if not first_start <= method.start < first_start + len(args[0]):
                continue
            receiver = call.group('recv')
            parsed = re.search(r'\.\s*toObservableResponse\s*\(\s*(?:[\w$]+\.)*' + re.escape(bean) + r'\s*\.\s*class\s*\)', receiver)
            factory_pattern = r'RxHttp(?:\.INSTANCE)?\s*\.\s*(?:get|postJson|postForm|postBody|putJson|delete)\s*\('
            prefix = receiver[:parsed.start()].strip() if parsed else ''
            factory = re.match(factory_pattern, prefix)
            wrapper = re.match(r'RxHttpJsonParam\s*\.\s*add\$default\s*\(', prefix)
            if wrapper:
                wrapraw, wrapend = _call_content(prefix, wrapper.end() - 1)
                wrapargs = _split_args(wrapraw)
                factory = re.match(factory_pattern, wrapargs[0]) if wrapargs else None
                if (wrapend != len(prefix) or not factory
                        or not canonical_type(self.root, doc.path, 'RxHttpJsonParam', 'RxHttpJsonParam', ('rxhttp.wrapper.param.RxHttpJsonParam',))):
                    continue
                factory_expression = wrapargs[0]
            else:
                factory_expression = prefix
            if not parsed or not factory:
                continue
            _factoryraw, factoryend = _call_content(factory_expression, factory.end() - 1)
            if factoryend != len(factory_expression):
                continue
            tail = receiver[parsed.end():].strip()
            while tail:
                scheduler = re.match(r'\.\s*(?:observeOn|subscribeOn)\s*\(', tail)
                if not scheduler:
                    break
                _raw, schedulerend = _call_content(tail, scheduler.end() - 1)
                tail = tail[schedulerend:].strip()
            if tail:
                continue
            return _Origin('network_response', evidence=[doc.evidence(call.start(), receiver, 'registered_typed_network_response_consumer'),
                                                        doc.evidence(method.start, parameter + ':' + bean, 'response_consumer_parameter')])
        return None

    def method_parameter(self, method: _Method, parameter: str, before: int, seen: frozenset, depth: int) -> _Origin:
        doc = method.doc
        network = self.callback_network_parameter(method, parameter)
        if network is not None:
            return network
        index = list(method.params).index(parameter)
        cachekey = (doc.rel, method.start, index)
        if cachekey not in self.parameter_calls:
            matches, complete, count = [], True, 0
            owner = doc.named_owner(method.start)
            owner_name = '.'.join(owner) or doc.class_name
            owner_short = owner[-1] if owner else doc.class_name
            overloads = [m for m in doc.methods if m.name == method.name and len(m.params) == len(method.params)
                         and doc.named_owner(m.start) == owner]
            if len(overloads) != 1:
                return self.unknown(doc, before, parameter, 'overloaded_method_parameter_origin_unresolved')
            application_paths = self.application_class_paths(doc.class_name)
            if len(application_paths) != 1 or application_paths[0] != doc.path:
                return self.unknown(doc, before, parameter, 'method_receiver_class_ambiguous')
            pattern = re.compile(r'(?<![\w$])(?:(?P<recv>' + _ID + r'(?:\.' + _ID + r')*)\s*\.\s*)?' + re.escape(method.name) + r'\s*\(')
            for path in self.paths:
                rel = path.relative_to(self.root).as_posix()
                if _third_party_file(rel) or _obvious_third_party_source(rel):
                    continue
                count += 1
                if count > 12000:
                    complete = False
                    break
                source = _safe_text(path, 4_000_000)
                if method.name not in source:
                    continue
                caller_doc = self.document(path)
                for call in pattern.finditer(caller_doc.code):
                    if any(m.start <= call.start() <= m.body for m in caller_doc.methods):
                        continue
                    caller = caller_doc.enclosing(call.start())
                    if caller is None:
                        continue
                    recv = call.group('recv')
                    same_class = caller_doc.path == doc.path
                    if recv:
                        exact_static = recv == owner_name or (same_class and recv == owner_short)
                        receiver_class = _type(caller_doc, caller, recv, call.start())
                        typed_owner = receiver_class == owner_short and (len(owner) <= 1 or same_class)
                        own_this = same_class and recv == 'this' and caller_doc.named_owner(caller.start) == owner
                        if not exact_static and not typed_owner and not own_this:
                            continue
                    elif not same_class or caller_doc.named_owner(caller.start) != owner:
                        continue
                    raw, _end = _call_content(caller_doc.clean, call.end() - 1)
                    arguments = _split_args(raw)
                    if len(arguments) == len(method.params):
                        matches.append((caller, call.start(), arguments[index]))
            self.parameter_calls[cachekey] = (matches, complete)
        matches, complete = self.parameter_calls[cachekey]
        if not complete:
            return self.unknown(doc, before, parameter, 'method_caller_search_limit')
        if len(matches) != 1:
            result = self.unknown(doc, before, parameter, 'multiple_actual_callers' if matches else 'method_parameter_origin_unresolved')
            branches = []
            for caller, pos, argument in matches[:8]:
                branch = self.resolve(argument, caller, pos, seen, depth + 1)
                result.evidence.append(caller.doc.evidence(pos, method.name + '(' + argument + ')', 'actual_caller_alternative'))
                result.alternatives.append({'source_type': branch.source_type, 'is_fixed': 0,
                                            'relative_path': caller.doc.rel, 'line': _line(caller.doc.text, pos),
                                            'expression': argument, 'stop_boundary': branch.stop_boundary,
                                            'source_evidence': branch.evidence, 'source_paths': branch.alternatives})
                branches.append(branch)
            # Several complete call sites can still establish a common origin
            # mechanism. Preserve all branches and never claim a fixed value
            # when callers differ.
            if matches and len(matches) <= 8 and len(branches) == len(matches) and all(
                    branch.source_type != 'unknown' for branch in branches):
                source_types = {branch.source_type for branch in branches}
                if len(source_types) == 1:
                    result.source_type = next(iter(source_types))
                    result.is_fixed = False
                    result.fixed_value = ''
                    result.stop_boundary = ''
                else:
                    result.source_type = 'mixed'
                    result.stop_boundary = 'multiple_callers_with_mixed_origins'
            return result
        caller, pos, argument = matches[0]
        result = self.resolve(argument, caller, pos, seen, depth + 1)
        result.evidence.insert(0, doc.evidence(before, method.name + ':' + parameter, 'method_formal_parameter'))
        result.evidence.insert(1, caller.doc.evidence(pos, parameter + '<-' + argument, 'unique_actual_caller_argument'))
        if result.is_fixed:
            result.is_fixed, result.fixed_value = False, ''
            result.stop_boundary = result.stop_boundary or 'method_path_fixedness_not_established'
        return result

    def lexical_capture(self, method: _Method, variable: str, before: int, seen: frozenset, depth: int) -> _Origin | None:
        doc = method.doc
        enclosing = sorted([m for m in doc.methods if m.body < method.start < m.end], key=lambda m: m.end - m.body)
        for outer in enclosing:
            declarations = _assignments(doc, outer, variable, method.start)
            if variable not in outer.params and not declarations:
                continue
            opening = doc.code.rfind('{', outer.body, method.start)
            if not re.search(r'new\s+[\w.$<>?]+\s*\([^{};]*\)\s*$', doc.code[max(outer.body, opening - 250):opening]):
                continue
            writes = _assignments(doc, outer, variable, outer.end - 1)
            if variable in outer.params:
                if writes:
                    return self.unknown(doc, before, variable, 'captured_parameter_reassigned')
            elif len(writes) != 1:
                return self.unknown(doc, before, variable, 'captured_local_reassigned_or_ambiguous')
            result = self.resolve(variable, outer, opening, seen, depth + 1)
            result.evidence.insert(0, doc.evidence(before, variable, 'proven_lexical_capture'))
            return result
        return None

    def editable_programmatic_write(self, method: _Method, receiver: str, before: int,
                                    seen: frozenset = frozenset(), depth: int = 0) -> bool:
        """Reject human-input claims for prior writes on the actual widget."""
        doc = method.doc
        key = (doc.rel, method.start, receiver, before)
        if key in seen or depth > 12:
            return False
        seen = seen | {key}
        prior = doc.code[method.body + 1:before]
        if re.search(r'(?<![\w$.])' + re.escape(receiver) + r'\s*\.\s*(?:setText\s*\(|setEnabled\s*\(\s*false\s*\))', prior):
            return True
        parts = receiver.split('.')
        variable, suffix = parts[0], ''.join('.' + member for member in parts[1:])
        if variable in method.params:
            self.method_parameter(method, variable, before, frozenset(), 0)
            cachekey = (doc.rel, method.start, list(method.params).index(variable))
            calls, complete = self.parameter_calls.get(cachekey, ([], False))
            if complete:
                for caller, pos, argument in calls:
                    argument = re.sub(r'^\(\s*[\w.$<>?]+\s*\)\s*', '', argument).strip()
                    if re.fullmatch(_ID + r'(?:\.' + _ID + r')*', argument) and self.editable_programmatic_write(caller, argument + suffix, pos, seen, depth + 1):
                        return True
        enclosing = sorted([m for m in doc.methods if m.body < method.start < m.end], key=lambda m: m.end - m.body)
        for outer in enclosing:
            definitions = _assignments(doc, outer, variable, method.start)
            if variable not in outer.params and len(definitions) != 1:
                continue
            opening = doc.code.rfind('{', outer.body, method.start)
            if not re.search(r'new\s+[\w.$<>?]+\s*\([^{};]*\)\s*$', doc.code[max(outer.body, opening - 250):opening]):
                continue
            allwrites = _assignments(doc, outer, variable, outer.end - 1)
            if (variable in outer.params and allwrites) or (variable not in outer.params and len(allwrites) != 1):
                continue
            return self.editable_programmatic_write(outer, receiver, opening, seen, depth + 1)
        return False

    def directed_intent(self, expr: str, method: _Method, before: int, seen: frozenset, depth: int) -> _Origin:
        doc = method.doc
        read = re.fullmatch(r'(?P<recv>(?:this\.)?getIntent\s*\(\s*\)|(?:this\.)?' + _ID + r')\s*\.\s*get(?:String|Int|Long|Boolean)Extra\s*\((?P<args>.*)\)', expr, re.S)
        if not read or not self.is_activity(doc) or any(m.name == 'getIntent' for m in doc.methods):
            return self.unknown(doc, before, expr, 'intent_extra_origin_unresolved')
        args = _split_args(read.group('args'))
        if not args or not re.fullmatch(r'"(?:\\.|[^"\\])*"', args[0]):
            return self.unknown(doc, before, expr, 'intent_extra_key_unresolved')
        receiver = read.group('recv')
        if not re.fullmatch(r'(?:this\.)?getIntent\s*\(\s*\)', receiver):
            assignments = _assignments(doc, method, receiver, before)
            if len(assignments) != 1 or not re.fullmatch(r'(?:this\.)?getIntent\s*\(\s*\)', assignments[0][1]) or not _dominates(doc, method, assignments[0][0], before):
                return self.unknown(doc, before, expr, 'intent_receiver_not_proven_activity_intent')
        # A target's own mutations invalidate the incoming-extra summary.
        prefix = doc.code[method.body + 1:before]
        if re.search(r'\bsetIntent\s*\(|\bgetIntent\s*\(\s*\)\s*\.\s*putExtra\s*\(|\b' + re.escape(receiver) + r'\s*\.\s*putExtra\s*\(', prefix):
            return self.unknown(doc, before, expr, 'intent_receiver_mutated')
        if len(self.class_paths.get(doc.class_name, [])) != 1:
            return self.unknown(doc, before, expr, 'intent_target_class_ambiguous')
        key = args[0]
        cachekey = (doc.class_name, key)
        if cachekey not in self.intent_sources:
            producers = []
            count = 0
            complete = True
            for path in self.paths:
                rel = path.relative_to(self.root).as_posix()
                if _third_party_file(rel) or _obvious_third_party_source(rel):
                    continue
                count += 1
                if count > 12000:
                    complete = False
                    break
                source = _safe_text(path, 4_000_000)
                if doc.class_name not in source or 'startActivity' not in source:
                    continue
                sender = self.document(path)
                for block in sender.methods:
                    calls = re.compile(r'(?:(?P<recv>' + _ID + r'(?:\.' + _ID + r')*)\s*\.\s*)?\bstartActivity\s*\(')
                    for call in calls.finditer(sender.code, block.body + 1, block.end - 1):
                        if sender.enclosing(call.start()) is not block:
                            continue
                        owner = call.group('recv')
                        if owner and owner not in {'this', sender.class_name + '.this'}:
                            owner_type = _type(sender, block, owner, call.start())
                            owner_doc = self.class_document(owner_type, sender)
                            canonical_owner = {'Context': 'android.content.Context', 'Activity': 'android.app.Activity', 'AppCompatActivity': 'androidx.appcompat.app.AppCompatActivity'}
                            native_owner = owner_type in canonical_owner and canonical_type(self.root, sender.path, owner_type, owner_type, (canonical_owner[owner_type],))
                            if not native_owner and not (owner_doc and self.is_activity(owner_doc)):
                                continue
                        elif not self.is_activity(sender) or any(m.name == 'startActivity' for m in sender.methods):
                            continue
                        raw, _end = _call_content(sender.clean, sender.code.find('(', call.start()))
                        launchargs = _split_args(raw)
                        if not launchargs:
                            continue
                        intentexpr, valuepos = launchargs[0], call.start()
                        variable = intentexpr if re.fullmatch(_ID, intentexpr) else ''
                        if variable:
                            definitions = _assignments(sender, block, variable, call.start())
                            if len(definitions) != 1 or not _dominates(sender, block, definitions[0][0], call.start()):
                                continue
                            valuepos, intentexpr, _end = definitions[0]
                        creation = re.match(r'new\s+(?P<type>(?:android\.content\.)?Intent)\s*\(', intentexpr)
                        if not creation or not canonical_type(self.root, sender.path, 'Intent', creation.group('type'), ('android.content.Intent',)):
                            continue
                        ctorraw, _end = _call_content(intentexpr, creation.end() - 1)
                        ctorargs = _split_args(ctorraw)
                        target = re.sub(r'^\(\s*(?:java\.lang\.)?Class\s*(?:<\s*\?\s*>)?\s*\)\s*', '', ctorargs[1]) if len(ctorargs) == 2 else ''
                        if len(ctorargs) != 2 or not re.fullmatch(r'(?:[\w$]+\.)*' + re.escape(doc.class_name) + r'\s*\.\s*class', target):
                            continue
                        writes = []
                        for extra in re.finditer(r'\.\s*putExtra\s*\(', _mask(intentexpr, True)):
                            extraraw, _end = _call_content(intentexpr, extra.end() - 1)
                            extraargs = _split_args(extraraw)
                            if len(extraargs) == 2 and extraargs[0] == key:
                                writes.append((extraargs[1], valuepos))
                        if variable:
                            for extra in re.finditer(r'\b' + re.escape(variable) + r'\s*\.\s*putExtra\s*\(', sender.code[valuepos:call.start()]):
                                extrapos = valuepos + extra.start()
                                extraraw, _end = _call_content(sender.clean, sender.code.find('(', extrapos))
                                extraargs = _split_args(extraraw)
                                if len(extraargs) == 2 and extraargs[0] == key:
                                    writes.append((extraargs[1], extrapos))
                        if len(writes) != 1 or not _dominates(sender, block, writes[0][1], call.start()):
                            producers.append((block, valuepos, '', call.start()))
                        else:
                            producers.append((block, writes[0][1], writes[0][0], call.start()))
            self.intent_sources[cachekey] = (producers, complete)
        producers, complete = self.intent_sources[cachekey]
        if not complete:
            result = _Origin('component_handoff', evidence=[doc.evidence(before, expr, 'directed_activity_intent_read')],
                             stop_boundary='intent_producer_search_limit')
            return result
        if len(producers) != 1 or not producers[0][2]:
            boundary = 'intent_multiple_or_ambiguous_producers' if producers else 'intent_directed_producer_not_recovered'
            return _Origin('component_handoff', evidence=[doc.evidence(before, expr, 'directed_activity_intent_read')],
                           stop_boundary=boundary,
                           alternatives=[{'source_type': 'unknown', 'is_fixed': 0, 'stop_boundary': boundary,
                                          'relative_path': item[0].doc.rel, 'line': _line(item[0].doc.text, item[3])}
                                         for item in producers[:8]])
        sender, valuepos, value, launchpos = producers[0]
        result = self.resolve(value, sender, valuepos, seen, depth + 1)
        # The component transfer itself is proven by the exact target Intent
        # even when the producer value stops at a callback/interface boundary.
        # Preserve that upstream uncertainty instead of erasing the handoff or
        # presenting it as a human-entered/configured room identifier.
        if result.source_type == 'unknown':
            upstream = {'source_type': 'unknown', 'is_fixed': 0,
                        'stop_boundary': result.stop_boundary or 'intent_extra_upstream_origin_unresolved',
                        'source_evidence': list(result.evidence),
                        'source_paths': list(result.alternatives)}
            result.alternatives.append(upstream)
            result.source_type = 'component_handoff'
            result.is_fixed = False
            result.fixed_value = ''
            result.stop_boundary = 'intent_extra_upstream_origin_unresolved'
        result.evidence.insert(0, doc.evidence(before, expr, 'directed_activity_intent_read'))
        result.evidence.insert(1, sender.doc.evidence(launchpos, doc.class_name + ':' + key, 'same_intent_started_for_exact_activity'))
        result.evidence.insert(2, sender.doc.evidence(valuepos, key + '=' + value, 'directed_intent_extra_write'))
        # One recovered internal launcher does not exclude external launch paths
        # or lifecycle replacement.  Intent values are never promoted to fixed.
        if result.is_fixed:
            result.is_fixed, result.fixed_value = False, ''
            result.stop_boundary = 'intent_entry_path_fixedness_not_established'
        return result

    def resolve(self, expression: str, method: _Method, before: int, seen: frozenset = frozenset(), depth: int = 0) -> _Origin:
        doc = method.doc
        expr = expression.strip()
        key = (doc.rel, method.start, before, expr)
        if depth > 24 or key in seen:
            return self.unknown(doc, before, expr, 'provenance_cycle_or_depth_limit')
        seen = seen | {key}
        cast = re.match(r'^\(\s*(?:java\.lang\.)?(?:String|CharSequence|Object)\s*\)\s*(.+)$', expr, re.S)
        trim = re.match(r'(?:kotlin\.text\.)?StringsKt\s*\.\s*trim\s*\(', expr)
        trim_inner = ''
        if trim:
            trim_inner, trim_end = _call_content(expr, trim.end() - 1)
            if not re.fullmatch(r'\s*(?:\.\s*toString\s*\(\s*\))?\s*', expr[trim_end:]):
                trim = None
        if cast or trim:
            result = self.resolve(cast.group(1) if cast else trim_inner, method, before, seen, depth + 1)
            result.evidence.insert(0, doc.evidence(before, expr, 'value_cast' if cast else 'text_trim_conversion'))
            return result
        if _VALUE.fullmatch(expr):
            if doc.path.suffix == '.kt' and expr.startswith('"') and re.search(r'(?<!\\)\$', expr):
                return self.unknown(doc, before, expr, 'interpolated_string_origin_unresolved')
            return _Origin('static_or_config', expr != 'null', expr if expr != 'null' else '', [doc.evidence(before, expr, 'literal')])
        fragment_origin = self.fragment_argument_read(expr, method, before)
        if fragment_origin is not None:
            return fragment_origin
        if re.search(r'\bget(?:String|Int|Long|Boolean|Parcelable|Serializable)Extra\s*\(', expr):
            return self.directed_intent(expr, method, before, seen, depth)
        # The actual receiver must be an editable UI control.  A method named
        # getText() on an arbitrary application object is not user input.
        text = re.fullmatch(r'(?P<recv>' + _ID + r'(?:\.' + _ID + r')*)\s*\.\s*(?:getText\s*\(\s*\)|getEditableText\s*\(\s*\)|text)(?:\s*\.\s*(?:toString|trim)\s*\(\s*\))*', expr)
        if text and self.field_type(method, text.group('recv'), before) in _INPUT_TYPES:
            if self.editable_programmatic_write(method, text.group('recv'), before):
                return self.unknown(doc, before, expr, 'editable_value_programmatically_set_or_disabled')
            return _Origin('user_input', evidence=[doc.evidence(before, expr, 'typed_editable_text_read')])
        persisted = re.match(r'(?P<recv>(?:this\.)?' + _ID + r')\s*\.\s*(?:getString|getInt|getLong|getBoolean|getFloat|decodeString|decodeInt|decodeLong|decodeBool|decodeFloat|decodeDouble|decodeBytes)\s*\(', expr)
        if persisted and _terminal_call(expr, persisted) and _type(doc, method, persisted.group('recv'), before) in _PERSISTED_TYPES:
            return _Origin('local_persisted', evidence=[doc.evidence(before, expr, 'typed_persisted_read')])
        if re.match(r'(?:[\w$.]+\.)?(?:getSharedPreferences|getDefaultSharedPreferences)\s*\([^;]*\)\s*\.\s*get(?:String|Int|Long|Boolean|Float)\s*\(', expr) or re.match(r'(?:[\w$.]+\.)?MMKV\s*\.\s*(?:defaultMMKV|mmkvWithID)\s*\([^;]*\)\s*\.\s*decode(?:String|Int|Long|Bool|Float|Double|Bytes)\s*\(', expr):
            return _Origin('local_persisted', evidence=[doc.evidence(before, expr, 'explicit_persisted_api_read')])
        network = re.match(r'(?P<recv>(?:this\.)?' + _ID + r')\s*\.\s*(?:body|getEntity|content|string)\s*\(', expr)
        if network and _terminal_call(expr, network, response=True) and _type(doc, method, network.group('recv'), before) in _NETWORK_TYPES:
            return _Origin('network_response', evidence=[doc.evidence(before, expr, 'typed_response_read')])
        if re.fullmatch(r'(?:UUID\s*\.\s*randomUUID|System\s*\.\s*(?:currentTimeMillis|nanoTime))\s*\(\s*\)(?:\s*\.\s*toString\s*\(\s*\))?', expr):
            return _Origin('generated', evidence=[doc.evidence(before, expr, 'generation_api')])
        rand = re.match(r'(' + _ID + r')\s*\.\s*(?:nextInt|nextLong|nextBytes|nextDouble)\s*\(', expr)
        if rand and _terminal_call(expr, rand) and _type(doc, method, rand.group(1), before) in {'Random', 'SecureRandom'}:
            return _Origin('generated', evidence=[doc.evidence(before, expr, 'typed_random_api')])
        settings = re.match(r'(?:android\s*\.\s*provider\s*\.\s*)?Settings\s*\.\s*Secure\s*\.\s*get(?:String|Int|Long)\s*\(', expr)
        if _terminal_call(expr, settings) or re.fullmatch(r'(?:android\s*\.\s*os\s*\.\s*)?Build\s*\.\s*(?:MODEL|BRAND|DEVICE|SERIAL)', expr):
            return _Origin('system_or_device', evidence=[doc.evidence(before, expr, 'device_api')])
        phone = re.match(r'(' + _ID + r')\s*\.\s*(?:getDeviceId|getImei|getMeid)\s*\(', expr)
        if phone and _terminal_call(expr, phone) and _type(doc, method, phone.group(1), before) == 'TelephonyManager':
            return _Origin('system_or_device', evidence=[doc.evidence(before, expr, 'typed_device_api')])
        if re.fullmatch(r'(?:this\.)?' + _ID, expr):
            assignments = _assignments(doc, method, expr, before)
            if len(assignments) > 1:
                if len(assignments) == 2 and _dominates(doc, method, assignments[0][0], before):
                    second, fallback, end = assignments[1]
                    between = doc.code[assignments[0][2]:second]
                    if re.fullmatch(r'\s*;?\s*if\s*\(\s*' + re.escape(expr) + r'\s*==\s*null\s*\)\s*\{?\s*', between):
                        result = self.resolve(assignments[0][1], method, assignments[0][0], seen, depth + 1)
                        result.evidence.insert(0, doc.evidence(second, expr + '==null ? ' + fallback, 'null_default_preserves_incoming_value_path'))
                        alternate = self.resolve(fallback, method, second, seen, depth + 1)
                        if result.source_type != 'unknown':
                            result.is_fixed, result.fixed_value = False, ''
                            result.alternatives.append({'source_type': alternate.source_type, 'is_fixed': 0,
                                                        'stop_boundary': alternate.stop_boundary or 'null_default_branch',
                                                        'expression': fallback,
                                                        'source_evidence': alternate.evidence or [doc.evidence(second, fallback, 'null_default_branch')],
                                                        'source_paths': alternate.alternatives})
                            return result
                return self.unknown(doc, before, expr, 'multiple_reaching_definitions')
            if assignments:
                pos, rhs, _end = assignments[0]
                if not _dominates(doc, method, pos, before):
                    return self.unknown(doc, before, expr, 'conditional_or_out_of_scope_definition')
                result = self.resolve(rhs, method, pos, seen, depth + 1)
                result.evidence.insert(0, doc.evidence(pos, expr + '=' + rhs, 'local_assignment'))
                return result
            if expr in method.params:
                return self.method_parameter(method, expr, before, seen, depth)
            captured = self.lexical_capture(method, expr, before, seen, depth)
            if captured is not None:
                return captured
        # SDK parameter objects (for example TRTCParams.roomId) are commonly
        # populated immediately before the real join call. Follow a value only
        # through one explicit write to that same receiver in the same method.
        member = re.fullmatch(r'(?P<recv>(?:this\.)?' + _ID + r')\s*\.\s*(?P<field>' + _ID + r')', expr)
        if member:
            receiver, field = member.group('recv'), member.group('field')
            receiver_type = _type(doc, method, receiver, before) if receiver != 'this' else doc.class_name
            if receiver_type:
                target = re.escape(receiver) + r'\s*\.\s*' + re.escape(field)
                writes = list(re.finditer(r'(?<![\w$.])' + target + r'\s*(?<![=!<>])=(?!=)', doc.code[method.body + 1:before]))
                if len(writes) == 1:
                    position = method.body + 1 + writes[0].start()
                    equal = method.body + 1 + writes[0].end() - 1
                    if not _dominates(doc, method, position, before):
                        return self.unknown(doc, before, expr, 'conditional_or_out_of_scope_member_write')
                    rhs, _end = _assignment_rhs(doc, equal, before)
                    if rhs:
                        result = self.resolve(rhs, method, position, seen, depth + 1)
                        result.evidence.insert(0, doc.evidence(before, expr, 'same_object_member_read'))
                        result.evidence.insert(1, doc.evidence(position, receiver + '.' + field + '=' + rhs, 'same_object_member_assignment'))
                        return result
                if len(writes) > 1:
                    return self.unknown(doc, before, expr, 'multiple_member_field_writes')
        # Only immutable declarations outside method bodies are configuration
        # constants.  Names such as Config/TOKEN never imply a fixed value.
        constant = re.fullmatch(r'(?:(?P<cls>' + _ID + r')\s*\.\s*)?(?P<name>' + _ID + ')', expr)
        if constant:
            target = self.class_document(constant.group('cls'), doc) if constant.group('cls') else doc
            if target:
                pattern = re.compile(r'\bfinal\s+[\w.$<>?\[\]]+\s+' + re.escape(constant.group('name')) + r'\s*=|\bconst\s+val\s+' + re.escape(constant.group('name')) + r'(?:\s*:\s*[\w.$<>?\[\]]+)?\s*=')
                matches = [m for m in pattern.finditer(target.code) if target.enclosing(m.start()) is None]
                if len(matches) == 1:
                    match = matches[0]
                    rhs, _end = _assignment_rhs(target, match.end() - 1, len(target.text))
                    # Constant chains are permitted, but do not resolve through
                    # an unrelated method's local scope.
                    fake = _Method(target, '<constant>', 0, -1, len(target.text), {})
                    if _VALUE.fullmatch(rhs):
                        result = self.resolve(rhs, fake, match.start(), seen, depth + 1)
                        result.evidence.insert(0, target.evidence(match.start(), expr + '=' + rhs, 'immutable_constant'))
                        return result
        getter = re.fullmatch(r'(?:(?P<recv>(?:this\.)?' + _ID + r')(?:\.INSTANCE)?\s*\.\s*)?(?P<name>' + _ID + r')\s*\(\s*\)', expr)
        if getter and getter.group('name') not in {'toString', 'trim'}:
            recv = getter.group('recv')
            typ = _type(doc, method, recv, before) if recv else ''
            target = self.class_document(typ or recv, doc) if recv and recv != 'this' else doc
            methods = [m for m in target.methods if m.name == getter.group('name') and not m.params] if target else []
            if len(methods) == 1:
                returned = methods[0]
                returns = list(re.finditer(r'\breturn\s+([^;\n]+)\s*;', target.clean[returned.body + 1:returned.end - 1]))
                if len(returns) == 1:
                    match = returns[0]
                    pos = returned.body + 1 + match.start()
                    if _stack(target.code, pos) == _stack(target.code, returned.body + 1):
                        returned_expr = match.group(1).strip()
                        if recv and re.fullmatch(r'(?:this\.)?' + _ID, returned_expr):
                            receiver_origin = self.resolve(recv, method, before, seen, depth + 1)
                            if receiver_origin.source_type == 'network_response':
                                member = returned_expr.removeprefix('this.')
                                fields = [m for m in re.finditer(r'\b[\w.$<>?\[\]]+\s+' + re.escape(member) + r'\s*(?:=|;)', target.code)
                                          if target.enclosing(m.start()) is None]
                                body = target.clean[returned.body + 1:returned.end - 1]
                                prior = doc.code[method.body + 1:before]
                                mutation = re.search(r'\b' + re.escape(recv) + r'\s*\.\s*' + re.escape(member) + r'\s*(?:=(?!=)|\+=|-=|\+\+|--)', prior)
                                for priorcall in re.finditer(r'\b' + re.escape(recv) + r'\s*\.\s*(' + _ID + r')\s*\(', prior):
                                    pure = [m for m in target.methods if m.name == priorcall.group(1) and not m.params
                                            and re.fullmatch(r'\s*return\s+(?:this\.)?' + _ID + r'\s*;\s*', target.clean[m.body + 1:m.end - 1])]
                                    if len(pure) != 1:
                                        mutation = priorcall
                                        break
                                if mutation:
                                    return self.unknown(doc, before, expr, 'response_dto_mutation_or_unproven_method')
                                if len(fields) == 1 and re.fullmatch(r'\s*return\s+' + re.escape(returned_expr) + r'\s*;\s*', body):
                                    receiver_origin.evidence.insert(0, doc.evidence(before, expr, 'response_dto_member_getter'))
                                    receiver_origin.evidence.insert(1, target.evidence(pos, returned_expr, 'dto_getter_exact_member_return'))
                                    return receiver_origin
                        result = self.resolve(match.group(1), returned, pos, seen, depth + 1)
                        result.evidence.insert(0, doc.evidence(before, expr, 'unique_zero_argument_getter'))
                        result.evidence.insert(1, target.evidence(pos, match.group(1).strip(), 'getter_return'))
                        return result
            return self.unknown(doc, before, expr, 'getter_origin_unresolved')
        # Lossless presentation/conversion preserves provenance.  Arbitrary
        # methods (including getRoom/getUid on response DTOs) are not summaries.
        wrapper = re.fullmatch(r'(?:String\s*\.\s*valueOf|Integer\s*\.\s*parseInt|Long\s*\.\s*parseLong)\s*\((.*)\)', expr, re.S)
        suffix = re.fullmatch(r'((?:this\.)?' + _ID + r')\s*\.\s*(?:toString|trim)\s*\(\s*\)', expr)
        json_read = re.fullmatch(r'(' + _ID + r')\s*\.\s*(?:getString|optString|getInt|optInt|getLong|optLong)\s*\((.*)\)', expr, re.S)
        json_new = re.fullmatch(r'new\s+JSONObject\s*\((.*)\)', expr, re.S)
        inner = wrapper.group(1) if wrapper else suffix.group(1) if suffix else ''
        rule = 'value_conversion'
        if json_read and _type(doc, method, json_read.group(1), before) == 'JSONObject':
            inner, rule = json_read.group(1), 'json_value_read'
        if json_new:
            inner, rule = json_new.group(1), 'json_response_parse'
        if inner:
            result = self.resolve(inner, method, before, seen, depth + 1)
            if rule.startswith('json') and result.source_type != 'network_response':
                return self.unknown(doc, before, expr, 'json_origin_not_proven_response')
            result.evidence.insert(0, doc.evidence(before, expr, rule))
            # Converted values are not advertised as exact constants.
            if rule == 'value_conversion' and result.is_fixed:
                result.is_fixed = False
                result.fixed_value = ''
            return result
        return self.unknown(doc, before, expr, 'expression_origin_unresolved')


def _fields(method: _Method, variable: str, before: int) -> list[tuple[str, str, int]]:
    """Explicit writes/setters on the particular object instance reaching use."""
    doc = method.doc
    if not re.fullmatch(_ID, variable):
        return []
    creations = _assignments(doc, method, variable, before)
    if len(creations) != 1 or not re.match(r'new\s+[\w.$<>]+\s*\(', creations[0][1]):
        return []
    start = creations[0][0]
    if not _dominates(doc, method, start, before):
        return []
    writes = {}
    ambiguous = set()
    rx = re.compile(r'\b' + re.escape(variable) + r'\s*\.\s*(?P<field>' + _ID + r')\s*=|\b' + re.escape(variable) + r'\s*\.\s*set(?P<setter>[A-Z][\w$]*)\s*\(')
    for match in rx.finditer(doc.code, start, before):
        if match.group('field'):
            name = match.group('field')
            value, _end = _assignment_rhs(doc, match.end() - 1, before)
        else:
            name = match.group('setter')
            raw, _end = _call_content(doc.clean, match.end() - 1)
            args = _split_args(raw)
            value = args[0] if len(args) == 1 else ''
        if not _dominates(doc, method, match.start(), before):
            ambiguous.add(name.lower())
        if name.lower() in writes:
            ambiguous.add(name.lower())
        if value and _role(name):
            writes[name.lower()] = (name, value, match.start())
    return [value if key not in ambiguous else (value[0], variable + '.' + value[0], before)
            for key, value in writes.items()]


def _ctor_args(method: _Method, variable: str, before: int, names: set[str]) -> tuple[list, int]:
    assignments = _assignments(method.doc, method, variable, before)
    if len(assignments) != 1:
        return [], before
    pos, rhs, _end = assignments[0]
    if not _dominates(method.doc, method, pos, before):
        return [], before
    seen = set()
    for _ in range(5):
        if rhs in seen:return [],before
        seen.add(rhs)
        match = re.match(r'new\s+(?:[\w$]+\.)*(?P<typ>' + _ID + r')\s*\(', rhs)
        if match:
            if match.group('typ') not in names:return [],before
            raw, _end = _call_content(rhs, match.end() - 1)
            return _split_args(raw), pos
        # JADX commonly assigns a locally constructed client to a field before
        # calling connect: client = new ...; this.client = client; this.client.connect(...).
        alias = rhs.removeprefix('this.').strip()
        if not re.fullmatch(_ID, alias):return [],before
        aliases = _assignments(method.doc, method, rhs, pos)
        if len(aliases) != 1:return [],before
        pos, rhs, _end = aliases[0]
        if not _dominates(method.doc, method, pos, before):return [],before
    return [],before


def _request_fields(method: _Method, expression: str, before: int, seen: frozenset = frozenset()) -> list:
    """Follow only the Request/Builder expression passed to this handshake."""
    expr = expression.strip()
    if expr in seen or len(seen) > 8:
        return []
    seen = seen | {expr}
    doc = method.doc
    if re.fullmatch(_ID, expr):
        assignments = _assignments(doc, method, expr, before)
        if len(assignments) != 1 or not _dominates(doc, method, assignments[0][0], before):
            return []
        pos, rhs, _end = assignments[0]
        return _request_fields(method, rhs, pos, seen)
    builder = re.fullmatch(r'(' + _ID + r')\s*\.\s*build\s*\(\s*\)', expr)
    if builder:
        variable = builder.group(1)
        assignments = _assignments(doc, method, variable, before)
        if len(assignments) != 1 or not re.match(r'new\s+(?:okhttp3\.)?Request\s*\.\s*Builder\s*\(', assignments[0][1]):
            return []
        start, rhs, _end = assignments[0]
        fields = _request_fields(method, rhs, start, seen)
        calls = re.compile(r'\b' + re.escape(variable) + r'\s*\.\s*(url|addHeader|header|addQueryParameter)\s*\(')
        for match in calls.finditer(doc.code, start, before):
            if not _dominates(doc, method, match.start(), before):
                continue
            raw, _end = _call_content(doc.clean, match.end() - 1)
            args = _split_args(raw)
            if match.group(1) == 'url' and len(args) == 1:
                fields.append(('server', args[0], match.start()))
            elif len(args) == 2 and _VALUE.fullmatch(args[0]):
                name = args[0][1:-1]
                if _role(name):
                    fields.append((name, args[1], match.start()))
        # Repeated writes to a URL/header key are intentionally unresolved.
        counts = {name: sum(1 for item in fields if item[0] == name) for name, _, _ in fields}
        return [field for field in fields if counts[field[0]] == 1]
    if not re.match(r'new\s+(?:okhttp3\.)?Request\s*\.\s*Builder\s*\(', expr):
        return []
    fields = []
    for match in re.finditer(r'\.\s*(url|addHeader|header|addQueryParameter)\s*\(', _mask(expr, True)):
        raw, _end = _call_content(expr, match.end() - 1)
        args = _split_args(raw)
        if match.group(1) == 'url' and len(args) == 1:
            fields.append(('server', args[0], before))
        elif len(args) == 2 and _VALUE.fullmatch(args[0]) and _role(args[0][1:-1]):
            fields.append((args[0][1:-1], args[1], before))
    return fields


def _is_setup_row(row: dict) -> bool:
    sink = str(row.get('network_sink', ''))
    semantics = str(row.get('session_semantics', ''))
    return sink in _SETUP_NAMES or sink in {'java.net.Socket.<init>', 'OkHttpClient.newWebSocket', 'MQTT.connect', 'HttpURLConnection.connect'} or bool(re.search(r'\b(?:connection_setup|join_room|join_channel|create_room|broker_session)\b', semantics))


def _is_parameter_row(row: dict) -> bool:
    sink = str(row.get('network_sink', ''))
    return _is_setup_row(row) or sink in {'sendUserMessage', 'sendCustomCommand', 'MQTT.publish'} or ('newCall' in sink and str(row.get('transport', '')).upper() == 'HTTP')


def _rtc_allowed(method: _Method, recv: str, name: str, before: int, route: str, selected: set, strict: bool) -> bool:
    return (method.doc.rel, _line(method.doc.text, before), name) in selected


def _sinks(analysis: _Analysis, route: str, selected: set, selected_rows: dict | None = None) -> list:
    selected_rows = selected_rows or {}
    found = []
    for doc in list(analysis.docs.values()):
        calls = _receiver_call_matches(doc.clean)
        for method in doc.methods:
            for match in calls:
                if not (method.body < match.start() < method.end - 1):
                    continue
                if doc.enclosing(match.start()) is not method:
                    continue
                name, recv = match.group('name'), match.group('recv')
                raw, _end = _call_content(doc.clean, match.end() - 1)
                args = _split_args(raw)
                pos = match.start()
                sink, transport, fields = '', '', []
                if name in _SETUP_NAMES and _rtc_allowed(method, recv, name, pos, route, selected, analysis.strict_whitelist):
                    sink, transport = name, 'RTC'
                    lowroute = route.lower()
                    if name == 'createRTCRoom' and args:
                        fields.append(('room', args[0], pos))
                    elif name in {'joinChannel', 'joinChannelWithUserAccount'} and args:
                        fields += [(role, args[index], pos) for index, role in enumerate(('token', 'channel')) if index < len(args)]
                        if name == 'joinChannelWithUserAccount' or 'nertc' in lowroute or 'netease' in lowroute:
                            if len(args) > 2:
                                fields.append(('uid', args[2], pos))
                        elif len(args) >= 4:
                            last_type = _type(doc, method, args[3], pos)
                            optional_type = _type(doc, method, args[2], pos)
                            if 'ChannelMediaOptions' in args[3] or last_type == 'ChannelMediaOptions':
                                fields.append(('uid', args[2], pos))
                            elif args[2] == 'null' or args[2].startswith('"') or optional_type == 'String':
                                fields.append(('uid', args[3], pos))
                    elif name == 'joinRoom' and 'bytertc' in lowroute and args:
                        fields.append(('token', args[0], pos))
                        if len(args) > 1:
                            user = re.match(r'new\s+(?:[\w$]+\.)*UserInfo\s*\(', args[1])
                            if user:
                                userraw, _end = _call_content(args[1], user.end() - 1)
                                userargs = _split_args(userraw)
                                if userargs:
                                    fields.append(('uid', userargs[0], pos))
                    elif name == 'loginRoom' and args:
                        fields.append(('room', args[0], pos))
                    for expr in args[:3]:
                        fields.extend(_fields(method, expr, pos))
                elif name == 'newWebSocket' and args and ((doc.rel, _line(doc.text, pos), 'OkHttpClient.newWebSocket') in selected or _type(doc, method, recv, pos) == 'OkHttpClient'):
                    sink, transport = 'OkHttpClient.newWebSocket', 'WebSocket'
                    fields = _request_fields(method, args[0], pos)
                elif name == 'connect' and ((doc.rel, _line(doc.text, pos), 'MQTT.connect') in selected or _type(doc, method, recv, pos) in _MQTT_TYPES):
                    sink, transport = 'MQTT.connect', 'MQTT'
                    ctor, ctorpos = _ctor_args(method, recv, pos, _MQTT_TYPES)
                    # Paho's Android wrapper prepends Context to the shared
                    # serverURI/clientId pair. Treating that first argument as
                    # the broker silently bound Context as the destination.
                    constructor_type = _type(doc, method, recv, pos)
                    first = 1 if constructor_type == 'MqttAndroidClient' else 0
                    fields += [(role, ctor[index], ctorpos)
                               for index, role in ((first, 'server'), (first + 1, 'client_id'))
                               if index < len(ctor)]
                    for expr in args:
                        fields.extend(_fields(method, expr, pos))
                elif name == 'connect' and _type(doc, method, recv, pos) in {'Socket', 'SSLSocket'} and args:
                    address = re.match(r'new\s+(?:java\.net\.)?InetSocketAddress\s*\(', args[0])
                    if address:
                        addressraw, _end = _call_content(args[0], address.end() - 1)
                        addressargs = _split_args(addressraw)
                        if len(addressargs) == 2:
                            sink, transport = 'Socket.connect', 'Socket'
                            fields = [('server', addressargs[0], pos), ('port', addressargs[1], pos)]
                elif name == 'connect' and (doc.rel, _line(doc.text, pos), 'HttpURLConnection.connect') in selected:
                    # The selected message-chain row already carries the
                    # canonical java.net receiver proof. Keep its configuration
                    # boundary even when the endpoint value itself is unresolved.
                    sink, transport = 'HttpURLConnection.connect', 'HTTP'
                elif name == 'connect' and 'livekit' in route.lower() and _type(doc, method, recv, pos) in {'Room', 'LiveKitRoom'} and len(args) >= 2:
                    sink, transport = 'LiveKit.connect', 'LiveKit'
                    fields = [('server', args[0], pos), ('token', args[1], pos)]
                elif name == 'sendUserMessage' and args and (doc.rel, _line(doc.text, pos), name) in selected:
                    sink, transport = name, 'RTC'
                    fields = [('peer', args[0], pos)]
                elif name == 'sendCustomCommand' and (doc.rel, _line(doc.text, pos), name) in selected:
                    sink, transport = name, 'RTC'
                    # Vendor overloads assign different positions to room,
                    # command and recipient lists; no position is guessed.
                    fields = [('peer', '', pos)]
                elif name == 'publish' and args and (doc.rel, _line(doc.text, pos), 'MQTT.publish') in selected:
                    sink, transport = 'MQTT.publish', 'MQTT'
                    fields = [('topic', args[0], pos)]
                elif ((doc.rel, _line(doc.text, pos), 'MQTT.publish') in selected
                      and selected_rows.get((doc.rel, _line(doc.text, pos), 'MQTT.publish'), {}).get('topic_expression')):
                    # The sink-driven scanner has already proved that this
                    # wrapper argument reaches Paho publish's topic position.
                    # Reuse only that exact call-site expression here.
                    chain = selected_rows[(doc.rel, _line(doc.text, pos), 'MQTT.publish')]
                    sink, transport = 'MQTT.publish', 'MQTT'
                    fields = [('topic', str(chain['topic_expression']), pos)]
                if sink and (not analysis.strict_whitelist or (doc.rel, _line(doc.text, pos), sink) in selected):
                    found.append((method, pos, sink, transport, fields))
            # Use the same bounded receiver matcher as the canonical sink
            # scanner, including actual getClient().newCall expressions.
            for match in calls:
                if match.group('name') != 'newCall' or not (method.body < match.start() < method.end - 1):
                    continue
                pos = match.start()
                if doc.enclosing(pos) is not method:
                    continue
                matching = [sink for rel, line, sink in selected if rel == doc.rel and line == _line(doc.text, pos) and (sink.startswith('OkHttp ') or sink == 'OkHttpClient.newCall') and 'newCall' in sink]
                if not matching:
                    continue
                raw, _end = _call_content(doc.clean, match.end() - 1)
                args = _split_args(raw)
                if len(args) == 1:
                    fields = _request_fields(method, args[0], pos)
                    for sink in matching:
                        found.append((method, pos, sink, 'HTTP', fields))
            for match in re.finditer(r'\bnew\s+(?:java\.net\.)?Socket\s*\(', doc.code[method.body + 1:method.end - 1]):
                pos = method.body + 1 + match.start()
                if doc.enclosing(pos) is not method:
                    continue
                raw, _end = _call_content(doc.clean, doc.code.find('(', pos))
                args = _split_args(raw)
                if len(args) >= 2 and (not analysis.strict_whitelist or (doc.rel, _line(doc.text, pos), 'java.net.Socket.<init>') in selected):
                    found.append((method, pos, 'java.net.Socket.<init>', 'Socket', [('server', args[0], pos), ('port', args[1], pos)]))
    return found


def _classifications(parameters: Sequence[dict]) -> tuple[str, str]:
    room = [r for r in parameters if r['parameter_role'] in {'room', 'channel'}]
    if any(r['source_type'] == 'user_input' for r in room):
        onboarding = 'user_entered_room'
    elif room and all(r['is_fixed'] for r in room):
        onboarding = 'embedded_room'
    elif any(r['source_type'] in {'network_response', 'local_persisted'} for r in room):
        onboarding = 'provisioned_or_persisted'
    elif any(r['source_type'] == 'component_handoff' for r in room):
        onboarding = 'component_handoff_origin_unresolved'
    elif any(r['source_type'] == 'mixed' for r in room):
        onboarding = 'mixed_origin_paths'
    else:
        onboarding = 'unresolved'
    informative = [r for r in parameters if r['parameter_role'] != 'port']
    if any(r['source_type'] == 'user_input' for r in informative):
        connection = 'user_supplied_connection_parameters'
    elif informative and all(r['is_fixed'] for r in informative):
        connection = 'embedded_configuration'
    elif any(r['source_type'] in {'network_response', 'local_persisted'} for r in informative):
        connection = 'provisioned_or_persisted'
    elif any(r['source_type'] == 'component_handoff' for r in informative):
        connection = 'component_handoff_origin_unresolved'
    elif any(r['source_type'] == 'mixed' for r in informative):
        connection = 'mixed_origin_paths'
    elif informative and any(r['source_type'] in {'generated', 'system_or_device'} for r in informative) and all(r['source_type'] in {'generated', 'system_or_device', 'static_or_config'} for r in informative):
        connection = 'generated_or_device_based'
    else:
        connection = 'unresolved'
    return onboarding, connection


def _explanation(row: dict) -> str:
    role, source = row['parameter_role'], row['source_type']
    label = {'server': '服务器地址', 'port': '端口', 'room': '房间标识', 'channel': '频道标识', 'topic': '主题', 'token': '凭据', 'uid': '用户标识', 'device': '设备标识', 'peer': '对端标识', 'session': '会话标识'}.get(role, role)
    text = {'user_input': '来自实际送入连接调用的可编辑控件文本', 'network_response': '来自网络响应', 'local_persisted': '来自本地已保存值，最初如何取得尚未证明', 'component_handoff': '通过 Activity Intent 或 Fragment 参数传入，但更上游来源未证明', 'mixed': '不同调用路径具有不同来源', 'generated': '由客户端生成', 'system_or_device': '来自系统或设备属性', 'unknown': '来源未能由当前静态证据确认', 'static_or_config': '来自源码字面量或已证明配置'}.get(source, '来源未确认')
    fixed = '；该值在此调用的静态证据中固定为 ' + row['fixed_value'] if row['is_fixed'] else ''
    return label + text + fixed + '。'


def onboarding_rows(sample_id: str, set_name: str, category: str, root, technical_route: str = '', rows: Sequence[dict] | None = None) -> list[dict]:
    """Return one row per parameter of an evidenced connection/setup call.

    ``line`` is an absolute source line, compatible with corrected chain rows.
    ``provenance_evidence`` is a JSON array of source path/line/expression/rule
    steps.  A missing origin stays unknown; a literal default for a preference
    or Intent value is never advertised as a fixed effective connection value.
    Supplied rows are an exact callsite whitelist, including an empty whitelist.
    Without rows, the canonical-ownership message-chain scanner supplies it.
    """
    root = Path(root)
    chains = list(rows) if rows is not None else message_chain_rows(sample_id, set_name, category, root, technical_route)
    route = technical_route or next((str(r.get('technical_route', '')) for r in chains if r.get('technical_route')), '')
    setup = [row for row in chains if _is_parameter_row(row)]
    if not setup:
        return []
    candidate_paths = {str(r.get('relative_path', '')) for r in setup}
    analysis = _Analysis(root, candidate_paths, strict_whitelist=True)
    selected = {(str(r.get('relative_path', '')), int(r.get('line') or 0), str(r.get('network_sink', ''))) for r in setup}
    selected_rows = {(str(r.get('relative_path', '')), int(r.get('line') or 0), str(r.get('network_sink', ''))): r for r in setup}
    out, recovered = [], set()
    for method, pos, sink, transport, fields in _sinks(analysis, route, selected, selected_rows):
        doc = method.doc
        line = _line(doc.text, pos)
        recovered.add((doc.rel, line, sink))
        parameter_rows = []
        if not fields:
            fields = [('connection_configuration', '', pos)]
        dedup = set()
        for name, expr, valuepos in fields:
            role = _role(name) or name
            if (role, name, expr) in dedup:
                continue
            dedup.add((role, name, expr))
            boundary = 'recipient_signature_or_overload_unresolved' if sink == 'sendCustomCommand' else 'connection_parameters_not_recovered'
            origin = analysis.resolve(expr, method, valuepos) if expr else analysis.unknown(doc, pos, '', boundary)
            evidence = [doc.evidence(pos, sink, 'connection_sink')] + origin.evidence
            row = {
                'sample_id': sample_id, 'set_name': set_name, 'category': category,
                'technical_route': route, 'transport': transport, 'network_sink': sink,
                'parameter_scope': 'payload_send' if sink in {'sendUserMessage', 'sendCustomCommand', 'MQTT.publish'} or (sink.startswith('OkHttp ') and bool(re.search(r'\b(?:execute|enqueue)\b', sink))) else ('request_preparation' if 'newCall' in sink else 'connection_setup'),
                'relative_path': doc.rel, 'line': line, 'parameter_role': role,
                'parameter_name': name, 'parameter_expression': expr,
                'source_type': origin.source_type, 'is_fixed': int(origin.is_fixed),
                'fixed_value': origin.fixed_value, 'onboarding_classification': '',
                'connection_classification': '', 'provenance_evidence': json.dumps(evidence, ensure_ascii=False),
                'source_paths_json': json.dumps(origin.alternatives, ensure_ascii=False),
                'stop_boundary': origin.stop_boundary, 'evidence_level': 'parameter_bound' if expr else 'setup_only',
                'victim_connection_explanation': '',
            }
            call_fact = selected_rows.get((doc.rel, line, sink), {})
            for metadata in ('connection_instance_expression', 'connection_instance_owner',
                             'connection_instance_scope', 'connection_instance_method'):
                row[metadata] = call_fact.get(metadata, '')
            row['victim_connection_explanation'] = _explanation(row)
            parameter_rows.append(row)
            # Query constants inside the particular resolved URL are independent
            # parameters.  No URL elsewhere in the file is consulted.
            if role == 'server' and origin.is_fixed and origin.fixed_value.startswith(('"', "'")):
                url = origin.fixed_value[1:-1]
                try:
                    query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
                except ValueError:
                    query = []
                for queryname, queryvalue in query:
                    queryrole = _role(queryname)
                    if queryrole and queryrole not in {'server', 'port'}:
                        queryrow = dict(row, parameter_role=queryrole, parameter_name=queryname,
                                        parameter_expression=json.dumps(queryvalue), fixed_value=json.dumps(queryvalue),
                                        provenance_evidence=json.dumps(evidence + [doc.evidence(valuepos, queryname + '=' + queryvalue, 'bound_url_query_literal')], ensure_ascii=False))
                        queryrow['victim_connection_explanation'] = _explanation(queryrow)
                        parameter_rows.append(queryrow)
        onboarding, connection = _classifications(parameter_rows)
        for row in parameter_rows:
            row['onboarding_classification'], row['connection_classification'] = onboarding, connection
        out.extend(parameter_rows)
    # Preserve unknown setup boundaries (native code, unsupported SDKs) rather
    # than silently claiming an input-free or fixed connection.
    for chain in setup:
        key = (str(chain.get('relative_path', '')), int(chain.get('line') or 0), str(chain.get('network_sink', '')))
        if key in recovered:
            continue
        row = {key: chain.get(key, '') for key in ('sample_id', 'set_name', 'category', 'technical_route', 'transport', 'network_sink', 'relative_path', 'line')}
        row.update(parameter_role='connection_configuration', parameter_name='connection_configuration',
                   parameter_scope='connection_or_send_boundary',
                   parameter_expression='', source_type='unknown', is_fixed=0, fixed_value='',
                   onboarding_classification='unresolved', connection_classification='unresolved',
                   provenance_evidence='[]', source_paths_json='[]', stop_boundary='setup_source_or_signature_not_recovered',
                   evidence_level='setup_only', victim_connection_explanation='连接调用存在，逐项参数来源未能由当前静态证据恢复。')
        call_fact = selected_rows.get(key, {})
        for metadata in ('connection_instance_expression', 'connection_instance_owner',
                         'connection_instance_scope', 'connection_instance_method'):
            row[metadata] = call_fact.get(metadata, '')
        out.append(row)
    # Independent sink-discovery rules can converge on the same MQTT call.
    # Keep one call-site/role/value fact and retain the strongest provenance;
    # otherwise measurement row counts depend on how many scanners found it.
    origin_rank = {'unknown': 0, 'static_or_config': 1, 'generated': 1, 'component_handoff': 1, 'mixed': 1,
                   'system_or_device': 1, 'local_persisted': 2,
                   'network_response': 2, 'user_input': 3}
    unique = {}
    for row in out:
        key = (row.get('sample_id'), row.get('relative_path'), row.get('line'),
               row.get('network_sink'), row.get('parameter_role'), row.get('parameter_expression'))
        previous = unique.get(key)
        if previous is None:
            unique[key] = row
            continue
        old_evidence = json.loads(previous.get('provenance_evidence') or '[]')
        new_evidence = json.loads(row.get('provenance_evidence') or '[]')
        combined = []
        seen_evidence = set()
        for item in old_evidence + new_evidence:
            encoded = json.dumps(item, ensure_ascii=False, sort_keys=True)
            if encoded not in seen_evidence:
                seen_evidence.add(encoded); combined.append(item)
        if origin_rank.get(row.get('source_type'), 0) > origin_rank.get(previous.get('source_type'), 0):
            unique[key] = row
            previous = row
        previous['provenance_evidence'] = json.dumps(combined, ensure_ascii=False)
    return sorted(unique.values(), key=lambda r: (str(r['relative_path']), int(r.get('line') or 0), str(r['network_sink']), str(r['parameter_role']), str(r['parameter_name'])))


@lru_cache(maxsize=4)
def _value_analysis(root: str) -> _Analysis:
    return _Analysis(Path(root), ())


def classify_value(root, relative_path: str, line: int, expression: str, *, use_offset: int | None = None) -> dict:
    """Classify a value at its original use/binding's absolute source line.

    This helper is suitable for recovery-depth checks of message fields.  It
    never consumes a chain-wide source label.  For ``json.put(key, value)`` the
    line must be the put/value-read line, not the later send line: reassignment
    between these operations does not change the stored JSON field.  Supply the
    original expression and its actual use line.  An absent or ambiguous value
    occurrence stops at unknown rather than reading definitions at a later sink.
    ``use_offset`` is an absolute source character offset at the operand's first
    character. The exact operand and its stated line are checked before tracing.
    """
    root = Path(root).resolve()
    path = root / relative_path
    unresolved = {'source_type': 'unknown', 'is_fixed': 0, 'fixed_value': '',
                  'provenance_evidence': '[]', 'source_paths_json': '[]', 'stop_boundary': 'source_location_not_recovered'}
    try:
        path.resolve().relative_to(root)
        if not path.is_file() or path.suffix not in {'.java', '.kt'} or int(line) < 1:
            return unresolved
    except (ValueError, TypeError, OSError):
        return unresolved
    analysis = _value_analysis(str(root))
    doc = analysis.document(path)
    if use_offset is not None:
        # Provenance callers can provide the absolute source offset of the
        # operand they observed. Verify the exact operand at that location;
        # never fall back to a same-named occurrence elsewhere on the line.
        expr = expression.strip()
        if (not isinstance(use_offset, int) or not expr or use_offset < 0
                or use_offset + len(expr) > len(doc.clean) or _line(doc.text, use_offset) != int(line)
                or doc.clean[use_offset:use_offset + len(expr)] != expr
                or doc.code[use_offset:use_offset + len(expr)] != _mask(expr, True)):
            return dict(unresolved, stop_boundary='source_use_offset_not_verified')
        before = use_offset
        method = doc.enclosing(before)
        if method is None:
            return dict(unresolved, stop_boundary='source_use_offset_not_verified')
        origin = analysis.resolve(expr, method, before)
        return {'source_type': origin.source_type, 'is_fixed': int(origin.is_fixed),
                'fixed_value': origin.fixed_value, 'provenance_evidence': json.dumps(origin.evidence, ensure_ascii=False),
                'source_paths_json': json.dumps(origin.alternatives, ensure_ascii=False),
                'stop_boundary': origin.stop_boundary}
    starts = [0] + [match.end() for match in re.finditer('\n', doc.text)]
    if int(line) > len(starts):
        return unresolved
    start = starts[int(line) - 1]
    end = starts[int(line)] - 1 if int(line) < len(starts) else len(doc.text)
    probe = doc.clean if _VALUE.fullmatch(expression.strip()) else doc.code
    pattern = re.compile(r'(?<![\w$])' + re.escape(expression) + r'(?![\w$])')
    occurrences = [match for match in pattern.finditer(probe, start, end)]
    # An expression can occur both in a declaration and in a put on the same
    # line.  The explicit JSON value operand, if unique, gives the real use.
    value_positions = []
    for match in re.finditer(r'\.\s*put\s*\(', doc.code[start:end]):
        opening = start + match.end() - 1
        raw, _close = _call_content(doc.clean, opening)
        args = _split_args(raw)
        if len(args) == 2 and args[1].strip() == expression.strip():
            comma = raw.rfind(args[1])
            value_positions.append(opening + 1 + comma)
    if len(value_positions) == 1:
        before = value_positions[0]
    elif len(occurrences) == 1:
        before = occurrences[0].start()
    else:
        return dict(unresolved, stop_boundary='source_expression_absent_or_ambiguous')
    method = doc.enclosing(before)
    if method is None:
        return unresolved
    origin = analysis.resolve(expression, method, before)
    return {'source_type': origin.source_type, 'is_fixed': int(origin.is_fixed),
            'fixed_value': origin.fixed_value, 'provenance_evidence': json.dumps(origin.evidence, ensure_ascii=False),
            'source_paths_json': json.dumps(origin.alternatives, ensure_ascii=False),
            'stop_boundary': origin.stop_boundary}


def onboarding_summary_rows(rows: Sequence[dict]) -> list[dict]:
    """Summarize recovered roles and boundaries without inventing a UI flow."""
    groups = {}
    for row in rows:
        groups.setdefault((row.get('sample_id', ''), row.get('set_name', ''), row.get('category', '')), []).append(row)
    out = []
    for (sample, set_name, category), items in sorted(groups.items()):
        calls = {(r.get('relative_path'), r.get('line'), r.get('network_sink')) for r in items}
        source_roles = {}
        for row in items:
            source_roles.setdefault(row['source_type'], set()).add(row['parameter_role'])
        out.append({
            'sample_id': sample, 'set_name': set_name, 'category': category,
            'connection_call_count': len(calls), 'parameter_count': len(items),
            'connection_classifications': ';'.join(sorted({r['connection_classification'] for r in items})),
            'onboarding_classifications': ';'.join(sorted({r['onboarding_classification'] for r in items})),
            'user_input_roles': ';'.join(sorted(source_roles.get('user_input', set()))),
            'fixed_roles': ';'.join(sorted({r['parameter_role'] for r in items if r['is_fixed']})),
            'network_response_roles': ';'.join(sorted(source_roles.get('network_response', set()))),
            'local_persisted_roles': ';'.join(sorted(source_roles.get('local_persisted', set()))),
            'component_handoff_roles': ';'.join(sorted(source_roles.get('component_handoff', set()))),
            'mixed_source_roles': ';'.join(sorted(source_roles.get('mixed', set()))),
            'generated_or_device_roles': ';'.join(sorted(source_roles.get('generated', set()) | source_roles.get('system_or_device', set()))),
            'unresolved_roles': ';'.join(sorted(source_roles.get('unknown', set()))),
            'stop_boundaries': ';'.join(sorted({str(r['stop_boundary']) for r in items if r['stop_boundary']})),
            'evidence_scope': 'client_static_connection_parameters',
        })
    return out

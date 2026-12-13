from __future__ import annotations

"""Conservative, source-only receive callback reconstruction.

A declared canonical callback is evidence of client code that can receive a
message, not evidence that the callback was registered, invoked, or forwarded
to by a particular server.  Only the callback's actual message parameter and
locally bound aliases can supply a decoder, field or handler relation.
"""

import json
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .ch5_backward import _call_content, _files, _obvious_third_party_source, _safe_text, _split_args, _third_party_file
from .source_lex import lexical_spans


_ID = r'[A-Za-z_$][\w$]*'
_QUALIFIED = _ID + r'(?:\.' + _ID + ')*'
_CALLBACK_TYPES = {
    'okhttp3.WebSocketListener': 'WebSocket',
    'org.webrtc.DataChannel.Observer': 'WebRTC',
    'com.ss.bytertc.engine.handler.IRTCRoomEventHandler': 'ByteRTC',
    'io.agora.rtc2.IRtcEngineEventHandler': 'Agora',
    'io.agora.rtc.IRtcEngineEventHandler': 'Agora',
    'org.eclipse.paho.client.mqttv3.MqttCallback': 'MQTT',
    'org.eclipse.paho.client.mqttv3.MqttCallbackExtended': 'MQTT',
}
_KNOWN_TYPES = set(_CALLBACK_TYPES) | {
    'okhttp3.WebSocket', 'okio.ByteString', 'org.webrtc.DataChannel.Buffer',
    'org.json.JSONObject', 'org.json.JSONArray',
    'org.eclipse.paho.client.mqttv3.MqttMessage',
    'com.google.protobuf.GeneratedMessageLite', 'com.google.protobuf.GeneratedMessageV3',
    'com.google.protobuf.GeneratedMessage', 'com.google.protobuf.AbstractMessageLite',
    'android.util.Base64', 'android.accessibilityservice.AccessibilityService',
    'android.view.accessibility.AccessibilityNodeInfo', 'android.hardware.input.InputManager',
}
_JSON_GETTERS = {
    'get', 'opt', 'getString', 'optString', 'getInt', 'optInt', 'getLong', 'optLong',
    'getBoolean', 'optBoolean', 'getDouble', 'optDouble', 'getJSONObject',
    'optJSONObject', 'getJSONArray', 'optJSONArray', 'isNull', 'has',
}
_CONTROL_TYPES = {
    'dispatchGesture': {'android.accessibilityservice.AccessibilityService'},
    'performGlobalAction': {'android.accessibilityservice.AccessibilityService'},
    'performAction': {'android.view.accessibility.AccessibilityNodeInfo'},
    'injectInputEvent': {'android.hardware.input.InputManager'},
}
_NON_HANDLERS = _JSON_GETTERS | {
    'JSONObject', 'JSONArray', 'String', 'parseFrom', 'utf8', 'string', 'array',
    'toByteArray', 'getPayload', 'getBytes', 'decode', 'get', 'equals', 'equalsIgnoreCase',
}


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _unique(items: Sequence[dict]) -> List[dict]:
    seen = set()
    out = []
    for item in items:
        key = _json(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _mask(text: str, strings: bool = False) -> str:
    chars = list(text)
    for start, end, kind in lexical_spans(text):
        if kind == 'comment' or strings and kind == 'string':
            for pos in range(start, end):
                if chars[pos] not in '\r\n':
                    chars[pos] = ' '
    return ''.join(chars)


def _line(text: str, pos: int) -> int:
    return text.count('\n', 0, max(pos, 0)) + 1


def _brace_end(code: str, opening: int) -> int:
    depth = 1
    for pos in range(opening + 1, len(code)):
        depth += (code[pos] == '{') - (code[pos] == '}')
        if depth == 0:
            return pos + 1
    return len(code)


def _brace_stack(code: str, pos: int) -> Tuple[int, ...]:
    stack = []
    for index, char in enumerate(code[:pos]):
        if char == '{':
            stack.append(index)
        elif char == '}' and stack:
            stack.pop()
    return tuple(stack)


@dataclass
class _Scope:
    start: int
    end: int
    name: str
    bases: Tuple[str, ...]
    declaration: str


@dataclass
class _Method:
    start: int
    body: int
    end: int
    name: str
    params: List[Tuple[str, str]]
    scope: _Scope
    callback_type: str
    message_parameter: str
    message_kind: str
    sender_parameter: str
    sender_role: str


class _Document:
    def __init__(self, path: Path, root: Path, text: str):
        self.path = path
        self.rel = path.relative_to(root).as_posix()
        self.text = text
        self.clean = _mask(text)
        self.code = _mask(text, True)
        self.imports = {}
        self.wildcards = []
        for match in re.finditer(r'\bimport\s+(?!static\b)(' + _QUALIFIED + r')(\.\*)?\s*;?', self.code):
            if match.group(2):
                self.wildcards.append(match.group(1))
            else:
                self.imports.setdefault(match.group(1).rsplit('.', 1)[-1], set()).add(match.group(1))
        package = re.search(r'\bpackage\s+(' + _QUALIFIED + ')', self.code)
        self.package = package.group(1) if package else ''
        self.local_names = set(re.findall(r'\b(?:class|interface|object|enum)\s+(' + _ID + ')', self.code))
        self.scopes = self._scopes()

    def resolve(self, raw: str, extra: Sequence[str] = ()) -> str:
        typ = re.sub(r'<.*>', '', raw).strip()
        if typ in {'String', 'java.lang.String', 'kotlin.String'} and 'String' not in self.local_names:
            return 'java.lang.String'
        if typ in {'int', 'Int', 'kotlin.Int'}:
            return 'int'
        if re.sub(r'\s+', '', typ) in {'byte[]', 'ByteArray', 'kotlin.ByteArray'}:
            return 'byte[]'
        known = _KNOWN_TYPES | set(extra)
        if typ in known:
            return typ
        first = typ.split('.')[0]
        # A same-file declaration shadows a simple imported/canonical-looking
        # name. Qualified canonical names remain usable above.
        if first in self.local_names:
            local = '.'.join(x for x in (self.package, typ) if x)
            return local if local in extra else ''
        suffix = typ[len(first):]
        candidates = {imp + suffix for imp in self.imports.get(first, set())}
        candidates.update(prefix + '.' + typ for prefix in self.wildcards)
        local = '.'.join(x for x in (self.package, typ) if x)
        if local in extra:
            candidates.add(local)
        candidates &= known
        return next(iter(candidates)) if len(candidates) == 1 else ''

    def _scopes(self) -> List[_Scope]:
        scopes = []
        # Named Java classes (including unknown classes, which must prevent an
        # unrelated sibling/outer callback base from leaking into a method).
        for match in re.finditer(r'\b(?:class|interface|enum)\s+(' + _ID + r')\b([^{};]{0,2000})\{', self.code):
            header = match.group(2)
            if ':' in header and not re.search(r'\b(?:extends|implements)\b', header):
                continue  # A Kotlin parent list is handled below.
            bases = []
            for part in re.finditer(r'\b(?:extends|implements)\s+([^{};]+)', header):
                for name in re.findall(_QUALIFIED, re.sub(r'<[^<>]*>', '', part.group(1))):
                    if name not in {'implements', 'extends'}:
                        bases.append(name)
            opening = match.end() - 1
            scopes.append(_Scope(opening, _brace_end(self.code, opening), match.group(1), tuple(bases), self.clean[match.start():match.end()]))
        # Java anonymous callbacks and Kotlin object expressions.
        for match in re.finditer(r'\bnew\s+(' + _QUALIFIED + r')\s*\(', self.code):
            opening = self.code.find('(', match.start())
            _, end = _call_content(self.code, opening, 8000)
            brace = end
            while brace < len(self.code) and self.code[brace].isspace():
                brace += 1
            if brace < len(self.code) and self.code[brace] == '{':
                scopes.append(_Scope(brace, _brace_end(self.code, brace), '', (match.group(1),), self.clean[match.start():brace + 1]))
        for match in re.finditer(r'\bobject\s*:\s*(' + _QUALIFIED + r')\s*(?:\([^{};]*\))?\s*\{', self.code):
            opening = match.end() - 1
            scopes.append(_Scope(opening, _brace_end(self.code, opening), '', (match.group(1),), self.clean[match.start():match.end()]))
        # Named Kotlin classes with one or more explicit parent types.
        for match in re.finditer(r'\bclass\s+(' + _ID + r')\s*(?:\([^{};]*\))?\s*:\s*([^{};]{1,2000})\{', self.code):
            opening = match.end() - 1
            bases = tuple(re.findall(_QUALIFIED + r'(?=\s*(?:\(|,|$))', match.group(2)))
            scopes.append(_Scope(opening, _brace_end(self.code, opening), match.group(1), bases, self.clean[match.start():match.end()]))
        return scopes

    def containing_scope(self, pos: int) -> Optional[_Scope]:
        scopes = [scope for scope in self.scopes if scope.start < pos < scope.end]
        return min(scopes, key=lambda s: s.end - s.start) if scopes else None

    def evidence(self, pos: int, expression: str, rule: str) -> dict:
        return {'relative_path': self.rel, 'line': _line(self.text, pos),
                'expression': re.sub(r'\s+', ' ', expression).strip()[:1200], 'rule': rule}


def _params(raw: str, kotlin: bool) -> List[Tuple[str, str]]:
    params = []
    for part in _split_args(raw):
        part = re.sub(r'@[\w.$]+(?:\([^)]*\))?\s*', '', part)
        part = re.sub(r'\b(?:final|vararg|crossinline|noinline)\s+', '', part).strip()
        if kotlin:
            match = re.fullmatch(r'(' + _ID + r')\s*:\s*([\w.$<>?\[\]]+)', part)
            if match:
                params.append((match.group(1), match.group(2).rstrip('?')))
        else:
            match = re.fullmatch(r'([\w.$<>?\[\]\s]+)\s+(' + _ID + r')(\s*\[\s*\])?', part)
            if match:
                params.append((match.group(2), re.sub(r'\s+', '', match.group(1)) + ('[]' if match.group(3) else '')))
    return params


def _callback_shape(doc: _Document, callback_type: str, name: str, params: List[Tuple[str, str]]) -> Optional[Tuple[str, str, str, str]]:
    types = [doc.resolve(typ) for _, typ in params]
    if callback_type == 'okhttp3.WebSocketListener' and name == 'onMessage' and len(params) == 2 and types[0] == 'okhttp3.WebSocket':
        if types[1] in {'java.lang.String', 'okio.ByteString'}:
            return params[1][0], 'text' if types[1] == 'java.lang.String' else 'byte_string', '', ''
    if callback_type == 'org.webrtc.DataChannel.Observer' and name == 'onMessage' and types == ['org.webrtc.DataChannel.Buffer']:
        return params[0][0], 'data_channel_buffer', '', ''
    if callback_type == 'com.ss.bytertc.engine.handler.IRTCRoomEventHandler' and name in {'onRoomMessageReceived', 'onUserMessageReceived'} and types == ['java.lang.String', 'java.lang.String']:
        return params[1][0], 'text', params[0][0], 'logical_peer_id'
    if callback_type in {'io.agora.rtc2.IRtcEngineEventHandler', 'io.agora.rtc.IRtcEngineEventHandler'} and name == 'onStreamMessage' and types == ['int', 'int', 'byte[]']:
        return params[2][0], 'bytes', params[0][0], 'logical_peer_id'
    if callback_type.startswith('org.eclipse.paho.client.mqttv3.MqttCallback') and name == 'messageArrived' and types == ['java.lang.String', 'org.eclipse.paho.client.mqttv3.MqttMessage']:
        return params[1][0], 'mqtt_message', params[0][0], 'logical_topic'
    return None


def _callbacks(doc: _Document) -> List[_Method]:
    result = []
    names = r'(?:onMessage|onRoomMessageReceived|onUserMessageReceived|onStreamMessage|messageArrived)'
    pattern = re.compile(r'\b(?P<kind>void|fun)\s+(?P<name>' + names + r')\s*\((?P<params>[^;{}]{0,3000})\)\s*(?::\s*Unit\s*)?(?:throws\s+[^{}]+)?\{')
    for match in pattern.finditer(doc.code):
        scope = doc.containing_scope(match.start())
        if scope is None:
            continue
        prefix = doc.code[max(scope.start + 1, match.start() - 250):match.start()]
        modifiers = re.split(r'[;{}]', prefix)[-1]
        if match.group('kind') == 'fun':
            if not re.search(r'\boverride\b', modifiers):
                continue
        elif not re.search(r'\bpublic\b', modifiers) or re.search(r'\b(?:static|private|protected|native|abstract)\b', modifiers):
            continue
        known = [doc.resolve(base) for base in scope.bases if doc.resolve(base) in _CALLBACK_TYPES]
        if len(set(known)) != 1:
            continue
        callback_type = known[0]
        params = _params(doc.clean[match.start('params'):match.end('params')], match.group('kind') == 'fun')
        shape = _callback_shape(doc, callback_type, match.group('name'), params)
        if shape is None:
            continue
        message, kind, sender, sender_role = shape
        body = match.end() - 1
        result.append(_Method(match.start(), body, _brace_end(doc.code, body), match.group('name'), params, scope,
                              callback_type, message, kind, sender, sender_role))
    return result


@dataclass
class _Flow:
    kind: str
    fields: Tuple[str, ...] = ()
    parser: Tuple[str, ...] = ()
    encoding: Tuple[str, ...] = ()
    evidence: Tuple[dict, ...] = ()
    proto_type: str = ''


def _strip_round(expr: str) -> str:
    expr = expr.strip()
    for _ in range(5):
        if not expr.startswith('('):
            break
        raw, end = _call_content(expr, 0)
        if end != len(expr):
            break
        expr = raw.strip()
    return expr


def _last_call(expr: str) -> Optional[Tuple[str, str, List[str]]]:
    """Return a trailing method call without accepting method text in literals."""
    code = _mask(expr, True)
    depth = 0
    dot = -1
    for pos, char in enumerate(code):
        if char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == '.' and depth == 0:
            dot = pos
    if dot < 0:
        return None
    match = re.fullmatch(r'\s*(' + _ID + r')\s*\((.*)\)\s*', expr[dot + 1:], re.S)
    if not match:
        return None
    opening = expr.find('(', dot)
    raw, end = _call_content(expr, opening)
    if end != len(expr):
        return None
    return expr[:dot].strip(), match.group(1), _split_args(raw)


class _Slice:
    def __init__(self, doc: _Document, method: _Method, proto_types: Sequence[str]):
        self.doc, self.method, self.proto_types = doc, method, proto_types
        self.fields = []
        self.field_evidence = []
        self.parsers = []
        self.encodings = []
        self.handler_actions = []
        self.flow_evidence = []
        self.ambiguous = False
        anchor = doc.evidence(method.start, method.message_parameter, 'canonical_callback_message_parameter')
        self.env: Dict[str, Optional[_Flow]] = {method.message_parameter: _Flow(method.message_kind, evidence=(anchor,))}
        self.definitions = {}
        self.conditional_ranges = self._conditional_ranges()
        self.position = method.body + 1

    def _conditional_ranges(self) -> List[Tuple[int, int]]:
        ranges = []
        code = self.doc.code
        for match in re.finditer(r'\b(?:if|for|while|switch|catch)\s*\(', code[self.method.body + 1:self.method.end]):
            start = self.method.body + 1 + match.start()
            opening = code.find('(', start)
            _, end = _call_content(code, opening)
            pos = end
            while pos < self.method.end and code[pos].isspace():
                pos += 1
            if pos < self.method.end and code[pos] == '{':
                ranges.append((pos, _brace_end(code, pos)))
        for match in re.finditer(r'\belse\s*\{', code[self.method.body + 1:self.method.end]):
            opening = self.method.body + 1 + match.end() - 1
            ranges.append((opening, _brace_end(code, opening)))
        return ranges

    def _branches(self, pos: int) -> Tuple[int, ...]:
        return tuple(start for start, end in self.conditional_ranges if start < pos < end)

    def _nested_type(self, pos: int) -> bool:
        return any(self.method.body < scope.start < pos < scope.end <= self.method.end for scope in self.doc.scopes)

    def _record(self, flow: _Flow) -> _Flow:
        self.flow_evidence.extend(flow.evidence)
        for parser in flow.parser:
            if parser not in self.parsers:
                self.parsers.append(parser)
        for encoding in flow.encoding:
            if encoding not in self.encodings:
                self.encodings.append(encoding)
        return flow

    def _invalidate(self, var: str, mutable: bool = False) -> None:
        source = self.env.get(var)
        self.env[var] = None
        if mutable and source:
            # Mutable message buffers/parsed objects can be aliased. Invalidate
            # their other local aliases conservatively rather than treating a
            # locally overwritten field/byte as a remote-supplied value.
            for alias, flow in list(self.env.items()):
                if flow and flow.kind == source.kind and flow.evidence[:1] == source.evidence[:1]:
                    self.env[alias] = None
        self.ambiguous = True

    def evaluate(self, expression: str, pos: int, depth: int = 0) -> Optional[_Flow]:
        if depth > 12 or len(expression) > 12000:
            return None
        expr = _strip_round(expression)
        if not expr:
            return None
        if re.fullmatch(_ID, expr):
            flow = self.env.get(expr)
            branches = self.definitions.get(expr, ())
            if branches and self._branches(pos)[:len(branches)] != branches:
                self.ambiguous = True
                return None
            return flow
        # ByteBuffer ownership is explicit in DataChannel.Buffer.data.
        member = re.fullmatch(r'(' + _ID + r')\s*\.\s*data', expr)
        if member:
            source = self.evaluate(member.group(1), pos, depth + 1)
            if source and source.kind == 'data_channel_buffer':
                return replace(source, kind='byte_buffer', evidence=source.evidence + (self.doc.evidence(pos, expr, 'callback_buffer_data'),))
        constructor = re.match(r'^new\s+(' + _QUALIFIED + r')\s*\(', expr)
        if constructor:
            opening = expr.find('(', constructor.start())
            raw, end = _call_content(expr, opening)
            if end == len(expr):
                args = _split_args(raw)
                source = self.evaluate(args[0], pos, depth + 1) if args else None
                typ = self.doc.resolve(constructor.group(1))
                if source and typ == 'java.lang.String' and source.kind in {'bytes', 'byte_buffer', 'byte_string'}:
                    encoding = 'String(byte[],charset)' if len(args) > 1 else 'String(byte[],default_charset)'
                    return self._record(replace(source, kind='text', encoding=source.encoding + (encoding,), evidence=source.evidence + (self.doc.evidence(pos, expr, 'message_bytes_decoded_to_string'),)))
                if source and typ in {'org.json.JSONObject', 'org.json.JSONArray'} and source.kind in {'text', 'field'}:
                    parser = typ.rsplit('.', 1)[-1] + '(<callback_message>)'
                    return self._record(replace(source, kind='json_object' if typ.endswith('JSONObject') else 'json_array', parser=source.parser + (parser,), evidence=source.evidence + (self.doc.evidence(pos, expr, 'json_parser_bound_to_callback_parameter'),)))
        call = _last_call(expr)
        if not call:
            return None
        receiver, name, args = call
        source = self.evaluate(receiver, pos, depth + 1)
        if source:
            if name in _JSON_GETTERS and source.kind == 'json_object' and args:
                try:
                    key = json.loads(args[0])
                except (ValueError, TypeError):
                    return None
                if not isinstance(key, str):
                    return None
                field = source.fields + (key,)
                field_name = '.'.join(field)
                if field_name not in self.fields:
                    self.fields.append(field_name)
                evidence = self.doc.evidence(pos, expr, 'json_field_read_from_callback_message')
                self.field_evidence.append({**evidence, 'field': field_name, 'source_evidence': list(source.evidence)})
                kind = 'json_object' if name.endswith('JSONObject') else ('json_array' if name.endswith('JSONArray') else 'field')
                return replace(source, kind=kind, fields=field, evidence=source.evidence + (evidence,))
            if source.kind == 'protobuf' and not args and re.fullmatch(r'get[A-Z][\w$]*', name):
                # Accessor names are client API evidence; wire field numbers and
                # names are deliberately not invented from generated getter names.
                field_name = 'protobuf_accessor:' + name
                if field_name not in self.fields:
                    self.fields.append(field_name)
                evidence = self.doc.evidence(pos, expr, 'protobuf_accessor_from_callback_message')
                self.field_evidence.append({**evidence, 'field': field_name, 'source_evidence': list(source.evidence)})
                return replace(source, kind='field', fields=(field_name,), evidence=source.evidence + (evidence,))
            encoding = ''
            kind = ''
            if source.kind == 'byte_string' and name == 'utf8' and not args:
                encoding, kind = 'ByteString.utf8', 'text'
            elif source.kind == 'byte_string' and name == 'toByteArray' and not args:
                encoding, kind = 'ByteString.toByteArray', 'bytes'
            elif source.kind == 'byte_buffer' and name == 'array' and not args:
                encoding, kind = 'ByteBuffer.array', 'bytes'
            elif source.kind == 'mqtt_message' and name == 'getPayload' and not args:
                encoding, kind = 'MqttMessage.getPayload', 'bytes'
            if encoding:
                return self._record(replace(source, kind=kind, encoding=source.encoding + (encoding,), evidence=source.evidence + (self.doc.evidence(pos, expr, 'decode_bound_to_callback_message'),)))
        if name == 'decode' and args and self.doc.resolve(receiver) == 'android.util.Base64':
            source = self.evaluate(args[0], pos, depth + 1)
            if source:
                return self._record(replace(source, kind='bytes', encoding=source.encoding + ('Base64.decode',), evidence=source.evidence + (self.doc.evidence(pos, expr, 'base64_decode_bound_to_callback_message'),)))
        if name == 'parseFrom' and args:
            source = self.evaluate(args[0], pos, depth + 1)
            typ = self.doc.resolve(receiver, self.proto_types)
            if source and source.kind in {'bytes', 'byte_string', 'byte_buffer'} and typ in self.proto_types:
                return self._record(replace(source, kind='protobuf', proto_type=typ, parser=source.parser + (typ + '.parseFrom',), evidence=source.evidence + (self.doc.evidence(pos, expr, 'declared_protobuf_parse_from_callback_message'),)))
        return None

    def _receiver_type(self, receiver: str) -> str:
        if not receiver:
            candidates = [self.doc.resolve(base) for scope in self.doc.scopes if scope.start < self.position < scope.end for base in scope.bases]
            return next((typ for typ in candidates if typ in set().union(*_CONTROL_TYPES.values())), '')
        var = receiver.rsplit('.', 1)[-1]
        if not re.fullmatch(_ID, var) or receiver not in {var, 'this.' + var}:
            return ''
        current_stack = _brace_stack(self.doc.code, self.position)
        declarations = []
        pattern = re.compile(r'\b(' + _QUALIFIED + r')\s+' + re.escape(var) + r'\b(?=\s*(?:[;=,)\]]))')
        for match in pattern.finditer(self.doc.code[:self.position]):
            if match.group(1) in {'return', 'throw', 'new'}:
                continue
            stack = _brace_stack(self.doc.code, match.start())
            if current_stack[:len(stack)] != stack or not stack:
                continue
            if receiver.startswith('this.') and stack[-1] != self.method.scope.start:
                continue
            declarations.append((len(stack), match.start(), self.doc.resolve(match.group(1))))
        # An unresolved, nearer declaration must shadow an imported outer field;
        # discarding its unknown type would recreate cross-scope contamination.
        return max(declarations)[2] if declarations else ''

    def _branch_fields(self, pos: int) -> List[dict]:
        fields = []
        code = self.doc.code
        for opening, end in self.conditional_ranges:
            if not opening < pos < end:
                continue
            prefix = code[max(self.method.body, opening - 2400):opening]
            matches = list(re.finditer(r'\b(?:if|switch)\s*\(', prefix))
            if not matches:
                continue
            start = max(self.method.body, opening - 2400) + matches[-1].start()
            paren = code.find('(', start)
            raw, close = _call_content(self.doc.clean, paren)
            if code[close:opening].strip():
                continue
            # Predicate expressions are not arbitrary substring semantics: only
            # already-bound field variables and concrete getter calls can bind.
            for var in re.findall(_ID, _mask(raw, True)):
                flow = self.evaluate(var, start)
                if flow and flow.fields:
                    fields.append({'fields': list(flow.fields), 'condition': raw.strip(), 'line': _line(self.doc.text, start)})
            for match in re.finditer(r'\b(' + _ID + r')\s*\.\s*(' + '|'.join(sorted(_JSON_GETTERS)) + r')\s*\(', _mask(raw, True)):
                op = raw.find('(', match.start())
                _, end_call = _call_content(raw, op)
                expression = raw[match.start():end_call]
                flow = self.evaluate(expression, start)
                if flow and flow.fields:
                    fields.append({'fields': list(flow.fields), 'condition': raw.strip(), 'line': _line(self.doc.text, start)})
        return fields

    def run(self) -> None:
        doc, method = self.doc, self.method
        begin = method.body + 1
        code = doc.code[begin:method.end - 1]
        # Java local definitions only. A reassigned/branch-escaped alias is a
        # boundary, never a reason to pick one source and claim a receive flow.
        assignment = re.compile(r'(?<![.\w$])(?:final\s+)?(?:[\w.$<>?\[\]]+\s+)?(?P<var>' + _ID + r')\s*=(?!=)\s*(?P<rhs>[^;]{1,12000});')
        assignments = list(assignment.finditer(code))
        # Kotlin statements may omit semicolons. An overwrite/shadow of the
        # callback parameter still removes its source binding even when the
        # bounded Java alias parser cannot reconstruct that statement.
        source_write = re.compile(r'(?<![.\w$])' + re.escape(method.message_parameter) + r'(?:\s*:\s*[\w.$<>?\[\]]+)?\s*=(?!=)')
        if source_write.search(code):
            self.env[method.message_parameter] = None
            self.ambiguous = True
        counts = {}
        for match in assignments:
            counts[match.group('var')] = counts.get(match.group('var'), 0) + 1
        calls = list(re.finditer(r'(?<![.\w$])(?P<call>' + _QUALIFIED + r')\s*\(', code))
        mutations = list(re.finditer(r'(?<![.\w$])(?P<var>' + _ID + r')(?:\s*\.\s*' + _ID + r'|\s*\[[^;\n]*?\])?\s*(?:[+\-*/%&|^]=|\+\+|--|=(?!=))', code))
        events = sorted([(m.start(), 'assign', m) for m in assignments] + [(m.start(), 'call', m) for m in calls]
                        + [(m.start(), 'mutation', m) for m in mutations if '.' in m.group(0) or '[' in m.group(0) or not re.search(r'(?<![+\-*/%&|^])=(?!=)', m.group(0))])
        for relative, kind, match in events:
            pos = begin + relative
            self.position = pos
            if self._nested_type(pos):
                continue
            if kind == 'mutation':
                var = match.group('var')
                if self.env.get(var):
                    self._invalidate(var, mutable='.' in match.group(0) or '[' in match.group(0))
                continue
            if kind == 'assign':
                var = match.group('var')
                if counts[var] > 1:
                    self.env[var] = None
                    self.ambiguous = True
                    continue
                rhs = doc.clean[begin + match.start('rhs'):begin + match.end('rhs')]
                flow = self.evaluate(rhs, pos)
                if flow:
                    flow = replace(flow, evidence=flow.evidence + (doc.evidence(pos, var + '=' + rhs, 'local_alias_bound_to_callback_message'),))
                self.env[var] = flow
                self.definitions[var] = self._branches(pos)
                continue
            name = match.group('call').rsplit('.', 1)[-1]
            receiver = match.group('call').rsplit('.', 1)[0] if '.' in match.group('call') else ''
            if name in {'if', 'for', 'while', 'switch', 'catch', 'synchronized'}:
                continue
            opening = doc.code.find('(', pos)
            raw, end = _call_content(doc.clean, opening, 12000)
            args = _split_args(raw)
            if name in {'put', 'putOpt', 'remove', 'clear'} and re.fullmatch(_ID, receiver):
                source = self.evaluate(receiver, pos)
                if source and source.kind in {'json_object', 'json_array', 'bytes', 'byte_buffer'}:
                    self._invalidate(receiver, mutable=True)
                    continue
            if name == 'get' and receiver and len(args) == 1 and re.fullmatch(_ID, args[0]):
                source = self.evaluate(receiver, pos)
                if source and source.kind == 'byte_buffer':
                    self.env[args[0]] = self._record(replace(source, kind='bytes', encoding=source.encoding + ('ByteBuffer.get(byte[])',), evidence=source.evidence + (doc.evidence(pos, doc.clean[pos:end], 'byte_buffer_copied_from_callback_message'),)))
                    self.definitions[args[0]] = self._branches(pos)
            if receiver:
                self.evaluate(doc.clean[pos:end], pos)
            if name in _NON_HANDLERS or re.search(r'\bnew\s*$', doc.code[max(begin, pos - 12):pos]):
                continue
            flows = [flow for arg in args if (flow := self.evaluate(arg, pos)) is not None]
            bound = [flow for flow in flows if flow.fields or flow.kind in {'text', 'bytes', 'byte_string', 'data_channel_buffer', 'mqtt_message', 'protobuf', 'json_object', 'json_array'}]
            branches = self._branch_fields(pos)
            control = name in _CONTROL_TYPES and self._receiver_type(receiver) in _CONTROL_TYPES[name]
            if not bound and not (control and branches):
                continue
            evidence = doc.evidence(pos, doc.clean[pos:end], 'callback_message_to_local_handler' if bound else 'decoded_field_branch_to_typed_control_api')
            action = {
                'api': match.group('call'), 'kind': 'typed_control_api' if control else 'local_handler_call',
                'binding': 'message_or_decoded_field_argument' if bound else 'decoded_field_branch',
                'decoded_fields': sorted({'.'.join(flow.fields) for flow in bound if flow.fields}),
                'branch_evidence': branches if control else [], 'source_evidence': [e for flow in bound for e in flow.evidence],
                **evidence,
            }
            if action not in self.handler_actions:
                self.handler_actions.append(action)


def _protobuf_types(documents: Sequence[_Document]) -> List[str]:
    types = []
    for doc in documents:
        for scope in doc.scopes:
            if not scope.name or not any(doc.resolve(base).startswith('com.google.protobuf.') for base in scope.bases):
                continue
            parents = sorted([parent for parent in doc.scopes if parent.name and parent.start < scope.start < scope.end <= parent.end], key=lambda s: s.start)
            typ = '.'.join(x for x in [doc.package] + [parent.name for parent in parents] + [scope.name] if x)
            if typ not in types:
                types.append(typ)
    return types


def receive_rows(sample_id: str, set_name: str, category: str, root, technical_route: str = '') -> List[dict]:
    """Recover canonical receive callbacks and their bounded local message use."""
    root = Path(root)
    documents = []
    proto_types = []
    callback_tokens = ('onMessage', 'onRoomMessageReceived', 'onUserMessageReceived', 'onStreamMessage', 'messageArrived')
    for path in sorted(_files(root)):
        rel = path.relative_to(root).as_posix()
        if _third_party_file(rel) or _obvious_third_party_source(rel):
            continue
        text = _safe_text(path, 4_000_000)
        if not text or not any(token in text for token in callback_tokens + ('GeneratedMessage', 'AbstractMessageLite')):
            continue
        doc = _Document(path, root, text)
        proto_types.extend(typ for typ in _protobuf_types([doc]) if typ not in proto_types)
        # Generated protobuf source can be large. Keep its type proof without
        # retaining full copies of files that contain no callback candidates.
        if any(token in text for token in callback_tokens):
            documents.append(doc)
    rows = []
    for doc in documents:
        for method in _callbacks(doc):
            slice_ = _Slice(doc, method, proto_types)
            slice_.run()
            callback = method.callback_type + '.' + method.name
            evidence = [doc.evidence(method.scope.start, method.scope.declaration, 'canonical_declared_callback_receiver'),
                        doc.evidence(method.start, doc.clean[method.start:method.body], 'canonical_callback_signature')]
            evidence.extend(slice_.field_evidence)
            evidence.extend(action for action in slice_.handler_actions)
            evidence.extend(slice_.flow_evidence)
            boundary = []
            if slice_.ambiguous:
                boundary.append('ambiguous_or_branch_escaped_local_definition')
            if not slice_.parsers:
                boundary.append('message_decoder_not_recovered')
            if not slice_.fields:
                boundary.append('message_schema_not_recovered')
            if not slice_.handler_actions:
                boundary.append('message_to_handler_or_control_action_not_recovered')
            boundary.extend(['callback_registration_and_runtime_delivery_unverified', 'remote_service_route_and_server_forwarding_unresolved'])
            controls = [action['api'] for action in slice_.handler_actions if action['kind'] == 'typed_control_api']
            claims = [{
                'claim': 'declared_client_receive_callback', 'callback': callback,
                'message_parameter': method.message_parameter,
                'relative_path': doc.rel, 'line': _line(doc.text, method.start),
                'scope': 'callback_only; client-side receive semantics',
            }]
            if slice_.fields:
                claims.append({'claim': 'callback_message_decoded_field_access', 'fields': slice_.fields,
                               'scope': 'callback_only; client-side receive semantics'})
            if slice_.parsers or slice_.encodings:
                claims.append({'claim': 'callback_parameter_decoding', 'parser': slice_.parsers, 'encoding': slice_.encodings,
                               'scope': 'callback_only; client-side receive semantics'})
            rows.append({
                'sample_id': sample_id, 'set_name': set_name, 'category': category,
                'technical_route': technical_route, 'transport': _CALLBACK_TYPES[method.callback_type],
                'direction': 'remote_to_client_callback', 'callback_type': method.callback_type,
                'callback_sink': callback, 'network_sink': callback,
                'relative_path': doc.rel, 'line': _line(doc.text, method.start),
                'message_parameter': method.message_parameter, 'message_parameter_kind': method.message_kind,
                'remote_sender_parameter': method.sender_parameter or 'unknown',
                'remote_sender_role': method.sender_role or 'unknown', 'remote_sender_identity': 'unknown',
                'remote_sender_evidence': _json([doc.evidence(method.start, method.sender_parameter, 'canonical_callback_sender_parameter')]) if method.sender_parameter else '[]',
                'decoded_fields': ';'.join(slice_.fields), 'schema_fields': ';'.join(slice_.fields),
                'parser': ';'.join(slice_.parsers) or 'unknown', 'encoding': ';'.join(slice_.encodings) or 'unknown',
                'compression': 'unknown', 'crypto': 'unknown',
                'handler_actions': _json(slice_.handler_actions), 'control_action': ';'.join(dict.fromkeys(controls)) or 'unknown',
                'actual_route': 'unknown', 'sdk_routing': 'unknown', 'endpoint_if_available': '',
                'callback_registration': 'unverified', 'runtime_delivery': 'unverified',
                'server_forwarding': 'unresolved_client_side_only',
                'evidence_level': 'callback_local_flow' if slice_.parsers or slice_.handler_actions else 'callback_declaration',
                'network_evidence_level': 'presence',
                'callback_recovery_depth': 'L3' if slice_.fields else ('L4' if slice_.parsers or slice_.encodings else 'L2'),
                'callback_recovery_scope': 'callback_only_local_source_flow',
                'source_evidence': _json(_unique(evidence)), 'claims': _json(claims),
                'stop_boundary': ';'.join(boundary), 'artifact_provenance': 'decompiled_source',
                'behavior_scope': 'client-side receive callback semantics', 'business_role_unresolved': 1,
                'fraud_business_attribution': 'unresolved',
            })
    return rows

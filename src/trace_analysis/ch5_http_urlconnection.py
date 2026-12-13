"""Conservative Java HttpURLConnection request and body-write boundaries.

An owned API invocation proves a client-side request operation. It does not
prove delivery, server behavior, or the purpose of that request. URL, headers
and output bodies are recovered only from the actual connection identity in
the same method. Opaque helper/parameter connections keep their URL unknown.
"""
from __future__ import annotations

import json
import re
from typing import List

from .ch5_backward import (
    Path, _call_content, _class_field_declarations, _code_mask, _field_semantics, _line_of,
    _method_blocks, _obvious_third_party_source, _payload_trace, _row_base,
    _safe_text, _source_type, _split_args, _value_expression, _resolve_source_fqcn,
)
from .ch5_receive import _Document, _brace_stack, _last_call, _strip_round
from .ch5_receiver import receiver_binding, receiver_calls
from .ch5_types import canonical_type


_ID = r'[A-Za-z_$][\w$]*'
_QUALIFIED = _ID + r'(?:\.' + _ID + ')*'
_TYPES = {
    'URL': ('java.net.URL',),
    'HttpURLConnection': ('java.net.HttpURLConnection',),
    'HttpsURLConnection': ('javax.net.ssl.HttpsURLConnection',),
}
_STREAM_BASES = {
    'OutputStream': ('java.io.OutputStream',),
    'DataOutputStream': ('java.io.DataOutputStream',),
    'BufferedOutputStream': ('java.io.BufferedOutputStream',),
    'GZIPOutputStream': ('java.util.zip.GZIPOutputStream',),
    'DeflaterOutputStream': ('java.util.zip.DeflaterOutputStream',),
    'ZipOutputStream': ('java.util.zip.ZipOutputStream',),
    'OutputStreamWriter': ('java.io.OutputStreamWriter',),
    'BufferedWriter': ('java.io.BufferedWriter',),
    'PrintWriter': ('java.io.PrintWriter',),
}
_DECL = re.compile(r'(?m)(?<![.\w$])(?P<lhs>(?:this\.)?'+_ID+r')\s*=\s*new\s+(?P<type>'+_QUALIFIED+r')\s*\(')


def _canonical(block, root, raw: str, names=('HttpURLConnection', 'HttpsURLConnection')) -> bool:
    raw = raw.strip()
    return any(raw.rsplit('.', 1)[-1] == name and canonical_type(root, block.path, name, raw, _TYPES[name])
               for name in names)


def _declared_type(block, var: str, pos: int) -> str:
    """A lexical local/parameter type, with class fields as a fallback."""
    if not re.fullmatch(r'(?:this\.)?' + _ID, var):
        return ''
    short = var.rsplit('.', 1)[-1]
    prefix = block.text[:pos]
    code = _code_mask(prefix)
    candidates = []
    if not var.startswith('this.'):
        for match in re.finditer(r'\b(?P<type>' + _QUALIFIED + r')\s+' + re.escape(short) + r'\s*(?=[=;,\)])', code):
            stack = _brace_stack(code, match.start())
            if _brace_stack(_code_mask(block.text), pos)[:len(stack)] == stack:
                candidates.append(match.group('type'))
    if candidates:
        return candidates[-1]
    # Existing helper already excludes sibling methods from this field view.
    fields = _class_field_declarations(str(block.path), str(root_from_block(block)))
    doc = _Document(block.path, root_from_block(block), _safe_text(block.path))
    owner = doc.containing_scope(block.start + pos)
    matches = [m.group(1) for m in re.finditer(r'\b(' + _QUALIFIED + r')\s+' + re.escape(short) + r'\s*(?=[=;])', _code_mask(fields))
               if owner and doc.containing_scope(m.start()) == owner]
    return matches[0] if len(set(matches)) == 1 else ''


def root_from_block(block):
    return block.path.parents[len(Path(block.rel).parts) - 1]


def _evidence(block, pos: int, expression: str, rule: str) -> dict:
    return {'relative_path': block.rel, 'line': _line_of(_safe_text(block.path), block.start + pos),
            'expression': expression[:1800], 'rule': rule}


def _is_http_output_wrapper(root, path, raw_type: str, depth=0, seen=frozenset()) -> bool:
    """Accept canonical stream/writer wrappers or app classes that inherit them."""
    if depth>4 or raw_type in seen:return False
    for short,allowed in _STREAM_BASES.items():
        if raw_type.rsplit('.',1)[-1]==short and canonical_type(root,path,short,raw_type,allowed):
            return True
    resolved=_resolve_source_fqcn(raw_type,path,root)
    if not resolved or resolved.startswith(('java.','javax.')):return False
    from .ch5_backward import _class_source
    source=_class_source(str(root),resolved.rsplit('.',1)[-1])
    if not source:return False
    wrapper_path=Path(source)
    text=_code_mask(_safe_text(wrapper_path))
    class_name=resolved.rsplit('.',1)[-1]
    match=re.search(r'\b(?:class|object)\s+'+re.escape(class_name)+r'\b[^\{]*\bextends\s+([A-Za-z_$][\w.$]*)',text)
    if not match:return False
    base=match.group(1)
    if base.rsplit('.',1)[-1] in _STREAM_BASES:
        return _is_http_output_wrapper(root,wrapper_path,base,depth+1,seen|{raw_type})
    return False


def cross_method_output_rows(blocks, root, sample_id, set_name, category, route='') -> List[dict]:
    """Follow app fields initialized from HttpURLConnection output into write calls.

    This is a bounded same-class field/alias proof. It records a payload-send API,
    while leaving payload origins and server delivery unresolved.
    """
    by_path={}
    for block in blocks:by_path.setdefault(block.path,[]).append(block)
    out=[]
    for path,methods in by_path.items():
        rel=methods[0].rel
        if _obvious_third_party_source(rel):continue
        full=_safe_text(path)
        if 'getOutputStream' not in full or '.write(' not in full:continue
        code=_code_mask(full)
        fields=_class_field_declarations(str(path),str(root))
        origins={}
        for assignment in _DECL.finditer(code):
            lhs=assignment.group('lhs')
            field=lhs.removeprefix('this.')
            if not lhs.startswith('this.'):
                if not re.search(r'\b[A-Za-z_$][\w.$<>?,\[\]]*\s+'+re.escape(field)+r'\s*(?:=|;)',_code_mask(fields)):
                    continue
            if not _is_http_output_wrapper(root,path,assignment.group('type')):continue
            opening=assignment.end()-1
            raw,end=_call_content(full,opening,10000)
            if end<=opening+1 or 'getOutputStream' not in _code_mask(raw):continue
            cast=re.search(r'\(\s*((?:java\.net\.|javax\.net\.ssl\.)?Https?URLConnection)\s*\)',raw)
            if not cast or not _canonical(methods[0],root,cast.group(1)):continue
            origins.setdefault(field,[]).append({'type':assignment.group('type'),'expr':full[assignment.start():end],
                                                  'line':_line_of(full,assignment.start())})
        proven={name:values[0] for name,values in origins.items()
                if len({(v['type'],v['expr']) for v in values})==1}
        if not proven:continue
        for block in methods:
            code_method=_code_mask(block.text)
            assignments=re.compile(r'(?m)(?:\b(?:final\s+)?[A-Za-z_$][\w.$<>?,\[\]]*\s+)?(?P<lhs>'+_ID+r')\s*=\s*(?P<rhs>[^;\n]+);')
            for write in receiver_calls(block.text):
                if write.name!='write':continue
                aliases={name:name for name in proven}
                # Record aliases up to each write, respecting local reassignments.
                before=code_method[:write.start]
                for match in assignments.finditer(before):
                    lhs=match.group('lhs');rhs=match.group('rhs')
                    target=next((name for name in proven if re.search(r'(?<![\w$])(?:this\.)?'+re.escape(name)+r'(?![\w$])',rhs)),None)
                    if target is None:
                        flowed={aliases[name] for name in aliases if name not in proven and
                                re.search(r'(?<![\w$])'+re.escape(name)+r'(?![\w$])',rhs)}
                        if len(flowed)==1:
                            target=next(iter(flowed))
                    if target:aliases[lhs]=target
                    else:aliases.pop(lhs,None)
                receiver_ids=re.findall(_ID,write.receiver)
                receiver=receiver_ids[-1] if receiver_ids else ''
                field=aliases.get(receiver) or (receiver if receiver in proven else '')
                if not field:continue
                args=_split_args(write.raw_arguments)
                if not args:continue
                pos=write.start
                line=_line_of(_safe_text(path),block.start+pos)
                origin=proven[field]
                row=_row_base(sample_id,set_name,category,route,rel,line)
                row.update(transport='HTTP',session_semantics='http_request;output_field_write',
                           payload_semantics='',payload_source=args[0][:1200],source_type=_source_type(args[0],block.text[:pos]),
                           schema_fields='',field_bindings_json='[]',serializer='',encoding='',compression='',crypto='',
                           transform_chain='HttpURLConnection.getOutputStream -> '+origin['type']+' -> OutputStream.write',
                           network_sink='HttpURLConnection.getOutputStream -> OutputStream.write',
                           endpoint_if_available='',endpoint_expression='',request_method='unknown',
                           evidence_level='bound_flow',recovery_depth='L2',
                           stop_boundary='HTTP output field is linked to this write; payload origin and response are unresolved',
                           evidence=re.sub(r'\s+',' ',block.text[max(0,write.start-700):min(len(block.text),write.end+700)]),
                           source_evidence_json=json.dumps([
                               _evidence(blocks[0],0,origin['expr'],'http_output_stream_field_origin'),
                               {'relative_path':rel,'line':line,'expression':block.text[write.start:write.end][:1200],
                                'rule':'same_class_output_field_to_write'}],ensure_ascii=False))
                # Correct the origin evidence line to the constructor line.
                evidence=json.loads(row['source_evidence_json'])
                evidence[0]['line']=origin['line']
                row['source_evidence_json']=json.dumps(evidence,ensure_ascii=False)
                out.append(row)
    return out


def _url_binding(block, root, expression: str, pos: int) -> dict:
    expr, ambiguous = _value_expression(_strip_round(expression), block.text[:pos])
    if ambiguous:
        return {}
    match = re.fullmatch(r'new\s+(' + _QUALIFIED + r')\s*\((.*)\)', expr, re.S)
    if not match or not _canonical(block, root, match.group(1), ('URL',)):
        return {}
    args = _split_args(match.group(2))
    # URL(context, spec), protocol/host/port overloads require separate rules.
    if len(args) != 1:
        return {}
    value, ambiguous = _value_expression(args[0], block.text[:pos])
    endpoint = ''
    if not ambiguous and re.fullmatch(r'"(?:\\.|[^"\\])*"', value):
        literal = value[1:-1]
        if re.fullmatch(r'https?://[^\s"<>]+', literal, re.I):
            endpoint = literal
    return {'endpoint': endpoint, 'url_expression': args[0] if ambiguous else value,
            'source_evidence': [_evidence(block, pos, expression, 'actual_connection_url_constructor')]}


def _connection(block, root, expression: str, pos: int) -> dict:
    expr = _strip_round(expression)
    prefix = block.text[:pos]
    resolved, ambiguous = _value_expression(expr, prefix)
    # An actual canonical declaration is enough to identify the API when a
    # helper/parameter returned connection's endpoint is outside local scope.
    declared = _declared_type(block, expr, pos)
    owned = _canonical(block, root, declared) if declared else False
    helper_expr = _strip_round(resolved) if not ambiguous else ''
    helper_origin = pos
    # JADX can assign a typed helper's result to a conflicting local type. In
    # that case use only the latest straight-line assignment before the sink;
    # branch-dependent or intervening reassignment cases remain unresolved.
    if ambiguous and re.fullmatch(_ID, expr):
        definitions = list(re.finditer(r'(?<![.\w$])' + re.escape(expr) + r'\s*=(?!=)\s*([^;]+);', _code_mask(prefix)))
        if definitions:
            definition = definitions[-1]
            clean_prefix = _code_mask(prefix)
            definition_stack = _brace_stack(clean_prefix, definition.start())
            sink_stack = _brace_stack(clean_prefix, max(0, len(clean_prefix) - 1))
            boundary = max(clean_prefix.rfind(';', 0, definition.start()),
                           clean_prefix.rfind('{', 0, definition.start()),
                           clean_prefix.rfind('}', 0, definition.start()))
            statement_prefix = clean_prefix[boundary + 1:definition.start()]
            unbraced_control = re.search(r'\b(?:if|for|while|switch|catch|else)\b', statement_prefix)
            if (sink_stack[:len(definition_stack)] == definition_stack and not unbraced_control):
                helper_expr = definition.group(1).strip()
                helper_origin = definition.start()
    helper = _last_call(helper_expr) if helper_expr else None
    # _last_call intentionally handles receiver.method(); local Java helpers
    # can also be written as a bare methodName() call.
    if helper is None and helper_expr:
        bare = re.fullmatch(r'\s*(?:this\s*\.\s*)?(?P<name>' + _ID + r')\s*\((?P<args>.*)\)\s*', helper_expr, re.S)
        if bare:
            helper = ('this', bare.group('name'), _split_args(bare.group('args')))
    if helper:
        arity = len(helper[2])
        from .ch5_receiver import _index, _scope
        index = _index(block.path, root)
        scope = _scope(index, block.start + pos)
        methods = [m for m in index['methods'] if scope and m['owner'] == scope['start']
                   and m['name'] == helper[1] and m['arity'] == arity]
        if len(methods) == 1 and _canonical(block, root, methods[0]['return_type']):
            return {'identity': 'opaque-helper:' + str(helper_origin) + ':' + helper[1] + ':' + ','.join(helper[2]),
                    'endpoint': '', 'url_expression': '', 'ambiguous': False,
                    'source_evidence': [_evidence(block, helper_origin, helper_expr,
                                                 'unique_local_helper_returns_canonical_http_connection')]}
    if ambiguous:
        return {'identity': expr, 'endpoint': '', 'url_expression': '', 'ambiguous': True,
                'source_evidence': [_evidence(block, pos, expr, 'canonical_connection_with_ambiguous_assignment')]} if owned else {}
    call = _last_call(_strip_round(resolved))
    if call and call[1] == 'openConnection' and not call[2]:
        # Explicit cast ownership or declared receiver type is required. A
        # java.net.URL may open non-HTTP protocols and cannot prove HTTP alone.
        raw_cast = re.search(r'\(\s*((?:java\.net\.|javax\.net\.ssl\.)?(?:Https?URLConnection))\s*\)',
                             _actual_definition(expr, prefix))
        owned = owned or bool(raw_cast and _canonical(block, root, raw_cast.group(1)))
        url = _url_binding(block, root, call[0], pos)
        if owned and url:
            return dict(url, identity='url:' + _definition_identity(expr, prefix), ambiguous=False)
    if owned:
        return {'identity': 'opaque:' + expr, 'endpoint': '', 'url_expression': '', 'ambiguous': False,
                'source_evidence': [_evidence(block, pos, expr, 'canonical_connection_parameter_or_helper_boundary')]}
    binding = receiver_binding(block, expr, 'HttpURLConnection', root, _TYPES['HttpURLConnection'], at=pos)
    if not binding:
        binding = receiver_binding(block, expr, 'HttpsURLConnection', root, _TYPES['HttpsURLConnection'], at=pos)
    if binding:
        return {'identity': 'opaque:' + expr, 'endpoint': '', 'url_expression': '', 'ambiguous': False,
                'source_evidence': binding['source_evidence']}
    return {}


def _actual_definition(expression: str, prefix: str) -> str:
    if re.fullmatch(_ID, expression):
        matches = list(re.finditer(r'(?<![.\w$])' + re.escape(expression) + r'\s*=(?!=)\s*([^;]+);', prefix))
        if len(matches) == 1:
            return matches[0].group(1).strip()
    return expression


def _definition_identity(expression: str, prefix: str) -> str:
    """Keep separate openConnection calls separate, including same-URL calls."""
    expr = expression.strip()
    seen = set()
    for _ in range(8):
        expr = re.sub(r'^\([\w.$]+\)\s*', '', expr).strip()
        if not re.fullmatch(_ID, expr) or expr in seen:
            break
        seen.add(expr)
        matches = list(re.finditer(r'(?<![.\w$])' + re.escape(expr) + r'\s*=(?!=)\s*([^;]+);', prefix))
        if len(matches) != 1:
            return expr
        match = matches[0]
        rhs = match.group(1).strip()
        if 'openConnection' in _code_mask(rhs):
            return str(match.start()) + ':' + rhs
        expr = rhs
    return expr


def _stream_connection(block, root, expression: str, pos: int) -> dict:
    resolved, ambiguous = _value_expression(expression, block.text[:pos])
    if ambiguous:
        return {}
    call = _last_call(_strip_round(resolved))
    if not call or call[1] != 'getOutputStream' or call[2]:
        return {}
    return _connection(block, root, call[0], pos)


def _assigned_output_streams(block, root) -> dict:
    """Track local HTTP output streams through typed wrappers and aliases."""
    code = _code_mask(block.text)
    aliases = {}
    assignment = re.compile(
        r'(?<![.\w$])(?:(?:final\s+)?(?P<type>[\w.$<>?,\[\]]+)\s+)?'
        r'(?P<lhs>(?:this\.)?' + _ID + r')\s*=\s*(?P<rhs>[^;\n]+);')
    for match in assignment.finditer(code):
        lhs = match.group('lhs').removeprefix('this.')
        rhs = match.group('rhs').strip()
        pos = match.start('rhs')
        sources = []
        for call in receiver_calls(rhs):
            if call.name != 'getOutputStream':
                continue
            conn = _connection(block, root, call.receiver, pos + call.start)
            if conn:
                sources.append(conn)
        if sources:
            # getOutputStream has a canonical OutputStream return contract.
            # Keep this def-use edge even when JADX assigns it to a conflicting
            # local type; this can occur in decompiler output and the concrete
            # API call still proves the value's stream origin.
            identities = {s.get('identity') for s in sources}
            aliases[lhs] = sources[0] if len(identities) == 1 else None
            continue

        ids = re.findall(_ID, rhs)
        known = [aliases[x] for x in ids if x in aliases and aliases[x]]
        stripped = re.sub(r'\(\s*[\w.$<>?,\[\]]+\s*\)', '', rhs)
        alias_expr = re.fullmatch(r'\s*(?:(?:this\.)?' + _ID + r'|[\w$.:?()\s]+)\s*', stripped)
        if known and alias_expr and len({x.get('identity') for x in known}) == 1:
            aliases[lhs] = known[0]
        else:
            aliases.pop(lhs, None)
    return aliases


def _local_output_write_rows(block, root, sample_id, set_name, category, route='') -> List[dict]:
    aliases = _assigned_output_streams(block, root)
    if not aliases:
        return []
    out = []
    for call in receiver_calls(block.text):
        if call.name != 'write':
            continue
        receiver_ids = re.findall(_ID, call.receiver)
        bindings = [aliases[x] for x in receiver_ids if x in aliases and aliases[x]]
        if not bindings or len({x.get('identity') for x in bindings}) != 1:
            continue
        binding = bindings[0]
        args = _split_args(call.raw_arguments)
        if not args:
            continue
        settings = _settings(block, root, binding['identity'], call.start)
        partial = len(args) != 1
        payload = args[0] if len(args) == 1 else ', '.join(args)
        fields = []
        serializer = encoding = compression = crypto = source_type = ''
        chain = []
        ambiguous = binding.get('ambiguous', False)
        if not partial:
            fields, serializer, encoding, compression, crypto, chain, source_type, pa, _ = _payload_trace(
                root, payload, block.text[:call.start], block.path)
            ambiguous = ambiguous or pa
        line = _line_of(_safe_text(block.path), block.start + call.start)
        row = _row_base(sample_id, set_name, category, route, block.rel, line)
        sink = 'HttpURLConnection.getOutputStream -> OutputStream.write'
        evidence = binding.get('source_evidence', []) + [_evidence(
            block, call.start, block.text[call.start:call.end], 'typed_http_output_stream_write')]
        row.update(
            transport='HTTP', session_semantics='http_request;payload_send',
            payload_semantics=';'.join(_field_semantics([k for k, _ in fields])),
            payload_source='; '.join(f'{k}={v}' for k, v in fields) or payload,
            source_type=source_type or _source_type(payload, block.text[:call.start]),
            schema_fields=';'.join(dict.fromkeys(k for k, _ in fields)),
            field_bindings_json=json.dumps(fields, ensure_ascii=False), serializer=serializer,
            encoding=encoding, compression=compression, crypto=crypto,
            transform_chain=' -> '.join(chain + [sink]), network_sink=sink,
            endpoint_if_available=binding.get('endpoint', ''),
            endpoint_expression=binding.get('url_expression', ''), request_method=settings['method'],
            body_slice_expression=call.raw_arguments if partial else '', communication_stage='payload_send',
            evidence_level='bound_flow', recovery_depth='L2',
            stop_boundary='HTTP output stream is bound to this write; runtime delivery is unknown',
            evidence=re.sub(r'\s+', ' ', block.text[max(0, call.start-700):min(len(block.text), call.end+700)])[:2400],
            source_evidence_json=json.dumps(evidence, ensure_ascii=False),
            behavior_scope='client_side_request_api_semantics', network_delivery='unknown',
            business_role='business_role_unresolved')
        out.append(row)
    return out


def cross_method_parameter_output_rows(blocks, root, sample_id, set_name, category, route='') -> List[dict]:
    """Bind a same-class helper's stream parameter to its HTTP caller argument."""
    definitions = {}
    for block in blocks:
        definitions.setdefault((block.rel, block.class_name, block.name, len(block.params)), []).append(block)
    out = []
    for caller in blocks:
        aliases = _assigned_output_streams(caller, root)
        if not aliases:
            continue
        code = _code_mask(caller.text)
        for call_match in re.finditer(r'(?<![.\w$])(?P<name>' + _ID + r')\s*\(', code):
            name = call_match.group('name')
            opening = call_match.end() - 1
            raw, end = _call_content(caller.text, opening, 12000)
            args = _split_args(raw)
            targets = definitions.get((caller.rel, caller.class_name, name, len(args)), [])
            if len(targets) != 1:
                continue
            target = targets[0]
            mapped = []
            for index, arg in enumerate(args):
                ids = re.findall(_ID, arg)
                branches = [aliases[x] for x in ids if x in aliases and aliases[x]]
                if branches and len({x.get('identity') for x in branches}) == 1:
                    mapped.append((index, branches[0]))
            if len(mapped) != 1:
                continue
            param_index, binding = mapped[0]
            if param_index >= len(target.params):
                continue
            param = target.params[param_index]
            declared = _declared_type(target, param, len(target.text))
            if not declared or not _is_http_output_wrapper(root, target.path, declared):
                continue
            for write in receiver_calls(target.text):
                if write.name != 'write' or param not in re.findall(_ID, write.receiver):
                    continue
                payload_args = _split_args(write.raw_arguments)
                if not payload_args:
                    continue
                payload = payload_args[0] if len(payload_args) == 1 else ', '.join(payload_args)
                line = _line_of(_safe_text(target.path), target.start + write.start)
                row = _row_base(sample_id, set_name, category, route, target.rel, line)
                sink = 'HttpURLConnection.getOutputStream -> OutputStream.write'
                evidence = binding.get('source_evidence', []) + [
                    _evidence(caller, call_match.start(), caller.text[call_match.start():end], 'same_class_http_stream_argument'),
                    _evidence(target, write.start, target.text[write.start:write.end], 'typed_stream_parameter_write')]
                row.update(transport='HTTP', session_semantics='http_request;payload_send',
                           payload_semantics='', payload_source=payload,
                           source_type=_source_type(payload, target.text[:write.start]), schema_fields='',
                           field_bindings_json='[]', serializer='', encoding='', compression='', crypto='',
                           transform_chain='same_class_call_argument -> '+sink, network_sink=sink,
                           endpoint_if_available=binding.get('endpoint', ''),
                           endpoint_expression=binding.get('url_expression', ''), request_method='unknown',
                           body_slice_expression=write.raw_arguments if len(payload_args) > 1 else '',
                           communication_stage='payload_send', evidence_level='bound_flow', recovery_depth='L2',
                           stop_boundary='HTTP stream parameter is uniquely bound at a same-class callsite; runtime delivery is unknown',
                           evidence=re.sub(r'\s+', ' ', target.text[max(0, write.start-700):min(len(target.text), write.end+700)])[:2400],
                           source_evidence_json=json.dumps(evidence, ensure_ascii=False),
                           behavior_scope='client_side_request_api_semantics', network_delivery='unknown',
                           business_role='business_role_unresolved')
                out.append(row)
    return out


def _settings(block, root, identity: str, before: int, default_method='unknown') -> dict:
    result = {'method': default_method, 'headers': [], 'evidence': []}
    code = _code_mask(block.text)
    sink_stack = _brace_stack(code, before)
    for call in receiver_calls(block.text[:before]):
        if call.name not in {'setRequestMethod', 'setRequestProperty', 'addRequestProperty'}:
            continue
        # Conditional settings are not guaranteed to affect this later call.
        stack = _brace_stack(code, call.start)
        if sink_stack[:len(stack)] != stack:
            continue
        binding = _connection(block, root, call.receiver, call.start)
        if not binding or binding['ambiguous'] or binding['identity'] != identity:
            continue
        args = _split_args(call.raw_arguments)
        if call.name == 'setRequestMethod' and len(args) == 1:
            value, ambiguous = _value_expression(args[0], block.text[:call.start])
            result['method'] = value[1:-1].upper() if not ambiguous and re.fullmatch(r'"[A-Za-z]+"', value) else 'unknown'
        elif len(args) == 2 and re.fullmatch(r'"[^"\n]+"', args[0]):
            if call.name == 'setRequestProperty':
                result['headers'] = [(key, value) for key, value in result['headers'] if key.lower() != args[0][1:-1].lower()]
            result['headers'].append((args[0][1:-1], args[1]))
        result['evidence'].append(_evidence(block, call.start, block.text[call.start:call.end], 'same_connection_request_setting'))
    return result


def http_urlconnection_rows(block, root, sample_id, set_name, category, route='') -> List[dict]:
    """Per-method adapter compatible with the existing Chapter-5 row schema."""
    out = []
    for call in receiver_calls(block.text):
        payload = ''
        args = _split_args(call.raw_arguments)
        if call.name in {'connect', 'getInputStream', 'getErrorStream', 'getResponseCode'} and not args:
            binding = _connection(block, root, call.receiver, call.start)
        elif call.name == 'write' and 1 <= len(args) <= 3:
            binding = _stream_connection(block, root, call.receiver, call.start)
            # write(int) has byte semantics that this adapter does not decode.
            payload = args[0]
        else:
            continue
        if not binding:
            continue
        settings = _settings(block, root, binding['identity'], call.start,
                             'GET' if binding['identity'].startswith('url:') and not binding['ambiguous'] else 'unknown')
        fields = []
        serializer = encoding = compression = crypto = source_type = ''
        chain = []
        ambiguous = binding['ambiguous']
        if payload:
            fields, serializer, encoding, compression, crypto, chain, source_type, payload_ambiguous, _ = _payload_trace(root, payload, block.text[:call.start], block.path)
            ambiguous = ambiguous or payload_ambiguous
            # Partial byte-array write offsets/lengths do not prove the entire
            # serialized document was sent. Preserve the slice, omit schema.
            if len(args) != 1:
                fields = []
                ambiguous = True
        headers = settings['headers']
        evidence = binding['source_evidence'] + settings['evidence'] + [_evidence(block, call.start, block.text[call.start:call.end], 'actual_canonical_http_request_api')]
        row = _row_base(sample_id, set_name, category, route, block.rel, evidence[-1]['line'])
        sink = 'HttpURLConnection.' + call.name if not payload else 'HttpURLConnection.getOutputStream -> OutputStream.write'
        stop = 'multiple_reaching_definitions' if ambiguous else ('endpoint_outside_local_scope' if not binding['endpoint'] else ('request_body_not_visible' if not payload else 'server_delivery_and_response_not_observed'))
        row.update(
            transport='HTTP', session_semantics='http_request', payload_semantics=';'.join(_field_semantics([key for key, _ in fields])),
            payload_source='; '.join(f'{key}={value}' for key, value in fields + headers) or payload,
            source_type=source_type or _source_type(payload, block.text[:call.start]) if payload else 'unknown',
            schema_fields=';'.join(dict.fromkeys(key for key, _ in fields + headers)),
            field_bindings_json=json.dumps(fields + headers, ensure_ascii=False), serializer=serializer, encoding=encoding,
            compression=compression, crypto=crypto, transform_chain=' -> '.join(chain + [sink]), network_sink=sink,
            endpoint_if_available=binding['endpoint'], endpoint_expression=binding['url_expression'],
            request_method=settings['method'], body_slice_expression=call.raw_arguments if payload and len(args) > 1 else '',
            evidence_level='bound_flow' if (payload or headers or binding['endpoint']) and not ambiguous else 'reachable_use',
            recovery_depth='L5' if fields and not ambiguous else ('L4' if payload else 'L2'),
            stop_boundary=stop, evidence=re.sub(r'\s+', ' ', block.text[call.start:call.end])[:1800],
            source_evidence_json=json.dumps(evidence, ensure_ascii=False),
            behavior_scope='client_side_request_api_semantics', network_delivery='unknown',
            business_role='business_role_unresolved',
            claims_json=json.dumps({'network_delivery': 'unknown', 'server_behavior': 'unknown',
                                    'business_role': 'business_role_unresolved', 'scope': 'client_side_request_api_semantics'}, ensure_ascii=False),
        )
        out.append(row)
    existing = {(r['relative_path'], r['line'], r['network_sink']) for r in out}
    out.extend(r for r in _local_output_write_rows(block, root, sample_id, set_name, category, route)
               if (r['relative_path'], r['line'], r['network_sink']) not in existing)
    return out


def urlconnection_rows(sample_id: str, set_name: str, category: str, root, technical_route: str = '') -> List[dict]:
    """Standalone source-only adapter; ignores conventional third-party trees."""
    root = Path(root)
    out = []
    for pattern in ('*.java', '*.kt'):
        for path in (root / 'sources').rglob(pattern):
            rel = str(path.relative_to(root)).replace('\\', '/')
            if _obvious_third_party_source(rel):
                continue
            for block in _method_blocks(path, root):
                out.extend(http_urlconnection_rows(block, root, sample_id, set_name, category, technical_route))
    return out

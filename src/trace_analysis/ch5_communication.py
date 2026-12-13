from __future__ import annotations

"""Evidence-bounded client communication relations for Chapter 5.

The input is the occurrence-level sink table, not the endpoint inventory.  A
destination belongs to one chain or to one parameter of the *same call site*.
Neither sample membership nor room membership proves remote delivery or server
forwarding.  The normalized wire layers are an inventory; ``transform_chain``
retains the recovered order where that order is visible in application code.
"""

import json
import re
from collections import Counter
from typing import Dict, Iterable, List, Mapping, Sequence, Tuple


_SETUP_APIS = {
    'enterRoom', 'joinRoom', 'joinChannel', 'joinChannelWithUserAccount',
    'loginRoom', 'createRTCRoom', 'OkHttpClient.newWebSocket',
    'java.net.Socket.<init>', 'Socket.connect', 'LiveKit.connect', 'MQTT.connect',
}
_SDK_SEND_APIS = {
    'sendCustomCmdMsg', 'sendSEIMsg', 'sendStreamMessage', 'sendCustomCommand',
    'sendBroadcastMessage', 'sendBarrageMessage', 'sendRoomMessage',
    'sendUserMessage', 'publishData', 'DataChannel.send',
    'ZegoExpressEngine.startPublishingStream',
}
# These are SDK configuration/negotiation operations.  In particular,
# setLocalDescription/setRemoteDescription do not transmit an SDP themselves.
_LOCAL_SDK_APIS = {
    'createDataChannel', 'setLocalDescription', 'setRemoteDescription',
    'addIceCandidate',
}
_DESTINATION_ROLES = ('server', 'peer', 'channel', 'room', 'topic')
_ROLE_ALIASES = {
    'host': 'server', 'broker': 'server', 'endpoint': 'server',
    'url': 'server', 'recipient': 'peer', 'peer_id': 'peer',
    'channel_id': 'channel', 'room_id': 'room',
}
_SDK_TRANSPORTS = {'rtc', 'livekit', 'webrtc'}
_SERVICE_TRANSPORTS = {'http', 'websocket', 'mqtt', 'socket', 'socket/tls', 'socket/tls unresolved', 'tls'}
_CLAIM_SCOPE = 'client-side encoded semantics'
_SOURCE_PROVENANCE = {'', 'decompiled_source', 'application_source', 'decompiled_source+unique_dispatch',
                      'decompiled_source+socket_stream_origin', 'decompiled_source+socket_wrapper_proof'}
# Exact package boundaries; generic vendor words and application package names
# are not library attribution. Keep relocated/obfuscated implementations unknown.
_ADDITIONAL_LIBRARY_NAMESPACES = (
    'com.tencent.bugly', 'com.tencent.smtt', 'com.uc.crashsdk', 'com.umeng', 'cn.bmob.v3',
    'cn.hutool', 'com.dropbox.core', 'com.xiaomi.push', 'com.ss.mediakit', 'com.ss.ttvideoengine',
    'com.bumptech.glide',
    'com.netease.yunxin.base', 'com.kwai.video.krtccatelyn', 'com.giphy.sdk', 'com.yalantis.ucrop',
    'com.danikula.videocache', 'com.oney.WebRTCModule', 'com.cloudwebrtc.webrtc',
)


def _value(row: Mapping, key: str, default: str = '') -> str:
    v = row.get(key, default)
    return default if v is None else str(v).strip()


def _callsite_key(row: Mapping) -> Tuple[str, str, str, str]:
    """No line-less or API-less row can match another occurrence."""
    return (
        _value(row, 'sample_id'), _value(row, 'relative_path').replace('\\', '/'),
        _value(row, 'line'), _value(row, 'network_sink'),
    )


def _joinable(key: Tuple[str, str, str, str]) -> bool:
    return all(key) and key[2].isdigit() and int(key[2]) > 0


def _json_items(value) -> List:
    if value is None or value == '':
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, dict):
        return [value]
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return [value]
        return list(parsed) if isinstance(parsed, list) else [parsed]
    return [value]


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _dedup(items: Iterable) -> List:
    out = []
    seen = set()
    for item in items:
        key = _json(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _has_call_evidence(chain: Mapping) -> bool:
    if _value(chain, 'evidence_level') in {'', 'presence'}:
        return False
    if _value(chain, 'artifact_provenance') in {
        'native_library_inventory', 'native_string_inventory', 'string_inventory',
    }:
        return False
    if _value(chain, 'stop_boundary') == 'native_boundary':
        return False
    return _value(chain, 'network_sink') not in {'', 'native_boundary'}


def _operation(chain: Mapping) -> str:
    if not _has_call_evidence(chain):
        return 'unresolved'
    sink = _value(chain, 'network_sink')
    if sink in _LOCAL_SDK_APIS:
        return 'local_sdk_configuration'
    if sink in _SETUP_APIS:
        return 'session_setup'
    if sink in _SDK_SEND_APIS:
        return 'payload_send'
    transport = _value(chain, 'transport').lower()
    # Keep HTTP request preparation, outbound body writes, and response reads
    # distinct.  getInputStream/getResponseCode are receive-side observations;
    # newCall alone constructs a Call but does not execute the request.
    if transport == 'http':
        if sink.startswith('HttpURLConnection.'):
            if 'OutputStream.write' in sink or re.search(r'\b(?:DataOutputStream|OutputStream)\.write\w*\b', sink):
                return 'payload_send'
            if re.search(r'HttpURLConnection\.(?:getInputStream|getErrorStream|getResponseCode|getHeaderField\w*)\b', sink):
                return 'response_read'
            if re.search(r'HttpURLConnection\.connect\b', sink):
                return 'request_execution'
            return 'request_preparation'
        if sink.startswith('Retrofit '):
            # The annotated API call proves a request contract and bound values,
            # but a Call<T> can still be left unexecuted by its caller.
            return 'request_api_invocation'
        if 'newCall' in sink:
            if not re.search(r'\b(?:enqueue|execute)\b', sink):
                return 'request_preparation'
            return 'request_execution' if _bodyless_okhttp(chain) else 'payload_send'
        if re.search(r'\b(?:enqueue|execute)\b', sink):
            return 'payload_send'
    if sink in {'WebSocket.send', 'MQTT.publish', 'DatagramSocket.send'}:
        return 'payload_send'
    if transport in {'socket', 'socket/tls', 'socket/tls unresolved', 'tls'} and re.search(r'(?:\.write|DataOutputStream\.write)', sink):
        return 'payload_send'
    return 'unresolved'


def _bodyless_okhttp(chain: Mapping) -> bool:
    if _value(chain, 'request_body_status') == 'present':
        return False
    boundaries = set(_value(chain, 'stop_boundary').split(';'))
    sink = _value(chain, 'network_sink')
    bodyless = (_value(chain, 'request_body_status') == 'bodyless'
                or 'bodyless_request_or_payload_not_visible' in boundaries)
    method = _value(chain, 'http_method').upper()
    return (bodyless and ('newCall' in sink) and
            (bool(re.search(r'\bOkHttp Request\.Builder\.(?:get|head|delete)\b', sink))
             or method in {'GET', 'HEAD', 'DELETE'}))


def _parameter_role(parameter: Mapping) -> str:
    role = _value(parameter, 'parameter_role').lower()
    return _ROLE_ALIASES.get(role, role)


def _fixed(parameter: Mapping) -> bool:
    return _value(parameter, 'is_fixed').lower() in {'1', 'true', 'yes'}


def _destination(chain: Mapping, parameters: Sequence[Mapping], operation: str) -> Dict:
    unresolved = {
        'destination': 'unresolved', 'destination_role': 'unresolved',
        'destination_resolution': 'unresolved', 'destination_expression': '',
        'destination_evidence': '[]', 'logical_selectors': '[]',
        'recipient_identity': 'unknown', 'recipient_resolution': 'unresolved',
    }
    if operation in {'unresolved', 'local_sdk_configuration'}:
        return unresolved

    candidates = []
    for parameter in parameters:
        role = _parameter_role(parameter)
        if role not in _DESTINATION_ROLES:
            continue
        expression = _value(parameter, 'parameter_expression')
        fixed_value = _value(parameter, 'fixed_value') if _fixed(parameter) else ''
        if not (expression or fixed_value):
            continue
        candidates.append({
            'role': role, 'value': fixed_value or expression,
            'expression': expression, 'is_fixed': bool(fixed_value),
            'evidence': _json_items(parameter.get('provenance_evidence')),
        })
    selectors = [c for c in candidates if c['role'] in {'room', 'channel', 'topic'}]
    unresolved['logical_selectors'] = _json(selectors)

    endpoint = _value(chain, 'endpoint_if_available')
    # An explicitly rejected/non-bound upstream endpoint cannot be rescued here.
    endpoint_binding = _value(chain, 'endpoint_binding').lower()
    if endpoint.lower() in {'unknown', 'unresolved', 'none', 'null'}:
        endpoint = ''
    if endpoint and endpoint_binding not in {'unresolved', 'context_only', 'unbound', 'rejected'}:
        evidence = {
            'relative_path': _value(chain, 'relative_path'),
            'line': chain.get('line', ''), 'network_sink': _value(chain, 'network_sink'),
            'rule': 'endpoint_from_this_message_chain', 'endpoint': endpoint,
        }
        return {
            **unresolved, 'destination': endpoint, 'destination_role': 'server',
            'destination_resolution': 'chain_bound_endpoint',
            'destination_expression': endpoint, 'destination_evidence': _json([evidence]),
            'recipient_resolution': 'service_endpoint_only',
        }

    if not candidates:
        return unresolved
    # Peer IDs describe a direct logical addressee; rooms/channels/topics are
    # routing selectors.  Prefer the former for an SDK payload-send occurrence.
    roles = ('peer', 'server', 'channel', 'room', 'topic') if operation == 'payload_send' else _DESTINATION_ROLES
    chosen_role = next(role for role in roles if any(c['role'] == role for c in candidates))
    chosen = [c for c in candidates if c['role'] == chosen_role]
    values = {c['value'] for c in chosen}
    if len(values) != 1:
        return {**unresolved, 'destination_role': chosen_role,
                'destination_resolution': 'ambiguous_same_callsite_parameters',
                'destination_expression': _json(sorted(values)),
                'destination_evidence': _json(_dedup(e for c in chosen for e in c['evidence']))}
    parameter = chosen[0]
    fixed = all(c['is_fixed'] for c in chosen)
    logical = chosen_role in {'channel', 'room', 'topic'}
    return {
        **unresolved, 'destination': parameter['value'], 'destination_role': chosen_role,
        'destination_resolution': ('fixed_logical_selector' if logical else 'fixed_parameter') if fixed else 'symbolic_parameter',
        'destination_expression': parameter['expression'],
        'destination_evidence': _json(_dedup(e for c in chosen for e in c['evidence'])),
        'recipient_identity': parameter['value'] if fixed and chosen_role == 'peer' else 'unknown',
        'recipient_resolution': 'logical_peer_identifier' if fixed and chosen_role == 'peer' else (
            'logical_selector_only' if logical else 'runtime_recipient_unresolved'),
    }


def _code_scope(chain: Mapping) -> Dict:
    path = _value(chain, 'relative_path').replace('\\', '/').removeprefix('./')
    unknown = {'code_scope': 'unresolved', 'code_scope_evidence': '[]',
               'code_ownership_status': 'unresolved', 'code_ownership_evidence': '[]',
               'application_scope_candidate': 0}
    if (not path or '..' in path.split('/') or not path.endswith(('.java', '.kt', '.smali'))
            or _value(chain, 'artifact_provenance') not in _SOURCE_PROVENANCE):
        return unknown
    namespaces = list(_ADDITIONAL_LIBRARY_NAMESPACES)
    try:
        from .inventory import SDK_CATALOG
        namespaces.extend(namespace for spec in SDK_CATALOG.values() for namespace in spec[1])
    except ImportError:  # pragma: no cover - isolated source use
        pass
    namespace = next((ns for ns in namespaces if path.startswith('sources/' + ns.replace('.', '/') + '/')), '')
    if namespace:
        return {**unknown, 'code_scope': 'canonical_third_party',
                'code_scope_evidence': _json([{'relative_path': path, 'namespace': namespace, 'rule': 'canonical_library_namespace'}])}
    try:
        from .scanner import _third_party_file
        if _third_party_file(path):
            return {**unknown, 'code_scope': 'recognized_third_party',
                    'code_scope_evidence': _json([{'relative_path': path, 'rule': 'existing_library_path_boundary'}])}
    except ImportError:  # pragma: no cover - isolated source use
        pass
    # Legacy app_owned=1, a decompiled-source tag, or absence from a library list
    # cannot prove ownership. An independent attribution must cite this file.
    ownership = [e for e in _json_items(chain.get('code_ownership_evidence')) if isinstance(e, dict)
                 and _value(e, 'relative_path').replace('\\', '/') == path
                 and _value(e, 'rule') in {'independent_application_code_attribution', 'source_project_ownership'}]
    if _value(chain, 'code_ownership_status') == 'application_owned' and ownership:
        return {**unknown, 'code_scope': 'application_owned', 'code_ownership_status': 'application_owned',
                'code_ownership_evidence': _json(ownership), 'code_scope_evidence': _json(ownership)}
    return {**unknown, 'code_scope': 'application_scope_candidate', 'application_scope_candidate': 1,
            'code_scope_evidence': _json([{'relative_path': path, 'rule': 'source_path_without_independent_ownership_attribution'}])}


def _mqtt_broker_candidate(chain: Mapping, all_parameters: Sequence[Mapping]) -> Dict:
    """Link a publish to a unique same-typed-receiver setup as a static candidate.

    This is deliberately labeled candidate: an identical field expression does
    not prove lifecycle, branch reachability, connection success, or delivery.
    Local variables bind only inside the same method.
    """
    empty = {'mqtt_broker_target_expression': '', 'mqtt_broker_target_value': '',
             'mqtt_broker_target_source_type': '', 'mqtt_broker_setup_callsite': '',
             'mqtt_broker_binding_state': 'unresolved', 'mqtt_broker_evidence': '[]'}
    if (_value(chain, 'transport').upper() != 'MQTT'
            or _value(chain, 'network_sink') != 'MQTT.publish'):
        return empty
    recv = _value(chain, 'connection_instance_expression').removeprefix('this.')
    owner = _value(chain, 'connection_instance_owner')
    scope = _value(chain, 'connection_instance_scope')
    method = _value(chain, 'connection_instance_method')
    if not recv or not owner or scope not in {'field_candidate', 'method_local'}:
        return empty
    setups = []
    for row in all_parameters:
        if (_value(row, 'transport').upper() != 'MQTT'
                or _value(row, 'network_sink') != 'MQTT.connect'
                or _value(row, 'relative_path') != _value(chain, 'relative_path')
                or _value(row, 'parameter_role') != 'server'
                or _value(row, 'connection_instance_expression').removeprefix('this.') != recv
                or _value(row, 'connection_instance_owner') != owner
                or _value(row, 'connection_instance_scope') != scope):
            continue
        if scope == 'method_local' and _value(row, 'connection_instance_method') != method:
            continue
        setups.append(row)
    callsites = {(str(r.get('relative_path', '')), str(r.get('line', '')), str(r.get('network_sink', ''))) for r in setups}
    if len(callsites) != 1 or len(setups) != 1:
        return empty
    setup = setups[0]
    relative, line, sink = next(iter(callsites))
    evidence = [{'relative_path': relative, 'line': line, 'network_sink': sink,
                 'receiver': recv, 'owner': owner,
                 'rule': 'unique_same_typed_receiver_setup_candidate'}]
    return {
        'mqtt_broker_target_expression': _value(setup, 'parameter_expression'),
        'mqtt_broker_target_value': _value(setup, 'fixed_value') or _value(setup, 'parameter_expression'),
        'mqtt_broker_target_source_type': _value(setup, 'source_type'),
        'mqtt_broker_setup_callsite': f'{relative}:{line}:{sink}',
        'mqtt_broker_binding_state': 'same_receiver_single_setup_candidate',
        'mqtt_broker_evidence': _json(evidence),
    }


def _app_owned(chain: Mapping, operation: str) -> int:
    return int(operation not in {'unresolved', 'local_sdk_configuration'}
               and _code_scope(chain)['code_ownership_status'] == 'application_owned')


def _payload_origin_facts(chain: Mapping) -> Dict:
    """Keep upstream origin facts in the scope they actually describe.

    This is metadata scoping, not another source classifier. In old HTTP rows,
    named values may combine headers, query and body. Their original counters
    remain auditable, but cannot establish body-source completeness.
    """
    if _value(chain, 'transport').lower() != 'http':
        return {}
    bindings = [item for item in _json_items(chain.get('body_field_bindings_json'))
                if isinstance(item, (list, tuple)) and len(item) == 2 and str(item[0]).strip()]
    scope = _value(chain, 'field_origin_scope')
    if scope == 'request_body_fields':
        return {'local_schema_construction': int(
            _value(chain, 'local_schema_construction') == '1' and bool(bindings)
            and bool(_value(chain, 'serializer')))}
    # A direct proven HTTP output write has payload fields at the write boundary,
    # unlike a Request table combining multiple kinds of request parameters.
    if (scope == 'reported_payload_fields'
            and 'OutputStream.write' in _value(chain, 'network_sink')):
        return {}
    names = ('field_origin_count', 'field_origin_resolved_count', 'field_origins_complete',
             'nonconstant_field_origin_count', 'local_schema_construction')
    supplied = {name: chain[name] for name in names if name in chain}
    if not supplied:
        return {}
    return {**dict.fromkeys(names, 0), 'field_origin_scope': 'http_body_origins_not_separated',
            'unscoped_field_facts_json': _json({**supplied, 'field_origin_scope': scope})}


def _communication_facts(chain: Mapping, operation: str, destination: Mapping) -> Dict:
    """Explain explicit facts, never promote complete_chain/L5 into full origins.

    The provenance qualifier owns field-origin counts. This layer neither finds
    source code nor reconstructs missing counts from internal recovery labels.
    """
    descriptions = {
        'payload_send': 'An outbound value-send API occurs in source; delivery is unverified.',
        'request_execution': 'An HTTP execution API occurs in source; this does not prove a request body was sent.',
        'response_read': 'An HTTP response-read API occurs in source; this is receive-side evidence.',
        'request_preparation': 'A request is prepared; execution has not been recovered.',
        'request_api_invocation': 'A request contract is invoked; execution has not been recovered.',
        'session_setup': 'A connection or SDK session setup API occurs in source; joining successfully is unverified.',
        'local_sdk_configuration': 'An SDK is configured locally; this API is not itself a network send.',
        'unresolved': 'No concrete communication operation is established by this evidence.',
    }
    http = _value(chain, 'transport').lower() == 'http'
    fields = _value(chain, 'schema_fields')
    if http and _bodyless_okhttp(chain):
        body = 'no_body_bound_to_request'
    elif http and (_value(chain, 'request_body_status') == 'present'
                   or 'OutputStream.write' in _value(chain, 'network_sink')
                   or 'RequestBody.create' in _value(chain, 'transform_chain')):
        body = 'body_value_bound_to_request_or_output_write'
    else:
        body = 'not_recovered' if http else 'not_applicable'
    body_bindings = [item for item in _json_items(chain.get('body_field_bindings_json'))
                     if isinstance(item, (list, tuple)) and len(item) == 2 and str(item[0]).strip()]
    if http:
        if body == 'no_body_bound_to_request':
            data_fields, field_status = '', 'no_request_body_fields'
        elif body_bindings:
            data_fields = ';'.join(dict.fromkeys(str(item[0]) for item in body_bindings))
            field_status = 'explicit_body_fields'
        else:
            data_fields, field_status = '', 'body_and_headers_not_separated' if fields else 'body_fields_not_recovered'
    elif operation == 'payload_send':
        data_fields, field_status = fields, 'reported_payload_fields' if fields else 'payload_fields_not_recovered'
    else:
        data_fields, field_status = '', 'not_a_payload_send'
    counts = []
    for name in ('field_origin_count', 'field_origin_resolved_count'):
        raw = _value(chain, name)
        counts.append(int(raw) if raw.isdigit() else None)
    total, resolved = counts
    if _value(chain, 'field_origin_scope') == 'http_body_origins_not_separated':
        origin = 'Request-level field origins are not separated into body and headers; body-source completeness remains unresolved.'
    elif (http and 'body_field_bindings_json' in chain
          and _value(chain, 'field_origin_scope') != 'request_body_fields'):
        origin = 'Body-field origin completeness facts have not been supplied; request-level counts are not body-origin proof.'
    elif total is None or resolved is None:
        origin = 'Field-origin completeness facts have not been supplied.'
    elif resolved > total:
        origin = 'Field-origin facts are inconsistent; completeness remains unresolved.'
    elif not total:
        origin = 'No reported field-value origin has been recovered.'
    elif _value(chain, 'field_origins_complete').lower() in {'1', 'true'} and total == resolved:
        origin = f'Origins are classified for all {total} reported field values; full payload coverage is not established.'
    else:
        origin = f'Origins are classified for {resolved} of {total} reported field values; upstream sources remain incomplete.'
    resolution = _value(destination, 'destination_resolution')
    role = _value(destination, 'destination_role')
    if resolution == 'chain_bound_endpoint':
        target = 'An endpoint expression is bound to this call; the current network peer and service availability are unverified.'
    elif role in {'room', 'channel', 'topic'} and _value(destination, 'destination') != 'unresolved':
        target = 'A logical room/channel/topic selector is bound; the network host and recipients remain unresolved.'
    elif resolution == 'fixed_parameter':
        target = 'A fixed destination parameter is bound; runtime contact remains unverified.'
    elif resolution == 'symbolic_parameter':
        target = 'A symbolic destination parameter is bound; its runtime value remains unresolved.'
    else:
        target = 'The destination remains unresolved at this call.'
    return {'operation_fact': descriptions[operation], 'request_body_fact': body,
            'request_fields': fields if http else '', 'visible_data_fields': data_fields,
            'visible_data_field_status': field_status, 'source_origin_fact': origin,
            'destination_fact': target, 'runtime_reachability': 'unverified'}


def communication_relation_rows(chains: Sequence[dict], parameter_rows: Sequence[dict] = ()) -> List[dict]:
    """Describe each chain's observed API, destination and client-visible wire.

    Parameter joins require all four occurrence keys.  Native/library presence,
    unrelated endpoints, and unrelated setup parameters never create a relation.
    Actual server forwarding and delivery require evidence outside this table.
    JSON columns keep evidence and claims exportable as a flat CSV.
    """
    all_parameters = list(parameter_rows)
    by_callsite: Dict[Tuple[str, str, str, str], List[dict]] = {}
    for parameter in parameter_rows:
        key = _callsite_key(parameter)
        if _joinable(key):
            by_callsite.setdefault(key, []).append(parameter)

    out = []
    for chain in chains:
        key = _callsite_key(chain)
        parameters = by_callsite.get(key, []) if _joinable(key) else []
        operation = _operation(chain)
        destination = _destination(chain, parameters, operation)
        broker_candidate = _mqtt_broker_candidate(chain, all_parameters)
        sink = _value(chain, 'network_sink')
        transport = _value(chain, 'transport')
        sdk = transport.lower() in _SDK_TRANSPORTS or sink in _SDK_SEND_APIS | _LOCAL_SDK_APIS
        if operation == 'session_setup':
            direction = 'session_setup'
        elif operation == 'request_execution':
            direction = 'client_to_service'
        elif operation == 'response_read':
            direction = 'service_to_client'
        elif operation == 'payload_send' and sdk:
            direction = 'client_to_peer_via_sdk'
        elif operation == 'payload_send' and transport.lower() in _SERVICE_TRANSPORTS:
            direction = 'client_to_service'
        else:
            direction = 'unresolved'

        evidence = _json_items(chain.get('source_evidence'))
        evidence.append({
            'relative_path': _value(chain, 'relative_path'), 'line': chain.get('line', ''),
            'network_sink': sink, 'evidence_level': _value(chain, 'evidence_level'),
            'artifact_provenance': _value(chain, 'artifact_provenance'),
            'excerpt': _value(chain, 'evidence'), 'rule': 'input_message_chain',
        })
        for parameter in parameters:
            evidence.extend(_json_items(parameter.get('provenance_evidence')))
        evidence = _dedup(evidence)

        # Rebuilding a relation must replace this layer's prior claims. Retain
        # unrelated upstream claims, rather than contradictory old operation tags.
        generated = {'observed_client_operation', 'destination_bound_to_callsite', 'client_visible_fields'}
        claims = [item for item in _json_items(chain.get('claims'))
                  if not isinstance(item, dict) or item.get('claim') not in generated]
        claims.append({
            'claim': 'observed_client_operation', 'value': operation,
            'scope': _CLAIM_SCOPE, 'relative_path': _value(chain, 'relative_path'),
            'line': chain.get('line', ''), 'evidence_level': _value(chain, 'evidence_level'),
        })
        if destination['destination'] != 'unresolved':
            claims.append({
                'claim': 'destination_bound_to_callsite', 'value': destination['destination'],
                'role': destination['destination_role'],
                'resolution': destination['destination_resolution'], 'scope': _CLAIM_SCOPE,
            })
        fields = _value(chain, 'schema_fields')
        if fields and _has_call_evidence(chain):
            claims.append({'claim': 'client_visible_fields', 'value': fields, 'scope': _CLAIM_SCOPE})

        layers = {
            'serialization': _value(chain, 'serializer') or 'unknown',
            'encoding': _value(chain, 'encoding') or 'unknown',
            'compression': _value(chain, 'compression') or 'unknown',
            'crypto': _value(chain, 'crypto') or 'unknown',
            'sink': sink if _has_call_evidence(chain) else 'unresolved',
        }
        stop = _value(chain, 'stop_boundary')
        if operation == 'local_sdk_configuration':
            stop = stop or 'local_sdk_configuration_is_not_network_send'
        elif operation == 'request_preparation':
            stop = ';'.join(dict.fromkeys(x for x in (stop, 'request_execution_not_recovered') if x))
        elif operation == 'request_api_invocation':
            stop = ';'.join(dict.fromkeys(x for x in (stop, 'retrofit_call_execution_not_recovered') if x))
        elif operation == 'unresolved':
            stop = stop or 'concrete_network_call_not_recovered'
        elif destination['destination'] == 'unresolved':
            stop = ';'.join(dict.fromkeys(x for x in (stop, 'destination_not_bound_to_callsite') if x))
        if sdk:
            stop = ';'.join(dict.fromkeys(x for x in (stop, 'sdk_route_and_remote_delivery_not_visible') if x))

        scope = _code_scope(chain)
        app_owned = int(operation not in {'unresolved', 'local_sdk_configuration'}
                        and scope['code_ownership_status'] == 'application_owned')
        payload_facts = _payload_origin_facts(chain)
        facts = _communication_facts({**chain, **payload_facts}, operation, destination)
        # Caller-provided non-fraud roles are retained only with explicit role
        # evidence.  Neither a malicious label nor an SDK name is business proof.
        business_role = _value(chain, 'business_role')
        role_evidence = _value(chain, 'business_role_evidence')
        if business_role not in {'telemetry', 'diagnostics', 'authentication', 'session_setup', 'service_request'} or not role_evidence:
            business_role = 'unresolved'
        row = dict(chain)
        row.update(
            direction=direction, communication_operation=operation,
            communication_stage=operation if operation in {
                'session_setup', 'request_execution', 'response_read', 'payload_send',
                'request_preparation', 'request_api_invocation', 'local_sdk_configuration',
            } else 'unresolved',
            **destination, send_api=sink if operation == 'payload_send' else '',
            setup_api=sink if operation == 'session_setup' else '',
            request_api=sink if operation == 'request_execution' else '', observed_api=sink,
            payload_fields=fields if _has_call_evidence(chain) and not (operation == 'request_execution' and _bodyless_okhttp(chain)) else '',
            payload_semantics=_value(chain, 'payload_semantics') if _has_call_evidence(chain) else '',
            payload_scope='session_setup_arguments' if operation == 'session_setup' else (
                'client_visible_payload' if operation == 'payload_send' else (
                    'client_visible_response' if operation == 'response_read' else 'unresolved')),
            wire_serialization=layers['serialization'], wire_encoding=layers['encoding'],
            wire_compression=layers['compression'], wire_crypto=layers['crypto'],
            wire_sink=layers['sink'], wire_layers=_json(layers),
            wire=' -> '.join(f'{name}={layers[name]}' for name in ('serialization', 'encoding', 'compression', 'crypto', 'sink')),
            wire_order_scope='layer_inventory; recovered order remains in transform_chain',
            source_evidence=_json(evidence), claims=_json(_dedup(claims)),
            stop_boundary=stop, behavior_scope=_CLAIM_SCOPE,
            sdk_routing='unknown' if sdk else 'not_applicable',
            transport_route='unknown' if sdk else 'client_visible_transport',
            remote_delivery='unverified', server_forwarding='unresolved_client_side_only',
            app_owned_communication=app_owned, business_role=business_role,
            business_role_unresolved=int(business_role == 'unresolved'),
            business_attribution='app_owned_communication' if app_owned else scope['code_scope'],
            fraud_business_attribution='unresolved',
            bound_parameter_count=len(parameters), **broker_candidate,
            **scope, **payload_facts, **facts,
        )
        out.append(row)
    return out


def communication_summary_rows(rows: Sequence[dict]) -> List[dict]:
    """Count occurrence-level recovery by category and route without accuracy claims."""
    groups = {}
    for row in rows:
        scopes = (
            ('all', 'all'), ('category', _value(row, 'category') or 'unknown'),
            ('technical_route', _value(row, 'technical_route') or 'unresolved'),
        )
        for scope, value in scopes:
            key = (_value(row, 'set_name'), scope, value)
            group = groups.setdefault(key, {'samples': set(), 'rows': []})
            group['samples'].add(_value(row, 'sample_id'))
            group['rows'].append(row)
    out = []
    for (set_name, scope, value), group in sorted(groups.items()):
        members = group['rows']
        directions = Counter(_value(r, 'direction') for r in members)
        resolutions = Counter(_value(r, 'destination_resolution') for r in members)
        out.append({
            'set_name': set_name, 'scope': scope, 'scope_value': value,
            'sample_count': len(group['samples']), 'communication_relation_count': len(members),
            'session_setup_count': directions['session_setup'],
            'request_execution_count': sum(_value(r, 'communication_operation') == 'request_execution' for r in members),
            'response_read_count': sum(_value(r, 'communication_operation') == 'response_read' for r in members),
            'request_preparation_count': sum(_value(r, 'communication_operation') == 'request_preparation' for r in members),
            'request_api_invocation_count': sum(_value(r, 'communication_operation') == 'request_api_invocation' for r in members),
            'client_to_service_count': directions['client_to_service'],
            'service_to_client_count': directions['service_to_client'],
            'client_to_peer_via_sdk_count': directions['client_to_peer_via_sdk'],
            'unresolved_direction_count': directions['unresolved'],
            'chain_bound_endpoint_count': resolutions['chain_bound_endpoint'],
            'fixed_parameter_destination_count': resolutions['fixed_parameter'],
            'fixed_logical_selector_count': resolutions['fixed_logical_selector'],
            'symbolic_parameter_destination_count': resolutions['symbolic_parameter'],
            'unresolved_destination_count': sum(_value(r, 'destination') == 'unresolved' for r in members),
            'sdk_routing_unknown_count': sum(_value(r, 'sdk_routing') == 'unknown' for r in members),
            'app_owned_communication_count': sum(_value(r, 'app_owned_communication') == '1' for r in members),
            'canonical_third_party_count': sum(_value(r, 'code_scope') == 'canonical_third_party' for r in members),
            'recognized_third_party_count': sum(_value(r, 'code_scope') == 'recognized_third_party' for r in members),
            'application_scope_candidate_count': sum(_value(r, 'code_scope') == 'application_scope_candidate' for r in members),
            'unresolved_code_scope_count': sum(_value(r, 'code_scope') == 'unresolved' for r in members),
            'business_role_unresolved_count': sum(_value(r, 'business_role_unresolved') == '1' for r in members),
            'behavior_scope': _CLAIM_SCOPE,
            'claim_boundary': 'static client recovery coverage; remote delivery/server forwarding and fraud business role are not inferred',
        })
    return out

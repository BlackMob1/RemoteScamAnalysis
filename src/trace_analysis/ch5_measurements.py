"""Reader-facing measurements of distinct client communication questions.

Each fact has its own denominator. These counts describe source evidence, not
runtime reachability, business attribution, successful delivery or precision.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Mapping, Sequence


_LIBRARY_SCOPES = {'canonical_third_party', 'recognized_third_party'}
_SESSION_ROLES = {'room', 'channel', 'peer', 'topic', 'session'}
_ORIGINS = {'user_input', 'static_or_config', 'network_response',
            'local_persisted', 'generated', 'system_or_device'}
_COUNTS = (
    'request_execution_count', 'session_setup_count', 'send_api_count',
    'send_value_binding_count', 'local_message_structure_count',
    'send_field_origins_resolved_count', 'send_scalar_origin_resolved_count', 'send_nonconstant_origin_count',
    'request_target_bound_count', 'send_target_bound_count',
    'session_selector_count', 'session_selector_origin_resolved_count',
    'session_selector_handoff_count', 'session_selector_mixed_origin_count',
    'mqtt_topic_parameter_count', 'mqtt_topic_origin_resolved_count',
    'mqtt_topic_static_count', 'mqtt_topic_user_input_count',
    'mqtt_publish_broker_setup_candidate_count',
    'user_input_connection_parameter_count', 'configured_connection_parameter_count',
    'response_connection_parameter_count', 'persisted_connection_parameter_count',
    'receive_callback_count', 'receive_registration_verified_count',
    'receive_control_action_bound_count', 'native_value_handoff_count',
    'known_library_relation_count',
)


def _number(row: Mapping, key: str) -> int:
    try:
        return int(row.get(key, 0) or 0)
    except (ValueError, TypeError):
        return 0


def communication_measurement_row(sample_id, set_name, category, technical_route,
                                  relations: Sequence[dict], parameters: Sequence[dict],
                                  received: Sequence[dict], native_boundaries: Sequence[dict] = ()):
    counts = {key: 0 for key in _COUNTS}
    candidates = [r for r in relations if r.get('code_scope') not in _LIBRARY_SCOPES]
    counts['known_library_relation_count'] = len(relations) - len(candidates)
    call_scopes = {(r.get('relative_path'), str(r.get('line')), r.get('network_sink')):
                   r.get('code_scope') for r in relations}
    for row in candidates:
        operation = row.get('communication_operation', row.get('communication_stage'))
        target_bound = (row.get('destination_role') == 'server' and
                        row.get('destination_resolution') in {'chain_bound_endpoint', 'fixed_parameter'})
        if operation == 'request_execution':
            counts['request_execution_count'] += 1
        elif operation == 'session_setup':
            counts['session_setup_count'] += 1
        elif operation == 'payload_send':
            counts['send_api_count'] += 1
            if row.get('evidence_level') in {'bound_flow', 'complete_chain'} and str(row.get('payload_source') or '').strip():
                counts['send_value_binding_count'] += 1
            # Construction and original-source completeness are distinct facts.
            counts['local_message_structure_count'] += int(_number(row, 'local_schema_construction') == 1)
            counts['send_field_origins_resolved_count'] += int(_number(row, 'field_origins_complete') == 1)
            scalar_known = _number(row, 'payload_value_origin_resolved') == 1
            counts['send_scalar_origin_resolved_count'] += int(scalar_known)
            counts['send_nonconstant_origin_count'] += int(_number(row, 'nonconstant_field_origin_count') > 0 or (
                scalar_known and row.get('source_type') in _ORIGINS - {'static_or_config'}))
            counts['send_target_bound_count'] += int(target_bound)
        if operation in {'request_execution', 'payload_send', 'session_setup'}:
            counts['request_target_bound_count'] += int(target_bound)
        counts['mqtt_publish_broker_setup_candidate_count'] += int(
            row.get('mqtt_broker_binding_state') == 'same_receiver_single_setup_candidate')
    for row in parameters:
        key = (row.get('relative_path'), str(row.get('line')), row.get('network_sink'))
        if call_scopes.get(key) in _LIBRARY_SCOPES:
            continue
        scope = str(row.get('parameter_scope') or '')
        if scope not in {'connection_setup', 'connection_or_send_boundary'}:
            if not (scope == 'payload_send' and row.get('transport') == 'MQTT'
                    and row.get('parameter_role') == 'topic'):
                continue
        origin, role = row.get('source_type'), row.get('parameter_role')
        if scope == 'payload_send' and row.get('transport') == 'MQTT' and role == 'topic':
            if str(row.get('parameter_expression') or '').strip():
                counts['mqtt_topic_parameter_count'] += 1
                resolved = origin in _ORIGINS
                counts['mqtt_topic_origin_resolved_count'] += int(resolved)
                counts['mqtt_topic_static_count'] += int(resolved and origin == 'static_or_config')
                counts['mqtt_topic_user_input_count'] += int(resolved and origin == 'user_input')
            continue
        if role in _SESSION_ROLES and str(row.get('parameter_expression') or '').strip():
            counts['session_selector_count'] += 1
            counts['session_selector_origin_resolved_count'] += int(origin in _ORIGINS)
            counts['session_selector_handoff_count'] += int(origin == 'component_handoff')
            counts['session_selector_mixed_origin_count'] += int(origin == 'mixed')
        for kind, key in (
            ('user_input', 'user_input_connection_parameter_count'),
            ('static_or_config', 'configured_connection_parameter_count'),
            ('network_response', 'response_connection_parameter_count'),
            ('local_persisted', 'persisted_connection_parameter_count'),
        ):
            counts[key] += int(origin == kind)
    counts['receive_callback_count'] = len(received)
    for row in received:
        # Currently receive analysis explicitly exports unverified. Future
        # proof must use these exact statuses rather than any nonempty string.
        registered = row.get('callback_registration') == 'same_listener_instance_registered'
        counts['receive_registration_verified_count'] += int(registered)
        counts['receive_control_action_bound_count'] += int(registered and row.get('control_action') not in {None, '', 'unknown'} and row.get('message_to_action_binding') == 'bound')
    counts['native_value_handoff_count'] = sum(_number(r, 'value_bound') == 1 for r in native_boundaries)
    return {'sample_id': sample_id, 'set_name': set_name, 'category': category,
            'technical_route': technical_route, **counts,
            'claim_boundary': 'client source evidence; candidate scope is not proven app ownership; no runtime reachability, business role, delivery, precision or recall inferred'}


def communication_measurement_summary(rows: Sequence[dict]):
    groups = defaultdict(list)
    for row in rows:
        for scope, value in [('all', 'all'), ('category', row.get('category', '')),
                             ('technical_route', row.get('technical_route', ''))]:
            groups[(row.get('set_name', ''), scope, value)].append(row)
    result = []
    for (set_name, scope, value), members in sorted(groups.items()):
        summary = {'set_name': set_name, 'scope': scope, 'scope_value': value,
                   'sample_count': len({r.get('sample_id') for r in members})}
        for key in _COUNTS:
            ids = {r.get('sample_id') for r in members if _number(r, key) > 0}
            summary[key.replace('_count', '_sample_count')] = len(ids)
            summary[key.replace('_count', '_row_count')] = sum(_number(r, key) for r in members)
        summary['claim_boundary'] = 'task-specific source recovery counts; no common success score or accuracy inferred'
        result.append(summary)
    return result

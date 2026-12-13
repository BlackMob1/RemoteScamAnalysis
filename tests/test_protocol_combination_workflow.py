from trace_analysis.pipeline import (
    _protocol_combination_summary,
    _protocol_evidence_row,
    _topology,
)


def _protocols(**values):
    base = {
        'http': 0, 'mqtt': 0, 'websocket': 0, 'socket': 0,
        'trtc': 0, 'agora': 0, 'nertc': 0, 'zego': 0,
        'webrtc': 0, 'device_discovery': 0, 'relay': 0,
    }
    base.update(values)
    return base


def _http_send(*, scope='application_scope_candidate', level='bound_flow', role='server', destination='https://service.example/api', resolution='chain_bound_endpoint'):
    return {
        'transport': 'HTTP',
        'communication_operation': 'payload_send',
        'code_scope': scope,
        'evidence_level': level,
        'destination_role': role,
        'destination': destination,
        'destination_resolution': resolution,
        'network_sink': 'OkHttp Request.Builder.post -> enqueue',
        'relative_path': 'sources/org/example/client/RemoteApi.java',
    }


def test_connection_linked_http_is_candidate_not_core_workflow_protocol():
    protocols = _protocols(http=1, trtc=1)
    relations = [
        # A network-library payload send with no bound remote target remains auxiliary.
        _http_send(role='unresolved', destination='unresolved'),
        # A linked third-party endpoint is also only an endpoint candidate.
        _http_send(scope='canonical_third_party'),
    ]
    meeting = [{
        'confirmed': 1,
        'path_type': 'rtc_join:room_or_channel',
        'sink': 'TRTCCloud.enterRoom(params, 0)',
        'path': 'roomId -> enterRoom',
        'file': 'sources/org/example/client/MeetingActivity.java',
    }]
    endpoints = [{
        'scheme': 'https', 'connection_linked': 1,
        'file': 'sources/com/vendor/telemetry/Reporter.java',
    }]

    row = _protocol_evidence_row(
        'fixture', 'malicious', 'meeting', protocols, [], meeting, [], [],
        endpoints, 'TRTC/TXLiteAV', relations,
    )

    assert row['protocol_combination_present'] == 'http;trtc'
    assert row['protocol_combination_endpoint_candidates'] == 'http'
    assert row['protocol_combination_confirmed'] == 'trtc'
    assert row['protocol_combination_workflow_confirmed'] == 'trtc'
    topology = _topology(row)
    assert topology['topology'] == 'RTC-session'
    assert topology['candidate_topology'] == 'mixed'


def test_app_scope_candidate_payload_and_mqtt_source_flow_form_workflow_combination():
    protocols = _protocols(http=1, mqtt=1)
    relations = [_http_send()]
    strict = [{
        'protocol': 'mqtt_publish',
        'file': 'sources/org/example/client/RelayService.java',
        'evidence_level': 'strict_source_to_sink',
    }]

    row = _protocol_evidence_row(
        'fixture', 'malicious', 'nfc', protocols, strict, [], [], [], [],
        'Custom NFC network-capable candidate', relations,
    )

    assert row['http_confirmed'] == 1
    assert row['mqtt_confirmed'] == 1
    assert row['protocol_combination_workflow_confirmed'] == 'http;mqtt'
    assert row['protocol_combination_endpoint_candidates'] == ''


def test_application_owned_scope_alone_and_non_send_operations_do_not_confirm_mix():
    protocols = _protocols(http=1, mqtt=1)
    relation = _http_send(scope='application_owned', level='reachable_use')
    relation['communication_operation'] = 'response_read'

    row = _protocol_evidence_row(
        'fixture', 'malicious', 'meeting', protocols, [], [], [], [], [],
        'unresolved', [relation],
    )

    assert row['protocol_combination_confirmed'] == ''
    assert row['http_confirmed'] == 0
    summary = _protocol_combination_summary([row])[0]
    assert summary['protocol_combination_present'] == 'http;mqtt'
    assert summary['protocol_combination_workflow_confirmed'] == ''
    assert 'endpoint_candidates=' in summary['claim_boundary']


def test_symbolic_url_parameter_is_not_a_confirmed_remote_destination():
    protocols = _protocols(http=1, trtc=1)
    relation = _http_send(destination='str', resolution='symbolic_parameter')
    meeting = [{
        'confirmed': 1,
        'path_type': 'rtc_join:room_or_channel',
        'sink': 'TRTCCloud.enterRoom(params, 0)',
        'path': 'roomId -> enterRoom',
        'file': 'sources/org/example/client/MeetingActivity.java',
    }]

    row = _protocol_evidence_row(
        'fixture', 'malicious', 'meeting', protocols, [], meeting, [], [], [],
        'TRTC/TXLiteAV', [relation],
    )

    assert row['http_confirmed'] == 0
    assert row['protocol_combination_workflow_confirmed'] == 'trtc'


def test_fixed_remote_parameter_can_confirm_application_protocol():
    row = _protocol_evidence_row(
        'fixture', 'malicious', 'meeting', _protocols(http=1), [], [], [], [], [],
        'unresolved', [_http_send(destination='api.example', resolution='fixed_parameter')],
    )

    assert row['http_confirmed'] == 1

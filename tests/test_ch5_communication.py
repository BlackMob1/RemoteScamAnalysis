import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import message_chain_rows
from trace_analysis.ch5_communication import communication_relation_rows, communication_summary_rows
from trace_analysis.ch5_analysis import analyze_communication


def chain(**changes):
    row = {
        'sample_id': 's', 'set_name': 'malicious', 'category': 'meeting',
        'technical_route': 'Custom', 'transport': 'HTTP',
        'network_sink': 'OkHttpClient.newCall -> execute',
        'endpoint_if_available': 'https://app.example/submit',
        'schema_fields': 'uid;command', 'payload_semantics': 'user;control',
        'serializer': 'JSONObject.toString', 'encoding': 'getBytes(UTF-8)',
        'compression': '', 'crypto': '',
        'transform_chain': 'JSONObject.toString -> getBytes -> HTTP POST',
        'evidence_level': 'complete_chain', 'recovery_depth': 'L5',
        'relative_path': 'sources/app/A.java', 'line': 10,
        'artifact_provenance': 'decompiled_source', 'stop_boundary': '',
        'evidence': 'client.newCall(request).execute();',
    }
    row.update(changes)
    return row


def parameter(base, role, expression, fixed_value='', **changes):
    row = {key: base[key] for key in ('sample_id', 'relative_path', 'line', 'network_sink')}
    row.update(parameter_role=role, parameter_expression=expression,
               is_fixed=int(bool(fixed_value)), fixed_value=fixed_value,
               provenance_evidence=json.dumps([{
                   'relative_path': base['relative_path'], 'line': base['line'],
                   'expression': expression, 'rule': 'actual_call_argument',
               }]))
    row.update(changes)
    return row


class Ch5CommunicationTests(unittest.TestCase):
    def test_http_relation_keeps_wire_and_auditable_evidence(self):
        source = chain(claims=[{'claim': 'bound_payload', 'line': 9}],
                       source_evidence=[{'relative_path': 'sources/app/A.java', 'line': 9}])
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['direction'], 'client_to_service')
        self.assertEqual(row['destination'], 'https://app.example/submit')
        self.assertEqual(row['destination_role'], 'server')
        self.assertEqual(row['payload_fields'], 'uid;command')
        self.assertEqual(row['wire_serialization'], 'JSONObject.toString')
        self.assertEqual(row['wire_compression'], 'unknown')
        self.assertEqual(row['wire_crypto'], 'unknown')
        self.assertEqual(row['transform_chain'], source['transform_chain'])
        self.assertIn({'claim': 'bound_payload', 'line': 9}, json.loads(row['claims']))
        self.assertTrue(any(e.get('line') == 10 for e in json.loads(row['source_evidence'])))
        self.assertEqual(row['behavior_scope'], 'client-side encoded semantics')
        self.assertEqual(row['server_forwarding'], 'unresolved_client_side_only')
        self.assertEqual(row['remote_delivery'], 'unverified')
        self.assertNotIn('direction', source)

    def test_mqtt_broker_is_linked_to_topic_without_conflating_the_two(self):
        publish = chain(transport='MQTT', network_sink='MQTT.publish', endpoint_if_available='',
                        schema_fields='', payload_semantics='', evidence_level='bound_flow',
                        connection_instance_expression='client', connection_instance_owner='A',
                        connection_instance_scope='field_candidate', connection_instance_method='publish')
        connect = chain(transport='MQTT', network_sink='MQTT.connect', line=4,
                        endpoint_if_available='', connection_instance_expression='this.client',
                        connection_instance_owner='A', connection_instance_scope='field_candidate',
                        connection_instance_method='connect')
        parameters = [
            parameter(publish, 'topic', 'room/7', 'room/7', transport='MQTT'),
            parameter(connect, 'server', 'brokerUrl', 'tcp://broker.example:1883', transport='MQTT',
                      connection_instance_expression='client', connection_instance_owner='A',
                      connection_instance_scope='field_candidate', connection_instance_method='connect'),
        ]
        row = communication_relation_rows([publish, connect], parameters)[0]
        self.assertEqual(row['destination_role'], 'topic')
        self.assertEqual(row['destination'], 'room/7')
        self.assertEqual(row['mqtt_broker_target_value'], 'tcp://broker.example:1883')
        self.assertEqual(row['mqtt_broker_binding_state'], 'same_receiver_single_setup_candidate')
        self.assertIn('candidate', row['mqtt_broker_binding_state'])

    def test_mqtt_broker_candidate_requires_same_source_file_and_unique_setup(self):
        publish = chain(transport='MQTT', network_sink='MQTT.publish', endpoint_if_available='',
                        connection_instance_expression='client', connection_instance_owner='A',
                        connection_instance_scope='field_candidate', connection_instance_method='publish')
        setup = parameter(chain(transport='MQTT', network_sink='MQTT.connect', line=4), 'server', 'url', 'tcp://x')
        setup.update(transport='MQTT', connection_instance_expression='client', connection_instance_owner='A',
                     connection_instance_scope='field_candidate', connection_instance_method='connect')
        wrong_file = dict(setup, relative_path='sources/other/B.java')
        row = communication_relation_rows([publish], [wrong_file])[0]
        self.assertEqual(row['mqtt_broker_binding_state'], 'unresolved')

    def test_mqtt_android_broker_topic_and_body_are_recovered_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);path=root/'sources/app/A.java';path.parent.mkdir(parents=True)
            path.write_text('''package app;
import org.eclipse.paho.android.service.MqttAndroidClient;
import org.eclipse.paho.client.mqttv3.MqttConnectOptions;
class A { void send(android.content.Context context,String payload) {
 MqttAndroidClient client=new MqttAndroidClient(context,"tcp://broker.example:1883","client-7");
 client.connect(new MqttConnectOptions());
 client.publish("room/7",payload);
} }''')
            report=analyze_communication('s','test','nfc',root,'NFC')
            connect=next(r for r in report['message_chains'] if r['network_sink']=='MQTT.connect')
            self.assertEqual(connect['endpoint_if_available'],'tcp://broker.example:1883')
            params=report['connection_parameters']
            server=next(r for r in params if r['network_sink']=='MQTT.connect' and r['parameter_role']=='server')
            self.assertEqual(server['fixed_value'],'"tcp://broker.example:1883"')
            relation=next(r for r in report['communication_relations'] if r['network_sink']=='MQTT.publish')
            self.assertEqual(relation['destination_role'],'topic')
            self.assertEqual(relation['destination'],'"room/7"')
            self.assertEqual(relation['mqtt_broker_target_value'],'"tcp://broker.example:1883"')
            self.assertEqual(relation['mqtt_broker_binding_state'],'same_receiver_single_setup_candidate')
            self.assertEqual(report['communication_measurement']['mqtt_topic_static_count'],1)

    def test_http_response_access_is_not_counted_as_client_payload_send(self):
        source = chain(network_sink='HttpURLConnection.getInputStream',
                       transport='HTTP', endpoint_if_available='https://app.example/check',
                       schema_fields='', evidence_level='reachable_use',
                       recovery_depth='L2', stop_boundary='request_response_boundary')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'response_read')
        self.assertEqual(row['communication_stage'], 'response_read')
        self.assertEqual(row['direction'], 'service_to_client')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['payload_scope'], 'client_visible_response')

    def test_http_url_connection_connect_is_request_execution_not_body_send(self):
        source = chain(network_sink='HttpURLConnection.connect', transport='HTTP',
                       schema_fields='', evidence_level='bound_flow',
                       recovery_depth='L2')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'request_execution')
        self.assertEqual(row['direction'], 'client_to_service')
        self.assertEqual(row['request_api'], 'HttpURLConnection.connect')
        self.assertEqual(row['send_api'], '')

    def test_http_output_stream_write_is_an_outbound_payload_send(self):
        source = chain(network_sink='HttpURLConnection.getOutputStream -> OutputStream.write',
                       transport='HTTP')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'payload_send')
        self.assertEqual(row['direction'], 'client_to_service')
        self.assertEqual(row['send_api'], source['network_sink'])

    def test_unexecuted_okhttp_call_is_request_preparation(self):
        source = chain(network_sink='OkHttpClient.newCall',
                       stop_boundary='network_execution_not_visible',
                       evidence='Call call=client.newCall(request);')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'request_preparation')
        self.assertEqual(row['direction'], 'unresolved')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['destination'], 'https://app.example/submit')
        self.assertEqual(row['remote_delivery'], 'unverified')
        self.assertIn('request_execution_not_recovered', row['stop_boundary'])

    def _real_http_rows(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''package app;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.MediaType;
import org.json.JSONObject;
class A {
  OkHttpClient client = new OkHttpClient();
  void lookup() throws Exception {
    Request request = new Request.Builder().url("https://app.example/lookup?room=7").header("Authorization", "fixed-header").get().build();
    client.newCall(request).execute();
  }
  void prepare() {
    Request request = new Request.Builder().url("https://app.example/ready").head().build();
    client.newCall(request);
  }
  void post() throws Exception {
    JSONObject body = new JSONObject();
    body.put("Authorization", "body-value");
    Request request = new Request.Builder().url("https://app.example/post").header("Authorization", "header-value").post(RequestBody.create(MediaType.parse("application/json"), body.toString())).build();
    client.newCall(request).execute();
  }
}''')
        chains = message_chain_rows('s', 'malicious', 'meeting', root, 'Custom')
        return chains

    def test_real_get_execution_keeps_target_query_and_header_without_payload_claim(self):
        rows = communication_relation_rows(self._real_http_rows())
        row = next(r for r in rows if 'Builder.get' in r['network_sink'] and 'execute' in r['network_sink'])
        self.assertEqual(row['communication_operation'], 'request_execution')
        self.assertEqual(row['destination'], 'https://app.example/lookup?room=7')
        self.assertIn('Authorization', row['request_fields'])
        self.assertIn('room', row['request_fields'])
        self.assertEqual(row['payload_fields'], '')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['request_body_fact'], 'no_body_bound_to_request')
        self.assertEqual(row['visible_data_fields'], '')
        self.assertEqual(row['runtime_reachability'], 'unverified')

    def test_real_unexecuted_head_is_not_promoted_to_request_execution(self):
        rows = communication_relation_rows(self._real_http_rows())
        row = next(r for r in rows if 'Builder.head' in r['network_sink'])
        self.assertEqual(row['communication_operation'], 'request_preparation')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['request_api'], '')
        self.assertEqual(row['destination'], 'https://app.example/ready')

    def test_delete_with_body_is_not_discarded_as_bodyless(self):
        row = communication_relation_rows([chain(network_sink='OkHttp Request.Builder.delete -> OkHttpClient.newCall -> execute',
                                                stop_boundary='schema_not_visible', payload_source='payload')])[0]
        self.assertEqual(row['communication_operation'], 'payload_send')
        self.assertNotEqual(row['request_body_fact'], 'no_body_bound_to_request')

    def test_explicit_bodyless_head_delete_execution_and_boundary_matching(self):
        for method in ('head', 'delete'):
            source = chain(network_sink=f'OkHttp Request.Builder.{method} -> OkHttpClient.newCall -> enqueue',
                           stop_boundary='bodyless_request_or_payload_not_visible;source_not_recovered')
            self.assertEqual(communication_relation_rows([source])[0]['communication_operation'], 'request_execution')
            source['stop_boundary'] = 'not_bodyless_request_or_payload_not_visible'
            self.assertEqual(communication_relation_rows([source])[0]['communication_operation'], 'payload_send')

    def test_body_field_named_authorization_is_not_guessed_to_be_an_http_header(self):
        source = next(r for r in self._real_http_rows() if 'Builder.post' in r['network_sink'])
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'payload_send')
        self.assertEqual(row['visible_data_fields'], 'Authorization')
        self.assertEqual(row['visible_data_field_status'], 'explicit_body_fields')
        legacy = {key: value for key, value in source.items() if key != 'body_field_bindings_json'}
        row = communication_relation_rows([legacy])[0]
        self.assertEqual(row['visible_data_field_status'], 'body_and_headers_not_separated')
        self.assertEqual(row['visible_data_fields'], '')

    def test_bodyless_status_and_http_method_do_not_execute_a_prepared_call(self):
        source = chain(network_sink='OkHttpClient.newCall', http_method='HEAD',
                       request_body_status='bodyless', stop_boundary='network_execution_not_visible')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'request_preparation')
        source['network_sink'] += ' -> execute'
        self.assertEqual(communication_relation_rows([source])[0]['communication_operation'], 'request_execution')
        source['request_body_status'] = 'present'
        source['stop_boundary'] = 'bodyless_request_or_payload_not_visible'
        self.assertEqual(communication_relation_rows([source])[0]['communication_operation'], 'payload_send')

    def test_replayed_bodyless_relation_replaces_old_generated_send_claim(self):
        old = chain(network_sink='OkHttp Request.Builder.get -> OkHttpClient.newCall -> execute',
                    request_body_status='bodyless', claims=[
                        {'claim': 'observed_client_operation', 'value': 'payload_send'},
                        {'claim': 'destination_bound_to_callsite', 'value': 'https://stale.example/'},
                        {'claim': 'bound_payload', 'line': 9},
                    ])
        row = communication_relation_rows([old])[0]
        claims = json.loads(row['claims'])
        self.assertEqual([item['value'] for item in claims if item.get('claim') == 'observed_client_operation'],
                         ['request_execution'])
        self.assertEqual([item['value'] for item in claims if item.get('claim') == 'destination_bound_to_callsite'],
                         ['https://app.example/submit'])
        self.assertIn({'claim': 'bound_payload', 'line': 9}, claims)

    def test_complete_and_l5_labels_do_not_establish_original_source_completeness(self):
        source = chain(evidence_level='complete_chain', recovery_depth='L5', source_type='static_or_config',
                       stop_boundary='source_not_recovered')
        row = communication_relation_rows([source])[0]
        self.assertIn('have not been supplied', row['source_origin_fact'])
        self.assertEqual(row['runtime_reachability'], 'unverified')

    def test_explicit_provenance_facts_are_preserved_and_limited_to_reported_values(self):
        facts = dict(field_origin_count=2, field_origin_resolved_count=2, field_origins_complete=1,
                     nonconstant_field_origin_count=1, local_schema_construction=1)
        row = communication_relation_rows([chain(transport='WebSocket', network_sink='WebSocket.send', **facts)])[0]
        for key, value in facts.items():
            self.assertEqual(row[key], value)
        self.assertIn('all 2 reported field values', row['source_origin_fact'])
        self.assertIn('full payload coverage is not established', row['source_origin_fact'])
        row = communication_relation_rows([chain(transport='WebSocket', network_sink='WebSocket.send',
                                                 **{**facts, 'field_origin_resolved_count': 1})])[0]
        self.assertIn('1 of 2', row['source_origin_fact'])

    def test_body_scoped_facts_are_retained_and_header_facts_do_not_override_them(self):
        facts = dict(field_origin_count=1, field_origin_resolved_count=0, field_origins_complete=0,
                     nonconstant_field_origin_count=0, local_schema_construction=1)
        source = chain(body_field_bindings_json='[["token", "unknownToken()"]]',
                       header_field_bindings_json='[["Authorization", "\\\"fixed\\\""]]',
                       field_origin_scope='request_body_fields', request_body_status='present',
                       field_sources_json='[{"field":"Authorization","source_type":"static_or_config"}]',
                       **facts)
        row = communication_relation_rows([source])[0]
        for key, value in facts.items():
            self.assertEqual(row[key], value)
        self.assertEqual(row['visible_data_fields'], 'token')
        self.assertIn('0 of 1', row['source_origin_fact'])
        source.update(field_origin_resolved_count=1, field_origins_complete=1,
                      nonconstant_field_origin_count=1,
                      field_sources_json='[{"field":"Authorization","source_type":"unknown"}]')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['field_origins_complete'], 1)
        self.assertEqual(row['nonconstant_field_origin_count'], 1)

    def test_fixed_header_facts_do_not_create_body_source_or_local_body_construction(self):
        source = chain(network_sink='OkHttp Request.Builder.get -> OkHttpClient.newCall -> execute',
                       request_body_status='bodyless', schema_fields='Authorization;room',
                       body_field_bindings_json='[]', field_origin_scope='request_body_fields',
                       field_origin_count=0, field_origin_resolved_count=0, field_origins_complete=0,
                       nonconstant_field_origin_count=0, local_schema_construction=1,
                       header_field_bindings_json='[["Authorization", "\\\"fixed\\\""]]',
                       field_sources_json='[{"field":"Authorization","source_type":"static_or_config"}]')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['local_schema_construction'], 0)
        self.assertEqual(row['field_origins_complete'], 0)
        self.assertEqual(row['visible_data_fields'], '')
        self.assertIn('Authorization', row['request_fields'])
        self.assertEqual(row['communication_operation'], 'request_execution')

    def test_legacy_mixed_origin_counts_are_auditable_but_not_body_source_proof(self):
        facts = dict(field_origin_count=2, field_origin_resolved_count=2, field_origins_complete=1,
                     nonconstant_field_origin_count=1, local_schema_construction=1)
        for body_metadata in ({}, {'body_field_bindings_json': '[["token", "unknownToken()"]]'}):
            source = chain(field_origin_scope='reported_payload_fields', **facts, **body_metadata)
            row = communication_relation_rows([source])[0]
            self.assertEqual(row['field_origin_scope'], 'http_body_origins_not_separated')
            for key in facts:
                self.assertEqual(row[key], 0)
                self.assertEqual(json.loads(row['unscoped_field_facts_json'])[key], facts[key])
            self.assertIn('body-source completeness remains unresolved', row['source_origin_fact'])

    def test_direct_http_output_origin_facts_are_not_lost_as_mixed_request_fields(self):
        source = chain(network_sink='HttpURLConnection.getOutputStream -> OutputStream.write',
                       field_origin_scope='reported_payload_fields', field_origin_count=1,
                       field_origin_resolved_count=1, field_origins_complete=1,
                       nonconstant_field_origin_count=1, local_schema_construction=1)
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['field_origins_complete'], 1)
        self.assertEqual(row['local_schema_construction'], 1)

    def test_retrofit_api_invocation_does_not_claim_request_execution(self):
        source = chain(network_sink='Retrofit Api.join', transport='HTTP',
                       evidence='api.join(request);')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'request_api_invocation')
        self.assertEqual(row['direction'], 'unresolved')
        self.assertEqual(row['send_api'], '')
        self.assertIn('retrofit_call_execution_not_recovered', row['stop_boundary'])

    def test_http_response_and_send_counts_are_separate(self):
        outgoing = chain(line=10)
        response = chain(line=11, network_sink='HttpURLConnection.getResponseCode',
                         evidence_level='reachable_use', recovery_depth='L2')
        summary = communication_summary_rows(communication_relation_rows([outgoing, response]))
        row = next(r for r in summary if r['scope'] == 'all')
        self.assertEqual(row['client_to_service_count'], 1)
        self.assertEqual(row['service_to_client_count'], 1)
        self.assertEqual(row['response_read_count'], 1)
        self.assertEqual(row['request_execution_count'], 0)

    def test_endpoint_from_another_request_is_not_borrowed(self):
        first = chain()
        second = chain(network_sink='WebSocket.send', transport='WebSocket',
                       endpoint_if_available='', line=25)
        rows = communication_relation_rows([first, second])
        self.assertEqual(rows[0]['destination'], first['endpoint_if_available'])
        self.assertEqual(rows[1]['destination'], 'unresolved')
        self.assertIn('destination_not_bound_to_callsite', rows[1]['stop_boundary'])

    def test_same_sample_different_callsite_does_not_supply_room(self):
        join = chain(network_sink='joinChannel', transport='RTC',
                     endpoint_if_available='', line=40)
        send = chain(network_sink='sendStreamMessage', transport='RTC',
                     endpoint_if_available='', line=50)
        parameters = [parameter(join, 'channel', '"fixed-room"', 'fixed-room')]
        rows = communication_relation_rows([join, send], parameters)
        self.assertEqual(rows[0]['destination'], 'fixed-room')
        self.assertEqual(rows[1]['destination'], 'unresolved')
        self.assertEqual(rows[1]['bound_parameter_count'], 0)

    def test_matching_requires_same_sink_and_path_and_sample(self):
        source = chain(network_sink='joinRoom', transport='RTC', endpoint_if_available='')
        wrong = [
            parameter(source, 'room', '"x"', 'x', network_sink='createRTCRoom'),
            parameter(source, 'room', '"x"', 'x', relative_path='sources/app/B.java'),
            parameter(source, 'room', '"x"', 'x', sample_id='another'),
        ]
        row = communication_relation_rows([source], wrong)[0]
        self.assertEqual(row['destination'], 'unresolved')
        self.assertEqual(row['bound_parameter_count'], 0)

    def test_native_presence_cannot_claim_direction_or_recipient(self):
        source = chain(transport='native/FFI transport boundary',
                       network_sink='native_boundary',
                       artifact_provenance='native_library_inventory',
                       stop_boundary='native_boundary', evidence_level='reachable_use',
                       recovery_depth='L1', relative_path='lib/libwebrtc.so', line=0)
        row = communication_relation_rows([source], [parameter(source, 'peer', '"operator"', 'operator')])[0]
        self.assertEqual(row['direction'], 'unresolved')
        self.assertEqual(row['destination'], 'unresolved')
        self.assertEqual(row['recipient_identity'], 'unknown')
        self.assertEqual(row['payload_fields'], '')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['app_owned_communication'], 0)

    def test_presence_endpoint_and_send_name_are_insufficient(self):
        row = communication_relation_rows([chain(network_sink='WebSocket.send',
                                                transport='WebSocket', evidence_level='presence')])[0]
        self.assertEqual(row['direction'], 'unresolved')
        self.assertEqual(row['destination'], 'unresolved')
        self.assertEqual(row['wire_sink'], 'unresolved')

    def test_sdk_join_is_setup_and_room_is_logical_selector(self):
        source = chain(transport='RTC', network_sink='joinChannel',
                       endpoint_if_available='', evidence_level='bound_flow',
                       serializer='', encoding='', schema_fields='token;channel;uid')
        row = communication_relation_rows([source], [parameter(source, 'channel', '"room-7"', 'room-7')])[0]
        self.assertEqual(row['direction'], 'session_setup')
        self.assertEqual(row['setup_api'], 'joinChannel')
        self.assertEqual(row['send_api'], '')
        self.assertEqual(row['destination'], 'room-7')
        self.assertEqual(row['destination_role'], 'channel')
        self.assertEqual(row['recipient_resolution'], 'logical_selector_only')
        self.assertEqual(row['recipient_identity'], 'unknown')
        self.assertEqual(row['sdk_routing'], 'unknown')
        self.assertEqual(row['payload_scope'], 'session_setup_arguments')

    def test_sdk_send_peer_binding_does_not_claim_relay_or_p2p(self):
        source = chain(transport='RTC', network_sink='sendUserMessage', endpoint_if_available='')
        row = communication_relation_rows([source], [parameter(source, 'peer', '"operator-1"', 'operator-1')])[0]
        self.assertEqual(row['direction'], 'client_to_peer_via_sdk')
        self.assertEqual(row['destination_role'], 'peer')
        self.assertEqual(row['recipient_identity'], 'operator-1')
        self.assertEqual(row['recipient_resolution'], 'logical_peer_identifier')
        self.assertEqual(row['sdk_routing'], 'unknown')
        self.assertEqual(row['transport_route'], 'unknown')
        self.assertEqual(row['server_forwarding'], 'unresolved_client_side_only')

    def test_local_sdp_configuration_is_not_a_send(self):
        for api in ('setLocalDescription', 'setRemoteDescription', 'addIceCandidate', 'createDataChannel'):
            with self.subTest(api=api):
                row = communication_relation_rows([chain(network_sink=api, transport='WebRTC')])[0]
                self.assertEqual(row['direction'], 'unresolved')
                self.assertEqual(row['send_api'], '')
                self.assertEqual(row['communication_operation'], 'local_sdk_configuration')
                self.assertEqual(row['destination'], 'unresolved')

    def test_symbolic_server_binding_remains_runtime_unresolved(self):
        source = chain(network_sink='java.net.Socket.<init>', transport='Socket',
                       endpoint_if_available='', schema_fields='server;port')
        row = communication_relation_rows([source], [parameter(source, 'server', 'hostInput.getText().toString()')])[0]
        self.assertEqual(row['destination_role'], 'server')
        self.assertEqual(row['destination_resolution'], 'symbolic_parameter')
        self.assertEqual(row['recipient_identity'], 'unknown')
        self.assertEqual(row['recipient_resolution'], 'runtime_recipient_unresolved')

    def test_nfc_socket_tls_write_retains_outbound_intent_without_borrowed_target(self):
        source = chain(transport='Socket/TLS', category='nfc',
                       network_sink='ServerConnection.send -> SendThread -> DataOutputStream.write',
                       endpoint_if_available='', serializer='protobuf.toByteArray',
                       encoding='', schema_fields='session;data', payload_semantics='NFC_APDU_or_card_data')
        row = communication_relation_rows([source, chain(line=60)])[0]
        self.assertEqual(row['direction'], 'client_to_service')
        self.assertEqual(row['send_api'], source['network_sink'])
        self.assertEqual(row['destination'], 'unresolved')
        self.assertEqual(row['wire_serialization'], 'protobuf.toByteArray')
        # TLS in a transport label does not prove application payload encryption.
        self.assertEqual(row['wire_crypto'], 'unknown')

    def test_rejected_endpoint_binding_is_not_used(self):
        row = communication_relation_rows([chain(endpoint_binding='context_only')])[0]
        self.assertEqual(row['destination'], 'unresolved')

    def test_same_callsite_ambiguous_parameters_do_not_pick_one(self):
        source = chain(network_sink='joinRoom', transport='RTC', endpoint_if_available='')
        row = communication_relation_rows([source], [
            parameter(source, 'room', '"a"', 'a'), parameter(source, 'room', '"b"', 'b'),
        ])[0]
        self.assertEqual(row['destination'], 'unresolved')
        self.assertEqual(row['destination_resolution'], 'ambiguous_same_callsite_parameters')
        self.assertIn('destination remains unresolved', row['destination_fact'])

    def test_app_source_is_not_evidence_of_fraud_business_role(self):
        row = communication_relation_rows([chain(technical_route='TRTC/TXLiteAV')])[0]
        self.assertEqual(row['app_owned_communication'], 0)
        self.assertEqual(row['code_scope'], 'application_scope_candidate')
        self.assertEqual(row['code_ownership_status'], 'unresolved')
        self.assertEqual(row['business_role_unresolved'], 1)
        self.assertEqual(row['business_role'], 'unresolved')
        self.assertEqual(row['fraud_business_attribution'], 'unresolved')

    def test_telemetry_and_vendor_library_are_not_fraud_business(self):
        telemetry = chain(business_role='telemetry', business_role_evidence='explicit diagnostics upload')
        vendor = chain(relative_path='sources/com/google/firebase/CrashUpload.java')
        rows = communication_relation_rows([telemetry, vendor])
        self.assertEqual(rows[0]['business_role'], 'telemetry')
        self.assertEqual(rows[0]['fraud_business_attribution'], 'unresolved')
        self.assertEqual(rows[1]['app_owned_communication'], 0)
        self.assertEqual(rows[1]['business_role_unresolved'], 1)

    def test_canonical_library_communication_is_retained_but_not_application_owned(self):
        for package in ('com/tencent/bugly', 'cn/bmob/v3', 'com/umeng', 'com/dropbox/core',
                        'com/oney/WebRTCModule', 'com/bumptech/glide'):
            with self.subTest(package=package):
                source = chain(relative_path=f'sources/{package}/Sender.java', app_owned_communication=1,
                               code_ownership_status='application_owned',
                               code_ownership_evidence=[{'relative_path': f'sources/{package}/Sender.java',
                                                        'rule': 'source_project_ownership'}])
                row = communication_relation_rows([source])[0]
                self.assertEqual(row['communication_operation'], 'payload_send')
                self.assertEqual(row['code_scope'], 'canonical_third_party')
                self.assertEqual(row['app_owned_communication'], 0)
                self.assertEqual(row['destination'], source['endpoint_if_available'])

    def test_glide_url_fetcher_is_third_party_not_application_communication(self):
        source = chain(relative_path='sources/com/bumptech/glide/load/data/HttpUrlFetcher.java',
                       network_sink='HttpURLConnection.getInputStream')
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['communication_operation'], 'response_read')
        self.assertEqual(row['code_scope'], 'canonical_third_party')
        self.assertEqual(row['application_scope_candidate'], 0)

    def test_nonlibrary_path_and_old_app_owned_flag_are_only_scope_candidates(self):
        for path in ('sources/app/A.java', 'sources/com/tencent/buglyish/A.java', 'sources/a/b.java'):
            row = communication_relation_rows([chain(relative_path=path, app_owned_communication=1)])[0]
            self.assertEqual(row['code_scope'], 'application_scope_candidate')
            self.assertEqual(row['app_owned_communication'], 0)
            self.assertEqual(row['application_scope_candidate'], 1)

    def test_independent_ownership_evidence_must_match_the_source_file(self):
        source = chain(code_ownership_status='application_owned',
                       code_ownership_evidence=[{'relative_path': 'sources/app/A.java',
                                                'rule': 'independent_application_code_attribution'}])
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['app_owned_communication'], 1)
        self.assertEqual(row['code_scope'], 'application_owned')
        source['code_ownership_evidence'][0]['relative_path'] = 'sources/app/Other.java'
        row = communication_relation_rows([source])[0]
        self.assertEqual(row['app_owned_communication'], 0)
        self.assertEqual(row['code_scope'], 'application_scope_candidate')

    def test_library_candidate_and_unknown_scopes_have_separate_summary_counts(self):
        rows = communication_relation_rows([
            chain(relative_path='sources/com/tencent/bugly/Sender.java'),
            chain(relative_path='sources/app/A.java'),
            chain(relative_path='lib/libwebrtc.so', artifact_provenance='native_library_inventory'),
        ])
        summary = next(r for r in communication_summary_rows(rows) if r['scope'] == 'all')
        self.assertEqual(summary['canonical_third_party_count'], 1)
        self.assertEqual(summary['application_scope_candidate_count'], 1)
        self.assertEqual(summary['unresolved_code_scope_count'], 1)
        self.assertEqual(summary['app_owned_communication_count'], 0)

    def test_summary_counts_callsite_coverage_and_unknowns(self):
        source = chain(network_sink='joinRoom', transport='RTC', endpoint_if_available='')
        rows = communication_relation_rows([chain(), source], [parameter(source, 'room', '"r"', 'r')])
        summary = communication_summary_rows(rows)
        all_rows = [r for r in summary if r['scope'] == 'all']
        self.assertEqual(len(all_rows), 1)
        row = all_rows[0]
        self.assertEqual(row['sample_count'], 1)
        self.assertEqual(row['communication_relation_count'], 2)
        self.assertEqual(row['session_setup_count'], 1)
        self.assertEqual(row['client_to_service_count'], 1)
        self.assertEqual(row['chain_bound_endpoint_count'], 1)
        self.assertEqual(row['fixed_logical_selector_count'], 1)
        self.assertEqual(row['sdk_routing_unknown_count'], 1)
        self.assertIn('server forwarding', row['claim_boundary'])

    def test_empty_inputs(self):
        self.assertEqual(communication_relation_rows([]), [])
        self.assertEqual(communication_summary_rows([]), [])

    def test_real_sink_rows_keep_sdk_join_and_send_separate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / 'sources/app/A.java'
            p.parent.mkdir(parents=True)
            p.write_text('''package app;
import io.agora.rtc2.RtcEngine;
import io.agora.rtc2.ChannelMediaOptions;
class A {
  RtcEngine engine;
  void connect() {
    engine.joinChannel("token", "room-7", 13, new ChannelMediaOptions());
  }
  void emit(byte[] payload) {
    engine.sendStreamMessage(1, payload);
  }
}''')
            chains = message_chain_rows('s', 'malicious', 'meeting', root, 'Agora')
            relations = communication_relation_rows(chains)
            joins = [r for r in relations if r['network_sink'] == 'joinChannel']
            sends = [r for r in relations if r['network_sink'] == 'sendStreamMessage']
            self.assertTrue(joins)
            self.assertTrue(sends)
            self.assertEqual(joins[0]['direction'], 'session_setup')
            self.assertEqual(sends[0]['direction'], 'client_to_peer_via_sdk')
            self.assertEqual(sends[0]['destination'], 'unresolved')
            self.assertEqual(sends[0]['sdk_routing'], 'unknown')


if __name__ == '__main__':
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_analysis import analyze_communication
from trace_analysis.ch5_measurements import communication_measurement_row, communication_measurement_summary


class CommunicationMeasurementTests(unittest.TestCase):
    def analyze(self, body, extra_files=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('package app; import okhttp3.WebSocket; import org.json.JSONObject; import android.widget.EditText; class A { WebSocket ws; ' + body + ' }')
        for relative,source in (extra_files or {}).items():
            target=root/relative;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(source)
        report = analyze_communication('s', 'test', 'meeting', root, 'Custom')
        return report, communication_measurement_row('s', 'test', 'meeting', 'Custom', report['communication_relations'], report['connection_parameters'], report['receive_handlers'])

    def test_visible_structure_does_not_prove_original_parameter_source(self):
        report, measured = self.analyze('void send(String uid) throws Exception { JSONObject j=new JSONObject();j.put("uid",uid);ws.send(j.toString()); }')
        self.assertEqual(measured['local_message_structure_count'], 1)
        self.assertEqual(measured['send_field_origins_resolved_count'], 0)
        chain = next(r for r in report['message_chains'] if r['network_sink'] == 'WebSocket.send')
        self.assertEqual(chain['field_origin_resolved_count'], 0)
        self.assertIn('source_not_recovered', chain['stop_boundary'])

    def test_typed_input_bound_to_stored_field_retains_input_origin(self):
        report, measured = self.analyze('void send(EditText e) throws Exception { String x=e.getText().toString();JSONObject j=new JSONObject();j.put("uid",x);x="later";ws.send(j.toString()); }')
        self.assertEqual(measured['send_field_origins_resolved_count'], 1)
        self.assertEqual(measured['send_nonconstant_origin_count'], 1)
        self.assertEqual(measured['send_target_bound_count'], 0)

    def test_scalar_input_is_not_lost_when_no_message_schema_exists(self):
        report, measured = self.analyze('void send(EditText e) { String x=e.getText().toString();ws.send(x); }')
        chain = next(r for r in report['message_chains'] if r['network_sink'] == 'WebSocket.send')
        self.assertEqual(chain['payload_value_origin_resolved'], 1)
        self.assertEqual(json.loads(chain['payload_value_origin_json'])['source_type'], 'user_input')
        self.assertEqual(measured['local_message_structure_count'], 0)
        self.assertEqual(measured['send_scalar_origin_resolved_count'], 1)
        self.assertEqual(measured['send_nonconstant_origin_count'], 1)

    def test_body_headers_have_separate_original_source_counts(self):
        report, measured = self.analyze('void f(String uid) throws Exception { okhttp3.OkHttpClient c=new okhttp3.OkHttpClient();JSONObject j=new JSONObject();j.put("uid",uid);okhttp3.Request r=new okhttp3.Request.Builder().url("https://real.example/x").header("X-Key","fixed").post(okhttp3.RequestBody.create(okhttp3.MediaType.parse("application/json"),j.toString())).build();c.newCall(r).execute(); }')
        row=next(r for r in report['message_chains'] if 'OkHttpClient.newCall' in r['network_sink'])
        self.assertEqual(row['field_origin_scope'], 'request_body_fields')
        self.assertEqual(row['field_origin_count'], 1)
        self.assertEqual(row['field_origin_resolved_count'], 0)
        relation=next(r for r in report['communication_relations'] if 'OkHttpClient.newCall' in r['network_sink'])
        self.assertEqual(relation['visible_data_fields'], 'uid')
        self.assertEqual(measured['send_field_origins_resolved_count'], 0)

    def test_scalar_source_from_neighbour_is_not_borrowed(self):
        report, measured = self.analyze('void send(EditText e,String remote) { String x=e.getText().toString();ws.send(remote); }')
        row=next(r for r in report['message_chains'] if r['network_sink']=='WebSocket.send')
        self.assertEqual(row['payload_value_origin_resolved'], 0)
        self.assertEqual(measured['send_nonconstant_origin_count'], 0)

    def test_same_header_and_body_name_preserve_separate_read_times(self):
        report, measured = self.analyze('void f(EditText e) throws Exception { okhttp3.OkHttpClient c=new okhttp3.OkHttpClient();String x=e.getText().toString();JSONObject j=new JSONObject();j.put("Authorization",x);x="later-header";okhttp3.Request r=new okhttp3.Request.Builder().url("https://real.example/x").header("Authorization",x).post(okhttp3.RequestBody.create(okhttp3.MediaType.parse("application/json"),j.toString())).build();c.newCall(r).execute(); }')
        row=next(r for r in report['message_chains'] if 'OkHttpClient.newCall' in r['network_sink'])
        self.assertEqual(row['field_origin_count'],1)
        self.assertEqual(row['field_origin_resolved_count'],1)
        self.assertEqual(len(json.loads(row['body_field_sources_json'])),1)
        origins=json.loads(row['field_sources_json'])
        self.assertEqual(origins[0]['source_type'],'user_input')
        self.assertEqual(origins[1]['source_type'],'unknown')
        self.assertEqual(measured['send_field_origins_resolved_count'],1)

    def test_source_assigned_after_put_does_not_supply_stored_field_origin(self):
        report, measured = self.analyze('void send(String x,EditText e) throws Exception { JSONObject j=new JSONObject();j.put("uid",x);x=e.getText().toString();ws.send(j.toString()); }')
        row=next(r for r in report['message_chains'] if r['network_sink']=='WebSocket.send')
        self.assertEqual(json.loads(row['field_bindings_json']), [['uid','x']])
        self.assertEqual(row['field_origins_complete'],0)
        self.assertEqual(measured['send_nonconstant_origin_count'],0)

    def test_dto_field_update_overrides_constructor_input_before_serializer(self):
        extra={'sources/app/Msg.java':'''package app;
import org.json.JSONObject;
class Msg {
 String uid;
 Msg(String uid) { this.uid=uid; }
 String toRtsJson() throws Exception {
  JSONObject j=new JSONObject();j.put("uid",this.uid);return j.toString();
 }
}'''}
        report, measured = self.analyze('void send(EditText e) throws Exception { Msg m=new Msg(e.getText().toString());m.uid="fixed";ws.send(m.toRtsJson()); }',extra)
        row=next(r for r in report['message_chains'] if r['network_sink']=='WebSocket.send')
        self.assertEqual(json.loads(row['field_bindings_json']),[['uid','"fixed"']])
        self.assertEqual(measured['send_nonconstant_origin_count'],0)

    def test_constructor_expression_near_send_does_not_prove_field_origin(self):
        extra={'sources/app/Msg.java':'''package app;
import org.json.JSONObject;
class Msg {
 String uid;
 Msg(String uid) { this.uid=uid; }
 String toRtsJson() throws Exception {
  JSONObject j=new JSONObject();j.put("uid",this.uid);return j.toString();
 }
}'''}
        report, measured = self.analyze('void send(EditText e) throws Exception { Msg m=new Msg(e.getText().toString());unknown(m);ws.send(m.toRtsJson()); }',extra)
        row=next(r for r in report['message_chains'] if r['network_sink']=='WebSocket.send')
        self.assertEqual(row['field_origins_complete'],0)
        self.assertEqual(measured['send_nonconstant_origin_count'],0)

    def test_library_and_bodyless_request_are_separate_from_message_construction(self):
        rows = [dict(communication_operation='payload_send', code_scope='canonical_third_party', payload_source='x', evidence_level='complete_chain', local_schema_construction=1), dict(communication_operation='request_execution', code_scope='application_scope_candidate', destination_role='server', destination_resolution='chain_bound_endpoint')]
        measured = communication_measurement_row('s', 'test', 'meeting', 'Custom', rows, [], [])
        self.assertEqual(measured['send_api_count'], 0)
        self.assertEqual(measured['request_execution_count'], 1)
        self.assertEqual(measured['request_target_bound_count'], 1)
        self.assertEqual(measured['known_library_relation_count'], 1)

    def test_callback_local_logging_cannot_be_promoted_to_registered_control_action(self):
        measured = communication_measurement_row('s', 'test', 'meeting', 'Custom', [], [], [dict(evidence_level='callback_local_flow', callback_registration='unverified', control_action='unknown', handler_actions='logging')])
        self.assertEqual(measured['receive_callback_count'], 1)
        self.assertEqual(measured['receive_control_action_bound_count'], 0)

    def test_summary_keeps_task_denominators_and_deduplicates_sample_ids(self):
        a = communication_measurement_row('s', 'test', 'meeting', 'Custom', [], [], [])
        a['send_api_count'] = 4
        b = communication_measurement_row('t', 'test', 'meeting', 'Custom', [], [], [])
        summary = next(r for r in communication_measurement_summary([a, b]) if r['scope'] == 'all')
        self.assertEqual(summary['sample_count'], 2)
        self.assertEqual(summary['send_api_sample_count'], 1)
        self.assertEqual(summary['send_api_row_count'], 4)

    def test_component_handoff_is_counted_separately_from_original_origin(self):
        parameter = dict(parameter_scope='connection_setup', parameter_role='room',
                         parameter_expression='getIntent().getStringExtra("room")',
                         source_type='component_handoff')
        measured = communication_measurement_row('s', 'test', 'meeting', 'TRTC', [], [parameter], [])
        self.assertEqual(measured['session_selector_count'], 1)
        self.assertEqual(measured['session_selector_origin_resolved_count'], 0)
        self.assertEqual(measured['session_selector_handoff_count'], 1)
        self.assertEqual(measured['session_selector_mixed_origin_count'], 0)

    def test_mqtt_topic_selector_is_measured_at_publish_boundary(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(root, ignore_errors=True))
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''package app;
import org.eclipse.paho.client.mqttv3.MqttClient;
import android.widget.EditText;
class A { MqttClient mqtt; void send(EditText input,String body) {
 String topic=input.getText().toString(); mqtt.publish(topic,body);
} }''')
        report = analyze_communication('s', 'test', 'meeting', root, 'Custom')
        measured = report['communication_measurement']
        self.assertEqual(measured['mqtt_topic_parameter_count'], 1)
        self.assertEqual(measured['mqtt_topic_origin_resolved_count'], 1)
        self.assertEqual(measured['mqtt_topic_user_input_count'], 1)

    def test_mqtt_broker_candidate_is_counted_separately_from_publish_topic(self):
        relations = [dict(communication_operation='payload_send', communication_stage='payload_send',
                          transport='MQTT', mqtt_broker_binding_state='same_receiver_single_setup_candidate')]
        measured = communication_measurement_row('s', 'test', 'nfc', 'NFC', relations, [], [])
        self.assertEqual(measured['mqtt_publish_broker_setup_candidate_count'], 1)


if __name__ == '__main__':
    unittest.main()

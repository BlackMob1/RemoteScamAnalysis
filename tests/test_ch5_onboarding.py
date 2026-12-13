import json
import re
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import message_chain_rows
from trace_analysis.ch5_onboarding import classify_value, onboarding_rows, onboarding_summary_rows


class OnboardingTests(unittest.TestCase):
    def report(self, source, route='Agora', files=None, chains=None, canonical=True):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        # Positive fixtures use actual SDK ownership.  Add imports on the class
        # line so tests of absolute line positions retain their original lines.
        if canonical:
            ownership = {
                'RtcEngine': 'io.agora.rtc2.RtcEngine',
                'TRTCCloud': 'com.tencent.trtc.TRTCCloud',
                'RTCRoom': 'com.ss.bytertc.engine.RTCRoom',
                'NERtc': 'com.netease.lava.nertc.sdk.NERtc',
                'OkHttpClient': 'okhttp3.OkHttpClient',
                'MqttClient': 'org.eclipse.paho.client.mqttv3.MqttClient',
                'MqttAndroidClient': 'org.eclipse.paho.android.service.MqttAndroidClient',
                'Activity': 'android.app.Activity',
                'AppCompatActivity': 'androidx.appcompat.app.AppCompatActivity',
                'Fragment': 'androidx.fragment.app.Fragment',
                'Bundle': 'android.os.Bundle',
                'Intent': 'android.content.Intent',
            }
            imports = ''.join('import ' + fq + '; ' for short, fq in ownership.items()
                              if re.search(r'\b' + short + r'\b', source) and fq not in source)
            source = re.sub(r'\bclass\b', lambda _match: imports + 'class', source, count=1)
        allfiles = {'sources/app/A.java': source}
        allfiles.update(files or {})
        if canonical:
            for relative, content in allfiles.items():
                android_imports = ''.join('import ' + fq + '; ' for short, fq in ownership.items()
                                         if short in {'Activity', 'AppCompatActivity', 'Fragment', 'Bundle', 'Intent'}
                                         and re.search(r'\b' + short + r'\b', content) and fq not in content)
                allfiles[relative] = re.sub(r'\bclass\b', lambda _match: android_imports + 'class', content, count=1)
        for relative, text in allfiles.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
        if chains is None:
            chains = message_chain_rows('sample', 'test', 'meeting', root, route)
        return onboarding_rows('sample', 'test', 'meeting', root, route, chains)

    def agora(self, expression, prefix='', params='', extra='', files=None):
        return self.report('''
package app;
class A {
  RtcEngine rtc;
  %s
  void connect(%s) {
    %s
    rtc.joinChannel("token-literal", %s, 7, new ChannelMediaOptions());
  }
}
''' % (extra, params, prefix, expression), files=files)

    def parameter(self, rows, role):
        matching = [r for r in rows if r['parameter_role'] == role]
        self.assertTrue(matching, (role, rows))
        return matching[0]

    def check(self, rows, role, source, fixed=False):
        row = self.parameter(rows, role)
        self.assertEqual(row['source_type'], source, row)
        self.assertEqual(bool(row['is_fixed']), fixed, row)
        return row

    def test_literal_roles_are_independent(self):
        rows = self.agora('"12345"')
        self.check(rows, 'token', 'static_or_config', True)
        channel = self.check(rows, 'channel', 'static_or_config', True)
        self.check(rows, 'uid', 'static_or_config', True)
        self.assertEqual(channel['onboarding_classification'], 'embedded_room')
        self.assertEqual(channel['connection_classification'], 'embedded_configuration')

    def test_unrelated_input_does_not_contaminate_literal(self):
        rows = self.agora('"12345"', 'String ignored = e.getText().toString();', 'android.widget.EditText e')
        self.check(rows, 'channel', 'static_or_config', True)
        self.check(rows, 'token', 'static_or_config', True)

    def test_typed_input_alias_propagates_to_one_parameter(self):
        rows = self.agora('room', 'String room = e.getText().toString().trim();', 'android.widget.EditText e')
        channel = self.check(rows, 'channel', 'user_input')
        self.check(rows, 'token', 'static_or_config', True)
        self.assertEqual(channel['onboarding_classification'], 'user_entered_room')
        self.assertEqual(channel['connection_classification'], 'user_supplied_connection_parameters')
        rules = [s['rule'] for s in json.loads(channel['provenance_evidence'])]
        self.assertIn('local_assignment', rules)
        self.assertIn('typed_editable_text_read', rules)

    def test_rtc_parameter_object_field_traces_same_method_input(self):
        rows = self.report('''class A {
 TRTCCloud rtc;
 void connect(android.widget.EditText input) {
  String value=input.getText().toString();
  TRTCParams params=new TRTCParams();
  params.roomId=Integer.parseInt(value);
  rtc.enterRoom(params,0);
 }
}''', route='TRTC/TXLiteAV')
        room = self.check(rows, 'room', 'user_input')
        rules = [item['rule'] for item in json.loads(room['provenance_evidence'])]
        self.assertIn('typed_editable_text_read', rules)

    def test_value_read_from_rtc_object_field_traces_its_prior_write(self):
        source = '''class A {
 void connect(android.widget.EditText input) {
  String value=input.getText().toString();
  TRTCParams params=new TRTCParams();
  params.roomId=Integer.parseInt(value);
  sink(params.roomId);
 }
}'''
        value = self.value(source, 'params.roomId', use_offset=source.rindex('params.roomId'))
        self.assertEqual(value['source_type'], 'user_input')
        self.assertIn('same_object_member_assignment', value['provenance_evidence'])

    def test_rtc_parameter_object_other_instance_and_branch_are_not_borrowed(self):
        other = self.report('''class A {
 TRTCCloud rtc;
 void connect() {
  TRTCParams decoy=new TRTCParams(); decoy.roomId=111;
  TRTCParams actual=new TRTCParams(); actual.roomId=222;
  rtc.enterRoom(actual,0);
 }
}''', route='TRTC/TXLiteAV')
        self.assertEqual(self.check(other, 'room', 'static_or_config', True)['fixed_value'], '222')
        conditional = self.report('''class A {
 TRTCCloud rtc;
 void connect(boolean choose) {
  TRTCParams actual=new TRTCParams();
  if(choose) actual.roomId=111; else actual.roomId=222;
  rtc.enterRoom(actual,0);
 }
}''', route='TRTC/TXLiteAV')
        self.check(conditional, 'room', 'unknown')

    def test_fragment_argument_is_a_handoff_not_claimed_human_input(self):
        rows = self.report('''class A extends Fragment {
 TRTCCloud rtc;
 void connect() {
  Bundle args=getArguments();
  String room=args.getString("room", "0");
  TRTCParams params=new TRTCParams(); params.roomId=Integer.parseInt(room);
  rtc.enterRoom(params,0);
 }
}''', route='TRTC/TXLiteAV')
        row = self.check(rows, 'room', 'component_handoff')
        self.assertFalse(row['is_fixed'])
        self.assertIn('fragment_argument_value_read', row['provenance_evidence'])

    def test_mutated_fragment_arguments_and_fake_fragment_stay_unresolved(self):
        source = '''class A extends Fragment {
 TRTCCloud rtc;
 void connect() {
  Bundle args=getArguments(); args.putString("room", "replacement");
  String room=args.getString("room");
  TRTCParams params=new TRTCParams(); params.roomId=Integer.parseInt(room);
  rtc.enterRoom(params,0);
 }
}'''
        self.check(self.report(source, route='TRTC/TXLiteAV'), 'room', 'unknown')
        fake = '''class Fragment { Bundle getArguments() { return null; } }
class A extends Fragment {
 TRTCCloud rtc;
 void connect() {
  Bundle args=getArguments(); String room=args.getString("room");
  TRTCParams params=new TRTCParams(); params.roomId=Integer.parseInt(room);
  rtc.enterRoom(params,0);
 }
}'''
        self.check(self.report(fake, route='TRTC/TXLiteAV'), 'room', 'unknown')

    def test_multiple_real_callers_keep_a_shared_origin_without_claiming_fixed(self):
        source = '''class A {
 RtcEngine rtc;
 void join(String channel) { rtc.joinChannel("token",channel,0,new ChannelMediaOptions()); }
 void first(android.widget.EditText e) { join(e.getText().toString()); }
 void second(android.widget.EditText e) { join(e.getText().toString()); }
}'''
        row = self.check(self.report(source), 'channel', 'user_input')
        self.assertFalse(row['is_fixed'])
        self.assertGreaterEqual(len(json.loads(row['source_paths_json'])), 2)

    def test_multiple_callers_with_different_sources_are_reported_as_mixed(self):
        source = '''class A {
 RtcEngine rtc;
 void join(String channel) { rtc.joinChannel("token",channel,0,new ChannelMediaOptions()); }
 void first(android.widget.EditText e) { join(e.getText().toString()); }
 void second() { join("embedded-room"); }
}'''
        row = self.check(self.report(source), 'channel', 'mixed')
        self.assertFalse(row['is_fixed'])
        self.assertEqual(row['stop_boundary'], 'multiple_callers_with_mixed_origins')

    def test_gettext_on_arbitrary_object_not_input(self):
        self.check(self.agora('obj.getText().toString()', params='Object obj'), 'channel', 'unknown')

    def test_other_method_variable_type_not_input(self):
        rows = self.agora('e.getText().toString()', extra='void unrelated() { EditText e; }')
        self.check(rows, 'channel', 'unknown')

    def test_single_alias_and_scope_positive(self):
        rows = self.agora('room', 'String first="room"; String room=first;')
        self.check(rows, 'channel', 'static_or_config', True)

    def test_reassigned_alias_is_unresolved(self):
        row = self.check(self.agora('room', 'String room="old"; room="new";'), 'channel', 'unknown')
        self.assertEqual(row['stop_boundary'], 'multiple_reaching_definitions')

    def test_conditional_alias_is_unresolved(self):
        for prefix in ('String room; if (flag) { room="branch"; }', 'String room; if (flag) room="branch";'):
            with self.subTest(prefix=prefix):
                row = self.check(self.agora('room', prefix, 'boolean flag'), 'channel', 'unknown')
                self.assertEqual(row['stop_boundary'], 'conditional_or_out_of_scope_definition')

    def test_alias_from_other_method_not_propagated(self):
        rows = self.agora('room', extra='void other() { String room="other-room"; }')
        self.check(rows, 'channel', 'unknown')

    def test_final_constant_is_fixed(self):
        rows = self.agora('ROOM', extra='static final String ROOM="configured-room";')
        row = self.check(rows, 'channel', 'static_or_config', True)
        self.assertEqual(row['fixed_value'], '"configured-room"')
        self.assertIn('immutable_constant', row['provenance_evidence'])

    def test_mutable_config_name_does_not_imply_fixed(self):
        self.check(self.agora('TOKEN', extra='static String TOKEN="mutable";'), 'channel', 'unknown')
        self.check(self.agora('Config.ROOM', files={'sources/app/Config.java': 'class Config { static String ROOM="mutable"; }'}), 'channel', 'unknown')

    def test_crossclass_final_constant_is_fixed(self):
        self.check(self.agora('Config.ROOM', files={'sources/app/Config.java': 'class Config { static final String ROOM="fixed"; }'}), 'channel', 'static_or_config', True)

    def test_same_name_constant_in_other_class_is_not_assumed(self):
        rows = self.agora('ROOM', files={'sources/app/B.java': 'class B { static final String ROOM="unrelated"; }'})
        self.check(rows, 'channel', 'unknown')

    def test_unique_getter_return_is_proven_fixed(self):
        rows = self.agora('Config.getRoom()', files={'sources/app/Config.java': '''class Config {
 static String getRoom() { return "configured-room"; }
}'''})
        self.check(rows, 'channel', 'static_or_config', True)

    def test_getter_field_name_not_fixed(self):
        rows = self.agora('Config.getRoom()', files={'sources/app/Config.java': '''class Config {
 static String room;
 static String getRoom() { return room; }
}'''})
        self.check(rows, 'channel', 'unknown')

    def test_getter_unrelated_input_not_evidence(self):
        rows = self.agora('Config.getRoom()', files={'sources/app/Config.java': '''class Config {
 static String room;
 static String getRoom() { EditText e; String ignored=e.getText().toString(); return room; }
}'''})
        self.check(rows, 'channel', 'unknown')

    def test_getter_multiple_returns_unresolved(self):
        rows = self.agora('Config.getRoom()', files={'sources/app/Config.java': '''class Config {
 static String getRoom() { if (flag) return "one"; return "two"; }
}'''})
        self.check(rows, 'channel', 'unknown')

    def test_persisted_receiver_is_proven_not_fixed_default(self):
        rows = self.agora('prefs.getString("room", "default-room")', params='android.content.SharedPreferences prefs')
        row = self.check(rows, 'channel', 'local_persisted')
        self.assertEqual(row['onboarding_classification'], 'provisioned_or_persisted')
        self.assertEqual(row['fixed_value'], '')

    def test_generic_getstring_not_persisted(self):
        self.check(self.agora('obj.getString("room", "default-room")', params='Object obj'), 'channel', 'unknown')

    def test_mmkv_getter_propagates_persisted(self):
        rows = self.agora('Config.getRoom()', files={'sources/app/Config.java': '''class Config {
 static MMKV store;
 static String getRoom() { return store.decodeString("room", "default"); }
}'''})
        self.check(rows, 'channel', 'local_persisted')

    def test_intent_extra_not_user_or_fixed(self):
        row = self.check(self.agora('intent.getStringExtra("room")', params='Intent intent'), 'channel', 'unknown')
        self.assertEqual(row['stop_boundary'], 'intent_extra_origin_unresolved')

    def test_response_json_origin_positive(self):
        rows = self.agora('json.getString("room")', 'JSONObject json=new JSONObject(response.body().string());', 'okhttp3.Response response')
        self.check(rows, 'channel', 'network_response')

    def test_unrelated_response_not_json_origin(self):
        rows = self.agora('json.getString("room")', 'String ignored=response.body().string(); JSONObject json=new JSONObject(local);', 'okhttp3.Response response, String local')
        self.check(rows, 'channel', 'unknown')

    def test_arbitrary_body_method_not_response(self):
        self.check(self.agora('obj.body().string()', params='Object obj'), 'channel', 'unknown')

    def test_generated_actual_value_positive(self):
        rows = self.agora('UUID.randomUUID().toString()')
        self.check(rows, 'channel', 'generated')

    def test_generation_in_other_argument_not_return_provenance(self):
        rows = self.agora('make("room", UUID.randomUUID())')
        self.check(rows, 'channel', 'unknown')

    def test_typed_random_positive_and_negative(self):
        self.check(self.agora('r.nextInt()', params='java.util.Random r'), 'channel', 'generated')
        self.check(self.agora('r.nextInt()', params='Object r'), 'channel', 'unknown')

    def test_device_origin_positive_and_negative(self):
        self.check(self.agora('Settings.Secure.getString(null, "android_id")'), 'channel', 'system_or_device')
        self.check(self.agora('obj.getDeviceId()', params='Object obj'), 'channel', 'unknown')
        self.check(self.agora('phone.getImei()', params='TelephonyManager phone'), 'channel', 'system_or_device')

    def test_conversion_provenance_positive_negative(self):
        rows = self.agora('Integer.parseInt(room)', 'String room=e.getText().toString();', 'EditText e')
        self.check(rows, 'channel', 'user_input')
        self.check(self.agora('Integer.parseInt(room)', params='String room'), 'channel', 'unknown')

    def test_socket_server_and_port_independent(self):
        rows = self.report('''class A {
 void connect(EditText server) {
  new java.net.Socket(server.getText().toString(), 9000);
 }
}''', route='Custom')
        self.check(rows, 'server', 'user_input')
        self.check(rows, 'port', 'static_or_config', True)
        summary = onboarding_summary_rows(rows)[0]
        self.assertEqual(summary['user_input_roles'], 'server')
        self.assertEqual(summary['fixed_roles'], 'port')

    def test_websocket_request_literal_query_binding(self):
        rows = self.report('''class A {
 OkHttpClient client;
 void connect() {
  Request request=new Request.Builder().url("wss://example.test/connect?roomId=55&uid=7").build();
  client.newWebSocket(request, listener);
 }
}''', route='Custom')
        self.check(rows, 'server', 'static_or_config', True)
        room = self.check(rows, 'room', 'static_or_config', True)
        self.assertEqual(room['fixed_value'], '"55"')
        self.check(rows, 'uid', 'static_or_config', True)

    def test_websocket_other_request_not_bound(self):
        rows = self.report('''class A {
 OkHttpClient client;
 void connect(Request actual) {
  Request unrelated=new Request.Builder().url("wss://other.test/?roomId=55").build();
  client.newWebSocket(actual, listener);
 }
}''', route='Custom')
        row = self.check(rows, 'connection_configuration', 'unknown')
        self.assertNotIn('other.test', row['parameter_expression'])
        self.assertFalse(any(r['parameter_role'] == 'room' for r in rows))

    def test_websocket_builder_actual_header(self):
        rows = self.report('''class A {
 OkHttpClient client;
 void connect(SharedPreferences prefs) {
  Request.Builder builder=new Request.Builder();
  builder.url("wss://example.test/");
  builder.header("Authorization",prefs.getString("token", "default"));
  Request req=builder.build();
  client.newWebSocket(req, listener);
 }
}''', route='Custom')
        self.check(rows, 'server', 'static_or_config', True)
        self.check(rows, 'token', 'local_persisted')

    def test_mqtt_constructor_and_options_bind_actual_instance(self):
        rows = self.report('''class A {
 void connect(SharedPreferences prefs) {
  MqttClient unrelated=new MqttClient("tcp://unrelated.test:1883","other",null);
  MqttClient mqtt=new MqttClient("tcp://broker.test:1883","client-7",null);
  MqttConnectOptions options=new MqttConnectOptions();
  options.setUserName(prefs.getString("user", "default"));
  mqtt.connect(options);
 }
}''', route='Custom')
        self.assertEqual(self.check(rows, 'server', 'static_or_config', True)['fixed_value'], '"tcp://broker.test:1883"')
        self.check(rows, 'uid', 'local_persisted')
        self.check(rows, 'client_id', 'static_or_config', True)

    def test_mqtt_android_context_is_not_mistaken_for_broker(self):
        rows = self.report('''class A {
 void connect(android.content.Context context, EditText brokerInput) {
  String broker=brokerInput.getText().toString();
  MqttAndroidClient mqtt=new MqttAndroidClient(context,broker,"client-android");
  mqtt.connect(new MqttConnectOptions());
 }
}''', route='Custom')
        self.check(rows, 'server', 'user_input')
        self.check(rows, 'client_id', 'static_or_config', True)
        self.assertFalse(any(r['parameter_role'] == 'server' and 'context' in r['parameter_expression'] for r in rows))

    def test_mqtt_endpoint_callsite_ignores_vendored_same_name_service(self):
        rows = self.report('''package app;
class MqttService {
 MqttAndroidClient client;
 void connect(String endpoint) {
  this.client=new MqttAndroidClient(this,endpoint,"role-id");
  this.client.connect(new MqttConnectOptions());
 }
}''', route='Custom', files={
            'sources/app/TransferActivity.java': '''package app;
class TransferActivity {
 MqttService mqttService;
 void setup() { this.mqttService.connect("ws://fixed-broker.example"); }
}''',
            'sources/org/eclipse/paho/android/service/MqttService.java': '''package org.eclipse.paho.android.service;
class MqttService { void connect(String server, Object options, String client, String key) {} }
''',
        })
        row = self.check(rows, 'server', 'static_or_config')
        self.assertEqual(row['parameter_expression'], 'endpoint')
        self.assertEqual(row['stop_boundary'], 'method_path_fixedness_not_established')
        rules = [item['rule'] for item in json.loads(row['provenance_evidence'])]
        self.assertIn('unique_actual_caller_argument', rules)

    def test_mqtt_android_explicit_this_field_constructor_is_bound(self):
        rows = self.report('''class A {
 MqttAndroidClient client;
 void connect(android.content.Context context) {
  this.client=new MqttAndroidClient(context,"tcp://field-broker.test:1883","client-field");
  this.client.connect(new MqttConnectOptions());
 }
}''', route='Custom')
        self.assertEqual(self.check(rows, 'server', 'static_or_config', True)['fixed_value'], '"tcp://field-broker.test:1883"')
        self.assertEqual(self.check(rows, 'client_id', 'static_or_config', True)['fixed_value'], '"client-field"')
        self.assertFalse(any(r['parameter_role']=='server' and 'context' in r['parameter_expression'] for r in rows))

    def test_mqtt_android_constructor_through_local_to_field_alias_is_bound(self):
        rows = self.report('''class A {
 MqttAndroidClient client;
 void connect(android.content.Context context) {
  MqttAndroidClient local=new MqttAndroidClient(context,"tcp://alias-broker.test:1883","client-alias");
  this.client=local;
  this.client.connect(new MqttConnectOptions());
 }
}''', route='Custom')
        self.assertEqual(self.check(rows, 'server', 'static_or_config', True)['fixed_value'], '"tcp://alias-broker.test:1883"')
        self.assertEqual(self.check(rows, 'client_id', 'static_or_config', True)['fixed_value'], '"client-alias"')

    def test_mqtt_android_setup_chain_binds_broker_endpoint(self):
        chains = message_chain_rows('sample', 'test', 'meeting', self._source_root('''class A {
 void connect() {
  MqttAndroidClient mqtt=new MqttAndroidClient(this,"tcp://broker.test:1883","client-7");
  mqtt.connect(new MqttConnectOptions());
 }
}'''), 'Custom')
        row = next(r for r in chains if r['network_sink'] == 'MQTT.connect')
        self.assertEqual(row['endpoint_if_available'], 'tcp://broker.test:1883')
        self.assertEqual(json.loads(row['field_bindings_json']), [['server', '"tcp://broker.test:1883"'], ['client_id', '"client-7"']])

    def test_mqtt_options_other_instance_not_bound(self):
        rows = self.report('''class A {
 void connect(MqttClient mqtt) {
  MqttConnectOptions other=new MqttConnectOptions();
  other.setUserName("unrelated-user");
  MqttConnectOptions options=new MqttConnectOptions();
  mqtt.connect(options);
 }
}''', route='Custom')
        self.assertFalse(any(r['parameter_role'] == 'uid' for r in rows))

    def test_rtc_object_fields_positive_other_object_negative(self):
        rows = self.report('''class A {
 TRTCCloud rtc;
 void connect(EditText room) {
  TRTCParams other=new TRTCParams();
  other.roomId=999;
  TRTCParams p=new TRTCParams();
  p.roomId=Integer.parseInt(room.getText().toString());
  p.userSig="sig";
  rtc.enterRoom(p,0);
 }
}''', route='TRTC/TXLiteAV')
        self.check(rows, 'room', 'user_input')
        self.check(rows, 'token', 'static_or_config', True)
        self.assertFalse(any(r['fixed_value'] == '999' for r in rows))

    def test_absolute_source_evidence_lines(self):
        source = '\n\n\nclass A {\n RtcEngine rtc;\n void unrelated() { }\n void connect() {\n  rtc.joinChannel("t", "room",7,new ChannelMediaOptions());\n }\n}\n'
        rows = self.report(source)
        self.assertEqual(self.parameter(rows, 'channel')['line'], 8)
        evidence = json.loads(self.parameter(rows, 'channel')['provenance_evidence'])
        self.assertTrue(all(step['line'] == 8 for step in evidence))

    def test_comments_do_not_create_parameters(self):
        rows = self.agora('unknown', '// rtc.joinChannel("t", "comment-room",7,new ChannelMediaOptions());\n', params='String unknown')
        self.check(rows, 'channel', 'unknown')
        self.assertEqual(len([r for r in rows if r['parameter_role'] == 'channel']), 1)

    def test_no_sink_does_not_infer_login_registration(self):
        rows = self.report('class A { void register(EditText password) { String p=password.getText().toString(); } }')
        self.assertEqual(rows, [])

    def test_unknown_native_setup_preserved(self):
        rows = self.report('', chains=[{'sample_id': 'sample', 'set_name': 'test', 'category': 'meeting', 'relative_path': 'resources/lib/x.so', 'line': 0, 'network_sink': 'native.connect', 'session_semantics': 'connection_setup'}])
        self.check(rows, 'connection_configuration', 'unknown')
        self.assertEqual(rows[0]['onboarding_classification'], 'unresolved')

    def test_string_suffix_preserves_actual_input(self):
        rows = self.agora('room.trim()', 'String room=e.getText().toString();', 'EditText e')
        self.check(rows, 'channel', 'user_input')
        self.check(self.agora('room.trim()', params='String room'), 'channel', 'unknown')

    def test_conditional_object_write_does_not_leave_fixed_value(self):
        rows = self.report('''class A {
 TRTCCloud rtc;
 void connect(boolean flag) {
  TRTCParams p=new TRTCParams();
  p.roomId=9;
  if(flag) { p.roomId=10; }
  rtc.enterRoom(p,0);
 }
}''', route='TRTC/TXLiteAV')
        self.check(rows, 'room', 'unknown')

    def test_same_file_unwhitelisted_fake_sink_not_scanned(self):
        source = '''class A {
 RtcEngine rtc;
 void connect() {
  rtc.joinChannel("t", "actual", 7, new ChannelMediaOptions());
  rtc.joinChannel("t", "not-whitelisted", 7, new ChannelMediaOptions());
 }
}'''
        chains = [{'relative_path': 'sources/app/A.java', 'line': 4, 'network_sink': 'joinChannel', 'technical_route': 'Agora'}]
        rows = self.report(source, chains=chains)
        self.assertEqual(len([r for r in rows if r['parameter_role'] == 'channel']), 1)
        self.assertEqual(self.parameter(rows, 'channel')['fixed_value'], '"actual"')

    def test_send_user_message_peer_is_exact_argument(self):
        rows = self.report('''import com.ss.bytertc.engine.RTCRoom; class A {
 RTCRoom room;
 void send(EditText peer) {
  room.sendUserMessage(peer.getText().toString(), "payload", null);
 }
}''', route='ByteRTC/Volcengine RTC')
        row = self.check(rows, 'peer', 'user_input')
        self.assertEqual(row['network_sink'], 'sendUserMessage')
        self.assertEqual(row['parameter_scope'], 'payload_send')

    def test_send_custom_command_overload_not_guessed(self):
        rows = self.report('''import com.netease.lava.nertc.sdk.NERtc; class A {
 NERtc engine;
 void send() {
  engine.sendCustomCommand("room", "command", "maybe-peer");
 }
}''', route='NetEase NERtc')
        row = self.check(rows, 'peer', 'unknown')
        self.assertEqual(row['stop_boundary'], 'recipient_signature_or_overload_unresolved')

    def test_mqtt_publish_topic_and_no_other_instance(self):
        rows = self.report('''class A {
 MqttClient mqtt;
 void send(EditText topic) {
  String ignored="unrelated-topic";
  mqtt.publish(topic.getText().toString(), message);
 }
}''', route='Custom')
        row = self.check(rows, 'topic', 'user_input')
        self.assertEqual(row['network_sink'], 'MQTT.publish')
        self.assertEqual(row['parameter_scope'], 'payload_send')

    def test_mqtt_topic_and_payload_positions_survive_application_wrapper(self):
        rows = self.report('''class A {
 MqttClient mqtt;
 void publish(String topic,String payload) { mqtt.publish(topic,payload); }
 void send(EditText input,String body) {
  String selected=input.getText().toString();
  this.publish(selected,body);
 }
}''', route='Custom')
        topic_rows = [r for r in rows if r['parameter_role'] == 'topic']
        self.assertTrue(topic_rows, rows)
        self.assertTrue(any(r['source_type'] == 'user_input' and r['parameter_expression'] == 'selected' for r in topic_rows), topic_rows)

    def _source_root(self, source):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        # The report helper adds canonical imports for ordinary tests. Do the
        # same here so the setup-chain assertion tests the SDK boundary.
        source = re.sub(r'\bclass\b', 'import org.eclipse.paho.android.service.MqttAndroidClient; import org.eclipse.paho.client.mqttv3.MqttConnectOptions; class', source, count=1)
        path.write_text(source, encoding='utf-8')
        return root

    def test_http_actual_request_url_and_header_only(self):
        rows = self.report('''import okhttp3.OkHttpClient; import okhttp3.Request; class A {
 OkHttpClient client;
 void send(SharedPreferences prefs) {
  Request other=new Request.Builder().url("https://unrelated.test/?roomId=wrong").build();
  Request actual=new Request.Builder().url("https://actual.test/send?peer=remote").header("Authorization", prefs.getString("token", "default")).post(body).build();
  client.newCall(actual).execute();
 }
}''', route='Custom')
        row = self.check(rows, 'server', 'static_or_config', True)
        self.assertEqual(row['fixed_value'], '"https://actual.test/send?peer=remote"')
        self.assertIn('OkHttpClient.newCall -> execute', row['network_sink'])
        self.check(rows, 'token', 'local_persisted')
        self.check(rows, 'peer', 'static_or_config', True)
        self.assertFalse(any(r['parameter_role'] == 'room' for r in rows))

    def test_http_new_client_expression_preserves_chain_key(self):
        rows = self.report('''import okhttp3.OkHttpClient; import okhttp3.Request; class A {
 void send() {
  new OkHttpClient().newCall(new Request.Builder().url("https://actual.test/").build()).execute();
 }
}''', route='Custom')
        row = self.check(rows, 'server', 'static_or_config', True)
        self.assertEqual(row['line'], 3)

    def test_public_value_helper_uses_put_line_before_reassignment(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''class A {
 void send(EditText e) {
  String x=e.getText().toString();
  j.put("room",x);
  x="later";
  ws.send(j.toString());
 }
}''', encoding='utf-8')
        origin = classify_value(root, 'sources/app/A.java', 4, 'x')
        self.assertEqual(origin['source_type'], 'user_input')
        at_sink = classify_value(root, 'sources/app/A.java', 6, 'x')
        self.assertEqual(at_sink['source_type'], 'unknown')
        self.assertEqual(at_sink['stop_boundary'], 'source_expression_absent_or_ambiguous')

    def test_public_value_helper_uses_same_line_explicit_value_operand(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''class A {
 void send(EditText e) {
  String x=e.getText().toString(); j.put("room",x); x="later";
 }
}''', encoding='utf-8')
        self.assertEqual(classify_value(root, 'sources/app/A.java', 3, 'x')['source_type'], 'user_input')

    def test_public_value_helper_rejects_outside_root_and_ambiguous_use(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''class A {
 void send(String x) {
  send(x,x);
 }
}''', encoding='utf-8')
        self.assertEqual(classify_value(root, 'sources/app/A.java', 3, 'x')['source_type'], 'unknown')
        self.assertEqual(classify_value(root, '../../../outside.java', 1, 'x')['source_type'], 'unknown')

    def directed(self, sender, target_expression='getIntent().getStringExtra("room")', extra_files=None):
        files = {'sources/app/SenderActivity.java': sender}
        files.update(extra_files or {})
        return self.report('''class TargetActivity extends Activity {
 RtcEngine rtc;
 void connect() {
  rtc.joinChannel("token", %s, 7, new ChannelMediaOptions());
 }
}''' % target_expression, files=files)

    def test_directed_intent_actual_target_and_launched_instance(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  Intent launch=new Intent(this,TargetActivity.class);
  launch.putExtra("room",room.getText().toString());
  startActivity(launch);
 }
}''')
        row = self.check(rows, 'channel', 'user_input')
        self.assertIn('same_intent_started_for_exact_activity', row['provenance_evidence'])
        self.assertIn('sources/app/SenderActivity.java', row['provenance_evidence'])

    def test_directed_intent_inline_chained_extra(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room",room.getText().toString()));
 }
}''')
        self.check(rows, 'channel', 'user_input')

    def test_directed_intent_unlaunched_instance_not_producer(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  Intent launch=new Intent(this,TargetActivity.class);
  launch.putExtra("room",room.getText().toString());
 }
}''')
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertEqual(row['stop_boundary'], 'intent_directed_producer_not_recovered')

    def test_directed_intent_preserves_handoff_when_upstream_callback_is_unknown(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(String callbackValue) {
  Intent launch=new Intent(this,TargetActivity.class);
  launch.putExtra("room",callbackValue);
  startActivity(launch);
 }
}''')
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertEqual(row['stop_boundary'], 'intent_extra_upstream_origin_unresolved')
        paths = json.loads(row['source_paths_json'])
        self.assertTrue(any(path.get('source_type') == 'unknown' for path in paths))

    def test_import_qualified_obfuscated_activity_base_is_resolved(self):
        rows = self.report('''package app;
import f.n;
class TargetActivity extends n {
 RtcEngine rtc;
 void connect() {
  rtc.joinChannel("token",getIntent().getStringExtra("room"),0,new ChannelMediaOptions());
 }
}''', files={
            'sources/f/n.java': 'package f; public class n extends androidx.appcompat.app.AppCompatActivity {}',
            'sources/a/n.java': 'package a; public class n extends RuntimeException {}',
            'sources/b/n.java': 'package b; public class n extends RuntimeException {}',
        })
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertEqual(row['stop_boundary'], 'intent_directed_producer_not_recovered')
        self.assertIn('directed_activity_intent_read', row['provenance_evidence'])

    def test_directed_intent_same_key_different_target_not_producer(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  startActivity(new Intent(this,OtherActivity.class).putExtra("room",room.getText().toString()));
 }
}''')
        self.check(rows, 'channel', 'component_handoff')

    def test_directed_intent_wrong_started_instance_not_producer(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  Intent intended=new Intent(this,TargetActivity.class);
  intended.putExtra("room",room.getText().toString());
  Intent other=new Intent(this,OtherActivity.class);
  startActivity(other);
 }
}''')
        self.check(rows, 'channel', 'component_handoff')

    def test_directed_intent_multiple_producers_are_unresolved(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void first(EditText room) {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room",room.getText().toString()));
 }
 void second() {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room","other"));
 }
}''')
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertEqual(row['stop_boundary'], 'intent_multiple_or_ambiguous_producers')

    def test_directed_intent_ambiguous_target_class_is_unresolved(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room",room.getText().toString()));
 }
}''', extra_files={'sources/other/TargetActivity.java': 'class TargetActivity extends Activity {}', 'sources/app/TargetActivity.java': 'class TargetActivity extends Activity {}'})
        row = self.check(rows, 'channel', 'unknown')
        self.assertEqual(row['stop_boundary'], 'intent_target_class_ambiguous')

    def test_directed_intent_static_value_not_global_fixed_claim(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go() {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room","configured"));
 }
}''')
        row = self.check(rows, 'channel', 'static_or_config')
        self.assertEqual(row['stop_boundary'], 'intent_entry_path_fixedness_not_established')

    def test_directed_intent_persisted_value_not_registration_claim(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(SharedPreferences prefs) {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room",prefs.getString("login_room", "default")));
 }
}''')
        row = self.check(rows, 'channel', 'local_persisted')
        self.assertNotIn('注册', row['victim_connection_explanation'])

    def test_arbitrary_extra_receiver_not_activity_getintent(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  startActivity(new Intent(this,TargetActivity.class).putExtra("room",room.getText().toString()));
 }
}''', target_expression='other.getStringExtra("room")')
        self.check(rows, 'channel', 'unknown')

    def test_directed_intent_same_instance_repeated_key_is_unresolved(self):
        rows = self.directed('''class SenderActivity extends Activity {
 void go(EditText room) {
  Intent launch=new Intent(this,TargetActivity.class);
  launch.putExtra("room",room.getText().toString());
  launch.putExtra("room","later");
  startActivity(launch);
 }
}''')
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertEqual(row['stop_boundary'], 'intent_multiple_or_ambiguous_producers')

    def test_nested_persisted_or_device_argument_not_return_origin(self):
        self.check(self.agora('make(prefs.getString("room", "d"))', params='SharedPreferences prefs'), 'channel', 'unknown')
        self.check(self.agora('make(Build.MODEL)'), 'channel', 'unknown')

    def test_unproven_transform_after_source_primitive_is_unknown(self):
        self.check(self.agora('prefs.getString("room", "d").alwaysFixed()', params='SharedPreferences prefs'), 'channel', 'unknown')
        self.check(self.agora('response.body().alwaysFixed()', params='Response response'), 'channel', 'unknown')
        self.check(self.agora('r.nextInt().alwaysFixed()', params='Random r'), 'channel', 'unknown')
        self.check(self.agora('Settings.Secure.getString(null,"id").alwaysFixed()'), 'channel', 'unknown')
        self.check(self.agora('phone.getImei().alwaysFixed()', params='TelephonyManager phone'), 'channel', 'unknown')

    def test_kotlin_interpolation_is_not_static_literal(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.kt'
        path.parent.mkdir(parents=True)
        path.write_text('''class A {
 fun send(room: String) {
  sink("room_${room}")
  sink("plain-room")
 }
}''', encoding='utf-8')
        interpolated = classify_value(root, 'sources/app/A.kt', 3, '"room_${room}"')
        self.assertEqual(interpolated['source_type'], 'unknown')
        self.assertFalse(interpolated['is_fixed'])
        literal = classify_value(root, 'sources/app/A.kt', 4, '"plain-room"')
        self.assertEqual(literal['source_type'], 'static_or_config')
        self.assertTrue(literal['is_fixed'])

    def test_explicit_empty_whitelist_never_discovers_sdk_calls(self):
        rows = self.report('''import io.agora.rtc2.RtcEngine; class A {
 RtcEngine rtc;
 void connect() {
  rtc.joinChannel("token","room",7,new ChannelMediaOptions());
 }
}''', chains=[])
        self.assertEqual(rows, [])

    def test_standalone_discovery_rejects_local_sdk_name_shadow(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text('''package app;
class RtcEngine { void joinChannel(String t,String c,int u,Object o) {} }
class A {
 RtcEngine rtc;
 void connect() { rtc.joinChannel("token","room",7,null); }
}''', encoding='utf-8')
        self.assertEqual(onboarding_rows('sample','test','meeting',root,'Agora'), [])

    def test_canonical_getclient_http_binds_actual_request(self):
        rows = self.report('''import okhttp3.OkHttpClient; import okhttp3.Request; class A {
 OkHttpClient client;
 OkHttpClient getClient() { return client; }
 void send(SharedPreferences prefs) {
  Request unused=new Request.Builder().url("https://unused.test/?roomId=wrong").build();
  Request actual=new Request.Builder().url("https://actual.test/send?peer=remote").header("Authorization",prefs.getString("token","default")).build();
  getClient().newCall(actual).execute();
 }
}''', route='Custom')
        row = self.check(rows, 'server', 'static_or_config', True)
        self.assertEqual(row['fixed_value'], '"https://actual.test/send?peer=remote"')
        self.assertEqual(row['line'], 7)
        self.assertIn('OkHttpClient.newCall -> execute', row['network_sink'])
        self.check(rows, 'token', 'local_persisted')
        self.assertFalse(any(r['parameter_role'] == 'room' for r in rows))
        fake = self.report('''class OkHttpClient { Object newCall(Object x) { return null; } }
class A {
 OkHttpClient getClient() { return null; }
 void send() { getClient().newCall(new Request.Builder().url("https://fake.test/").build()).execute(); }
}''', route='Custom', canonical=False)
        self.assertEqual(fake, [])

    def test_canonical_getclient_websocket_binds_actual_request(self):
        source = '''import okhttp3.OkHttpClient; import okhttp3.Request; class A {
 OkHttpClient client;
 OkHttpClient getClient() { return client; }
 void connect() {
  Request unused=new Request.Builder().url("wss://unused.test/?roomId=wrong").build();
  Request actual=new Request.Builder().url("wss://actual.test/connect?roomId=55").build();
  getClient().newWebSocket(actual,listener);
 }
}'''
        rows = self.report(source, route='Custom')
        row = self.check(rows, 'server', 'static_or_config', True)
        self.assertEqual(row['fixed_value'], '"wss://actual.test/connect?roomId=55"')
        self.assertEqual(row['network_sink'], 'OkHttpClient.newWebSocket')
        self.assertEqual(row['line'], 7)
        self.assertEqual(self.check(rows, 'room', 'static_or_config', True)['fixed_value'], '"55"')
        unknown = self.report(source.replace('void connect()', 'void connect(Request incoming)').replace('newWebSocket(actual,listener)', 'newWebSocket(incoming,listener)'), route='Custom')
        self.check(unknown, 'connection_configuration', 'unknown')
        self.assertFalse(any(r['parameter_role'] == 'server' for r in unknown))

    def value(self, source, expression, files=None, use_offset=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        for relative, content in dict({'sources/app/A.java': source}, **(files or {})).items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        pos = source.rfind(expression) if use_offset is None else use_offset
        return classify_value(root, 'sources/app/A.java', source.count('\n', 0, pos) + 1,
                              expression, use_offset=pos)

    def test_unique_actual_caller_maps_formal_to_input(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch(android.widget.EditText e) { connect(e.getText().toString()); }
 void connect(String channel) { rtc.joinChannel("token",channel,0,null); }
}''')
        row = self.check(rows, 'channel', 'user_input')
        self.assertIn('unique_actual_caller_argument', row['provenance_evidence'])

    def test_unique_actual_caller_literal_is_not_global_fixed_value(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch() { connect("entry-value"); }
 void connect(String channel) { rtc.joinChannel("token",channel,0,null); }
}''')
        row = self.check(rows, 'channel', 'static_or_config')
        self.assertEqual(row['stop_boundary'], 'method_path_fixedness_not_established')

    def test_multiple_actual_callers_report_mixed_source_paths(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch(android.widget.EditText e) { connect(e.getText().toString()); connect("fallback"); }
 void connect(String channel) { rtc.joinChannel("token",channel,0,null); }
}''')
        row = self.check(rows, 'channel', 'mixed')
        paths = json.loads(row['source_paths_json'])
        self.assertEqual({p['source_type'] for p in paths}, {'user_input', 'static_or_config'})
        self.assertEqual(row['stop_boundary'], 'multiple_callers_with_mixed_origins')
        self.assertTrue(all(not p['is_fixed'] for p in paths))

    def test_same_method_name_on_other_receiver_does_not_map(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch(B other) { other.connect("wrong"); }
 void connect(String channel) { rtc.joinChannel("token",channel,0,null); }
}''', files={'sources/app/B.java': 'class B { void connect(String ignored) {} }'})
        row = self.check(rows, 'channel', 'unknown')
        self.assertEqual(row['stop_boundary'], 'method_parameter_origin_unresolved')

    def test_same_arity_overload_not_selected_by_method_name(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch() { connect("room"); }
 void connect(String channel) { rtc.joinChannel("token",channel,0,null); }
 void connect(Object channel) {}
}''')
        self.assertEqual(self.check(rows, 'channel', 'unknown')['stop_boundary'],
                         'overloaded_method_parameter_origin_unresolved')

    def test_lexical_capture_tracks_outer_parameter_to_actual_caller(self):
        rows = self.report('''class A {
 RtcEngine rtc;
 void launch(android.widget.EditText e) { connect(e.getText().toString()); }
 void connect(final String channel) {
  register(new Callback() { public void onReady() { rtc.joinChannel("token",channel,0,null); } });
 }
}''')
        row = self.check(rows, 'channel', 'user_input')
        self.assertIn('proven_lexical_capture', row['provenance_evidence'])

    def test_lexical_capture_local_and_cast_conversion(self):
        source = '''class A {
 void start(android.widget.EditText e) {
  String selected=e.getText().toString();
  register(new Callback() { public void onReady() { sink((String) selected); } });
 }
}'''
        value = self.value(source, '(String) selected')
        self.assertEqual(value['source_type'], 'user_input')
        self.assertIn('proven_lexical_capture', value['provenance_evidence'])

    def test_reassigned_capture_and_sibling_scope_are_unknown(self):
        reassigned = '''class A { void start(android.widget.EditText e) {
 String selected=e.getText().toString();
 register(new Callback() { public void onReady() { sink(selected); } });
 selected="later";
} }'''
        self.assertEqual(self.value(reassigned, 'selected', use_offset=reassigned.index('sink(selected)') + len('sink('))['source_type'], 'unknown')
        sibling = '''class A { void unrelated(android.widget.EditText e) { String selected=e.getText().toString(); }
 void start() { register(new Callback() { public void onReady() { sink(selected); } }); }
}'''
        self.assertEqual(self.value(sibling, 'selected')['source_type'], 'unknown')

    def test_typed_binding_member_and_kotlin_trim(self):
        source = '''class A { void select(EntryBinding binding) {
 sink(StringsKt.trim((CharSequence) binding.edit.getText().toString()).toString());
} }'''
        files = {'sources/app/EntryBinding.java': 'class EntryBinding { public final android.widget.EditText edit; }'}
        value = self.value(source, 'StringsKt.trim((CharSequence) binding.edit.getText().toString()).toString()', files)
        self.assertEqual(value['source_type'], 'user_input')
        self.assertIn('text_trim_conversion', value['provenance_evidence'])
        files['sources/app/EntryBinding.java'] = 'class EntryBinding { public final Object edit; }'
        self.assertEqual(self.value(source, 'StringsKt.trim((CharSequence) binding.edit.getText().toString()).toString()', files)['source_type'], 'unknown')

    def test_null_default_preserves_path_without_claiming_fixed(self):
        source = '''class A { void select(android.widget.EditText e) {
 String selected=e.getText().toString();
 if(selected==null) { selected="default"; }
 sink(selected);
} }'''
        value = self.value(source, 'selected')
        self.assertEqual(value['source_type'], 'user_input')
        self.assertFalse(value['is_fixed'])
        self.assertEqual(json.loads(value['source_paths_json'])[0]['stop_boundary'], 'null_default_branch')
        changed = source.replace('selected==null', 'enabled')
        self.assertEqual(self.value(changed, 'selected')['source_type'], 'unknown')

    def test_generic_base_activity_and_cast_target_intent(self):
        sender = '''class SenderActivity extends Activity {
 void launch(android.widget.EditText e) {
  Intent intent=new Intent(this,(Class<?>)TargetActivity.class);
  intent.putExtra("room",e.getText().toString());
  SenderActivity.this.startActivity(intent);
 }
}'''
        rows = self.report('''class TargetActivity extends BaseActivity<EntryBinding> {
 RtcEngine rtc;
 void connect() { rtc.joinChannel("token",getIntent().getStringExtra("room"),0,null); }
}''', files={'sources/app/SenderActivity.java': sender,
           'sources/app/BaseActivity.java': 'class BaseActivity<T extends ViewBinding> extends AppCompatActivity {}'})
        row = self.check(rows, 'channel', 'user_input')
        self.assertIn('same_intent_started_for_exact_activity', row['provenance_evidence'])
        bad = sender.replace('startActivity(intent)', 'startActivity(other)')
        rows = self.directed(bad)
        self.check(rows, 'channel', 'component_handoff')

    def test_intent_extra_with_config_fallback_preserves_both_paths(self):
        rows = self.report('''class TargetActivity extends Activity {
 RtcEngine rtc;
 void connect() {
  String room=getIntent().getStringExtra("room");
  if(room==null) room=BuildConfig.FLAVOR;
  rtc.joinChannel("token",room,0,new ChannelMediaOptions());
 }
}''', files={'sources/app/BuildConfig.java': 'class BuildConfig { public static final String FLAVOR="release-room"; }'})
        row = self.check(rows, 'channel', 'component_handoff')
        self.assertFalse(row['is_fixed'])
        self.assertTrue(any(x.get('source_type') == 'static_or_config' for x in json.loads(row['source_paths_json'])))

    def rx_response(self, replacement='', prefix='', source_override=None, getter='return this.room;'):
        source = source_override or '''import rxhttp.wrapper.param.RxHttp;
import io.reactivex.rxjava3.functions.Consumer;
class A { void request() {
 RxHttp.get("/room").toObservableResponse(RoomBean.class).observeOn(scheduler).subscribe(new Consumer() {
  public void accept(RoomBean bean) { %s sink(bean.getRoomId()); }
 });
} }''' % prefix
        if replacement:
            source = source.replace('RxHttp.get("/room")', replacement)
        files = {'sources/app/RoomBean.java': 'class RoomBean { String room; String getRoomId() { ' + getter + ' } void setRoomId(String value) { room=value; } }'}
        return self.value(source, 'bean.getRoomId()', files)

    def test_registered_canonical_rx_response_dto_getter(self):
        value = self.rx_response()
        self.assertEqual(value['source_type'], 'network_response')
        self.assertFalse(value['is_fixed'])
        self.assertIn('registered_typed_network_response_consumer', value['provenance_evidence'])
        self.assertIn('dto_getter_exact_member_return', value['provenance_evidence'])

    def test_fake_rx_and_local_transform_do_not_establish_response(self):
        source = '''import rxhttp.wrapper.param.RxHttp;
import io.reactivex.rxjava3.functions.Consumer;
class RxHttp { static Object get(String path) { return null; } }
class A { void request() { RxHttp.get("/room").toObservableResponse(RoomBean.class).subscribe(new Consumer() {
 public void accept(RoomBean bean) { sink(bean.getRoomId()); }
}); } }'''
        self.assertEqual(self.rx_response(source_override=source)['source_type'], 'unknown')
        self.assertEqual(self.rx_response(replacement='local(RxHttp.get("/room"))')['source_type'], 'unknown')

    def test_rx_unregistered_wrong_dto_and_map_transform_unknown(self):
        source = '''import rxhttp.wrapper.param.RxHttp;
import io.reactivex.rxjava3.functions.Consumer;
class A { void request() {
 Consumer listener=new Consumer() { public void accept(RoomBean bean) { sink(bean.getRoomId()); } };
 RxHttp.get("/room").toObservableResponse(RoomBean.class).subscribe(other);
} }'''
        self.assertEqual(self.rx_response(source_override=source)['source_type'], 'unknown')
        source = source.replace('Consumer listener=new Consumer()', 'RxHttp.get("/room").toObservableResponse(OtherBean.class).subscribe(new Consumer()').replace('} };', '} });')
        self.assertEqual(self.rx_response(source_override=source)['source_type'], 'unknown')
        source = '''import rxhttp.wrapper.param.RxHttp;
import io.reactivex.rxjava3.functions.Consumer;
class A { void request() { RxHttp.get("/room").toObservableResponse(RoomBean.class).map(transform).subscribe(new Consumer() {
 public void accept(RoomBean bean) { sink(bean.getRoomId()); }
}); } }'''
        self.assertEqual(self.rx_response(source_override=source)['source_type'], 'unknown')

    def test_response_dto_mutation_or_impure_getter_unknown(self):
        self.assertEqual(self.rx_response(prefix='bean.setRoomId("local");')['source_type'], 'unknown')
        self.assertEqual(self.rx_response(prefix='bean.room="local";')['source_type'], 'unknown')
        self.assertEqual(self.rx_response(getter='room="local"; return this.room;')['source_type'], 'unknown')

    def test_canonical_rx_default_configuration_wrapper(self):
        source = '''import rxhttp.wrapper.param.RxHttp;
import rxhttp.wrapper.param.RxHttpJsonParam;
import io.reactivex.rxjava3.functions.Consumer;
class A { void request() {
 RxHttpJsonParam.add$default(RxHttp.INSTANCE.postJson("/create",new Object[0]),"key",value,false,4,null).toObservableResponse(RoomBean.class).subscribe(new Consumer() {
 public void accept(RoomBean bean) { sink(bean.getRoomId()); }
 });
} }'''
        self.assertEqual(self.rx_response(source_override=source)['source_type'], 'network_response')
        self.assertEqual(self.rx_response(source_override=source.replace('import rxhttp.wrapper.param.RxHttpJsonParam;', 'import app.RxHttpJsonParam;'))['source_type'], 'unknown')

    def test_value_use_offset_resolves_same_line_actual_operand(self):
        source = 'class A { void emit(android.widget.EditText e) { String x=e.getText().toString(); sink(x); x="later"; } }'
        pos = source.index('sink(x)') + len('sink(')
        value = self.value(source, 'x', use_offset=pos)
        self.assertEqual(value['source_type'], 'user_input')
        self.assertEqual(self.value(source, 'x', use_offset=pos + 1)['stop_boundary'], 'source_use_offset_not_verified')

    def test_value_use_offset_rejects_comment_or_string_occurrence(self):
        for source in ('class A { void emit() { /* x */ sink(other); } }',
                       'class A { void emit() { sink("x"); } }'):
            with self.subTest(source=source):
                value = self.value(source, 'x', use_offset=source.index('x'))
                self.assertEqual(value['source_type'], 'unknown')
                self.assertEqual(value['stop_boundary'], 'source_use_offset_not_verified')

    def test_programmatically_prefilled_or_disabled_widget_not_human_input(self):
        for setup in ('e.setText("prefilled");', 'e.setEnabled(false);'):
            source = 'class A { void emit(android.widget.EditText e) { ' + setup + ' sink(e.getText().toString()); } }'
            value = self.value(source, 'e.getText().toString()')
            self.assertEqual(value['source_type'], 'unknown')
            self.assertEqual(value['stop_boundary'], 'editable_value_programmatically_set_or_disabled')
        unrelated = 'class A { void emit(android.widget.EditText e,android.widget.EditText other) { other.setText("unrelated"); sink(e.getText().toString()); } }'
        self.assertEqual(self.value(unrelated, 'e.getText().toString()')['source_type'], 'user_input')

    def test_fake_sender_does_not_promote_intent_handoff_to_human_input(self):
        target = '''import io.agora.rtc2.RtcEngine; import android.app.Activity;
class TargetActivity extends Activity { RtcEngine rtc;
 void connect() { rtc.joinChannel("token",getIntent().getStringExtra("room"),0,null); }
}'''
        fake_intent = '''import android.app.Activity; import android.content.Intent;
class Intent {}
class SenderActivity extends Activity { void launch(android.widget.EditText e) {
 startActivity(new Intent(this,TargetActivity.class).putExtra("room",e.getText().toString()));
} }'''
        row = self.check(self.report(target, files={'sources/app/SenderActivity.java': fake_intent}, canonical=False), 'channel', 'component_handoff')
        self.assertNotIn('same_intent_started_for_exact_activity', row['provenance_evidence'])
        fake_activity = '''class Activity {}
class SenderActivity extends Activity { void launch(android.widget.EditText e) {
 startActivity(new android.content.Intent(this,TargetActivity.class).putExtra("room",e.getText().toString()));
} }'''
        row = self.check(self.report(target, files={'sources/app/SenderActivity.java': fake_activity}, canonical=False), 'channel', 'component_handoff')
        self.assertNotIn('same_intent_started_for_exact_activity', row['provenance_evidence'])

    def test_prefilled_binding_capture_and_actual_bridge_not_human_input(self):
        source = '''class A {
 void create() {
  EntryBinding binding=EntryBinding.inflate();
  binding.edit.setText("prefilled");
  binding.edit.setEnabled(false);
  register(new Listener() { public void click() { A.clicked(binding); } });
 }
 static void clicked(EntryBinding binding) { sink(binding.edit.getText().toString()); }
}'''
        files = {'sources/app/EntryBinding.java': 'class EntryBinding { public final android.widget.EditText edit; }'}
        value = self.value(source, 'binding.edit.getText().toString()', files)
        self.assertEqual(value['source_type'], 'unknown')
        self.assertEqual(value['stop_boundary'], 'editable_value_programmatically_set_or_disabled')
        other = source.replace('binding.edit.setText', 'other.edit.setText').replace('binding.edit.setEnabled', 'other.edit.setEnabled')
        self.assertEqual(self.value(other, 'binding.edit.getText().toString()', files)['source_type'], 'user_input')

    def test_named_nested_owner_bridge_preserves_exact_identity(self):
        source = '''class A { static class Builder {
 void create() {
  EntryBinding binding=EntryBinding.inflate();
  binding.edit.setText("prefilled");
  register(new Listener() { public void click() { A.Builder.clicked(binding); } });
 }
 static void clicked(EntryBinding binding) { sink(binding.edit.getText().toString()); }
} }'''
        files = {'sources/app/EntryBinding.java': 'class EntryBinding { public final android.widget.EditText edit; }'}
        value = self.value(source, 'binding.edit.getText().toString()', files)
        self.assertEqual(value['source_type'], 'unknown')
        self.assertEqual(value['stop_boundary'], 'editable_value_programmatically_set_or_disabled')
        unrelated = source.replace('A.Builder.clicked(binding)', 'Other.Builder.clicked(binding)')
        self.assertEqual(self.value(unrelated, 'binding.edit.getText().toString()', files)['source_type'], 'user_input')

    def test_nested_same_method_name_different_owner_does_not_map(self):
        source = '''class A {
 static class Builder { static void bridge(String value) { sink(value); } }
 static class Other { static void bridge(String value) {} }
 void caller() { A.Other.bridge("wrong-owner"); }
}'''
        pos = source.index('sink(value)') + len('sink(')
        value = self.value(source, 'value', use_offset=pos)
        self.assertEqual(value['source_type'], 'unknown')
        self.assertEqual(value['stop_boundary'], 'method_parameter_origin_unresolved')

    def test_value_use_offset_handles_compound_expression_with_literal(self):
        source = 'class A { void emit() { sink(String.valueOf("literal-value")); } }'
        value = self.value(source, 'String.valueOf("literal-value")')
        self.assertEqual(value['source_type'], 'static_or_config')
        self.assertFalse(value['is_fixed'])
        self.assertIn('value_conversion', value['provenance_evidence'])

    def test_value_use_offset_rejects_wrong_declared_line(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        source = 'class A { void emit() {\n String x="value";\n sink(x);\n} }'
        path = root / 'sources/app/A.java'
        path.parent.mkdir(parents=True)
        path.write_text(source, encoding='utf-8')
        pos = source.index('sink(x)') + len('sink(')
        value = classify_value(root, 'sources/app/A.java', 2, 'x', use_offset=pos)
        self.assertEqual(value['source_type'], 'unknown')
        self.assertEqual(value['stop_boundary'], 'source_use_offset_not_verified')


if __name__ == '__main__':
    unittest.main()

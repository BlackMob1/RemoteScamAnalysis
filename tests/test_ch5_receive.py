import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_receive import receive_rows


class Ch5ReceiveTests(unittest.TestCase):
    def run_sources(self, sources):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, text in sources.items():
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            return receive_rows('s', 'malicious', 'meeting', root, 'test-route')

    def websocket(self, body, params='WebSocket ws, String text', extra='', parent='WebSocketListener'):
        return self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.WebSocketListener; import okhttp3.WebSocket;
import org.json.JSONObject; import okio.ByteString;
''' + extra + '''
class A extends ''' + parent + ''' {
  @Override public void onMessage(''' + params + ''') {
''' + body + '''
  }
}'''})

    def test_websocket_string_json_alias_and_exact_handler(self):
        rows = self.websocket('''String alias=text;
JSONObject parsed=new JSONObject(alias);
String action=parsed.getString("action");
handleAction(action);''')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['direction'], 'remote_to_client_callback')
        self.assertEqual(row['message_parameter'], 'text')
        self.assertEqual(row['decoded_fields'], 'action')
        self.assertIn('JSONObject', row['parser'])
        actions = json.loads(row['handler_actions'])
        self.assertEqual([a['api'] for a in actions], ['handleAction'])
        self.assertEqual(actions[0]['decoded_fields'], ['action'])
        self.assertEqual(row['control_action'], 'unknown')
        self.assertEqual(row['actual_route'], 'unknown')
        self.assertEqual(row['server_forwarding'], 'unresolved_client_side_only')
        self.assertEqual(row['callback_registration'], 'unverified')
        self.assertEqual(row['network_evidence_level'], 'presence')
        self.assertEqual(row['evidence_level'], 'callback_local_flow')
        self.assertNotIn('recovery_depth', row)
        self.assertTrue(all(e['line'] > 0 for e in json.loads(row['source_evidence'])))

    def test_websocket_callback_requires_canonical_inheritance_and_parameter_types(self):
        self.assertEqual(self.websocket('handle(text);', parent='Object'), [])
        self.assertEqual(self.websocket('handle(text);', params='Object ws, String text'), [])
        self.assertEqual(self.websocket('handle(text);', params='WebSocket ws, Object text'), [])

    def test_same_file_other_class_callback_base_is_not_borrowed(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.WebSocketListener; import okhttp3.WebSocket;
class Real extends WebSocketListener { }
class A {
  public void onMessage(WebSocket ws,String text) { handle(text); }
}'''})
        self.assertEqual(rows, [])

    def test_same_name_local_callback_type_does_not_impersonate_sdk(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
class WebSocketListener {}
class WebSocket {}
class A extends WebSocketListener {
  public void onMessage(WebSocket ws,String text) { handle(text); }
}'''})
        self.assertEqual(rows, [])

    def test_qualified_anonymous_websocket_listener(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
class A {
  Object f() { return new okhttp3.WebSocketListener() {
    public void onMessage(okhttp3.WebSocket ws,String text) { handle(text); }
  }; }
}'''})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['callback_type'], 'okhttp3.WebSocketListener')
        self.assertEqual([a['api'] for a in json.loads(rows[0]['handler_actions'])], ['handle'])

    def test_websocket_bytestring_decode_and_unrelated_bytes_negative(self):
        row = self.websocket('''String decoded=bytes.utf8();
JSONObject j=new JSONObject(decoded); consume(j.getInt("type"));''',
                             params='WebSocket ws, ByteString bytes')[0]
        self.assertEqual(row['decoded_fields'], 'type')
        self.assertIn('ByteString.utf8', row['encoding'])
        row = self.websocket('''ByteString unrelated=ByteString.encodeUtf8("{}");
JSONObject j=new JSONObject(unrelated.utf8()); consume(j.getInt("type"));''',
                             params='WebSocket ws, ByteString bytes')[0]
        self.assertEqual(row['decoded_fields'], '')
        self.assertEqual(row['parser'], 'unknown')

    def test_only_callback_parameter_json_fields_are_recovered(self):
        row = self.websocket('''JSONObject unrelated=new JSONObject("{\\"fake\\":1}");
consume(unrelated.getString("fake"));
JSONObject incoming=new JSONObject(text);
consume(incoming.getString("real"));
unrelatedCall();''')[0]
        self.assertEqual(row['decoded_fields'], 'real')
        self.assertEqual([a['api'] for a in json.loads(row['handler_actions'])], ['consume'])

    def test_json_in_other_method_does_not_supply_incoming_schema(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.*; import org.json.JSONObject;
class A extends WebSocketListener {
  public void onMessage(WebSocket ws,String text) { handle(text); }
  void unrelated(String local) { JSONObject j=new JSONObject(local); j.getString("fake"); }
}'''})
        self.assertEqual(rows[0]['decoded_fields'], '')
        self.assertEqual(rows[0]['parser'], 'unknown')

    def test_nested_json_fields_are_explicit_paths_and_dynamic_key_is_unknown(self):
        row = self.websocket('''JSONObject j=new JSONObject(text);
String command=j.getJSONObject("payload").getString("command");
String dynamic=j.getString(keyFromElsewhere); handle(command);''')[0]
        self.assertEqual(set(row['decoded_fields'].split(';')), {'payload', 'payload.command'})
        self.assertNotIn('keyFromElsewhere', row['decoded_fields'])

    def test_custom_json_parser_name_is_not_canonical_parser(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.*;
class JSONObject { JSONObject(String s){} String getString(String s){return s;} }
class A extends WebSocketListener {
  public void onMessage(WebSocket ws,String text) { JSONObject j=new JSONObject(text); handle(j.getString("fake")); }
}'''})
        self.assertEqual(rows[0]['decoded_fields'], '')
        self.assertEqual(rows[0]['parser'], 'unknown')

    def test_comment_or_literal_callback_and_field_text_are_ignored(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.*;
class A extends WebSocketListener {
  // public void onMessage(WebSocket ws,String text) { new JSONObject(text).getString("fake"); }
  String code="void onMessage(WebSocket ws,String text) { }";
}'''})
        self.assertEqual(rows, [])
        row = self.websocket('String fake="new JSONObject(text).getString(\\"fake\\")";')[0]
        self.assertEqual(row['decoded_fields'], '')

    def test_datachannel_array_decode_and_receiver_proof_negative(self):
        sources = {'sources/app/A.java': '''package app;
import org.webrtc.DataChannel; import org.json.JSONObject;
class A implements DataChannel.Observer {
  public void onMessage(DataChannel.Buffer buffer) {
    String data=new String(buffer.data.array(), "UTF-8");
    JSONObject j=new JSONObject(data); handle(j.getString("operation"));
  }
}'''}
        row = self.run_sources(sources)[0]
        self.assertEqual(row['callback_type'], 'org.webrtc.DataChannel.Observer')
        self.assertEqual(row['decoded_fields'], 'operation')
        self.assertIn('ByteBuffer.array', row['encoding'])
        sources['sources/app/A.java'] = sources['sources/app/A.java'].replace('implements DataChannel.Observer', 'implements Runnable')
        self.assertEqual(self.run_sources(sources), [])

    def test_datachannel_explicit_bytebuffer_copy_is_bound(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import org.webrtc.DataChannel; import java.nio.ByteBuffer; import org.json.JSONObject;
class A implements DataChannel.Observer {
  public void onMessage(DataChannel.Buffer buffer) {
    ByteBuffer bb=buffer.data;
    byte[] bytes=new byte[bb.remaining()]; bb.get(bytes);
    JSONObject j=new JSONObject(new String(bytes, "UTF-8")); handle(j.getInt("type"));
  }
}'''})[0]
        self.assertEqual(row['decoded_fields'], 'type')
        self.assertIn('ByteBuffer.get(byte[])', row['encoding'])

    def test_datachannel_unrelated_buffer_cannot_supply_message(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import org.webrtc.DataChannel; import java.nio.ByteBuffer; import org.json.JSONObject;
class A implements DataChannel.Observer {
  public void onMessage(DataChannel.Buffer buffer) {
    ByteBuffer bb=ByteBuffer.wrap(new byte[0]); byte[] bytes=bb.array();
    JSONObject j=new JSONObject(new String(bytes)); handle(j.getInt("fake"));
  }
}'''})[0]
        self.assertEqual(row['decoded_fields'], '')

    def test_bytertc_room_and_peer_callbacks_sender_is_logical_identifier(self):
        for callback in ('onRoomMessageReceived', 'onUserMessageReceived'):
            with self.subTest(callback=callback):
                row = self.run_sources({'sources/app/A.java': '''package app;
import com.ss.bytertc.engine.handler.IRTCRoomEventHandler; import org.json.JSONObject;
class A extends IRTCRoomEventHandler {
  public void ''' + callback + '''(String uid,String message) {
    JSONObject j=new JSONObject(message); handle(j.getString("command"));
  }
}'''})[0]
                self.assertEqual(row['remote_sender_parameter'], 'uid')
                self.assertEqual(row['remote_sender_role'], 'logical_peer_id')
                self.assertEqual(row['remote_sender_identity'], 'unknown')
                self.assertEqual(row['decoded_fields'], 'command')

    def test_bytertc_similar_unqualified_base_and_wrong_signature_are_negative(self):
        sources = {'sources/app/A.java': '''package app;
class IRTCRoomEventHandler {}
class A extends IRTCRoomEventHandler {
  public void onRoomMessageReceived(String uid,String message) { handle(message); }
}'''}
        self.assertEqual(self.run_sources(sources), [])
        sources['sources/app/A.java'] = '''package app;
import com.ss.bytertc.engine.handler.IRTCRoomEventHandler;
class A extends IRTCRoomEventHandler {
  public void onRoomMessageReceived(int uid,String message) { handle(message); }
}'''
        self.assertEqual(self.run_sources(sources), [])

    def test_agora_stream_bytes_decode_and_exact_sender_parameter(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import io.agora.rtc2.IRtcEngineEventHandler; import org.json.JSONObject;
class A extends IRtcEngineEventHandler {
  public void onStreamMessage(int uid,int streamId,byte[] data) {
    byte[] alias=data; JSONObject j=new JSONObject(new String(alias,"UTF-8"));
    handle(j.getString("action"));
  }
}'''})[0]
        self.assertEqual(row['remote_sender_parameter'], 'uid')
        self.assertEqual(row['decoded_fields'], 'action')
        self.assertEqual(row['actual_route'], 'unknown')

    def test_agora_wrong_callback_shape_cannot_be_upgraded_from_sdk_import(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import io.agora.rtc2.IRtcEngineEventHandler;
class A extends IRtcEngineEventHandler {
  public void onStreamMessage(int uid,byte[] data) { handle(data); }
}'''})
        self.assertEqual(rows, [])

    def test_mqtt_payload_and_topic_roles_are_distinct(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import org.eclipse.paho.client.mqttv3.MqttCallback;
import org.eclipse.paho.client.mqttv3.MqttMessage; import org.json.JSONObject;
class A implements MqttCallback {
  public void messageArrived(String topic,MqttMessage message) {
    byte[] bytes=message.getPayload(); JSONObject j=new JSONObject(new String(bytes,"UTF-8"));
    handle(j.getString("cmd"));
  }
}'''})[0]
        self.assertEqual(row['remote_sender_parameter'], 'topic')
        self.assertEqual(row['remote_sender_role'], 'logical_topic')
        self.assertEqual(row['remote_sender_identity'], 'unknown')
        self.assertEqual(row['decoded_fields'], 'cmd')
        self.assertIn('MqttMessage.getPayload', row['encoding'])

    def test_mqtt_topic_or_unrelated_message_is_not_payload_source(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import org.eclipse.paho.client.mqttv3.*; import org.json.JSONObject;
class A implements MqttCallback {
  public void messageArrived(String topic,MqttMessage message) {
    JSONObject j=new JSONObject(topic); handle(j.getString("fake"));
  }
}'''})[0]
        self.assertEqual(row['decoded_fields'], '')
        self.assertEqual(row['parser'], 'unknown')
        rows = self.run_sources({'sources/app/A.java': '''package app;
class MqttCallback {} class MqttMessage {}
class A extends MqttCallback { public void messageArrived(String topic,MqttMessage message) { handle(message); } }'''})
        self.assertEqual(rows, [])

    def test_declared_generated_protobuf_parse_is_bound_to_incoming_bytes(self):
        rows = self.run_sources({
            'sources/app/Wire.java': '''package app; class Wire extends com.google.protobuf.GeneratedMessageLite<Wire,Wire.Builder> {}''',
            'sources/app/A.java': '''package app;
import io.agora.rtc2.IRtcEngineEventHandler;
class A extends IRtcEngineEventHandler {
  public void onStreamMessage(int uid,int streamId,byte[] data) {
    Wire message=Wire.parseFrom(data); handle(message.getCommand());
  }
}''',
        })
        row = rows[0]
        self.assertEqual(row['parser'], 'app.Wire.parseFrom')
        self.assertEqual(row['decoded_fields'], 'protobuf_accessor:getCommand')

    def test_parsefrom_name_alone_or_other_bytes_do_not_prove_protobuf_receive(self):
        template = '''package app;
import io.agora.rtc2.IRtcEngineEventHandler;
class A extends IRtcEngineEventHandler {
  public void onStreamMessage(int uid,int streamId,byte[] data) {
    Wire message=Wire.parseFrom(SOURCE); handle(message.getCommand());
  }
}'''
        row = self.run_sources({'sources/app/A.java': template.replace('SOURCE', 'data'),
                                'sources/app/Wire.java': 'package app; class Wire {}'})[0]
        self.assertEqual(row['parser'], 'unknown')
        row = self.run_sources({'sources/app/A.java': template.replace('SOURCE', 'unrelated'),
                                'sources/app/Wire.java': 'package app; class Wire extends com.google.protobuf.GeneratedMessageLite<Wire,Wire.Builder> {}'})[0]
        self.assertEqual(row['parser'], 'unknown')
        self.assertEqual(row['decoded_fields'], '')

    def test_base64_decode_is_only_from_canonical_class_and_bound_message(self):
        row = self.websocket('''byte[] bytes=Base64.decode(text,0);
JSONObject j=new JSONObject(new String(bytes,"UTF-8")); handle(j.getString("cmd"));''',
                             extra='import android.util.Base64;')[0]
        self.assertEqual(row['decoded_fields'], 'cmd')
        self.assertIn('Base64.decode', row['encoding'])
        row = self.websocket('''byte[] bytes=Base64.decode("unrelated",0);
JSONObject j=new JSONObject(new String(bytes)); handle(j.getString("fake"));''',
                             extra='import android.util.Base64;')[0]
        self.assertEqual(row['decoded_fields'], '')
        row = self.websocket('''byte[] bytes=Base64.decode(text,0);
JSONObject j=new JSONObject(new String(bytes)); handle(j.getString("fake"));''',
                             extra='class Base64 { static byte[] decode(String s,int f){return null;} }')[0]
        self.assertEqual(row['parser'], 'unknown')

    def test_typed_control_action_requires_message_argument_or_decoded_field_branch(self):
        row = self.websocket('''JSONObject j=new JSONObject(text); String action=j.getString("action");
if(action.equals("back")) { service.performGlobalAction(1); }
service.performGlobalAction(2); unrelated();''',
                             extra='import android.accessibilityservice.AccessibilityService;',
                             )[0]
        # No declared service receiver exists in this source: a control-looking
        # name cannot establish the Android control API type.
        self.assertEqual(row['control_action'], 'unknown')
        sources = {'sources/app/A.java': '''package app;
import okhttp3.*; import org.json.JSONObject;
import android.accessibilityservice.AccessibilityService;
class A extends WebSocketListener {
  AccessibilityService service;
  public void onMessage(WebSocket ws,String text) {
    JSONObject j=new JSONObject(text); String action=j.getString("action");
    if(action.equals("back")) { service.performGlobalAction(1); }
    service.performGlobalAction(2); unrelated();
  }
}'''}
        row = self.run_sources(sources)[0]
        self.assertEqual(row['control_action'], 'service.performGlobalAction')
        actions = json.loads(row['handler_actions'])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]['binding'], 'decoded_field_branch')
        self.assertEqual(actions[0]['branch_evidence'][0]['fields'], ['action'])

    def test_control_action_type_is_not_borrowed_from_another_class(self):
        row = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.*; import org.json.JSONObject; import android.accessibilityservice.AccessibilityService;
class Other { AccessibilityService service; }
class Fake { void performGlobalAction(int i) {} }
class A extends WebSocketListener {
  Fake service;
  public void onMessage(WebSocket ws,String text) {
    JSONObject j=new JSONObject(text); String action=j.getString("action");
    if(action.equals("back")) { service.performGlobalAction(1); }
  }
}'''})[0]
        self.assertEqual(row['control_action'], 'unknown')

    def test_reassignment_and_branch_escaped_alias_do_not_create_schema(self):
        row = self.websocket('''String alias=text; alias="unrelated";
JSONObject j=new JSONObject(alias); handle(j.getString("fake"));''')[0]
        self.assertEqual(row['decoded_fields'], '')
        self.assertIn('ambiguous_or_branch_escaped', row['stop_boundary'])
        row = self.websocket('''String alias;
if(flag) { alias=text; }
JSONObject j=new JSONObject(alias); handle(j.getString("fake"));''')[0]
        self.assertEqual(row['decoded_fields'], '')

    def test_sdk_sources_and_native_artifacts_are_not_receive_callbacks(self):
        sources = {
            'sources/okhttp3/Fake.java': '''package okhttp3; class Fake extends WebSocketListener { public void onMessage(WebSocket ws,String text){ handle(text); } }''',
            'resources/libwebrtc.so': 'onMessage JSONObject.getString(command)',
        }
        self.assertEqual(self.run_sources(sources), [])

    def test_kotlin_anonymous_callback_has_typed_receiver(self):
        rows = self.run_sources({'sources/app/A.kt': '''package app
import okhttp3.WebSocketListener
import okhttp3.WebSocket
class A {
  val listener=object : WebSocketListener() {
    override fun onMessage(ws: WebSocket, text: String) {
      handle(text)
    }
  }
}'''})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['message_parameter'], 'text')

    def test_empty_root(self):
        self.assertEqual(self.run_sources({}), [])

    def test_unregistered_callback_local_fields_do_not_upgrade_network_recovery(self):
        row = self.websocket('JSONObject j=new JSONObject(text); handle(j.getString("cmd"));')[0]
        self.assertEqual(row['decoded_fields'], 'cmd')
        self.assertEqual(row['callback_registration'], 'unverified')
        self.assertEqual(row['evidence_level'], 'callback_local_flow')
        self.assertEqual(row['network_evidence_level'], 'presence')
        self.assertEqual(row['callback_recovery_scope'], 'callback_only_local_source_flow')
        self.assertNotIn('recovery_depth', row)
        self.assertTrue(all('callback_only' in claim['scope'] for claim in json.loads(row['claims'])))

    def test_nonoverride_static_helper_and_kotlin_helper_are_not_callbacks(self):
        rows = self.run_sources({'sources/app/A.java': '''package app;
import okhttp3.*;
class A extends WebSocketListener {
  public static void onMessage(WebSocket ws,String text) { handle(text); }
}'''})
        self.assertEqual(rows, [])
        rows = self.run_sources({'sources/app/A.kt': '''package app
import okhttp3.WebSocketListener
import okhttp3.WebSocket
class A : WebSocketListener() {
  fun onMessage(ws: WebSocket,text: String) { handle(text) }
}'''})
        self.assertEqual(rows, [])

    def test_named_kotlin_callback_explicit_override_is_detected(self):
        rows = self.run_sources({'sources/app/A.kt': '''package app
import okhttp3.WebSocketListener
import okhttp3.WebSocket
class A : WebSocketListener() {
  override fun onMessage(ws: WebSocket,text: String) { handle(text) }
}'''})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['network_evidence_level'], 'presence')

    def test_mutated_incoming_payload_or_json_field_is_not_remote_schema(self):
        row = self.websocket('text += "unrelated"; JSONObject j=new JSONObject(text); handle(j.getString("fake"));')[0]
        self.assertEqual(row['decoded_fields'], '')
        row = self.websocket('''JSONObject j=new JSONObject(text); JSONObject alias=j;
j.put("command","local"); handle(alias.getString("command"));''')[0]
        self.assertEqual(row['decoded_fields'], '')
        row = self.run_sources({'sources/app/A.java': '''package app;
import org.webrtc.DataChannel; import java.nio.ByteBuffer; import org.json.JSONObject;
class A implements DataChannel.Observer {
  public void onMessage(DataChannel.Buffer buffer) {
    buffer.data=ByteBuffer.wrap(new byte[0]);
    JSONObject j=new JSONObject(new String(buffer.data.array())); handle(j.getString("fake"));
  }
}'''})[0]
        self.assertEqual(row['decoded_fields'], '')

    def test_parser_without_field_still_retains_decoder_evidence(self):
        row = self.websocket('JSONObject j=new JSONObject(text);')[0]
        self.assertIn('JSONObject', row['parser'])
        self.assertEqual(row['decoded_fields'], '')
        self.assertTrue(any(e['rule'] == 'json_parser_bound_to_callback_parameter' for e in json.loads(row['source_evidence'])))

    def test_json_array_parser_only_when_constructor_uses_actual_message(self):
        row = self.websocket('org.json.JSONArray array=new org.json.JSONArray(text);')[0]
        self.assertIn('JSONArray', row['parser'])
        self.assertEqual(row['decoded_fields'], '')
        row = self.websocket('org.json.JSONArray array=new org.json.JSONArray("[]");')[0]
        self.assertEqual(row['parser'], 'unknown')

    def test_kotlin_parameter_overwrite_without_semicolon_cannot_bind_handler(self):
        row = self.run_sources({'sources/app/A.kt': '''package app
import okhttp3.WebSocketListener
import okhttp3.WebSocket
class A : WebSocketListener() {
  override fun onMessage(ws: WebSocket,text: String) {
    text = locallyGenerated
    handle(text)
  }
}'''})[0]
        self.assertEqual(json.loads(row['handler_actions']), [])
        self.assertIn('ambiguous_or_branch_escaped', row['stop_boundary'])


if __name__ == '__main__':
    unittest.main()

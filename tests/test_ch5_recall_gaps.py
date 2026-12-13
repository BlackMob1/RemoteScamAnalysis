"""Source-only paired regressions distilled from verified corpus callsites."""
import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import message_chain_rows


class ConfirmedRecallGapTests(unittest.TestCase):
    def rows(self, body, getter='', extra='', imports='import okhttp3.OkHttpClient; import okhttp3.Request; import okhttp3.WebSocket; import org.json.JSONObject;'):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('package app;\n' + imports + '\nclass A {\n' + getter + '\n' + extra + '\n void run(WebSocket ws) {\n' + body + '\n }\n}')
            return message_chain_rows('s', 'test', 'fixture', root)

    def test_canonical_singleton_getter_websocket_request_bound(self):
        rows = self.rows('Request request=new Request.Builder().url("wss://service.test/ws").build();\nA.INSTANCE.getClient().newWebSocket(request,listener);',
                         getter='OkHttpClient getClient(){return client;}', extra='static A INSTANCE=new A(); OkHttpClient client;')
        setup = [row for row in rows if row['network_sink'] == 'OkHttpClient.newWebSocket']
        self.assertEqual(len(setup), 1)
        self.assertEqual(setup[0]['endpoint_if_available'], 'wss://service.test/ws')
        self.assertEqual(setup[0]['line'], 8)

    def test_fake_same_getter_does_not_recover_network(self):
        rows = self.rows('Request request=new Request.Builder().url("wss://service.test/ws").build();\nA.INSTANCE.getClient().newWebSocket(request,listener);',
                         getter='FakeClient getClient(){return client;}', extra='static A INSTANCE=new A(); FakeClient client;')
        self.assertEqual([r for r in rows if r['network_sink'] == 'OkHttpClient.newWebSocket'], [])

    def test_parameterized_okhttp_factory_reaches_real_http_send(self):
        imports = ('import okhttp3.OkHttpClient; import okhttp3.Request; '
                   'import okhttp3.WebSocket; import org.json.JSONObject; '
                   'import android.content.Context;')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
''' + imports + '''
class A {
  OkHttpClient client;
  OkHttpClient getClient(Context context) { return client; }
  void run(Context context) throws Exception {
    Request request = new Request.Builder().url("https://api.test/submit").build();
    getClient(context).newCall(request).enqueue(callback);
  }
}''')
            rows = message_chain_rows('s', 'test', 'nfc', root)
        hits = [r for r in rows if 'OkHttpClient.newCall' in r.get('network_sink', '')]
        self.assertEqual(len(hits), 1, rows)
        self.assertIn('https://api.test/submit', hits[0]['endpoint_if_available'])

    def test_parameterized_factory_with_non_http_return_stays_negative(self):
        imports = ('import okhttp3.OkHttpClient; import okhttp3.Request; '
                   'import okhttp3.WebSocket; import org.json.JSONObject; '
                   'import android.content.Context;')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
''' + imports + '''
class A {
  Object getClient(Context context) { return null; }
  void run(Context context) throws Exception {
    Request request = new Request.Builder().url("https://api.test/submit").build();
    getClient(context).newCall(request).enqueue(callback);
  }
}''')
            rows = message_chain_rows('s', 'test', 'nfc', root)
        self.assertFalse(any('OkHttpClient.newCall' in r.get('network_sink', '') for r in rows), rows)

    def test_nested_local_class_helper_does_not_shadow_callsite_return_type(self):
        imports = ('import okhttp3.OkHttpClient; import okhttp3.Request; '
                   'import okhttp3.WebSocket; import org.json.JSONObject; '
                   'import android.content.Context;')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
''' + imports + '''
class A {
  Object getClient(Context context) { return null; }
  void run(Context context) throws Exception {
    class Local {
      OkHttpClient getClient(Context context) { return new OkHttpClient(); }
      void nested(Context context) { getClient(context); }
    }
    Request request = new Request.Builder().url("https://api.test/submit").build();
    getClient(context).newCall(request).enqueue(callback);
  }
}''')
            rows = message_chain_rows('s', 'test', 'nfc', root)
        self.assertFalse(any('OkHttpClient.newCall' in r.get('network_sink', '') for r in rows), rows)

    def test_unrelated_request_not_borrowed_for_getter_handshake(self):
        rows = self.rows('Request other=new Request.Builder().url("wss://other.test/ws").build();\ngetClient().newWebSocket(incomingRequest,listener);', getter='OkHttpClient getClient(){return client;}')
        row = next(r for r in rows if r['network_sink'] == 'OkHttpClient.newWebSocket')
        self.assertEqual(row['endpoint_if_available'], '')

    def test_real_nested_login_field_path_is_data_token(self):
        rows = self.rows('JSONObject outer=new JSONObject();outer.put("type","login");\nJSONObject data=new JSONObject();data.put("token",UserShareConfig.INSTANCE.getToken());\nouter.put("data",data);ws.send(outer.toString());')
        row = next(r for r in rows if r['network_sink'] == 'WebSocket.send')
        self.assertIn('data.token', row['schema_fields'])
        self.assertIn(['data.token', 'UserShareConfig.INSTANCE.getToken()'], json.loads(row['field_bindings_json']))

    def test_same_named_child_in_other_object_not_borrowed(self):
        rows = self.rows('JSONObject outer=new JSONObject();JSONObject data=new JSONObject();JSONObject unrelated=new JSONObject();\nunrelated.put("token",secret);outer.put("data",data);ws.send(outer.toString());')
        row = next(r for r in rows if r['network_sink'] == 'WebSocket.send')
        self.assertNotIn('data.token', row['schema_fields'])
        self.assertNotIn('secret', row['payload_source'])

    def test_child_reset_before_binding_omits_old_token(self):
        rows = self.rows('JSONObject outer=new JSONObject();JSONObject data=new JSONObject();data.put("token",oldToken);\ndata=new JSONObject();data.put("kind","fresh");outer.put("data",data);ws.send(outer.toString());')
        row = next(r for r in rows if r['network_sink'] == 'WebSocket.send')
        self.assertNotIn('data.token', row['schema_fields'])
        self.assertNotIn('oldToken', row['payload_source'])
        self.assertIn('data.kind', row['schema_fields'])

    def test_child_alias_reset_must_not_attach_old_instance_token(self):
        rows = self.rows('JSONObject outer=new JSONObject();JSONObject old=new JSONObject();old.put("token",secret);\nJSONObject data=old;data=new JSONObject();outer.put("data",data);ws.send(outer.toString());')
        row = next(r for r in rows if r['network_sink'] == 'WebSocket.send')
        self.assertNotIn('data.token', row['schema_fields'])
        self.assertNotIn('secret', row['payload_source'])

    def test_fake_json_type_not_treated_as_serializer(self):
        rows = self.rows('JSONObject outer=new JSONObject();JSONObject data=new JSONObject();data.put("token",secret);\nouter.put("data",data);ws.send(outer.toString());',
                         imports='import okhttp3.WebSocket; import app.JSONObject;')
        row = next(r for r in rows if r['network_sink'] == 'WebSocket.send')
        self.assertEqual(row['schema_fields'], '')

    def test_http_stream_parameter_reaches_same_class_helper_write(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
import java.net.URL; import java.net.HttpURLConnection; import java.io.DataOutputStream;
class A {
 void run() throws Exception {
   HttpURLConnection c=(HttpURLConnection)new URL("https://service.test").openConnection();
   DataOutputStream stream=new DataOutputStream(c.getOutputStream());
   send(stream);
 }
 void send(DataOutputStream out) throws Exception { out.write(payload); }
}''')
            rows = message_chain_rows('s', 'test', 'fixture', root, '')
            writes = [r for r in rows if r.get('relative_path') == 'sources/app/A.java'
                      and r.get('network_sink') == 'HttpURLConnection.getOutputStream -> OutputStream.write']
            self.assertTrue(any(r['line'] == 9 for r in writes), writes)

    def test_retrofit_enqueue_is_reported_as_request_execution(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
import retrofit2.Call; import retrofit2.http.POST;
interface ApiService { @POST("lookup") Call<String> lookup(String id); }
class A {
 ApiService service;
 void run() {
   Call<String> pending=service.lookup("x");
   pending.enqueue(callback);
 }
}''')
            rows = message_chain_rows('s', 'test', 'fixture', root, '')
            executes = [r for r in rows if r.get('communication_stage') == 'request_execution'
                        and 'Call.enqueue' in r.get('network_sink', '')]
            self.assertEqual(len(executes), 1, rows)
            self.assertEqual(executes[0]['line'], 8)

    def test_inline_retrofit_enqueue_is_reported_as_request_execution(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('''package app;
import retrofit2.Call; import retrofit2.http.POST;
interface ApiService { @POST("lookup") Call<String> lookup(String id); }
class A {
 ApiService service;
 void run() {
   service.lookup("x").enqueue(callback);
 }
}''')
            rows = message_chain_rows('s', 'test', 'fixture', root, '')
            executes = [r for r in rows if r.get('communication_stage') == 'request_execution'
                        and 'Call.enqueue' in r.get('network_sink', '')]
            self.assertEqual(len(executes), 1, rows)
            self.assertEqual(executes[0]['line'], 7)


if __name__ == '__main__':
    unittest.main()

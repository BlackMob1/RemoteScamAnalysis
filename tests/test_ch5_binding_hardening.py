import json
import tempfile
import unittest
from pathlib import Path
from trace_analysis.ch5_backward import message_chain_rows


class BindingHardeningTests(unittest.TestCase):
    def rows(self, text, files=None, route='Custom'):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for rel,src in {'sources/app/A.java':text,**(files or {})}.items():
                p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(src)
            return message_chain_rows('s','control','meeting',root,route)

    def test_comment_and_string_are_not_sinks(self):
        rows=self.rows('''package app; import okhttp3.WebSocket;
class A { WebSocket ws;
 void f() { // ws.send("bad");
 String debug="ws.send(fake)";
 }
}''')
        self.assertEqual(rows,[])

    def test_actual_send_after_comment_still_recovered_with_absolute_line(self):
        rows=self.rows('''package app; import okhttp3.WebSocket;
class A { WebSocket ws;
 // a preceding method
 void a() { }
 void f() {
 ws.send("actual");
 }
}''')
        hits=[x for x in rows if x['network_sink']=='WebSocket.send']
        self.assertEqual(len(hits),1)
        self.assertEqual(hits[0]['line'],6)

    def test_forward_transform_order_is_json_bytes_base64(self):
        rows=self.rows('''package app; import okhttp3.WebSocket; import org.json.JSONObject; import android.util.Base64;
class A { WebSocket ws;
 void f() throws Exception {
 JSONObject j=new JSONObject();j.put("device","fixed");
 String wire=Base64.encodeToString(j.toString().getBytes("UTF-8"),2);
 ws.send(wire);
 }
}''')
        hit=next(x for x in rows if x['network_sink']=='WebSocket.send')
        self.assertIn('JSONObject.toString -> getBytes -> Base64 -> WebSocket.send',hit['transform_chain'])
        self.assertEqual(hit['recovery_depth'],'L5')

    def test_untyped_encryption_name_is_not_crypto_proof(self):
        rows=self.rows('''package app; import okhttp3.WebSocket;
class A { WebSocket ws;
 void f(String x){ ws.send(encrypt(x)); }
 String encrypt(String x){return x;}
}''')
        self.assertTrue(rows)
        self.assertTrue(all(not x['crypto'] for x in rows))

    def test_unknown_field_origin_does_not_count_l5(self):
        rows=self.rows('''package app; import okhttp3.WebSocket; import org.json.JSONObject;
class A { WebSocket ws;
 void f(String room) throws Exception {
 JSONObject j=new JSONObject(); j.put("roomId",room);
 ws.send(j.toString());
 }
}''')
        hit=next(x for x in rows if x['network_sink']=='WebSocket.send')
        self.assertEqual(hit['recovery_depth'],'L4')
        self.assertIn('source_not_recovered',hit['stop_boundary'])

    def test_reassignment_after_put_does_not_change_original_input(self):
        rows=self.rows('''package app; import okhttp3.WebSocket; import org.json.JSONObject; import android.widget.EditText;
class A { WebSocket ws;
 void f(EditText e) throws Exception {
 String room=e.getText().toString();
 JSONObject j=new JSONObject();j.put("roomId",room);
 room="later";
 ws.send(j.toString());
 }
}''')
        hit=next(x for x in rows if x['network_sink']=='WebSocket.send')
        origins=json.loads(hit['field_sources_json'])
        self.assertEqual(origins[0]['source_type'],'user_input')
        self.assertEqual(origins[0]['is_fixed'],0)

    def test_websocket_url_is_from_actual_request(self):
        rows=self.rows('''package app; import okhttp3.*;
class A { OkHttpClient client; WebSocketListener listener;
 void f() {
 Request actual=new Request.Builder().url("wss://real.example/ws").build();
 String debug="wss://other.example/ws";
 client.newWebSocket(actual,listener);
 }
}''')
        hit=next(x for x in rows if x['network_sink']=='OkHttpClient.newWebSocket')
        self.assertEqual(hit['endpoint_if_available'],'wss://real.example/ws')

    def test_request_builder_instance_mutations_are_bound(self):
        rows=self.rows('''package app; import okhttp3.*; import org.json.JSONObject;
class A { OkHttpClient client;
 void f() throws Exception {
 JSONObject j=new JSONObject();j.put("x","fixed");
 Request.Builder b=new Request.Builder();
 b.url("https://real.example/x");
 b.post(RequestBody.create(MediaType.parse("application/json"),j.toString()));
 Request r=b.build();
 client.newCall(r).execute();
 }
}''')
        hit=next(x for x in rows if x['transport']=='HTTP')
        self.assertEqual(hit['endpoint_if_available'],'https://real.example/x')
        self.assertIn('Request.Builder.post',hit['network_sink'])

    def test_request_execution_uses_same_call_instance(self):
        source='''package app; import okhttp3.*;
class A { OkHttpClient client;
 void f() throws Exception {
 Request a=new Request.Builder().url("https://first.example/x").build();
 Request b=new Request.Builder().url("https://second.example/x").build();
 Call call=client.newCall(a);
 call=client.newCall(b);
 call.execute();
 }
}'''
        rows=self.rows(source)
        first=next(r for r in rows if r['endpoint_if_available']=='https://first.example/x')
        self.assertEqual(first['request_execution'],'not_visible')
        self.assertNotIn(' -> execute',first['network_sink'])

    def test_unique_call_alias_can_reach_execution(self):
        rows=self.rows('''package app; import okhttp3.*;
class A { OkHttpClient client;
 void f() throws Exception {
 Request a=new Request.Builder().url("https://real.example/x").build();
 Call call=client.newCall(a);
 call.execute();
 }
}''')
        self.assertEqual(next(r for r in rows if r['transport']=='HTTP')['request_execution'],'execute')

    def test_typed_cipher_transform_is_proven(self):
        rows=self.rows('''package app; import okhttp3.WebSocket; import javax.crypto.Cipher;
class A { WebSocket ws;
 void f(Cipher cipher,byte[] bytes) throws Exception {
 ws.send(cipher.doFinal(bytes));
 }
}''')
        hit=next(x for x in rows if x['network_sink']=='WebSocket.send')
        self.assertEqual(hit['crypto'],'Cipher.doFinal')

    def test_conditional_request_definition_is_not_bound(self):
        rows=self.rows('''package app; import okhttp3.*;
class A { OkHttpClient client;
 void f(boolean enabled) throws Exception {
 Request r=null;
 if(enabled){r=new Request.Builder().url("https://real.example/").build();}
 client.newCall(r).execute();
 }
}''')
        self.assertTrue(rows)
        self.assertTrue(all(not r["endpoint_if_available"] and r["evidence_level"]=="reachable_use" for r in rows))

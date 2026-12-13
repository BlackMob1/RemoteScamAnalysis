import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import message_chain_rows


class NestedJsonTests(unittest.TestCase):
    def run_source(self, statements):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/'sources/app/A.java';p.parent.mkdir(parents=True)
            p.write_text('''package app; import org.json.JSONObject; import okhttp3.WebSocket;
class A { WebSocket ws;
 void f() throws Exception {
'''+statements+'''
 }
}''')
            return next(r for r in message_chain_rows('s','control','meeting',root,'Custom') if r['network_sink']=='WebSocket.send')

    def test_nested_fields_have_original_value_origin(self):
        row=self.run_source('''JSONObject data=new JSONObject();data.put("token","fixed-token");
JSONObject outer=new JSONObject();outer.put("type","login");outer.put("data",data);
ws.send(outer.toString());''')
        self.assertIn('data.token',row['schema_fields'])
        origins=json.loads(row['field_sources_json'])
        token=next(x for x in origins if x['field']=='data.token')
        self.assertEqual(token['source_type'],'static_or_config')
        self.assertEqual(token['fixed_value'],'"fixed-token"')

    def test_unused_neighbor_json_is_not_attached(self):
        row=self.run_source('''JSONObject data=new JSONObject();data.put("token","unused");
JSONObject outer=new JSONObject();outer.put("data","ordinary");
ws.send(outer.toString());''')
        self.assertNotIn('token',row['schema_fields'])

    def test_child_reset_does_not_reuse_prior_fields(self):
        row=self.run_source('''JSONObject data=new JSONObject();data.put("token","old");
data=new JSONObject();data.put("room","current");
JSONObject outer=new JSONObject();outer.put("data",data);
ws.send(outer.toString());''')
        self.assertEqual(row['schema_fields'],'data.room')

    def test_unresolved_alias_stays_object_boundary(self):
        row=self.run_source('''JSONObject data=new JSONObject();data.put("token","fixed");
JSONObject alias=unknown(data);
JSONObject outer=new JSONObject();outer.put("data",alias);
ws.send(outer.toString());''')
        self.assertEqual(row['schema_fields'],'data')
        self.assertNotEqual(row['recovery_depth'],'L5')

    def test_nested_gson_dto_inside_message_envelope_keeps_nested_fields(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            files={
                'sources/app/A.java':'''package app;
import okhttp3.WebSocket; import com.google.gson.Gson;
class A { WebSocket ws; void send(String command) {
 NfcInfo info=new NfcInfo(command);
 Envelope envelope=new Envelope("message",new Gson().toJson(info));
 ws.send(new Gson().toJson(envelope));
} }''',
                'sources/app/NfcInfo.java':'''package app;
class NfcInfo { String cardBytes; NfcInfo(String value) { this.cardBytes=value; } }''',
                'sources/app/Envelope.java':'''package app;
class Envelope { String type; String text; Envelope(String type,String text) { this.type=type; this.text=text; } }''',
            }
            for rel,text in files.items():
                p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
            row=next(r for r in message_chain_rows('s','nfc','nfc',root,'NFC') if r['network_sink']=='WebSocket.send')
            self.assertIn('text.cardBytes',row['schema_fields'])
            bindings=json.loads(row['field_bindings_json'])
            self.assertIn(['text.cardBytes','command'],bindings)

    def test_unresolved_nested_helper_does_not_invent_dto_members(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            files={
                'sources/app/A.java':'''package app;
import okhttp3.WebSocket; import com.google.gson.Gson;
class A { WebSocket ws; NfcInfo unknown(NfcInfo x) { return x; }
void send(String command) { NfcInfo info=new NfcInfo(command); NfcInfo alias=unknown(info);
 Envelope envelope=new Envelope("message",new Gson().toJson(alias)); ws.send(new Gson().toJson(envelope)); } }''',
                'sources/app/NfcInfo.java':'''package app;
class NfcInfo { String cardBytes; NfcInfo(String value) { this.cardBytes=value; } }''',
                'sources/app/Envelope.java':'''package app;
class Envelope { String type; String text; Envelope(String type,String text) { this.type=type; this.text=text; } }''',
            }
            for rel,text in files.items():
                p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
            row=next(r for r in message_chain_rows('s','nfc','nfc',root,'NFC') if r['network_sink']=='WebSocket.send')
            self.assertNotIn('text.cardBytes',row['schema_fields'])


if __name__=='__main__':unittest.main()

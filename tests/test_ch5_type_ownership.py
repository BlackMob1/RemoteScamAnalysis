"""Type ownership controls: API spelling is insufficient transport proof."""

import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import message_chain_rows


class Ch5TypeOwnershipTests(unittest.TestCase):
    def _rows(self, files, route="Custom"):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for relative, source in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding="utf-8")
            return message_chain_rows("ownership", "control", "meeting", root, route)

    def test_application_websocket_class_is_not_network(self):
        rows = self._rows({"sources/app/A.java": '''
            package app;
            class WebSocket { void send(String value){} }
            class A {
              WebSocket ws;
              void f(){ ws.send("cache-entry"); }
            }
        '''})
        self.assertFalse(any(row["transport"] == "WebSocket" for row in rows))

    def test_same_package_class_overrides_wildcard_websocket_import(self):
        rows = self._rows({
            "sources/app/WebSocket.java": '''
                package app; class WebSocket { void send(String value){} }
            ''',
            "sources/app/A.java": '''
                package app; import okhttp3.*;
                class A {
                  WebSocket ws;
                  void f(){ ws.send("cache-entry"); }
                }
            ''',
        })
        self.assertFalse(any(row["transport"] == "WebSocket" for row in rows))

    def test_qualified_application_type_does_not_borrow_sdk_import(self):
        rows = self._rows({
            "sources/app/WebSocket.java": '''
                package app; class WebSocket { void send(String value){} }
            ''',
            "sources/app/A.java": '''
                package app; import okhttp3.WebSocket;
                class A {
                  app.WebSocket ws;
                  void f(){ ws.send("cache-entry"); }
                }
            ''',
        })
        self.assertFalse(any(row["transport"] == "WebSocket" for row in rows))

    def test_canonical_websocket_import_and_fqcn_remain_positive(self):
        for declaration in ("import okhttp3.WebSocket;", ""):
            with self.subTest(declaration=declaration):
                typ = "WebSocket" if declaration else "okhttp3.WebSocket"
                rows = self._rows({"sources/app/A.java": f'''
                    package app; {declaration}
                    class A {{
                      {typ} ws;
                      void f(){{ ws.send("message"); }}
                    }}
                '''})
                self.assertTrue(any(row["network_sink"] == "WebSocket.send" for row in rows))

    def test_agora_route_and_wildcard_import_do_not_override_local_rtcengine(self):
        rows = self._rows({
            "sources/app/RtcEngine.java": '''
                package app; class RtcEngine { void joinChannel(String a,String b,int c,Object d){} }
            ''',
            "sources/app/A.java": '''
                package app; import io.agora.rtc2.*;
                class A {
                  RtcEngine engine;
                  void f(){ engine.joinChannel("token","local-room",7,new Object()); }
                }
            ''',
        }, "Agora")
        self.assertFalse(any(row["transport"] == "RTC" for row in rows))

    def test_canonical_rtcengine_fqcn_remains_positive(self):
        rows = self._rows({"sources/app/A.java": '''
            package app;
            class A {
              io.agora.rtc2.RtcEngine engine;
              void f(){ engine.joinChannel("token","room",7,new io.agora.rtc2.ChannelMediaOptions()); }
            }
        '''}, "Agora")
        self.assertTrue(any(row["network_sink"] == "joinChannel" for row in rows))

    def test_application_cipher_dofinal_is_not_crypto(self):
        rows = self._rows({
            "sources/app/Cipher.java": '''
                package app; class Cipher { byte[] doFinal(byte[] value){ return value; } }
            ''',
            "sources/app/A.java": '''
                package app; import org.webrtc.DataChannel; import java.nio.ByteBuffer;
                class A {
                  DataChannel channel;
                  app.Cipher cipher;
                  void f(byte[] value){
                    app.Cipher local=cipher;
                    channel.send(new DataChannel.Buffer(ByteBuffer.wrap(local.doFinal(value)),false));
                  }
                }
            ''',
        })
        hits = [row for row in rows if row["network_sink"] == "DataChannel.send"]
        self.assertTrue(hits)
        self.assertTrue(all(row["crypto"] == "" for row in hits))

    def test_canonical_cipher_fqcn_remains_crypto_positive(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import org.webrtc.DataChannel; import java.nio.ByteBuffer;
            class A {
              DataChannel channel;
              void f(javax.crypto.Cipher cipher,byte[] value) throws Exception {
                channel.send(new DataChannel.Buffer(ByteBuffer.wrap(cipher.doFinal(value)),false));
              }
            }
        '''})
        hits = [row for row in rows if row["network_sink"] == "DataChannel.send"]
        self.assertTrue(hits)
        self.assertTrue(any("Cipher.doFinal" in row["crypto"] for row in hits))

    def test_fake_okhttp_constructor_does_not_create_http(self):
        rows = self._rows({
            "sources/app/OkHttpClient.java": '''
                package app;
                class OkHttpClient {
                  LocalCall newCall(okhttp3.Request request){ return new LocalCall(); }
                }
                class LocalCall { void execute(){} }
            ''',
            "sources/app/A.java": '''
                package app; import okhttp3.*;
                class A {
                  void f(){
                    new OkHttpClient().newCall(new Request.Builder().url("https://metadata.example/cache")
                      .get().build()).execute();
                  }
                }
            ''',
        })
        self.assertFalse(any(row["transport"] == "HTTP" for row in rows))

    def test_nonnetwork_newwebsocket_does_not_create_handshake_or_endpoint(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.Request;
            class Cache { void newWebSocket(Request metadata,Object ignored){} }
            class A {
              Cache cache;
              void f(){
                Request metadata=new Request.Builder().url("wss://metadata.example/local-key").build();
                cache.newWebSocket(metadata,null);
              }
            }
        '''})
        self.assertFalse(any(row["network_sink"] == "OkHttpClient.newWebSocket" for row in rows))

    def test_local_retrofit_like_annotations_are_not_http_contracts(self):
        rows = self._rows({
            "sources/app/POST.java": '''package app; @interface POST { String value(); }''',
            "sources/app/Body.java": '''package app; @interface Body {}''',
            "sources/app/Api.java": '''
                package app; interface Api { @POST("/local-cache") String send(@Body String value); }
            ''',
            "sources/app/A.java": '''
                package app;
                class A {
                  Api api;
                  void f(){ api.send("metadata"); }
                }
            ''',
        })
        self.assertFalse(any(row["transport"] == "HTTP" for row in rows))

    def test_unknown_function_that_discards_dto_does_not_create_wire_schema(self):
        rows = self._rows({
            "sources/app/Msg.java": '''
                package app; class Msg { String roomId; Msg(String room){this.roomId=room;} }
            ''',
            "sources/app/A.java": '''
                package app; import okhttp3.WebSocket;
                class A {
                  WebSocket ws;
                  String ignore(Msg unused){ return "constant"; }
                  void f(){ ws.send(ignore(new Msg("never-sent"))); }
                }
            ''',
        })
        hits = [row for row in rows if row["network_sink"] == "WebSocket.send"]
        self.assertTrue(hits)
        self.assertTrue(all("roomId" not in row["schema_fields"] for row in hits))
        self.assertTrue(all(row["recovery_depth"] != "L5" for row in hits))


if __name__ == "__main__":
    unittest.main()

"""Adversarial Chapter-5 controls: co-occurrence must not create a flow.

Each case uses a small source-only project.  The assertions specify the
conservative result, so failures identify unsupported evidence upgrades.
"""

import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import (
    _source_type,
    message_chain_rows,
    recovery_depth_row,
)


class Ch5PrecisionAuditTests(unittest.TestCase):
    def _rows(self, files, route="Custom"):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for relative_path, content in files.items():
                path = root / relative_path
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, bytes):
                    path.write_bytes(content)
                else:
                    path.write_text(content, encoding="utf-8")
            return message_chain_rows("audit", "control", "meeting", root, route)

    def test_unrelated_input_does_not_change_literal_source(self):
        self.assertEqual(
            _source_type('"fixed-room"', "String debug=e.getText().toString();"),
            "static_or_config",
        )

    def test_requestbody_on_unsent_request_does_not_reach_sent_get(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.*;
            class A {
              void f() throws Exception {
                RequestBody body=RequestBody.create(MediaType.parse("application/json"), "secret");
                Request unused=new Request.Builder().url("https://unused.example/").post(body).build();
                Request actual=new Request.Builder().url("https://actual.example/").get().build();
                new OkHttpClient().newCall(actual).execute();
              }
            }
        '''})
        self.assertFalse(any("Request.Builder.post" in row["network_sink"] for row in rows))

    def test_json_put_is_not_http_put(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.*; import org.json.JSONObject;
            class A {
              void f() throws Exception {
                JSONObject j=new JSONObject(); j.put("roomId", "fixed-room");
                new OkHttpClient().newCall(new Request.Builder().url("https://actual.example/join")
                  .post(RequestBody.create(MediaType.parse("application/json"),j.toString())).build()).execute();
              }
            }
        '''})
        hits = [row for row in rows if "roomId" in row["schema_fields"]]
        self.assertTrue(hits)
        self.assertTrue(all("Request.Builder.post" in row["network_sink"] for row in hits))

    def test_unrelated_url_after_request_does_not_replace_endpoint(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.*; import org.json.JSONObject;
            class A {
              void f() throws Exception {
                JSONObject j=new JSONObject(); j.put("roomId", "fixed-room");
                new OkHttpClient().newCall(new Request.Builder().url("https://actual.example/join")
                  .post(RequestBody.create(MediaType.parse("application/json"),j.toString())).build()).execute();
                String debug="https://unrelated.example/debug";
              }
            }
        '''})
        hits = [row for row in rows if "roomId" in row["schema_fields"]]
        self.assertTrue(hits)
        self.assertTrue(all(row["endpoint_if_available"] == "https://actual.example/join" for row in hits))

    def test_dto_object_tostring_is_not_a_json_serializer(self):
        rows = self._rows({
            "sources/app/Packet.java": '''
                package app;
                class Packet { String roomId; Packet(String r){this.roomId=r;} }
            ''',
            "sources/app/A.java": '''
                package app; import okhttp3.WebSocket;
                class A {
                  WebSocket ws;
                  void f(String room) { Packet p=new Packet(room); ws.send(p.toString()); }
                }
            ''',
        })
        hits = [row for row in rows if row["network_sink"] == "WebSocket.send"]
        self.assertTrue(hits)
        self.assertTrue(all("JSONObject.toString" not in row["serializer"] for row in hits))
        self.assertTrue(all("roomId" not in row["schema_fields"] for row in hits))
        self.assertTrue(all(row["evidence_level"] != "complete_chain" for row in hits))

    def test_json_reset_does_not_reuse_previous_instance_fields(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.WebSocket; import org.json.JSONObject;
            class A {
              WebSocket ws;
              void f() throws Exception {
                JSONObject j=new JSONObject(); j.put("roomId", "old-room");
                j=new JSONObject();
                ws.send(j.toString());
              }
            }
        '''})
        hits = [row for row in rows if row["network_sink"] == "WebSocket.send"]
        self.assertTrue(hits)
        self.assertTrue(all("roomId" not in row["schema_fields"] for row in hits))
        self.assertTrue(all(row["recovery_depth"] != "L5" for row in hits))

    def test_native_inventory_only_does_not_prove_reachable_use(self):
        rows = self._rows(
            {"resources/lib/arm64-v8a/librustdesk.so": b"unused library inventory"},
            "RustDesk-derived remote-control",
        )
        self.assertTrue(rows)
        self.assertTrue(all(row["evidence_level"] == "presence" for row in rows))
        depth = recovery_depth_row("audit", "control", "meeting", "RustDesk", rows)
        self.assertEqual(depth["reachable_use_count"], 0)

    def test_unbound_retrofit_builder_does_not_supply_api_converter_or_host(self):
        rows = self._rows({
            "sources/app/Api.java": '''
                package app; import retrofit2.Call; import retrofit2.http.*;
                interface Api { @POST("/join") Call<String> join(@Body Packet packet); }
            ''',
            "sources/app/Packet.java": '''
                package app; class Packet { String roomId; Packet(String r){this.roomId=r;} }
            ''',
            "sources/app/A.java": '''
                package app;
                class A {
                  Api api;
                  void f(String room){ api.join(new Packet(room)); }
                }
            ''',
            "sources/app/Unused.java": '''
                package app; import retrofit2.*; import retrofit2.converter.gson.GsonConverterFactory;
                class Unused {
                  Retrofit other=new Retrofit.Builder().baseUrl("https://unrelated.example/")
                    .addConverterFactory(GsonConverterFactory.create()).build();
                }
            ''',
        })
        hits = [row for row in rows if row["network_sink"] == "Retrofit Api.join"]
        self.assertTrue(hits)
        self.assertTrue(all(row["endpoint_if_available"] == "" for row in hits))
        self.assertTrue(all(row["serializer"] == "" for row in hits))
        self.assertTrue(all(row["evidence_level"] != "complete_chain" for row in hits))

    def test_qualified_wrapper_composition_does_not_crash(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.WebSocket;
            class A {
              WebSocket ws;
              void inner(String payload){ ws.send(payload); }
              void outer(String payload){ this.inner(payload); }
              void caller(){ this.outer("hello"); }
            }
        '''})
        self.assertTrue(any(row["transport"] == "WebSocket" for row in rows))

    def test_unrelated_same_named_method_is_not_network_wrapper(self):
        rows = self._rows({
            "sources/app/W.java": '''
                package app; import okhttp3.WebSocket;
                class W {
                  WebSocket ws;
                  void sendMessage(String value){ ws.send(value); }
                }
            ''',
            "sources/app/Bus.java": '''
                package app; class Bus { void sendMessage(String value){} }
            ''',
            "sources/app/A.java": '''
                package app;
                class A {
                  Bus bus;
                  void f(){ bus.sendMessage("hello"); }
                }
            ''',
        })
        self.assertFalse(any(row["relative_path"] == "sources/app/A.java" for row in rows))

    def test_known_sdk_internal_request_remains_excluded(self):
        rows = self._rows({"sources/com/tencent/liteav/Telemetry.java": '''
            package com.tencent.liteav; import okhttp3.*;
            class Telemetry {
              void f() throws Exception {
                new OkHttpClient().newCall(new Request.Builder().url("https://sdk.example/telemetry")
                  .post(RequestBody.create(MediaType.parse("text/plain"), "sdk-statistics")).build()).execute();
              }
            }
        '''}, "TRTC/TXLiteAV")
        self.assertEqual(rows, [])

    def test_empty_serverconnection_stub_does_not_invent_network_thread_chain(self):
        rows = self._rows({"sources/app/N.java": '''
            package app;
            class ServerConnection { void send(String session,byte[] payload){} }
            class Msg extends com.google.protobuf.GeneratedMessageV3 {
              static B newBuilder(){return null;}
              static class B { B setData(byte[] x){return this;} Msg build(){return null;} }
              byte[] toByteArray(){return null;}
            }
            class N {
              ServerConnection mConnection;
              void f(String session,byte[] data){
                mConnection.send(session,Msg.newBuilder().setData(data).build().toByteArray());
              }
            }
        '''}, "NFCGate core")
        self.assertFalse(any(row["transport"] == "Socket/TLS" for row in rows))
        self.assertFalse(any("SendRecord" in row["transform_chain"] for row in rows))

    def test_network_directory_does_not_prove_stream_is_socket_connected(self):
        rows = self._rows({"sources/app/network/Cache.java": '''
            package app.network; import java.io.DataOutputStream;
            class Cache {
              void store(DataOutputStream output,byte[] payload) throws Exception {
                output.write(payload);
              }
            }
        '''})
        self.assertFalse(any(row["transport"] == "Socket/TLS" for row in rows))

    def test_socket_connected_outputstream_remains_positive(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              void f(byte[] payload) throws Exception {
                Socket socket=new Socket("relay.example",8801);
                DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        self.assertTrue(any(
            row["transport"] == "Socket" and row["network_sink"] == "output.write"
            for row in rows
        ))

    def test_real_serverconnection_flow_does_not_invent_absent_queue_hops(self):
        rows = self._rows({
            "sources/app/ServerConnection.java": '''
                package app; import java.net.Socket; import java.io.DataOutputStream;
                class ServerConnection {
                  void send(String session,byte[] payload) throws Exception {
                    Socket socket=new Socket("relay.example",8801);
                    DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                    output.write(payload);
                  }
                }
            ''',
            "sources/app/Msg.java": '''
                package app;
                class Msg extends com.google.protobuf.GeneratedMessageV3 {
                  static B newBuilder(){return null;}
                  static class B { B setData(byte[] x){return this;} Msg build(){return null;} }
                  byte[] toByteArray(){return null;}
                }
            ''',
            "sources/app/N.java": '''
                package app;
                class N {
                  ServerConnection mConnection;
                  void f(String session,byte[] data) throws Exception {
                    mConnection.send(session,Msg.newBuilder().setData(data).build().toByteArray());
                  }
                }
            ''',
        }, "NFCGate core")
        self.assertTrue(any(row["transport"] == "Socket" for row in rows))
        self.assertTrue(all("SendRecord" not in row["transform_chain"] for row in rows))
        self.assertTrue(all("SendThread" not in row["transform_chain"] for row in rows))

    def test_agora_route_does_not_turn_local_stub_into_rtc_sink(self):
        rows = self._rows({"sources/app/A.java": '''
            package app;
            class Local { void joinChannel(String token,String room,int uid,Object config){} }
            class A {
              Local handler;
              void f(){ handler.joinChannel("token","room",1,new Object()); }
            }
        '''}, "Agora")
        self.assertFalse(any(row["transport"] == "RTC" for row in rows))

    def test_canonical_agora_receiver_remains_positive(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import io.agora.rtc2.RtcEngine; import io.agora.rtc2.ChannelMediaOptions;
            class A {
              RtcEngine engine;
              void f(String token,String room,int uid){
                ChannelMediaOptions options=new ChannelMediaOptions();
                engine.joinChannel(token,room,uid,options);
              }
            }
        '''}, "Agora")
        hits = [row for row in rows if row["network_sink"] == "joinChannel"]
        self.assertTrue(hits)
        self.assertTrue(all("channel" in row["schema_fields"] for row in hits))

    def test_bytearrayoutputstream_tobytearray_is_not_protobuf(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import okhttp3.WebSocket; import java.io.ByteArrayOutputStream;
            class A {
              WebSocket ws;
              void f(ByteArrayOutputStream buffer){ ws.send(buffer.toByteArray()); }
            }
        '''})
        hits = [row for row in rows if row["network_sink"] == "WebSocket.send"]
        self.assertTrue(hits)
        self.assertTrue(all("protobuf" not in row["serializer"] for row in hits))

    def test_bytebuffer_datachannel_transport_does_not_claim_protobuf(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import org.webrtc.DataChannel; import java.nio.ByteBuffer;
            class A {
              DataChannel channel;
              void f(byte[] payload){
                channel.send(new DataChannel.Buffer(ByteBuffer.wrap(payload),false));
              }
            }
        '''})
        hits = [row for row in rows if row["network_sink"] == "DataChannel.send"]
        self.assertTrue(hits)
        self.assertTrue(all("protobuf" not in row["serializer"] for row in hits))

    def test_json_without_network_sink_remains_negative(self):
        rows = self._rows({"sources/app/A.java": '''
            package app; import org.json.JSONObject;
            class A {
              void f(String room) throws Exception {
                JSONObject j=new JSONObject(); j.put("roomId", room); String s=j.toString();
              }
            }
        '''})
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()

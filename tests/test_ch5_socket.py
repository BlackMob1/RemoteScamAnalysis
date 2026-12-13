import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trace_analysis.ch5_backward import _method_blocks
from trace_analysis.ch5_socket import socket_diagnostic_stats, socket_wrapper_binding, socket_write_rows


class Ch5SocketProofTests(unittest.TestCase):
    def _root(self, files):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        for relative, source in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        return root

    def _rows(self, root, relative="sources/app/A.java"):
        return [row for block in _method_blocks(root / relative, root)
                for row in socket_write_rows(block, root, "s", "control", "nfc", "Custom")]

    def test_socket_dataoutputstream_local_is_proven(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              void send(byte[] payload) throws Exception {
                Socket socket=new Socket("relay.example",8801);
                DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        rows = self._rows(root)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["network_sink"], "output.write")
        self.assertIn("java.net.Socket.getOutputStream", rows[0]["transform_chain"])
        self.assertIn("java.io.DataOutputStream.<init>", rows[0]["transform_chain"])
        self.assertEqual(rows[0]["transport"], "Socket")
        self.assertEqual(rows[0]["field_bindings_json"], "[]")
        binding = socket_wrapper_binding(root, "A", "send", 0)
        self.assertTrue(binding)
        self.assertEqual(binding["hops"], 0)

    def test_ssl_socket_buffered_wrapper_is_proven(self):
        root = self._root({"sources/app/A.java": '''
            package app; import javax.net.ssl.SSLSocket; import java.io.BufferedOutputStream;
            class A {
              void send(SSLSocket socket,byte[] payload) throws Exception {
                BufferedOutputStream output=new BufferedOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        rows = self._rows(root)
        self.assertEqual(len(rows), 1)
        self.assertIn("javax.net.ssl.SSLSocket.getOutputStream", rows[0]["transform_chain"])
        self.assertEqual(rows[0]["transport"], "TLS")
        self.assertTrue(socket_wrapper_binding(root, "app.A", "send", 1))

    def test_nested_stream_wrappers_and_aliases(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.*; import java.io.*;
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                OutputStream raw=socket.getOutputStream();
                BufferedOutputStream buffered=new BufferedOutputStream(raw);
                DataOutputStream output=new DataOutputStream(buffered);
                DataOutputStream alias=output;
                alias.write(payload);
              }
            }
        '''})
        rows = self._rows(root)
        self.assertEqual(len(rows), 1)
        self.assertIn("BufferedOutputStream", rows[0]["transform_chain"])
        self.assertTrue(socket_wrapper_binding(root, "A", "send", 1))

    def test_direct_socket_getoutputstream_write(self):
        root = self._root({"sources/app/A.java": '''
            package app;
            class A {
              void send(java.net.Socket socket,byte[] payload) throws Exception {
                socket.getOutputStream().write(payload);
              }
            }
        '''})
        self.assertEqual(len(self._rows(root)), 1)

    def test_inline_dataoutputstream_write(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                new DataOutputStream(socket.getOutputStream()).write(payload);
              }
            }
        '''})
        self.assertEqual(len(self._rows(root)), 1)

    def test_unknown_stream_type_is_not_network(self):
        root = self._root({"sources/app/network/A.java": '''
            package app.network; import java.io.DataOutputStream;
            class A {
              void send(DataOutputStream output,byte[] payload) throws Exception {
                output.write(payload);
              }
            }
        '''})
        self.assertEqual(self._rows(root, "sources/app/network/A.java"), [])
        self.assertEqual(socket_wrapper_binding(root, "A", "send", 1), {})

    def test_sdk_files_before_application_do_not_spend_a_file_budget(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        root = root.resolve()
        sdk_files = [root / "sources/okhttp3" / ("Sdk" + str(i) + ".java") for i in range(4501)]
        with patch("trace_analysis.ch5_backward._files", return_value=sdk_files + [root / "sources/app/A.java"]):
            self.assertTrue(socket_wrapper_binding(root, "A", "send", 1))
            stats = socket_diagnostic_stats(root)
        self.assertEqual(stats["source_files_seen"], 4502)
        self.assertEqual(stats["sdk_files_excluded"], 4501)
        self.assertEqual(stats["application_files_considered"], 1)
        self.assertEqual(stats["application_files_loaded"], 1)
        self.assertEqual(stats["source_read_failures"], 0)
        self.assertEqual(stats["resource_cap_hit"], 0)
        self.assertEqual(len(self._rows(root)), 1)

    def test_source_size_cap_is_a_reported_coverage_boundary(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        with patch("trace_analysis.ch5_socket._LIMIT_BYTES", 64):
            self.assertEqual(socket_wrapper_binding(root, "A", "send", 1), {})
            stats = socket_diagnostic_stats(root)
        self.assertEqual(stats["oversized_files_skipped"], 1)
        self.assertEqual(stats["application_files_loaded"], 0)
        self.assertEqual(stats["resource_cap_hit"], 1)
        self.assertEqual(stats["resource_cap_reasons"], ["source_file_size_limit"])
        self.assertEqual(stats["skipped_source_examples"], ["sources/app/A.java"])

    def test_source_file_symlink_outside_artifact_is_skipped_before_read(self):
        outside = self._root({"Foreign.java": '''
            package app;
            class Foreign {
              void send(java.net.Socket socket,byte[] data) throws Exception {
                socket.getOutputStream().write(data);
              }
            }
        '''})
        root = self._root({"sources/app/Keep.java": "package app; class Keep {}"})
        (root / "sources/app/Foreign.java").symlink_to(outside / "Foreign.java")
        original_read = Path.read_text

        def artifact_read(path, *args, **kwargs):
            self.assertTrue(path.resolve().is_relative_to(root.resolve()), "outside-artifact source content was read")
            return original_read(path, *args, **kwargs)

        with patch.object(Path, "read_text", artifact_read):
            self.assertEqual(socket_wrapper_binding(root, "Foreign", "send", 1), {})
        stats = socket_diagnostic_stats(root)
        self.assertEqual(stats["outside_artifact_paths_skipped"], 1)
        self.assertEqual(stats["application_files_loaded"], 1)
        self.assertTrue(stats["analysis_incomplete"])
        self.assertIn("source_path_outside_artifact", stats["boundary_reasons"])
        self.assertIn("sources/app/Foreign.java", stats["skipped_source_examples"])

    def test_sources_directory_symlink_outside_artifact_is_not_enumerated(self):
        outside = self._root({"Foreign.java": "package app; class Foreign {}"})
        root = self._root({})
        (root / "sources").symlink_to(outside, target_is_directory=True)
        with patch("trace_analysis.ch5_backward._files") as enumerate_sources:
            stats = socket_diagnostic_stats(root)
        enumerate_sources.assert_not_called()
        self.assertEqual(stats["source_files_seen"], 0)
        self.assertEqual(stats["application_files_loaded"], 0)
        self.assertEqual(stats["outside_artifact_paths_skipped"], 1)
        self.assertTrue(stats["analysis_incomplete"])
        self.assertEqual(stats["skipped_source_examples"], ["sources"])

    def test_artifact_contained_source_symlink_keeps_real_flow(self):
        root = self._root({"artifact_source/A.java": '''
            package app; class A {
              void send(java.net.Socket socket,byte[] data) throws Exception {
                socket.getOutputStream().write(data);
              }
            }
        '''})
        (root / "sources/app").mkdir(parents=True)
        (root / "sources/app/A.java").symlink_to(root / "artifact_source/A.java")
        self.assertTrue(socket_wrapper_binding(root, "app.A", "send", 1))
        self.assertEqual(socket_diagnostic_stats(root)["outside_artifact_paths_skipped"], 0)

    def test_local_stream_declaration_does_not_initialize_shadowed_field(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.OutputStream;
            class A {
              OutputStream output;
              void unrelated(Socket socket) throws Exception {
                OutputStream output=socket.getOutputStream();
              }
              void send(byte[] payload) throws Exception { this.output.write(payload); }
            }
        '''})
        self.assertEqual(self._rows(root), [])
        self.assertEqual(socket_wrapper_binding(root, "A", "send", 0), {})

    def test_bytearray_or_file_stream_is_not_network(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.io.*;
            class A {
              void cache(byte[] payload) throws Exception {
                DataOutputStream output=new DataOutputStream(new ByteArrayOutputStream());
                output.write(payload);
              }
              void save(byte[] payload) throws Exception {
                BufferedOutputStream file=new BufferedOutputStream(new FileOutputStream("cache"));
                file.write(payload);
              }
            }
        '''})
        self.assertEqual(self._rows(root), [])

    def test_application_socket_stub_is_not_java_socket(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.io.*;
            class Socket {
              OutputStream getOutputStream(){ return new ByteArrayOutputStream(); }
            }
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                DataOutputStream output=new DataOutputStream(socket.getOutputStream());
                output.write(payload);
              }
            }
        '''})
        self.assertEqual(self._rows(root), [])

    def test_unrelated_socket_does_not_taint_other_stream(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.*;
            class A {
              void send(Socket socket,DataOutputStream file,byte[] payload) throws Exception {
                OutputStream network=socket.getOutputStream();
                file.write(payload);
              }
            }
        '''})
        self.assertEqual(self._rows(root), [])

    def test_reassigned_local_stream_is_unknown(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.*;
            class A {
              void send(Socket socket,byte[] payload) throws Exception {
                OutputStream output=socket.getOutputStream();
                output=new ByteArrayOutputStream();
                output.write(payload);
              }
            }
        '''})
        self.assertEqual(self._rows(root), [])

    def test_stream_field_initialized_then_written_is_proven(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.*;
            class A {
              DataOutputStream output;
              A(Socket socket) throws Exception {
                this.output=new DataOutputStream(socket.getOutputStream());
              }
              void send(byte[] payload) throws Exception {
                this.output.write(payload);
              }
            }
        '''})
        rows = self._rows(root)
        self.assertEqual(len(rows), 1)
        self.assertIn("field:app.A.output", rows[0]["transform_chain"])
        self.assertTrue(socket_wrapper_binding(root, "A", "send", 0))

    def test_multiple_field_origins_are_not_merged(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.*;
            class A {
              OutputStream output;
              A(Socket socket) throws Exception {
                this.output=socket.getOutputStream();
              }
              void reset(){ this.output=new ByteArrayOutputStream(); }
              void send(byte[] payload) throws Exception { this.output.write(payload); }
            }
        '''})
        self.assertEqual(self._rows(root), [])

    def test_field_initializer_stream_origin_is_proven(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.*;
            class A {
              Socket socket=new Socket("relay.example",8801);
              DataOutputStream output=new DataOutputStream(socket.getOutputStream());
              A() throws Exception {}
              void send(byte[] payload) throws Exception { output.write(payload); }
            }
        '''})
        self.assertEqual(len(self._rows(root)), 1)
        binding = socket_wrapper_binding(root, "A", "send", 0)
        self.assertTrue(binding)
        self.assertEqual(binding["transport"], "Socket")

    def test_inherited_socket_type_and_subclass_stream_field(self):
        root = self._root({
            "sources/app/Base.java": '''
                package app; import java.net.Socket;
                class Base { protected Socket socket; }
            ''',
            "sources/app/A.java": '''
                package app; import java.io.DataOutputStream;
                class A extends Base {
                  DataOutputStream output;
                  void init() throws Exception { this.output=new DataOutputStream(this.socket.getOutputStream()); }
                  void send(byte[] payload) throws Exception { this.output.write(payload); }
                }
            ''',
        })
        self.assertEqual(len(self._rows(root)), 1)
        self.assertTrue(socket_wrapper_binding(root, "A", "send", 0))

    def test_wrapper_parameter_reorder_and_multihop(self):
        root = self._root({
            "sources/app/Sender.java": '''
                package app; import java.net.Socket; import java.io.DataOutputStream;
                class Sender {
                  DataOutputStream output;
                  Sender(Socket socket) throws Exception { this.output=new DataOutputStream(socket.getOutputStream()); }
                  void low(int session,byte[] data) throws Exception { output.write(data); }
                  void middle(byte[] data,int session) throws Exception { this.low(session,data); }
                  void send(byte[] data) throws Exception { byte[] alias=data; middle(alias,1); }
                }
            ''',
            "sources/app/A.java": '''
                package app;
                class A {
                  Sender sender;
                  void send(byte[] data) throws Exception { sender.send(data); }
                }
            ''',
        })
        binding = socket_wrapper_binding(root, "A", "send", 0)
        self.assertTrue(binding)
        self.assertEqual(binding["hops"], 3)
        self.assertIn("app.Sender.low", binding["steps"])

    def test_same_named_bus_method_does_not_borrow_socket_summary(self):
        root = self._root({
            "sources/app/Sender.java": '''
                package app; import java.net.Socket; import java.io.DataOutputStream;
                class Sender {
                  void send(Socket socket,byte[] data) throws Exception {
                    DataOutputStream output=new DataOutputStream(socket.getOutputStream()); output.write(data);
                  }
                }
            ''',
            "sources/app/A.java": '''
                package app;
                class Bus { void send(Object socket,byte[] data){} }
                class A {
                  Bus bus;
                  void send(Object socket,byte[] data){ bus.send(socket,data); }
                }
            ''',
        })
        self.assertEqual(socket_wrapper_binding(root, "A", "send", 1), {})

    def test_long_reverse_order_wrapper_chain_recovers_complete_path(self):
        length = 80
        methods = ["void hop" + str(i) + "(byte[] data) throws Exception { hop" + str(i + 1) + "(data); }"
                   for i in range(length - 1)]
        methods.append("void hop" + str(length - 1) + "(byte[] data) throws Exception { output.write(data); }")
        root = self._root({"sources/app/A.java": '''
            package app; class A {
              java.io.DataOutputStream output;
              A(java.net.Socket socket) throws Exception { this.output=new java.io.DataOutputStream(socket.getOutputStream()); }
        ''' + "\n".join(methods) + "\n}"})
        binding = socket_wrapper_binding(root, "app.A", "hop0", 0)
        self.assertTrue(binding)
        self.assertEqual(binding["hops"], length - 1)
        self.assertEqual(len(binding["method_chain"]), length)
        stats = socket_diagnostic_stats(root)
        self.assertEqual(stats["socket_parameter_bindings"], length)
        self.assertEqual(stats["wrapper_proof_events_processed"], length)

    def test_nested_class_and_later_outer_method_have_distinct_ownership(self):
        root = self._root({"sources/app/Outer.java": '''
            package app;
            class Outer {
              static class Sender {
                java.io.DataOutputStream output;
                Sender(java.net.Socket socket) throws Exception { this.output=new java.io.DataOutputStream(socket.getOutputStream()); }
                void send(byte[] data) throws Exception { output.write(data); }
              }
              Sender sender;
              void forward(byte[] data) throws Exception { sender.send(data); }
            }
            class Memory {
              java.io.OutputStream output;
              void send(byte[] data) throws Exception { output.write(data); }
            }
        '''})
        binding = socket_wrapper_binding(root, "app.Outer", "forward", 0)
        self.assertTrue(binding)
        self.assertEqual(binding["hops"], 1)
        self.assertIn("app.Outer.Sender.send", binding["steps"])
        self.assertEqual(socket_wrapper_binding(root, "app.Memory", "send", 0), {})

    def test_wrapper_constant_or_unknown_function_does_not_bind_input(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.net.Socket; import java.io.DataOutputStream;
            class A {
              DataOutputStream output;
              A(Socket socket) throws Exception { output=new DataOutputStream(socket.getOutputStream()); }
              byte[] ignore(byte[] input){ return new byte[0]; }
              void constant(byte[] data) throws Exception { output.write(new byte[0]); }
              void transformed(byte[] data) throws Exception { byte[] ignored=ignore(data); output.write(ignored); }
            }
        '''})
        self.assertEqual(socket_wrapper_binding(root, "A", "constant", 0), {})
        self.assertEqual(socket_wrapper_binding(root, "A", "transformed", 0), {})

    def test_unknown_queue_is_boundary(self):
        root = self._root({"sources/app/A.java": '''
            package app; import java.util.Queue;
            class A {
              Queue<byte[]> pending;
              void send(byte[] data){ pending.add(data); }
            }
        '''})
        self.assertEqual(socket_wrapper_binding(root, "A", "send", 0), {})

    def _queue_files(self):
        # Names deliberately differ from NFCGate. The relation must come from
        # queue identity, stored constructor values, getters and socket origin.
        return {
            "sources/app/Envelope.java": '''
                package app;
                class Envelope {
                  final int ticket;
                  final byte[] bytes;
                  Envelope(int session,byte[] payload){ this.ticket=session; this.bytes=payload; }
                  byte[] content(){ return this.bytes; }
                  int session(){ return this.ticket; }
                }
            ''',
            "sources/app/Hub.java": '''
                package app; import java.util.concurrent.*;
                class Hub {
                  final BlockingQueue<Envelope> pending;
                  final BlockingQueue<Envelope> other;
                  Worker worker;
                  Hub(){
                    this.pending=new LinkedBlockingQueue<>();
                    this.other=new LinkedBlockingQueue<>();
                    this.worker=new Worker(this);
                  }
                  BlockingQueue<Envelope> outgoing(){ return this.pending; }
                  BlockingQueue<Envelope> unused(){ return this.other; }
                  void send(int session,byte[] payload){ this.pending.add(new Envelope(session,payload)); }
                }
            ''',
            "sources/app/Base.java": '''
                package app; import java.net.Socket;
                class Base {
                  final Hub connection;
                  Socket socket;
                  Base(Hub hub){ this.connection=hub; }
                }
            ''',
            "sources/app/Worker.java": '''
                package app; import java.io.DataOutputStream;
                class Worker extends Base {
                  DataOutputStream output;
                  Worker(Hub hub){ super(hub); }
                  void init() throws Exception { this.output=new DataOutputStream(this.socket.getOutputStream()); }
                  void runOnce() throws Exception {
                    Envelope record=this.connection.outgoing().take();
                    this.output.write(record.content());
                  }
                }
            ''',
        }

    def test_structural_queue_record_getter_consumer_binding(self):
        root = self._root(self._queue_files())
        binding = socket_wrapper_binding(root, "Hub", "send", 1)
        self.assertTrue(binding)
        self.assertEqual(binding["queue_field"], "app.Hub.pending")
        self.assertIn("app.Envelope.<init>:arg[1]->bytes", binding["steps"])
        self.assertIn("app.Envelope.content", binding["steps"])
        self.assertEqual(binding["network_sink"], "this.output.write")
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 0), {})

    def _framed_queue_files(self):
        files = self._queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace(
            "this.output.write(record.content());",
            "this.output.writeInt(record.content().length+1);\n"
            "this.output.writeByte(record.session());\n"
            "this.output.write(record.content());")
        return files

    def test_frame_session_constructor_getter_is_an_actual_network_parameter(self):
        root = self._root(self._framed_queue_files())
        session = socket_wrapper_binding(root, "Hub", "send", 0)
        payload = socket_wrapper_binding(root, "Hub", "send", 1)
        self.assertTrue(session)
        self.assertEqual(session["network_sink"], "this.output.writeByte")
        self.assertEqual(session["record_member"], "ticket")
        self.assertIn("app.Envelope.<init>:arg[0]->ticket", session["steps"])
        self.assertIn("app.Envelope.session", session["steps"])
        self.assertEqual(payload["network_sink"], "this.output.write")
        self.assertEqual(session["frame_components"], payload["frame_components"])
        self.assertEqual([c["write_method"] for c in session["frame_components"]], ["writeInt", "writeByte", "write"])
        self.assertEqual([c["record_constructor_argument_index"] for c in session["frame_components"]], [1, 0, 1])
        self.assertEqual(session["frame_components"][0]["value_relation"], "byte_length+1")

    def test_unrelated_record_session_does_not_borrow_queue_input(self):
        files = self._framed_queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace(
            "this.output.writeByte(record.session());",
            "Envelope unrelated=new Envelope(9,new byte[0]); this.output.writeByte(unrelated.session());")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 0), {})
        self.assertTrue(socket_wrapper_binding(root, "Hub", "send", 1))

    def test_constant_getter_does_not_bind_stored_session(self):
        files = self._framed_queue_files()
        files["sources/app/Envelope.java"] = files["sources/app/Envelope.java"].replace(
            "int session(){ return this.ticket; }", "int session(){ return 9; }")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 0), {})

    def test_session_written_to_memory_stream_is_not_network(self):
        files = self._framed_queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace(
            "this.output.writeByte(record.session());",
            "java.io.DataOutputStream memory=new java.io.DataOutputStream(new java.io.ByteArrayOutputStream());\n"
            "memory.writeByte(record.session());")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 0), {})
        self.assertEqual([c["write_method"] for c in socket_wrapper_binding(root, "Hub", "send", 1)["frame_components"]], ["writeInt", "write"])

    def test_two_actual_network_streams_do_not_share_frame_components(self):
        files = self._framed_queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace(
            "DataOutputStream output;", "DataOutputStream output; DataOutputStream other;").replace(
            "this.output=new DataOutputStream(this.socket.getOutputStream());",
            "this.output=new DataOutputStream(this.socket.getOutputStream()); this.other=new DataOutputStream(this.socket.getOutputStream());").replace(
            "this.output.writeByte(record.session());", "this.other.writeByte(record.session());")
        root = self._root(files)
        session = socket_wrapper_binding(root, "Hub", "send", 0)
        payload = socket_wrapper_binding(root, "Hub", "send", 1)
        self.assertEqual(session["network_sink"], "this.other.writeByte")
        self.assertEqual([c["write_method"] for c in session["frame_components"]], ["writeByte"])
        self.assertEqual([c["write_method"] for c in payload["frame_components"]], ["writeInt", "write"])

    def test_length_header_alone_does_not_prove_byte_contents_sent(self):
        files = self._framed_queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace("this.output.write(record.content());", "")
        root = self._root(files)
        self.assertTrue(socket_wrapper_binding(root, "Hub", "send", 0))
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_other_queue_consumer_does_not_bind_producer(self):
        files = self._queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace("outgoing().take()", "unused().take()")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_consumer_of_other_hub_instance_does_not_bind_producer(self):
        files = self._queue_files()
        files["sources/app/Hub.java"] = files["sources/app/Hub.java"].replace("new Worker(this)", "new Worker(new Hub())")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_wrong_record_member_does_not_bind_byte_payload(self):
        files = self._queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace("record.content()", "record.session()")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})
        self.assertTrue(socket_wrapper_binding(root, "Hub", "send", 0))

    def test_queue_consumer_memory_stream_is_not_network(self):
        files = self._queue_files()
        files["sources/app/Worker.java"] = files["sources/app/Worker.java"].replace(
            "new DataOutputStream(this.socket.getOutputStream())", "new java.io.DataOutputStream(new java.io.ByteArrayOutputStream())")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_queue_record_constructor_discards_payload(self):
        files = self._queue_files()
        files["sources/app/Envelope.java"] = files["sources/app/Envelope.java"].replace("this.bytes=payload", "this.bytes=new byte[0]")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_reassigned_consumer_connection_is_unknown(self):
        files = self._queue_files()
        files["sources/app/Base.java"] = files["sources/app/Base.java"].replace(
            "Base(Hub hub){ this.connection=hub; }", "Base(Hub hub){ this.connection=hub; }\n void reset(Hub hub){this.connection=hub;}").replace(
            "final Hub connection", "Hub connection")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})

    def test_queue_field_initializer_is_supported(self):
        files = self._queue_files()
        files["sources/app/Hub.java"] = files["sources/app/Hub.java"].replace(
            "final BlockingQueue<Envelope> pending;", "final BlockingQueue<Envelope> pending=new LinkedBlockingQueue<>();").replace(
            "this.pending=new LinkedBlockingQueue<>();", "")
        root = self._root(files)
        self.assertTrue(socket_wrapper_binding(root, "Hub", "send", 1))

    def test_mutated_record_before_enqueue_is_unknown(self):
        files = self._queue_files()
        files["sources/app/Hub.java"] = files["sources/app/Hub.java"].replace(
            "void send(int session,byte[] payload){ this.pending.add(new Envelope(session,payload)); }",
            "void send(int session,byte[] payload){ Envelope record=new Envelope(session,payload); record.reset(); this.pending.add(record); }")
        files["sources/app/Envelope.java"] = files["sources/app/Envelope.java"].replace(
            "byte[] content(){ return this.bytes; }", "byte[] content(){ return this.bytes; }\n void reset(){this.bytes=new byte[0];}").replace(
            "final byte[] bytes", "byte[] bytes")
        root = self._root(files)
        self.assertEqual(socket_wrapper_binding(root, "Hub", "send", 1), {})


if __name__ == "__main__":
    unittest.main()

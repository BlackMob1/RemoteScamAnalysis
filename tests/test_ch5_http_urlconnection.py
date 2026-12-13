import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_http_urlconnection import urlconnection_rows


class HttpURLConnectionTests(unittest.TestCase):
    def rows(self, body, imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.OutputStream;', extra='', files=None):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'sources/app/A.java'
            path.parent.mkdir(parents=True)
            path.write_text('package app;\n' + imports + '\nclass A {\n' + extra + '\n void run(HttpURLConnection incoming) throws Exception {\n' + body + '\n }\n}')
            for name, text in (files or {}).items():
                other = root / name
                other.parent.mkdir(parents=True, exist_ok=True)
                other.write_text(text)
            return urlconnection_rows('s', 'test', 'fixture', root)

    def test_actual_input_request_binds_only_own_url(self):
        rows = self.rows('URL u=new URL("https://service.test/check");\nHttpURLConnection c=(HttpURLConnection)u.openConnection();\nc.getInputStream();')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['endpoint_if_available'], 'https://service.test/check')
        self.assertEqual(row['network_sink'], 'HttpURLConnection.getInputStream')
        self.assertEqual(row['request_method'], 'GET')
        self.assertEqual(row['business_role'], 'business_role_unresolved')
        self.assertEqual(row['network_delivery'], 'unknown')
        self.assertTrue(all(e['line'] > 0 for e in json.loads(row['source_evidence_json'])))

    def test_open_connection_alone_is_not_an_executed_request(self):
        self.assertEqual(self.rows('URL u=new URL("https://x.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();'), [])

    def test_fake_types_and_same_package_shadow_are_rejected(self):
        body = 'HttpURLConnection c=new HttpURLConnection(); c.getInputStream();'
        self.assertEqual(self.rows(body, imports='import app.HttpURLConnection;'), [])
        self.assertEqual(self.rows(body, imports='import java.net.*;', files={'sources/app/HttpURLConnection.java':'package app; class HttpURLConnection{}'}), [])

    def test_non_http_input_stream_is_not_a_network_sink(self):
        self.assertEqual(self.rows('FileInputStream c=new FileInputStream("x"); c.read(); process.getInputStream();'), [])

    def test_connection_parameter_does_not_borrow_nearby_url(self):
        rows = self.rows('URL u=new URL("https://other.test"); incoming.getResponseCode();')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['endpoint_if_available'], '')
        self.assertEqual(rows[0]['stop_boundary'], 'endpoint_outside_local_scope')
        self.assertEqual(rows[0]['request_method'], 'unknown')

    def test_url_and_connection_alias_keep_actual_identity(self):
        rows = self.rows('URL u=new URL("https://x.test"); URL alias=u;\nHttpURLConnection c=(HttpURLConnection)alias.openConnection(); HttpURLConnection copy=c;\ncopy.setRequestMethod("HEAD"); c.getResponseCode();')
        self.assertEqual(rows[0]['endpoint_if_available'], 'https://x.test')
        self.assertEqual(rows[0]['request_method'], 'HEAD')

    def test_two_same_url_connections_do_not_share_headers(self):
        rows = self.rows('URL u=new URL("https://x.test");\nHttpURLConnection a=(HttpURLConnection)u.openConnection(); HttpURLConnection b=(HttpURLConnection)u.openConnection();\na.setRequestProperty("Authorization",token); b.getInputStream();')
        self.assertNotIn('Authorization', rows[0]['schema_fields'])

    def test_reassigned_or_branch_ambiguous_url_is_unknown(self):
        rows = self.rows('URL u=new URL("https://a.test"); if(flag){u=new URL("https://b.test");}\nHttpURLConnection c=(HttpURLConnection)u.openConnection(); c.getInputStream();')
        self.assertEqual(rows[0]['endpoint_if_available'], '')

    def test_reset_connection_does_not_borrow_original_url(self):
        rows = self.rows('URL u=new URL("https://a.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();\nc=incoming; c.getInputStream();')
        self.assertEqual(rows[0]['endpoint_if_available'], '')
        self.assertEqual(rows[0]['evidence_level'], 'reachable_use')

    def test_post_body_write_requires_bound_actual_http_stream(self):
        rows = self.rows('URL u=new URL("https://x.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();\nc.setRequestMethod("POST"); c.setRequestProperty("Authorization",token);\nJSONObject obj=new JSONObject();obj.put("command",command);\nOutputStream stream=c.getOutputStream();stream.write(obj.toString().getBytes("UTF-8"));', imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.OutputStream; import org.json.JSONObject;')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['request_method'], 'POST')
        self.assertIn('command', rows[0]['schema_fields'])
        self.assertIn('Authorization', rows[0]['schema_fields'])
        self.assertEqual(rows[0]['network_sink'], 'HttpURLConnection.getOutputStream -> OutputStream.write')

    def test_wrapped_local_output_stream_write_is_bound(self):
        rows = self.rows(
            'URL u=new URL("https://x.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();\n'
            'c.setRequestMethod("POST"); DataOutputStream data=new DataOutputStream(c.getOutputStream());\n'
            'BufferedOutputStream wrapped=new BufferedOutputStream(data); wrapped.write(payload);',
            imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.DataOutputStream; import java.io.BufferedOutputStream;')
        writes = [r for r in rows if r['network_sink'].endswith('OutputStream.write')]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0]['request_method'], 'POST')
        self.assertEqual(writes[0]['payload_source'], 'payload')
        self.assertEqual(writes[0]['evidence_level'], 'bound_flow')

    def test_cast_and_conditional_output_stream_receivers_are_bound(self):
        rows = self.rows(
            'URL u=new URL("https://x.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();\n'
            'DataOutputStream a=new DataOutputStream(c.getOutputStream()); DataOutputStream b=a;\n'
            '(flag ? a : (DataOutputStream)b).write(payload);',
            imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.DataOutputStream;')
        writes = [r for r in rows if r['network_sink'].endswith('OutputStream.write')]
        self.assertEqual(len(writes), 1)

    def test_error_stream_is_a_response_read(self):
        rows = self.rows('HttpURLConnection c=getConnection(); InputStream body=c.getErrorStream();',
                         imports='import java.net.HttpURLConnection; import java.io.InputStream;')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['network_sink'], 'HttpURLConnection.getErrorStream')
        self.assertEqual(rows[0]['transport'], 'HTTP')

    def test_unique_http_return_helper_survives_decompiler_local_type_conflict(self):
        body = ('String c=""; c=makeConnection(); if(c==null) return; '
                'try { OutputStream stream=c.getOutputStream(); stream.write(payload); }')
        extra = ('HttpURLConnection makeConnection() throws Exception { '
                 'return (HttpURLConnection)new URL("https://x.test").openConnection(); }')
        rows = self.rows(body, imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.OutputStream;', extra=extra)
        writes = [r for r in rows if r['network_sink'].endswith('OutputStream.write')]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0]['evidence_level'], 'bound_flow')

    def test_conditional_helper_assignment_does_not_escape_into_http_binding(self):
        body = ('String c=""; if(flag) c=makeConnection(); '
                'OutputStream stream=c.getOutputStream(); stream.write(payload);')
        extra = ('HttpURLConnection makeConnection() throws Exception { '
                 'return (HttpURLConnection)new URL("https://x.test").openConnection(); }')
        rows = self.rows(body, imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.OutputStream;', extra=extra)
        self.assertEqual([r for r in rows if r['network_sink'].endswith('OutputStream.write')], [])

    def test_unrelated_or_reset_output_stream_does_not_create_http_write(self):
        self.assertEqual(self.rows('OutputStream stream=file.getOutputStream();stream.write(payload);'), [])
        self.assertEqual(self.rows('OutputStream stream=incoming.getOutputStream();stream=file.getOutputStream();stream.write(payload);'), [])

    def test_get_output_stream_origin_survives_decompiler_local_type_conflict(self):
        rows = self.rows(
            'URL u=new URL("https://x.test"); HttpURLConnection c=(HttpURLConnection)u.openConnection();\n'
            'String map=""; map=c.getOutputStream(); BufferedOutputStream wrapped=new BufferedOutputStream(map);\n'
            'wrapped.write(payload);',
            imports='import java.net.URL; import java.net.HttpURLConnection; import java.io.BufferedOutputStream;')
        writes = [r for r in rows if r['network_sink'].endswith('OutputStream.write')]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0]['payload_source'], 'payload')

    def test_partial_byte_array_does_not_claim_complete_json_document(self):
        rows = self.rows('JSONObject obj=new JSONObject();obj.put("token",token);\nOutputStream stream=incoming.getOutputStream();byte[] bytes=obj.toString().getBytes();stream.write(bytes,2,4);', imports='import java.net.HttpURLConnection; import java.io.OutputStream; import org.json.JSONObject;')
        self.assertEqual(rows[0]['schema_fields'], '')
        self.assertEqual(rows[0]['body_slice_expression'], 'bytes,2,4')
        self.assertNotEqual(rows[0]['evidence_level'], 'complete_chain')

    def test_https_type_owned_and_custom_helper_endpoint_unknown(self):
        rows = self.rows('javax.net.ssl.HttpsURLConnection c=getConnection();c.connect();')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['endpoint_if_available'], '')
        self.assertEqual(rows[0]['business_role'], 'business_role_unresolved')

    def test_sibling_method_and_class_field_not_borrowed(self):
        rows = self.rows('unknown.getInputStream();', extra='void other(){HttpURLConnection unknown=null;}')
        self.assertEqual(rows, [])
        rows = self.rows('unknown.getInputStream();', extra='class Other{HttpURLConnection unknown;}')
        self.assertEqual(rows, [])

    def test_conditional_header_is_not_guaranteed_in_later_request(self):
        rows = self.rows('if(flag){incoming.setRequestProperty("Authorization",token);}incoming.connect();')
        self.assertEqual(rows[0]['schema_fields'], '')

    def test_overwritten_header_uses_final_value_only(self):
        rows = self.rows('incoming.setRequestProperty("Authorization",oldToken);incoming.setRequestProperty("Authorization",newToken);incoming.connect();')
        self.assertEqual(json.loads(rows[0]['field_bindings_json']), [['Authorization', 'newToken']])
        self.assertNotIn('oldToken', rows[0]['payload_source'])


if __name__ == '__main__':
    unittest.main()

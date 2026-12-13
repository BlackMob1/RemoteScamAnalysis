import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_backward import _method_blocks
from trace_analysis.ch5_receiver import receiver_binding, receiver_calls


class Ch5ReceiverTests(unittest.TestCase):
    def fixture(self, files, expression, expected='OkHttpClient'):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, text in files.items():
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            path = root / 'sources/app/A.java'
            block = next(b for b in _method_blocks(path, root) if b.name == 'connect')
            return receiver_binding(block, expression, expected, root)

    def source(self, getter='OkHttpClient getClient() { return new OkHttpClient(); }', extra='', connect='getClient().newWebSocket(request, listener);'):
        return {'sources/app/A.java': '''package app;
import okhttp3.OkHttpClient;
class A {
''' + extra + '\n' + getter + '''
  void connect() {
    ''' + connect + '''
  }
}'''}

    def test_declared_canonical_zero_argument_getter_is_owned(self):
        binding = self.fixture(self.source(), 'getClient()')
        self.assertEqual(binding['type_name'], 'OkHttpClient')
        self.assertEqual(binding['ownership_rule'], 'unique_declared_canonical_getter_return')
        self.assertTrue(binding['source_evidence'][0]['line'] > 0)

    def test_fake_same_name_getter_and_unresolved_return_type_are_rejected(self):
        self.assertEqual(self.fixture(self.source('Object getClient() { return fake; }'), 'getClient()'), {})
        self.assertEqual(self.fixture(self.source('FakeClient getClient() { return fake; }'), 'getClient()'), {})

    def test_same_file_other_class_getter_is_not_borrowed(self):
        files = self.source('Object getClient() { return null; }')
        files['sources/app/A.java'] += '\nclass Other { OkHttpClient getClient() {return null;} }'
        self.assertEqual(self.fixture(files, 'getClient()'), {})

    def test_same_package_shadow_type_is_not_sdk_type(self):
        files = self.source()
        files['sources/app/A.java'] = files['sources/app/A.java'].replace('import okhttp3.OkHttpClient;', 'import okhttp3.*;')
        files['sources/app/OkHttpClient.java'] = 'package app; class OkHttpClient {}'
        self.assertEqual(self.fixture(files, 'getClient()'), {})

    def test_static_singleton_owner_field_must_have_its_declared_class(self):
        files = self.source(extra='static final A INSTANCE=new A();', connect='A.INSTANCE.getClient().newWebSocket(request,listener);')
        self.assertTrue(self.fixture(files, 'A.INSTANCE.getClient()'))
        files = self.source(extra='static final Other INSTANCE=null;', connect='A.INSTANCE.getClient().newWebSocket(request,listener);')
        files['sources/app/A.java'] += '\nclass Other {}'
        self.assertEqual(self.fixture(files, 'A.INSTANCE.getClient()'), {})

    def test_typed_provider_getter_has_its_own_method_owner(self):
        files = self.source('Object getClient(){return null;}', extra='Provider provider;', connect='provider.getClient().newWebSocket(request,listener);')
        files['sources/app/Provider.java'] = '''package app;
import okhttp3.OkHttpClient;
class Provider { public OkHttpClient getClient(){return null;} }'''
        self.assertTrue(self.fixture(files, 'provider.getClient()'))
        files['sources/app/Provider.java'] = 'package app; class Provider { public Object getClient(){return null;} }'
        self.assertEqual(self.fixture(files, 'provider.getClient()'), {})

    def test_parameterized_same_class_helper_with_unique_http_return_is_owned(self):
        files = self.source(
            'OkHttpClient getClient(Context context) { return client; }',
            extra='OkHttpClient client;',
            connect='getClient(context).newWebSocket(request, listener);')
        files['sources/app/A.java'] = files['sources/app/A.java'].replace(
            'import okhttp3.OkHttpClient;',
            'import okhttp3.OkHttpClient; import android.content.Context;')
        binding = self.fixture(files, 'getClient(context)')
        self.assertEqual(binding['type_name'], 'OkHttpClient')
        self.assertEqual(binding['ownership_rule'], 'unique_declared_canonical_helper_return')

    def test_parameterized_helper_rejects_unknown_or_wrong_return_types(self):
        for declaration in (
            'Object getClient(Context context) { return client; }',
            'FakeClient getClient(Context context) { return client; }',
        ):
            files = self.source(declaration, connect='getClient(context).newWebSocket(request, listener);')
            files['sources/app/A.java'] = files['sources/app/A.java'].replace(
                'import okhttp3.OkHttpClient;',
                'import okhttp3.OkHttpClient; import android.content.Context;')
            self.assertEqual(self.fixture(files, 'getClient(context)'), {})

    def test_parameterized_helper_requires_unique_same_class_signature(self):
        files = self.source(
            'OkHttpClient getClient(Context context) { return client; }\n'
            'OkHttpClient getClient(String name) { return client; }',
            extra='OkHttpClient client;',
            connect='getClient(context).newWebSocket(request, listener);')
        files['sources/app/A.java'] = files['sources/app/A.java'].replace(
            'import okhttp3.OkHttpClient;',
            'import okhttp3.OkHttpClient; import android.content.Context;')
        self.assertEqual(self.fixture(files, 'getClient(context)'), {})

        files = self.source(
            'OkHttpClient getClient(Context context, String name) { return client; }',
            extra='OkHttpClient client;',
            connect='getClient(context).newWebSocket(request, listener);')
        files['sources/app/A.java'] = files['sources/app/A.java'].replace(
            'import okhttp3.OkHttpClient;',
            'import okhttp3.OkHttpClient; import android.content.Context;')
        self.assertEqual(self.fixture(files, 'getClient(context)'), {})

    def test_parameterized_helper_does_not_borrow_other_class_method(self):
        files = self.source(
            'Object getClient(Context context) { return null; }',
            extra='Provider provider;',
            connect='Provider.getClient(context).newWebSocket(request, listener);')
        files['sources/app/A.java'] = files['sources/app/A.java'].replace(
            'import okhttp3.OkHttpClient;',
            'import okhttp3.OkHttpClient; import android.content.Context;')
        files['sources/app/Provider.java'] = '''package app;
import okhttp3.OkHttpClient;
import android.content.Context;
class Provider { static OkHttpClient getClient(Context context) { return null; } }'''
        self.assertEqual(self.fixture(files, 'Provider.getClient(context)'), {})

    def test_unknown_receiver_and_nonzero_arg_factory_are_not_guessed(self):
        self.assertEqual(self.fixture(self.source(), 'unknown.getClient()'), {})
        self.assertEqual(self.fixture(self.source(), 'getClient(config)'), {})
        self.assertEqual(self.fixture(self.source(), 'getClient().other()'), {})

    def test_canonical_constructor_works_and_explicit_noncanonical_type_does_not(self):
        self.assertTrue(self.fixture(self.source(), 'new OkHttpClient()'))
        self.assertTrue(self.fixture(self.source(), 'new okhttp3.OkHttpClient()'))
        self.assertEqual(self.fixture(self.source(), 'new app.OkHttpClient()'), {})

    def test_sdk_static_factory_requires_actual_canonical_return_declaration(self):
        files = self.source('', extra='', connect='ZegoExpressEngine.getEngine().loginRoom(room,user);')
        files['sources/app/A.java'] = files['sources/app/A.java'].replace('import okhttp3.OkHttpClient;', 'import im.zego.zegoexpress.ZegoExpressEngine;')
        files['sources/im/zego/zegoexpress/ZegoExpressEngine.java'] = '''package im.zego.zegoexpress;
public class ZegoExpressEngine { public static ZegoExpressEngine getEngine(){return null;} }'''
        self.assertTrue(self.fixture(files, 'ZegoExpressEngine.getEngine()', 'ZegoExpressEngine'))
        files['sources/im/zego/zegoexpress/ZegoExpressEngine.java'] = '''package im.zego.zegoexpress;
public class ZegoExpressEngine { public static Object getEngine(){return null;} }'''
        self.assertEqual(self.fixture(files, 'ZegoExpressEngine.getEngine()', 'ZegoExpressEngine'), {})

    def test_receiver_call_offsets_keep_actual_nested_arguments(self):
        text = 'A.INSTANCE.getClient().newWebSocket(new Request.Builder().url("wss://x").build(), listener);'
        calls = receiver_calls(text)
        target = next(c for c in calls if c.name == 'newWebSocket')
        self.assertEqual(target.receiver, 'A.INSTANCE.getClient()')
        self.assertEqual(text[target.open_paren], '(')
        self.assertEqual(target.raw_arguments, 'new Request.Builder().url("wss://x").build(), listener')
        self.assertEqual(text[target.start:target.method_start], target.receiver)

    def test_comments_and_literal_call_names_do_not_create_receivers(self):
        calls = receiver_calls('// getClient().newWebSocket(fake,x);\nString s="x.y().send(z)";\nclient.send(payload);')
        self.assertEqual([(c.receiver, c.name) for c in calls], [('client', 'send')])


if __name__ == '__main__':
    unittest.main()

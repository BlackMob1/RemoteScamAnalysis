import json
import tempfile
import unittest
from pathlib import Path

from trace_analysis.metadata import extract
from trace_analysis.inventory import component_inventory, message_schema_rows, network_declaration_statistics
from trace_analysis.pipeline import _implementation_profiles, _same_core_variation, _sample_evidence_coverage


class ScaleQualityTests(unittest.TestCase):
    def test_component_implementation_presence_is_recovered_without_runtime_claim(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'sources/x/y').mkdir(parents=True)
            (root/'sources/x/y/LiveService.java').write_text('package x.y; public class LiveService {}',encoding='utf-8')
            (root/'AndroidManifest.xml').write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x.y">
<application>
  <service android:name=".LiveService"/>
  <service android:name=".MissingService"/>
  <service android:name=".DisabledService" android:enabled="false"/>
</application></manifest>''',encoding='utf-8')
            meta=extract(root)
            rows=component_inventory([{'manifest':{'sample_id':'s','set_name':'malicious','category':'meeting','tech_core':'CoreX',**meta}}])
            by={r['component_name']:r for r in rows}
            self.assertEqual(by['x.y.LiveService']['implementation_present'],1)
            self.assertEqual(by['x.y.LiveService']['implementation_language'],'java')
            self.assertEqual(by['x.y.LiveService']['static_component_recovery_state'],'manifest_enabled_implementation_found')
            self.assertEqual(by['x.y.MissingService']['implementation_present'],0)
            self.assertEqual(by['x.y.MissingService']['static_component_recovery_state'],'manifest_enabled_implementation_not_found')
            self.assertEqual(by['x.y.DisabledService']['static_component_recovery_state'],'manifest_disabled')
            self.assertIn('not proof of runtime absence',by['x.y.MissingService']['claim_boundary'])

    def test_application_proto_schema_fields_are_recovered_but_google_reference_proto_is_not(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'sources/x').mkdir(parents=True)
            (root/'sources/x/api.proto').write_text('''syntax = "proto3";
package x;
message LoginRequest {
  string user_id = 1;
  repeated bytes proof = 2;
}
message LoginReply {
  bool ok = 1;
}
''',encoding='utf-8')
            (root/'resources/google/protobuf').mkdir(parents=True)
            (root/'resources/google/protobuf/timestamp.proto').write_text('message Timestamp { int64 seconds = 1; }',encoding='utf-8')
            rows=message_schema_rows('s','malicious','meeting',root)
            got={(r['local_symbol'],r['field_name'],r['declared_type'],r['transform_chain']) for r in rows if r['record_type']=='protobuf_field'}
            self.assertIn(('LoginRequest','user_id','string','protobuf_field_number=1'),got)
            self.assertIn(('LoginRequest','proof','bytes','protobuf_field_number=2'),got)
            self.assertIn(('LoginReply','ok','bool','protobuf_field_number=1'),got)
            self.assertFalse(any(r['relative_path'].startswith('resources/google/protobuf/') for r in rows))
            self.assertTrue(all(r['evidence_level']=='explicit_proto_schema' for r in rows if r['record_type']=='protobuf_field'))

    def test_network_declaration_statistics_separates_evidence_tier_and_source_scope(self):
        rows=[
          {'sample_id':'s','set_name':'malicious','category':'meeting','endpoint_kind':'domain','canonical_value':'https://api.example.test/v1','endpoint_raw':'https://api.example.test/v1','host':'api.example.test','port':'','scheme':'https','endpoint_role':'application_backend','endpoint_confidence':'high','file':'sources/x/Api.java','relative_path':'sources/x/Api.java','file_type':'java','provenance':'source','line':10,'offset':100,'offset_unit':'unicode_character','use_bound':1,'actionable_static_ioc':1,'network_blockable':1,'context':'client.url("https://api.example.test/v1")'},
          {'sample_id':'s','set_name':'malicious','category':'meeting','endpoint_kind':'domain','canonical_value':'https://api.example.test/v1','endpoint_raw':'https://api.example.test/v1','host':'api.example.test','port':'','scheme':'https','endpoint_role':'application_backend','endpoint_confidence':'high','file':'resources/lib/arm64-v8a/libapp.so','relative_path':'resources/lib/arm64-v8a/libapp.so','file_type':'so','provenance':'native_so','line':'','offset':500,'offset_unit':'byte','use_bound':0,'actionable_static_ioc':1,'network_blockable':1,'context':'https://api.example.test/v1'},
        ]
        out=network_declaration_statistics(rows)
        self.assertEqual(len(out),1)
        r=out[0]
        self.assertEqual(r['evidence_tier'],'use_bound_static')
        self.assertIn('application_controlled_text_or_resource:1',r['declaration_scope_distribution'])
        self.assertIn('application_native_or_aot:1',r['declaration_scope_distribution'])
        self.assertEqual(r['location_with_line_count'],1)
        self.assertEqual(r['location_with_offset_count'],2)

    def test_same_core_variation_splits_implementation_deployment_capability_and_native(self):
        identity=[
          {'sample_id':'a','set_name':'malicious','category':'meeting','tech_core':'CoreX','named_tech_core':'CoreX','tech_attribution_level':'named_core_confirmed','communication_substrate':'native','architecture_profile':'relay','packaging_profile':'Flutter','accessibility_evidence_level':'actuator_confirmed','screen_share_evidence_level':'capture_code_present','control_evidence_level':'local_actuator'},
          {'sample_id':'b','set_name':'malicious','category':'meeting','tech_core':'CoreX','named_tech_core':'CoreX','tech_attribution_level':'named_core_confirmed','communication_substrate':'native','architecture_profile':'relay','packaging_profile':'Flutter','accessibility_evidence_level':'actuator_confirmed','screen_share_evidence_level':'capture_code_present','control_evidence_level':'local_actuator'},
        ]
        libs=[
          {'sample_id':'a','set_name':'malicious','category':'meeting','so_filename':'liba.so','common_runtime_library':0},
          {'sample_id':'b','set_name':'malicious','category':'meeting','so_filename':'libb.so','common_runtime_library':0},
        ]
        paths=[
          {'sample_id':'a','set_name':'malicious','category':'meeting','api_path':'/api/config/app'},
          {'sample_id':'b','set_name':'malicious','category':'meeting','api_path':'/api/config/app'},
        ]
        profiles=_implementation_profiles(identity,[],libs,paths)
        iocs=[
          {'sample_id':'a','set_name':'malicious','category':'meeting','host':'one.example','port':'443'},
          {'sample_id':'b','set_name':'malicious','category':'meeting','host':'two.example','port':'443'},
        ]
        summary,members=_same_core_variation(identity,profiles,iocs,paths,[])
        self.assertEqual(summary[0]['implementation_variant_count'],1)
        self.assertEqual(summary[0]['deployment_variant_count'],2)
        self.assertEqual(summary[0]['capability_variant_count'],1)
        self.assertEqual(summary[0]['native_variant_count'],2)
        self.assertIn('deployment_changed',summary[0]['variation_pattern'])
        self.assertIn('native_packaging_changed',summary[0]['variation_pattern'])
        self.assertNotIn('implementation_changed',summary[0]['variation_pattern'])
        self.assertEqual(len({m['implementation_variant_id'] for m in members}),1)
        self.assertEqual(len({m['deployment_variant_id'] for m in members}),2)

    def test_sample_evidence_coverage_surfaces_gap_instead_of_turning_missing_into_absence(self):
        result={'manifest':{'sample_id':'s','set_name':'malicious','category':'meeting','analysis_status':'complete','tech_core':'CoreX','named_tech_core':'CoreX','tech_attribution_level':'named_core_confirmed'},
                'endpoints':[{'sample_id':'s'}],'message_fields':[],'strict_flows':[],'boundary_markers':{'reflection':1}}
        identity=[result['manifest']]
        coverage=_sample_evidence_coverage([result],identity,[],[],[],[],[],[],[],[])
        self.assertEqual(len(coverage),1)
        r=coverage[0]
        self.assertEqual(r['network_recovery_state'],'raw_endpoint_only_after_low_noise_filter')
        self.assertIn('raw_endpoints_filtered_from_low_noise_view',r['review_reasons'])
        self.assertIn('static_boundary_markers_without_strict_flow',r['review_reasons'])
        self.assertIn('zero counts do not prove runtime absence',r['claim_boundary'])


if __name__=='__main__':
    unittest.main()

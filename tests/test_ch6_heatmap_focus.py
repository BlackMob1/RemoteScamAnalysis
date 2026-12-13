import tempfile
import unittest
from pathlib import Path

from trace_analysis.chapter_measurements import deployment_heatmap_rows
from trace_analysis.heatmap import write_heatmap_svg


class FocusedHeatmapTests(unittest.TestCase):
    def test_route_hostname_reuse_uses_route_scope(self):
        members = [
            {'eligible_for_deployment_prevalence': 1, 'sample_id': 'a', 'category': 'meeting',
             'tech_core': 'Agora', 'technical_sublineage_candidate': 'cluster-a',
             'hostname_templates_json': '["rtc.example.net"]'},
            {'eligible_for_deployment_prevalence': 1, 'sample_id': 'b', 'category': 'meeting',
             'tech_core': 'Agora', 'technical_sublineage_candidate': 'cluster-b',
             'hostname_templates_json': '["rtc.example.net"]'},
        ]
        route_rows = deployment_heatmap_rows(members, 'route')
        cluster_rows = deployment_heatmap_rows(members, 'cluster')
        route = next(r for r in route_rows if r['feature'] == 'shared_hostname_template')
        self.assertEqual(route['sample_count_with_feature'], 2)
        self.assertEqual(route['feature_label'], 'Hostname shared within route')
        self.assertTrue(all(r['sample_count_with_feature'] == 0 for r in cluster_rows
                            if r['feature'] == 'shared_hostname_template'))

    def test_focused_heatmap_hides_uniform_traits_and_singleton_groups(self):
        rows = []
        for group, n, values in [
            ('multi-cluster', 5, {'bound': 4, 'entrances': 3, 'app_id': 0, 'port': 2}),
            ('singleton', 1, {'bound': 1, 'entrances': 1, 'app_id': 0}),
        ]:
            for feature, label, key in [('use_bound_target', 'Bound target', 'bound'),
                                        ('multiple_entrances', 'Multiple entrances', 'entrances'),
                                        ('platform_app_id', 'RTC AppID candidate', 'app_id'),
                                        ('port_value', 'Explicit port', 'port')]:
                if key not in values:
                    continue
                count = values[key]
                rows.append({'group_id': group, 'feature': feature, 'feature_label': label,
                             'sample_count': n, 'sample_count_with_feature': count,
                             'prevalence_pct': 100 * count / n})
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'focused.svg'
            result = write_heatmap_svg(rows, path, 'Focused differences', focus_disagreements=True,
                                       focus_features=('use_bound_target', 'multiple_entrances', 'platform_app_id'))
            svg = path.read_text(encoding='utf-8')
        self.assertEqual(result['status'], 'rendered')
        self.assertEqual(result['rendered_group_count'], 1)
        self.assertEqual(result['feature_count'], 2)
        self.assertIn('multi-cluster (n=5)', svg)
        self.assertNotIn('singleton', svg)
        self.assertNotIn('RTC AppID candidate', svg)
        self.assertNotIn('Explicit port', svg)
        self.assertIn('Percentages count static evidence recovered by TRACE', svg)
        self.assertIn('A missing candidate means no static evidence was recovered', svg)

    def test_focused_heatmap_reports_no_disagreements_instead_of_full_grid(self):
        rows = [{'group_id': 'cluster', 'feature': 'use_bound_target', 'feature_label': 'Bound target',
                 'sample_count': 3, 'sample_count_with_feature': 3, 'prevalence_pct': 100}]
        with tempfile.TemporaryDirectory() as td:
            result = write_heatmap_svg(rows, Path(td) / 'none.svg', 'Focused differences',
                                       focus_disagreements=True, focus_features=('use_bound_target',))
        self.assertEqual(result['status'], 'no_within_group_disagreement')
        self.assertEqual(result['rendered_group_count'], 0)


if __name__ == '__main__':
    unittest.main()

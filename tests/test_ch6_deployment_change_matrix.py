import unittest

from trace_analysis.pipeline import _deployment_change_matrix


class DeploymentChangeMatrixTests(unittest.TestCase):
    def _run(self, sample_values):
        identity = []
        groups = []
        identifiers = []
        endpoints = []
        for sample_id, values in sample_values.items():
            identity.append({'sample_id': sample_id, 'set_name': 'malicious',
                             'category': 'meeting', 'tech_core': 'Agora'})
            groups.append({'sample_id': sample_id, 'set_name': 'malicious',
                           'category': 'meeting', 'tech_core': 'Agora',
                           'technical_sublineage_candidate': 'group-a', 'group_confirmed': 1})
            for identifier_type, items in values.get('identifiers', {}).items():
                for value in items:
                    identifiers.append({'sample_id': sample_id, 'set_name': 'malicious',
                                         'category': 'meeting', 'identifier_type': identifier_type,
                                         'value': value})
            for host, port, linked in values.get('endpoints', []):
                endpoints.append({'sample_id': sample_id, 'set_name': 'malicious',
                                  'category': 'meeting', 'host': host, 'port': port,
                                  'connection_linked': linked})
        return _deployment_change_matrix(identity, groups, endpoints, identifiers)[0]

    def test_single_apk_inventory_items_do_not_count_as_between_sample_variation(self):
        row = self._run({'one': {
            'identifiers': {'so_filename': ['liba.so', 'libb.so']},
            'endpoints': [('one.example', '443', 1), ('two.example', '8443', 1)],
        }})
        self.assertEqual(row['sample_count'], 1)
        self.assertEqual(row['so_filename_unique'], 2)
        self.assertEqual(row['endpoint_host_artifact_unique'], 2)
        self.assertEqual(row['endpoint_port_confirmed_unique'], 2)
        self.assertEqual(row['variable_dimension_count'], 0)
        self.assertEqual(row['variable_dimensions'], '')

    def test_identical_per_sample_sets_are_not_variable(self):
        row = self._run({
            'one': {'identifiers': {'so_filename': ['liba.so', 'libb.so']},
                    'endpoints': [('same.example', '443', 1)]},
            'two': {'identifiers': {'so_filename': ['liba.so', 'libb.so']},
                    'endpoints': [('same.example', '443', 1)]},
        })
        self.assertEqual(row['sample_count'], 2)
        self.assertEqual(row['so_filename_unique'], 2)
        self.assertEqual(row['endpoint_host_confirmed_unique'], 1)
        self.assertEqual(row['variable_dimension_count'], 0)

    def test_different_observed_sets_are_reported_as_variable(self):
        row = self._run({
            'one': {'identifiers': {'so_filename': ['liba.so', 'libb.so']},
                    'endpoints': [('one.example', '443', 1)]},
            'two': {'identifiers': {'so_filename': ['liba.so', 'libc.so']},
                    'endpoints': [('two.example', '443', 1)]},
        })
        self.assertEqual(row['variable_dimension_count'], 3)
        self.assertEqual(set(row['variable_dimensions'].split(';')),
                         {'so_filename', 'endpoint_host_artifact', 'endpoint_host_confirmed'})
        # Both samples expose the same confirmed port, so it remains stable.
        self.assertNotIn('endpoint_port_confirmed', row['variable_dimensions'])

    def test_missing_values_remain_unknown_in_variation_comparison(self):
        row = self._run({
            'known': {'identifiers': {'package_name': ['com.example.app']}},
            'unknown': {},
        })
        self.assertEqual(row['package_unique'], 1)
        self.assertEqual(row['variable_dimension_count'], 0)
        self.assertEqual(row['variable_dimensions'], '')


if __name__ == '__main__':
    unittest.main()

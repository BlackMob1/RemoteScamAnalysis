import csv
import tempfile
import unicodedata
import unittest
from pathlib import Path

from trace_analysis.util import write_csv


def _reference_csv_safe(value):
    """The pre-optimization sanitizer, kept here as a byte-level oracle."""
    if not isinstance(value, str):
        return value
    return ''.join(
        (f'\\x{ord(ch):02x}' if ord(ch) <= 0xff else f'\\u{ord(ch):04x}')
        if unicodedata.category(ch) == 'Cc' else ch
        for ch in value
    )


class CsvWriterOptimizationTests(unittest.TestCase):
    def test_control_translation_matches_unicode_category_reference(self):
        # Check every code point currently categorized as Cc, as well as nearby
        # and visually significant non-Cc characters that must stay unchanged.
        controls = ''.join(chr(cp) for cp in range(0x110000)
                           if unicodedata.category(chr(cp)) == 'Cc')
        non_controls = 'A\u00a0\u2028\u2029\u200d\U0001f642'
        rows = [{'value': controls + non_controls}]

        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / 'controls.csv'
            write_csv(output, rows, fields=['value'])
            with output.open('r', newline='', encoding='utf-8-sig') as stream:
                actual = next(csv.DictReader(stream))['value']

        self.assertEqual(actual, _reference_csv_safe(controls + non_controls))

    def test_csv_bytes_match_previous_writer_for_controls_and_mixed_values(self):
        rows = [
            {
                'sample': 'one',
                'payload': ''.join(chr(cp) for cp in range(0x00, 0xa0))
                           + 'line\nnext\tcolumn\u2028emoji\U0001f642',
                'count': 7,
            },
            {'sample': 'two', 'payload': None, 'count': False},
        ]
        fields = ['sample', 'payload', 'count']

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            actual_path = root / 'actual.csv'
            expected_path = root / 'expected.csv'
            write_csv(actual_path, rows, fields=fields)
            with expected_path.open('w', newline='', encoding='utf-8-sig') as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
                writer.writeheader()
                writer.writerows({key: _reference_csv_safe(value)
                                  for key, value in row.items()} for row in rows)

            self.assertEqual(actual_path.read_bytes(), expected_path.read_bytes())

    def test_list_input_is_not_copied_and_iterables_keep_same_output(self):
        class IterationCountList(list):
            iterations = 0

            def __iter__(self):
                self.iterations += 1
                return super().__iter__()

        rows = IterationCountList([{'first': 'x'}, {'second': 'y'}])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            list_path = root / 'list.csv'
            generator_path = root / 'generator.csv'
            write_csv(list_path, rows)
            self.assertEqual(rows.iterations, 2)  # Field discovery and row emission use the input list.
            rows.iterations = 0
            write_csv(generator_path, (row for row in rows))

            self.assertEqual(rows.iterations, 1)  # The generator is materialized once.
            self.assertEqual(list_path.read_bytes(), generator_path.read_bytes())


if __name__ == '__main__':
    unittest.main()

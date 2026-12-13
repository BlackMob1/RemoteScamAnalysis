import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trace_analysis.interproc import ProjectFlowIndex


class GraphScopeTests(unittest.TestCase):
    def root(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        (root / 'resources').mkdir()
        (root / 'resources/AndroidManifest.xml').write_text('<manifest package="z.app"/>')
        return root

    def write(self, root, rel, text):
        p = root / 'sources' / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def test_scope_precedes_file_cap(self):
        root = self.root()
        for i in range(4):
            self.write(root, f'a/Unused{i}.java', f'package a; class Unused{i} {{\n void unused(){{}}\n }}')
        self.write(root, 'z/app/Main.java', 'package z.app; class Main {\n void go(){}\n }')
        with patch('trace_analysis.interproc.MAX_FILES', 1):
            idx = ProjectFlowIndex(root)
        self.assertTrue(any(m.name == 'go' for m in idx.methods.values()))
        self.assertEqual(idx.stats['source_files_considered'], 5)
        self.assertEqual(idx.stats['source_files'], 1)
        self.assertEqual(idx.stats['file_cap_hit'], 0)

    def test_true_scoped_overflow_is_reported(self):
        root = self.root()
        for i in range(2):
            self.write(root, f'z/app/A{i}.java', f'package z.app; class A{i} {{\n void go(){{}}\n }}')
        with patch('trace_analysis.interproc.MAX_FILES', 1):
            idx = ProjectFlowIndex(root)
        row = idx.summary_row('s', 'malicious', 'meeting')
        self.assertEqual(row['resource_cap_hit'], 1)
        self.assertEqual(row['source_files_omitted_by_cap'], 1)
        self.assertEqual(row['file_cap_hit'], 1)

    def test_import_closure_is_not_four_hops(self):
        root = self.root()
        self.write(root, 'z/app/Main.java', 'package z.app;\nimport p0.A0;\nclass Main {\n void go(){}\n }')
        for i in range(7):
            imp = f'import p{i+1}.A{i+1};\n' if i < 6 else ''
            self.write(root, f'p{i}/A{i}.java', f'package p{i};\n{imp}class A{i} {{\n void m{i}(){{}}\n }}')
        idx = ProjectFlowIndex(root)
        self.assertTrue(any(m.name == 'm6' for m in idx.methods.values()))
        self.assertEqual(idx.stats['source_files'], 8)

    def test_manifest_package_not_in_source_falls_back(self):
        root = self.root()
        self.write(root, 'a/A.java', 'package a; class A {\n void go(){}\n }')
        idx = ProjectFlowIndex(root)
        self.assertEqual(idx.stats['application_scope_mode'], 'seed_no_source_match_fallback_all')
        self.assertTrue(idx.methods)


if __name__ == '__main__':
    unittest.main()

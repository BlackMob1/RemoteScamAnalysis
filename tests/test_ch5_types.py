import tempfile
import unittest
from pathlib import Path

from trace_analysis.ch5_types import canonical_type


class CanonicalTypeOwnershipTests(unittest.TestCase):
    def _project(self, source, others=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        files = {"sources/app/A.java": source, **(others or {})}
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root, root / "sources/app/A.java"

    def _websocket(self, root, path, raw=""):
        return canonical_type(root, path, "WebSocket", raw, ("okhttp3.WebSocket",))

    def test_canonical_explicit_import_is_positive(self):
        root, path = self._project("package app; import okhttp3.WebSocket; class A {}")
        self.assertTrue(self._websocket(root, path))

    def test_canonical_fqcn_is_positive_without_import(self):
        root, path = self._project("package app; class A {}")
        self.assertTrue(self._websocket(root, path, "okhttp3.WebSocket"))

    def test_noncanonical_fqcn_cannot_borrow_canonical_import(self):
        root, path = self._project("package app; import okhttp3.WebSocket; class A {}")
        self.assertFalse(self._websocket(root, path, "app.WebSocket"))

    def test_no_import_or_fqcn_is_not_proof(self):
        root, path = self._project("package app; class A { WebSocket ws; }")
        self.assertFalse(self._websocket(root, path))

    def test_explicit_noncanonical_import_is_negative(self):
        root, path = self._project("package app; import local.WebSocket; import okhttp3.*; class A {}")
        self.assertFalse(self._websocket(root, path))

    def test_conflicting_single_type_imports_are_unknown(self):
        root, path = self._project("package app; import local.WebSocket; import okhttp3.WebSocket; class A {}")
        self.assertFalse(self._websocket(root, path))

    def test_current_file_class_shadows_wildcard(self):
        root, path = self._project("package app; import okhttp3.*; class WebSocket {} class A {}")
        self.assertFalse(self._websocket(root, path))

    def test_same_package_different_file_class_shadows_wildcard(self):
        root, path = self._project("package app; import okhttp3.*; class A {}", {
            "sources/unusual/Box.java": "package app; class WebSocket {}",
        })
        self.assertFalse(self._websocket(root, path))

    def test_canonical_single_import_takes_priority_over_other_compilation_unit(self):
        root, path = self._project("package app; import okhttp3.WebSocket; class A {}", {
            "sources/app/WebSocket.java": "package app; class WebSocket {}",
        })
        self.assertTrue(self._websocket(root, path))

    def test_nested_type_in_another_file_does_not_shadow_top_level_import(self):
        root, path = self._project("package app; import okhttp3.*; class A {}", {
            "sources/app/Box.java": "package app; class Box { class WebSocket {} }",
        })
        self.assertTrue(self._websocket(root, path))

    def test_canonical_wildcard_without_shadow_is_positive(self):
        root, path = self._project("package app; import okhttp3.*; class A {}")
        self.assertTrue(self._websocket(root, path))

    def test_conflicting_wildcard_application_type_is_unknown(self):
        root, path = self._project("package app; import okhttp3.*; import local.*; class A {}", {
            "sources/local/WebSocket.java": "package local; class WebSocket {}",
        })
        self.assertFalse(self._websocket(root, path))

    def test_two_canonical_wildcards_are_ambiguous(self):
        root, path = self._project("package app; import io.agora.rtc.*; import io.agora.rtc2.*; class A {}")
        self.assertFalse(canonical_type(root, path, "RtcEngine", allowed=("io.agora.rtc.RtcEngine", "io.agora.rtc2.RtcEngine")))

    def test_comments_or_literals_are_not_type_or_import_declarations(self):
        root, path = self._project('''package app; import okhttp3.*;
            // class WebSocket {} import local.WebSocket;
            class A { String debug="class WebSocket {}"; }
        ''')
        self.assertTrue(self._websocket(root, path))

    def test_local_annotation_shadows_retrofit_wildcard(self):
        root, path = self._project("package app; import retrofit2.http.*; class A {}", {
            "sources/app/Annotations.java": "package app; @interface POST { String value(); }",
        })
        self.assertFalse(canonical_type(root, path, "POST", allowed=("retrofit2.http.POST",)))

    def test_official_annotation_import_and_fqcn_are_positive(self):
        root, path = self._project("package app; import retrofit2.http.POST; class A {}")
        self.assertTrue(canonical_type(root, path, "POST", allowed=("retrofit2.http.POST",)))
        self.assertTrue(canonical_type(root, path, "POST", "retrofit2.http.POST", ("retrofit2.http.POST",)))

    def test_canonical_cipher_import_is_positive(self):
        root, path = self._project("package app; import javax.crypto.Cipher; class A {}")
        self.assertTrue(canonical_type(root, path, "Cipher", allowed=("javax.crypto.Cipher",)))

    def test_current_local_cipher_is_negative(self):
        root, path = self._project("package app; import javax.crypto.*; class Cipher {} class A {}")
        self.assertFalse(canonical_type(root, path, "Cipher", allowed=("javax.crypto.Cipher",)))


if __name__ == "__main__":
    unittest.main()

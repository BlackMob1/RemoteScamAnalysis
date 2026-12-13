"""Run the local TRACE workflow on a generated, non-executable Android fixture."""
from pathlib import Path
import json
import tempfile
from trace_analysis.pipeline import run_pipeline


def main():
    with tempfile.TemporaryDirectory(prefix="trace_example_") as temp:
        root = Path(temp)
        sample = root / "input" / "demo"
        (sample / "resources").mkdir(parents=True)
        (sample / "sources" / "org" / "example").mkdir(parents=True)
        (sample / "resources" / "AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="org.example.demo"><application android:label="Research Demo"/></manifest>',
            encoding="utf-8",
        )
        (sample / "sources" / "org" / "example" / "Demo.java").write_text(
            'package org.example; class Demo { String label = "example"; }',
            encoding="utf-8",
        )
        summary = run_pipeline(root / "input", root / "results", Path(__file__).resolve().parents[1],
                               jobs=1, default_category="meeting", default_set_name="benign")
        assert summary["analyzed_samples"] == 1 and not summary["analysis_errors"], summary
        print(json.dumps({key: summary[key] for key in ("analyzed_samples", "analysis_errors")}, indent=2))


if __name__ == "__main__":
    main()

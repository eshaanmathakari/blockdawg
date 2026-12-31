import json
import tempfile
import unittest
from pathlib import Path

from scanner.demo_scans import build_report, presets
from scanner.sarif_export import export_report
from scanner.verify_audit_report import main
from tracer.dag_schema import canonical


class ReportExportTests(unittest.TestCase):
    def test_four_evidence_presets_are_distinct_and_empty(self):
        rows = presets()
        self.assertEqual(len(rows), 4)
        reports = [build_report(row["id"]) for row in rows]
        self.assertEqual(len({r["target"]["address"] for r in reports}), 4)
        for report in reports:
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["provenance_class"], "synthetic_fixture")
            self.assertTrue(report["evidence"]["dag_sha256"])
            self.assertTrue(report["evidence"]["transaction_refs"])

    def test_export_formats(self):
        report = build_report("bridge")
        self.assertEqual(export_report(report, "json"), canonical(report))
        sarif = json.loads(export_report(report, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertIn(b"Coverage gaps", export_report(report, "md"))
        self.assertIn(b"&quot;", export_report(report, "html"))

    def test_html_escapes_metadata(self):
        from tracer.dag_schema import pin

        report = build_report("bridge")
        report["coverage_gaps"].append("<em>me & 'you'</em>")
        page = export_report(pin(report), "html")
        self.assertNotIn(b"<em>", page)
        self.assertIn(b"&lt;em&gt;me &amp; &#x27;you&#x27;&lt;/em&gt;", page)

    def test_cli_rejects_any_byte_change(self):
        report = build_report("destination")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            path.write_bytes(canonical(report))
            self.assertEqual(main(["--report", str(path)]), 0)
            path.write_bytes(b"\n" + canonical(report))
            self.assertEqual(main(["--report", str(path)]), 1)
            from tracer.dag_schema import pin

            path.write_bytes(canonical(pin(dict(report, report_id="tampered"))))
            self.assertEqual(main(["--report", str(path)]), 1)
            changed = dict(report, report_id="tampered")
            path.write_bytes(canonical(changed))
            self.assertEqual(main(["--report", str(path)]), 1)


if __name__ == "__main__":
    unittest.main()

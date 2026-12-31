import sqlite3
import tempfile
import unittest
from pathlib import Path

from observatory.scan_store import ScanStore
from scanner.demo_scans import build_report


class EvidenceStorage(unittest.TestCase):
    def test_persistent_and_immutable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scan.db"
            s = ScanStore(path)
            r = build_report("destination")
            jid = s.save(r)
            s.save(r)
            self.assertEqual(len(s.recent()), 2)
            self.assertEqual(
                s.db.execute("SELECT count(*) FROM scan_reports").fetchone()[0], 1
            )
            for sql in (
                "UPDATE scan_reports SET report_json='{}'",
                "DELETE FROM scan_reports",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    s.db.execute(sql)
            s.owner.close()
            s = ScanStore(path)
            self.assertEqual(s.get(jid)["report"], r)
            s.owner.close()

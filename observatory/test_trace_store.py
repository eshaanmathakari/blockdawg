"""Durability, OCC, and immutable trace artifact checks."""

import unittest
import tempfile
from observatory.trace_store import TraceStore


class TraceStoreTests(unittest.TestCase):
    def test_trace_job_occ_and_immutable_snapshots(self):
        s = TraceStore(":memory:")
        jid = s.create_job({"mode": "preset"})
        row = s.get(jid)
        s.update(jid, "running", expected_version=row["version"])
        with self.assertRaises(ValueError):
            s.update(jid, "failed", expected_version=row["version"])
        dag = {"content_sha256": "abc", "nodes": []}
        s.update(jid, "completed", dag=dag, expected_version=s.get(jid)["version"])
        self.assertEqual(
            s.db.execute("SELECT dag_json FROM trace_snapshots").fetchone()[0],
            '{"content_sha256": "abc", "nodes": []}',
        )
        with self.assertRaises(Exception):
            s.db.execute("UPDATE trace_snapshots SET dag_json='{}'")
        s.snapshot(jid, "packet-pin", {"packet_sha256": "packet-pin"})
        with self.assertRaises(Exception):
            s.db.execute("UPDATE freeze_packets SET packet_json='{}'")
        aid = s.annotate(jid, "node", "note", "review")
        self.assertEqual(aid["value"], "review")
        self.assertEqual(s.annotations(jid)[0]["annotation_id"], aid["annotation_id"])

    def test_trace_migration_v5_rollback(self):
        from observatory.store import ObservatoryStore

        with tempfile.TemporaryDirectory() as tmp:
            s = ObservatoryStore(f"{tmp}/trace-test.sqlite")
            self.assertEqual(s.schema_version(), 6)
            s.rollback_to(5)
            self.assertEqual(s.schema_version(), 5)
            s.rollback_to(4)
            self.assertEqual(s.schema_version(), 4)
            s.migrate(5)
            self.assertEqual(s.schema_version(), 5)
            self.assertEqual(s.migrate(), 6)

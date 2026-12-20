"""Synthetic archive and ledger cutoffs. No web access."""
import json
import unittest
from copy import deepcopy

import dated
import test_snapshot as fixture
from test_reconcile import B, C, TOKEN


def source(stamp="20230101000000"):
    return dict(archive=f"https://web.archive.org/web/{stamp}/https://example.org/service",
                pageSHA256="a"*64)


class Pairs(unittest.TestCase):
    def setUp(self):
        self.f = s = fixture.Snapshots()
        self.addCleanup(s.doCleanups)
        s.setUp()
        s.evidence(end=3, extend=True)
        s.p.update(asOf="2024-01-01T00:01:00Z", version="snapshot-review/2",
                   observeUntil="2024-01-01T00:01:00Z", windowSeconds=80)
        self.early = s.emit("first")
        s.update("first", "2024-01-01T00:02:00Z")
        s.root.rename(s.base/"early")
        s.root = s.base/"update"
        s.root.mkdir()
        s.evidence(extend=True)
        s.p["observeUntil"] = "2024-01-01T00:01:30Z"
        self.later = s.emit("later")
        self.row = dict(address=C, category="mixer", addressSource=source(), categorySource=source())
        self.reg = dict(version="service-archives/1", chainId=137, entries=[self.row])

    def compare(self, bps=10):
        return dated.compare(self.early, self.later, self.reg, bps)

    def pin(self):
        base = self.f.base
        def pin(stage):
            return dated.sha((base/stage/"review.json").read_bytes())
        return fixture.save(base/"pair.json", dict(version="dated-pair/1", earlyPin=pin("early"),
                            updatePin=pin("update"), materialBps=2500,
                            registryPin=fixture.save(base/"registry.json", self.reg)))

    def test_pair_rebuild(self):
        root = self.f.base
        self.assertEqual(dated.run(root, self.pin(), root/"result")["materialPayments"], 1)
        report = json.loads((root/"result/comparison.json").read_bytes())
        self.assertEqual(report["early"]["supportedShare"], "9/12")
        self.assertEqual(report["early"]["payments"], 1)
        self.assertEqual(report["early"]["allocations"], 2)
        self.assertEqual(report["delta"]["supportedChange"], "3")
        self.assertEqual(report["delta"]["newConfidence"], {"Probable": 1})
        self.assertEqual(report["update"]["unknown"], "0")
        self.assertEqual(self.compare(2501)["delta"]["materialPayments"], 0)
        with self.assertRaises(ValueError):
            dated.run(root, self.pin(), root/"result")

    def test_no_future_or_missing_evidence(self):
        for key in ("addressSource", "categorySource"):
            for value in (source("20240101000055"), None):
                self.row[key] = value
                result = self.compare()
                self.assertIsNone(result["delta"]["supportedChange"])
                self.assertIsNone(result["early"]["supportedShare"])
                self.assertEqual(result["update"]["unknown"], "12")
                self.assertNotIn("example.org", dated.markdown(result))
            self.row[key] = source()

    def test_invalid_record(self):
        for change in (dict(address=B), dict(address="0x"+"0"*40), dict(category="owner"),
                       dict(person="invalid"), dict(addressSource=source("20230231000000")),
                       dict(categorySource=dict(source(), pageSHA256="abc")),
                       dict(addressSource=dict(source(), archive=source()["archive"]+"/../file")),
                       dict(categorySource=dict(source(), archive=source()["archive"]+"?q=1"))):
            self.reg["entries"] = [dict(self.row, **change)]
            with self.assertRaises(ValueError):
                self.compare()
        self.reg["entries"] = [self.row, dict(self.row, category="bridge")]
        with self.assertRaises(ValueError):
            self.compare()
        self.reg.update(chainId=1, entries=[self.row])
        with self.assertRaises(ValueError):
            self.compare()

    def test_no_crossed_services(self):
        groups = dated.payments(self.later["accounting"])
        groups["extra", "root"] = {"from": C, "to": TOKEN}
        with self.assertRaisesRegex(ValueError, "crossed"):
            dated.endpoint_view(self.later, {C: self.row}, groups)

    def test_stale_pins_atomic(self):
        root = self.f.base
        pin = self.pin()
        (root/"registry.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "registry pin"):
            dated.run(root, pin, root/"stale")
        self.row["address"] = B
        with self.assertRaisesRegex(ValueError, "crossed"):
            dated.run(root, self.pin(), root/"stale")
        self.assertFalse((root/"stale").exists())

    def test_retrospective_boundary(self):
        for invalid in ("2024-01-01T00:01:00Z", "2024-01-01T00:02:01Z", "2024-01-01T00:01:59Z"):
            self.f.p["observeUntil"] = invalid
            with self.assertRaises(ValueError):
                self.f.emit("failed")
        self.f.p.pop("observeUntil")
        self.f.p["version"] = "snapshot-review/1"
        with self.assertRaises(ValueError):
            self.f.emit("hybrid")

    def test_backfill_conflict_and_inflation(self):
        for index, change in ((-1, dict(block=3)), (0, dict(amount=8)), (1, dict(confidence="Confirmed"))):
            changed = deepcopy(self.later)
            changed["accounting"]["movements"][index].update(change)
            with self.assertRaises(ValueError):
                dated.compare(self.early, changed, self.reg, 10)

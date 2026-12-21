"""Synthetic service-summary controls. No network or archived incident files."""
from copy import deepcopy
import json
import unittest

import dated
import service_summary as summary
import test_ledger_collection
import test_service_registry as fixtures
from reporting import WARNING


class Summary(unittest.TestCase):
    def setUp(self):
        f = fixtures.Registry()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.reg, self.snapshot, self.claim = f.reg, f.pair.later, f.row
        self.revocation = f.withdraw

    def attached(self):
        labels, omissions = dated.resolve(self.reg, self.snapshot)
        body = dated.endpoint_view(self.snapshot, labels, dated.payments(self.snapshot["accounting"]))
        return dict(body, notice=WARNING, exclusions=omissions, registryPin="b"*64)

    def result(self, status="partial"):
        return summary.evidence(self.reg, self.attached(), self.snapshot, status)

    def test_fee_conservation_and_distinct_status(self):
        info, claims = self.result()
        self.assertEqual(len(claims), 1)
        self.assertEqual(info["state"], "eligible")
        self.assertEqual(info["categories"], {"mixer": info["credited"]})
        self.assertGreater(int(info["credited"]), 0)
        self.assertEqual(sum(int(info[k]) for k in ("credited", "fees", "unclassified")), int(info["principal"]))
        held, claims = self.result("held")
        self.assertEqual((held["state"], held["credited"], claims), ("withheld", "0", []))

    def test_exclusions_and_ambiguous_categories(self):
        self.reg["entries"].append(dict(self.claim, category="exchange"))
        self.assertEqual(self.result()[0]["credited"], "0")
        self.reg["entries"].pop()
        self.reg["revocations"] = [self.revocation]
        self.assertEqual(self.result()[0]["state"], "no-eligible")
        self.reg["revocations"] = []
        self.claim["addressSource"] = fixtures.evidence("2024-01-01T00:01:00Z")
        self.assertEqual(self.result()[0]["credited"], "0")
        self.claim["addressSource"] = None
        self.assertEqual(self.result()[0]["credited"], "0")

    def test_service_attachment_must_rebuild(self):
        good = self.attached()
        for field in ("supported", "fees", "services"):
            bad = deepcopy(good)
            bad[field] = None
            with self.assertRaises(ValueError):
                summary.evidence(self.reg, bad, self.snapshot, "partial")
        with self.assertRaises(ValueError):
            summary.evidence(self.reg, None, self.snapshot, "partial")
        with self.assertRaises(ValueError):
            summary.evidence(None, good, self.snapshot, "partial")
        missing, _ = summary.evidence(None, None, self.snapshot, "partial")
        self.assertEqual(missing["state"], "unavailable")
        self.claim["categorySource"]["pageSHA256"] = "bad"
        with self.assertRaises(ValueError):
            summary.evidence(self.reg, good, self.snapshot, "partial")

    def test_offline_prepare_and_legacy_compatibility(self):
        f = test_ledger_collection.Collect()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.cli("legacy", offline=True)
        self.assertFalse((f.root/"legacy/summary.json").exists())
        for name in ("a1", "a2"):
            result = f.cli(name, "--compare-indexes", offline=True)
            root = f.root/name
            raw = (root/"summary.json").read_bytes()
            self.assertEqual(summary.sha(raw), result["summaryPin"])
            self.assertEqual(json.loads(raw)["summary"], result["traceSummary"])
            self.assertEqual(result["status"], result["traceSummary"]["review"])
            self.assertEqual(result["traceSummary"]["state"], "unavailable")
            self.assertIn(WARNING, (root/"SUMMARY.md").read_text())
        self.assertEqual((f.root/"a1/summary.json").read_bytes(), (f.root/"a2/summary.json").read_bytes())
        self.assertEqual(f.requests, [])

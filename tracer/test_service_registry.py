"""Synthetic two-clock, interval and revocation controls."""
from copy import deepcopy
import unittest

import dated
import test_dated
from test_reconcile import C


def evidence(stamp="2023-12-15T00:00:00Z", path="sample"):
    url = "https://example.org/" + path
    digits = "".join(k for k in stamp if k.isdigit())
    return dict(source=url, observedAt=stamp, collectedAt="2025-01-01T00:00:00Z",
                archive="https://web.archive.org/web/"+digits+"/"+url, pageSHA256="b"*64)


class Registry(unittest.TestCase):
    def setUp(self):
        self.pair = p = test_dated.Pairs()
        self.addCleanup(p.doCleanups)
        p.setUp()
        self.row = dict(p.row, chainId=137, addressSource=evidence(), categorySource=evidence(path="type"),
                        validFrom="2023-12-15T00:00:00Z", validUntil="2024-01-31T00:00:00Z")
        self.reg = p.reg = dict(version="service-intervals/1", entries=[self.row],
                                maxAgeDays=30, revocations=[])
        self.withdraw = dict(address=C, chainId=137, effectiveAt="2024-01-01T00:00:30Z",
                             evidence=evidence("2024-01-01T00:01:45Z", "notice"))

    def compare(self):
        return self.pair.compare()

    def test_pinned_rebuild(self):
        base = self.pair.f.base
        delta = dated.run(base, self.pair.pin(), base/"reviewed")
        self.assertEqual(delta["registryRevaluation"], "0")
        self.assertEqual(delta["movementAtUpdateLabels"], "3")
        self.assertIn("Address observed", (base/"reviewed/comparison.md").read_text())

    def test_conflict_even_for_partial_overlap(self):
        other = dict(self.row, category="exchange", validFrom="2024-01-01T00:00:55Z")
        self.reg["entries"].append(other)
        result = self.compare()
        self.assertEqual(result["early"]["supportedShare"], "9/12")
        self.assertIsNone(result["update"]["supportedShare"])
        self.assertIn("conflicting categories", result["update"]["exclusions"][C])
        self.reg["entries"].reverse()
        self.assertEqual(result, self.compare())

    def test_overlapping_agreement_no_double_credit(self):
        self.reg["entries"].append(dict(self.row, addressSource=evidence(path="also")))
        self.assertEqual(self.compare()["update"]["supported"], "12")
        self.reg["entries"].append(deepcopy(self.row))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.compare()

    def test_later_revocation_separate_from_transfer(self):
        self.reg["revocations"].append(self.withdraw)
        r = self.compare()
        self.assertEqual(r["early"]["supported"], "9")
        self.assertEqual(r["update"]["exclusions"][C], ["revoked"])
        self.assertEqual(r["update"]["unknown"], "12")
        self.assertEqual(r["delta"]["registryRevaluation"], "-9")
        self.assertEqual(r["delta"]["movementAtUpdateLabels"], "0")
        self.assertEqual(r["delta"]["newPayments"], 1)
        self.assertIsNone(r["delta"]["supportedChange"])

    def test_future_notice_and_future_effect(self):
        original = self.compare()
        self.reg["revocations"].append(dict(self.withdraw, evidence=evidence("2024-01-02T00:00:00Z")))
        self.assertEqual(self.compare(), original)
        self.reg["revocations"][0] = dict(self.withdraw, effectiveAt="2024-01-01T00:01:59Z")
        self.assertEqual(self.compare(), original)

    def test_nulls_and_staleness(self):
        for field in ("validFrom", "validUntil", "categorySource", "addressSource"):
            self.reg["entries"] = [dict(self.row, **{field: None})]
            self.assertIsNone(self.compare()["early"]["supportedShare"])
        self.reg["entries"] = [self.row]
        self.reg["maxAgeDays"] = 17
        self.assertEqual(self.compare()["early"]["exclusions"][C], ["stale observation"])
        self.reg["maxAgeDays"] = 18
        for field in ("effectiveAt", "evidence"):
            self.reg["revocations"] = [dict(self.withdraw, **{field: None})]
            self.assertEqual(self.compare()["update"]["exclusions"][C], ["uncertain revocation"])

    def test_no_backfill(self):
        self.row["categorySource"] = evidence("2024-01-01T00:01:01Z")
        r = self.compare()
        self.assertEqual(r["early"]["exclusions"], {})
        self.assertEqual(r["update"]["exclusions"][C], ["observation after first credit"])
        self.assertNotIn("example.org", dated.markdown(r))

    def test_cross_chain(self):
        original = self.compare()
        self.reg["entries"].append(dict(self.row, category="exchange", chainId=1))
        self.reg["revocations"].append(dict(self.withdraw, chainId=1))
        self.assertEqual(original, self.compare())
        self.reg["entries"].pop(0)
        self.assertIsNone(self.compare()["early"]["supportedShare"])

    def test_exclusive_end_and_inclusive_start(self):
        self.row["validFrom"] = self.pair.early["accounting"]["credits"][0]["blockTime"]
        self.row["validUntil"] = self.pair.later["accounting"]["lastBlockTime"]
        result = self.compare()
        self.assertEqual(result["early"]["supportedShare"], "9/12")
        self.assertEqual(result["update"]["exclusions"][C], ["partial interval"])

    def test_integrity_and_date_precision(self):
        for change in (dict(observedAt="2023-12-15"), dict(collectedAt="2023-01-01T00:00:00Z"),
                       dict(source="https://example.org/changed"), dict(archive="http://example.org"),
                       dict(pageSHA256="b"), dict(observedAt="2023-12-15T00:00:01Z")):
            self.row["categorySource"] = dict(evidence(), **change)
            with self.assertRaises(ValueError):
                self.compare()
        self.row["categorySource"] = evidence()
        for change in (dict(validUntil=self.row["validFrom"]), dict(chainId=True),
                       dict(validFrom="2023"), dict(category="person")):
            self.reg["entries"] = [dict(self.row, **change)]
            with self.assertRaises(ValueError):
                self.compare()

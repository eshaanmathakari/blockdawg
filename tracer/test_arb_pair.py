"""Paired source diagnostics with synthetic records only."""
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace

import arb_pair as ap
import packet
from fetch import digest, encode
import test_arb_check as sample


def point(balance=None, nonce=None):
    return dict(balance=balance, nonce=nonce, hasCode=False)


class Pair(unittest.TestCase):
    def test_partial_prefix(self):
        report, data = sample.sample()
        a, b = ap.pair(data, report, [], 11)
        self.assertEqual((a["status"], b["status"]), ("partial", "partial"))
        self.assertEqual(a["totals"]["selectedAtSourceWei"], "100")
        self.assertEqual(b["totals"]["selectedAtSourceWei"], "0")
        self.assertEqual(b["totals"]["selectedUnresolvedWei"], "100")
        self.assertEqual(b["totals"]["observedNetWei"], "-36")
        self.assertEqual(b["fundingNeededForObservedSequenceWei"], "36")
        self.assertIsNone(b["boundary"]["residualWei"])
        self.assertIsNone(b["boundary"]["nonceMatched"])

    def test_receipt_components(self):
        d = dict(gasUsed=15, gasUsedForL1=5, priceWei="7", feeWei="105")
        fee = ap.fee(d)
        self.assertEqual((fee["childExecutionWei"], fee["parentDataWei"]), ("70", "35"))
        for change in [dict(gasUsedForL1=16), dict(gasUsedForL1=True), dict(feeWei="140")]:
            with self.assertRaises(ValueError):
                ap.fee(dict(d, **change))

    def test_boundary_residual_and_gaps(self):
        d = [dict(nonce=10), dict(nonce=11)]
        boundary, gaps = ap.state(point("100", 10), point("64", 12), d, -36, 36)
        self.assertEqual(boundary["residualWei"], "0")
        self.assertTrue(boundary["nonceMatched"])
        self.assertEqual(gaps, [])
        _, gaps = ap.state(point("10", 10), point("30", 13), d, -36, 36)
        self.assertCountEqual(gaps, ["interim-funding-conflict", "balance-conflict", "nonce-conflict"])
        self.assertIn("nonce-conflict", ap.state(point(None, 9), point(), d, -36, 36)[1])
        self.assertIn("nonce-boundary-missing", ap.state(point(None, 10), point(), d, -36, 36)[1])

    def test_returns_cannot_fund_the_originating_payment(self):
        seed = dict(tx=sample.X, block=1, index=1, raw="10")
        debit = dict(tx=sample.Y, block=2, index=1, grossWei="25", feeWei="1")
        refund = dict(tx=sample.Y, block=2, index=1, wei="17", location="trace:0")
        self.assertEqual(ap.observed(seed, [refund], [debit]), (1, 15))
        with self.assertRaises(ValueError):
            ap.observed(seed, [refund, refund], [debit])
        with self.assertRaises(ValueError):
            ap.observed(seed, [dict(refund, tx=sample.X)], [debit])

    def test_state_conflict(self):
        row = dict(provider="dRPC", url=ap.arb.RPC, status=200, value="0x8",
                   payload=dict(method="eth_getBalance", params=[sample.A, "0xa"]))
        with self.assertRaises(ValueError):
            ap.boundaries([row, dict(row, value="0x9")], sample.A, [10])
        points = ap.boundaries([dict(row, status=400)], sample.A, [10])
        self.assertIsNone(points[10]["balance"])

    def test_bound_outer_does_not_upgrade_internal_credit(self):
        report, data = sample.sample()
        tape = ap.arb.Archive(data["history"], data["manifest"]["credits"][0], 12)
        other = dict(tx=sample.X, block=10, location="trace:0", wei="100")
        verified = ap.credits(tape, [other])[0]
        self.assertTrue(verified["outerBound"])
        self.assertEqual(verified["evidence"], "Probable")
        tape.answers.pop(("eth_getTransactionReceipt", (sample.X,)))
        self.assertFalse(ap.credits(tape, [other])[0]["outerBound"])
        tape.answers["eth_getTransactionByHash", (sample.X,)][0]["value"] = "0x64"
        with self.assertRaises(ValueError):
            ap.credits(tape, [other])

    def test_packet_and_report_conflict(self):
        report, data = sample.sample()
        with TemporaryDirectory() as tmp:
            root, out = Path(tmp)/"source", Path(tmp)/"result"
            root.mkdir()
            (root/"history").mkdir()
            (root/"supplement").mkdir()
            for i, r in enumerate(data["history"], 1):
                (root/"history"/f"{i:05d}.gz").write_bytes(gzip.compress(encode(r)))
            (root/"manifest.json").write_bytes(encode(data["manifest"]))
            (root/"labels.json").write_bytes(b"{}")
            pin, _ = ap.rec.load(SimpleNamespace(manifest=root/"manifest.json", tape=root/"history",
                                                  labels=root/"labels.json", registry=None, events=None))
            def save():
                raw = encode(report)
                (root/"report.json").write_bytes(raw)
                spec = encode(dict(version="arb-source-pair/1", chainId=42161, early=11, evidencePin=pin,
                                   reportPin=digest(raw), supplement=[]))
                (root/"packet.json").write_bytes(spec)
                return digest(spec)
            p = save()
            for _ in range(2):
                self.assertEqual(packet.run(root, p, out), "partial")
            comparison = json.loads((out/"comparison.json").read_bytes())
            self.assertEqual(comparison["delta"]["selectedPrincipalWei"], "0")
            self.assertEqual(comparison["delta"]["senderFeesWei"], "6")
            report["movements"][0]["amount"] += 1
            p = save()
            with self.assertRaises(ValueError):
                packet.run(root, p, out)
            held = Path(tmp)/"held"
            self.assertEqual(packet.run(root, p, held), "held")
            self.assertIsNone(json.loads((held/"comparison.json").read_bytes())["delta"])
            with self.assertRaises(ValueError):
                packet.run(root, "0"*64, Path(tmp)/"bad")

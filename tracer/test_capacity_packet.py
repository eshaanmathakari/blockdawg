"""Packet integration, scope isolation and call-tree controls on synthetic records."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import capacity
import capacity_packet as guard
import intake_packet
import test_intake_packet
import test_native_return as returns
from test_exchange_check import A, OTHER, ROUTER, T, W, call, h


class Branches(unittest.TestCase):
    def setUp(self):
        self.f = f = returns.NativeReturn()
        f.setUp()
        f.traces[0]["subtraces"] += 1
        self.failure = dict(call([2], ROUTER, OTHER, 0, 1), error="Reverted", blockHash=h(12))
        self.descendant = dict(call([2, 0], OTHER, W, 0), blockHash=h(12))
        f.traces.extend([self.failure, self.descendant])

    def check(self):
        f = self.f
        review = capacity.review(f.reports, f.rows, f.proof, packet_chain=1)
        return review, guard.summarize(review)

    def held(self):
        result, summary = self.check()
        self.assertEqual((result["status"], result["acceptedPayments"]), ("held", 0))
        self.assertEqual(summary["unresolvedByAsset"], {"ETH": "60", T: "100"})
        self.assertIsNone(summary["combinedAmount"])
        self.assertFalse(summary["conversions"]["verified"])

    def test_rollback_excludes_whole_subtree_and_preserves_legacy(self):
        self.f.held("execution")
        result, summary = self.check()
        self.assertEqual(result["status"], "within-capacity")
        self.assertEqual(summary["conversions"], dict(verified=1, partial=0, held=0))
        self.assertEqual(result["payments"][0]["conversion"]["excludedRevertRoots"], ["trace:2"])
        self.assertEqual(summary["observedReturnFeesWei"], {h(11): "10"})
        self.assertEqual(summary["shared"], 1)
        self.assertIsNone(result["combinedAmount"])

    def test_no_successful_descendant_rescues_failed_ancestor(self):
        for index in (0, 1, 2, 3, 4, 5):
            with self.subTest(index=index), patch.dict(self.f.traces[index], error="Reverted"):
                self.held()

    def test_detached_or_missing_sibling(self):
        self.f.traces.pop()
        self.held()

    def test_reverted_branch_with_value(self):
        self.descendant["action"]["value"] = 100
        self.held()

    def test_rolled_back_interaction_with_payer(self):
        self.descendant["action"]["to"] = A
        self.held()

    def test_missing_or_unknown_status(self):
        for error in ("Unknown", False, "", "Out of gas"):
            with patch.dict(self.failure, error=error):
                self.held()
        del self.descendant["error"]
        self.held()

    def test_unknown_context_or_conflicting_hash(self):
        with patch.dict(self.descendant["action"], {"from": ROUTER}):
            self.held()
        with patch.dict(self.failure, blockHash=h(10)):
            self.held()

    def test_context_cannot_skip_router(self):
        self.f.traces[3]["action"]["from"] = ROUTER
        self.held()

    def test_asset_mix(self):
        self.f.reports[0]["movements"][0]["basisAsset"] = "ETH"
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_evidence_is_not_partial(self):
        self.f.proof["records"] = []
        self.held()
        self.assertEqual(self.check()[1]["conversions"], dict(held=1, partial=0, verified=0))

    def test_ambiguous_native_leg(self):
        self.failure["error"] = None
        self.descendant["action"]["value"] = 1
        self.held()
        self.assertEqual(self.check()[1]["conversions"]["partial"], 1)

    def test_shared_payment_over_limit(self):
        self.f.reports[1]["movements"][0]["amount"] = 61
        result, summary = self.check()
        self.assertEqual((result["acceptedPayments"], summary["excessPayments"]), (0, 1))
        self.assertEqual(summary["conversions"]["verified"], 1)

    def test_revision_delta_without_adding_windows(self):
        old = self.check()[0]
        new = deepcopy(old)
        new["payments"][0]["conversion"]["state"] = "partial"
        old["payments"].pop()
        pair = dict(early=(old, {}), update=(new, {}))
        change = guard.compare(pair)
        self.assertEqual(change["newPayments"], 1)
        self.assertEqual(change["revisions"][0]["before"], "verified")
        self.assertIsNone(guard.compare(dict(early=None, update=pair["update"])))
        for key in ("capacity", "asset", "location"):
            with patch.dict(new["payments"][0], {key: "changed"}), self.assertRaises(ValueError):
                guard.compare(pair)

    def test_rolled_back_token_call_does_not_count(self):
        self.f.traces[1]["error"] = "Reverted"
        self.descendant["action"].update({"to": T})
        self.held()

    def test_receipt_alone_does_not_establish_order(self):
        self.f.logs[-1]["topics"] = []
        self.f.both()
        self.assertEqual(self.check()[1]["conversions"]["held"], 1)

    def test_wrong_network(self):
        with self.assertRaises(ValueError):
            capacity.review(self.f.reports, self.f.rows, self.f.proof, packet_chain=137)


class Packet(unittest.TestCase):
    def setUp(self):
        self.x = x = test_intake_packet.Intake()
        self.addCleanup(x.doCleanups)
        x.setUp()
        x.plan.update(version="intake-packet/3", exchange=[None])

    def test_full_entry_and_idempotency(self):
        x = self.x
        with patch("socket.socket.connect", side_effect=AssertionError):
            # A missing second interface remains a hold even within capacity.
            self.assertEqual(x.run_case(), "held")
            self.assertEqual(x.run_case(), "held")
        result = json.loads((x.out/"manifest.json").read_bytes())
        self.assertEqual(result["version"], "review-manifest/3")
        self.assertEqual(result["capacity"]["early"]["shared"], 1)
        self.assertIsNone(result["combinedAmount"])
        self.assertIn("early/capacity.json", result["outputs"])
        self.assertNotIn("example.org", (x.out/"early/capacity.json").read_text())
        for k, v in result["outputs"].items():
            if v:
                self.assertEqual(v, intake_packet.sha((x.out/k).read_bytes()))

    def test_unavailable_window_no_leak(self):
        self.x.plan.update(asOf=["2024-01-31T23:59:00Z"])
        self.assertEqual(self.x.run_case(), "held")
        self.assertFalse((self.x.out/"early/capacity.json").exists())
        self.assertNotIn("0x", (self.x.out/"manifest.json").read_text())

    def test_unpinned_or_unrelated_exchange_rejected(self):
        x = self.x
        p = x.root/"early-exchange.json"
        p.write_text("{}")
        with self.assertRaises(ValueError):
            x.run_case()
        x.plan["exchange"] = [dict(sha256="0"*64, observed=x.plan["asOf"][0])]
        with self.assertRaises(ValueError):
            x.run_case()
        self.assertFalse(x.out.exists())

    def test_supplement_binding(self):
        p = self.x.root/"early-exchange.json"
        p.write_text("{}")
        at = self.x.plan["asOf"][0]
        claim = dict(sha256=intake_packet.sha(p.read_bytes()), observed=at)
        self.assertEqual(guard.supplement(self.x.root, "early", claim, at, 1), {})
        for bad in (dict(claim, observed="2025-01-01T00:00:00Z"), dict(claim, sha256="0"*64)):
            with self.assertRaises(ValueError):
                guard.supplement(self.x.root, "early", bad, at, 1)

    def test_archive_requires_separate_inputs(self):
        self.x.plan = dict(version="saved-capacity/1", capacityPin="0"*64)
        with self.assertRaises(ValueError):
            self.x.run_case()
        self.assertFalse(self.x.out.exists())

    def test_no_skip_slots(self):
        self.x.plan.update(exchange=[])
        with self.assertRaises(ValueError):
            self.x.run_case()

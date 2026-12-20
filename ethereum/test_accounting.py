"""Synthetic accounting checks. No network."""
import unittest
from itertools import product
from bounds import first_exit, ordered_eth


def steps(*events):
    return [dict(kind=k, asset="ETH", raw=str(a), id=str(i), order=[1, i, 0])
            for i, (k, a) in enumerate(events)]


class Accounting(unittest.TestCase):
    def test_verified_floor_after_unrelated_credit(self):
        r = first_exit(100, 100, 30, steps(("credit", 20), ("send", 90)),
                       opening_seed_min=100, complete=True, closed_execution=True)
        self.assertEqual(r["verifiedSendBounds"], {"lowerWei": "70", "upperWei": "90"})

    def test_late_credit_cannot_pay_earlier_send(self):
        r = first_exit(100, 100, 30, steps(("send", 90), ("credit", 20)),
                       opening_seed_min=100, complete=True, closed_execution=True)
        self.assertEqual(r["verifiedSendBounds"]["lowerWei"], "90")

    def test_no_replenishment_or_double_count(self):
        r = first_exit(100, 100, 0, steps(("send", 100), ("credit", 100), ("send", 100)),
                       opening_seed_min=100, complete=True, closed_execution=True)
        self.assertEqual(r["grossWei"], "200")
        self.assertEqual(r["verifiedSendBounds"]["upperWei"], "100")
        self.assertEqual(r["transfers"][1]["upperWei"], "0")

    def test_fees_separate(self):
        r = first_exit(80, 100, 5, steps(("fee", 5), ("send", 90)),
                       opening_seed_min=80, complete=True, closed_execution=True)
        self.assertEqual(r["verifiedSendBounds"], {"lowerWei": "70", "upperWei": "80"})

    def test_opening_caps_first_exit(self):
        r = first_exit(90, 10, 0, steps(("credit", 40), ("send", 50)), complete=True)
        self.assertEqual(r["verifiedSendBounds"], {"lowerWei": "0", "upperWei": "10"})

    def test_matching_endpoints_not_execution_proof(self):
        r = first_exit(90, 90, 0, steps(("send", 90)), opening_seed_min=90, complete=True)
        self.assertEqual(r["verifiedSendBounds"]["lowerWei"], "0")
        self.assertTrue(r["reconciled"])

    def test_unavailable_balance_or_gap(self):
        for a, b, ok in ((None, None, True), (90, 0, False), (90, 55, True)):
            r = first_exit(90, a, b, steps(("send", 90)), opening_seed_min=90,
                           complete=ok, closed_execution=True)
            self.assertEqual(r["verifiedSendBounds"]["lowerWei"], "0")

    def test_negative_prefix_disables_forced_amount(self):
        r = first_exit(10, 10, 0, steps(("send", 20), ("credit", 10)),
                       opening_seed_min=10, complete=True, closed_execution=True)
        self.assertFalse(r["reconciled"])
        self.assertEqual(r["verifiedSendBounds"]["lowerWei"], "0")

    def test_wrong_asset_and_order(self):
        flow = steps(("credit", 20), ("send", 10))
        with self.assertRaises(ValueError):
            first_exit(10, 10, 20, flow[::-1])
        flow[0]["asset"] = "OTHER"
        with self.assertRaises(ValueError):
            first_exit(10, 10, 20, flow)
        self.assertFalse(ordered_eth(dict(ledger=[{"asset": "OTHER"}], fees=[]), "account"))

    def test_bruteforce_small_allocations_enclosed(self):
        # Enumerate all feasible allocations of a fee, two sends and a credit.
        for seed, opening, fee, a, credit, b in product(range(4), repeat=6):
            if fee+a > opening or b > opening-fee-a+credit or seed > opening:
                continue
            flows = steps(("fee", fee), ("send", a), ("credit", credit), ("send", b))
            result = first_exit(seed, opening, opening-fee-a+credit-b, flows,
                                opening_seed_min=seed, complete=True, closed_execution=True)
            states = {(seed, 0)}
            balance = opening
            for f in flows:
                amount = int(f["raw"])
                if f["kind"] == "credit":
                    balance += amount
                    continue
                states = {(s-x, sent + (x if f["kind"] == "send" else 0))
                          for s, sent in states
                          for x in range(max(0, amount-balance+s), min(s, amount)+1)}
                balance -= amount
            bounds = result["verifiedSendBounds"]
            for _, sent in states:
                self.assertLessEqual(int(bounds["lowerWei"]), sent)
                self.assertLessEqual(sent, int(bounds["upperWei"]))

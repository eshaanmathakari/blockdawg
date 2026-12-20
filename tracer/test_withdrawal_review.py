"""Synthetic offline controls. No reports, provider responses or chain reads."""
import unittest
from copy import deepcopy

import test_native_return as fixture
from capacity import review
from test_exchange_check import A, OTHER, W, call, h
from withdrawal_review import VERSION, requested


def sample(amounts=(30, 40), others=()):
    f = fixture.NativeReturn()
    f.setUp()
    executor = fixture.EXEC
    f.logs[3:4] = [dict(f.logs[3], data="0x"+format(v, "064x")) for v in amounts]
    for i, event in enumerate(f.logs, 2):
        event["logIndex"] = i
    f.both()
    end = len(amounts)+len(others)
    f.traces[2]["subtraces"] = end+1
    tail = []
    for i, v in enumerate(amounts):
        tail += [call([1, i], executor, W, 0, 1), call([1, i, 0], W, executor, v)]
    tail += [call([1, i], executor, OTHER, v) for i, v in enumerate(others, len(amounts))]
    tail.append(call([1, end], executor, A, 70))
    f.traces[3:] = [dict(t, blockHash=h(12)) for t in tail]
    f.out["location"] = f"trace:1.{end}"
    return f


class OrderedReview(unittest.TestCase):
    def check(self, f, expected="held"):
        args = f.reports, f.rows, f.proof
        prior = review(*args, packet_chain=1)
        current = review(*args, packet_chain=1, withdrawals=True)
        result = current.pop("withdrawals")
        self.assertEqual(prior, current)
        row, = result["rows"]
        self.assertEqual(row["state"], expected, row)
        if expected == "held":
            self.assertIsNone(row["grossWei"])
        return row, result["summary"], prior

    def test_subtotal_does_not_release(self):
        row, summary, prior = self.check(sample(), "ordered")
        self.assertEqual(summary["multipleEqualWithoutExtras"], 1)
        self.assertEqual(row["orderedPairs"], [
            dict(logIndex=5, creditPath="trace:1.0.0", rawWei="30"),
            dict(logIndex=6, creditPath="trace:1.1.0", rawWei="40")])
        self.assertFalse(row["conversionVerified"])
        self.assertEqual((prior["acceptedPayments"], prior["combinedAmount"]), (0, None))

    def test_existing_single_conversion(self):
        row, _, prior = self.check(sample((70,)), "ordered")
        self.assertTrue(row["conversionVerified"])
        self.assertEqual(prior["acceptedPayments"], 2)

    def test_distinct_equal_events(self):
        row, summary, _ = self.check(sample((35, 35)), "ordered")
        self.assertEqual((row["repeatedAmount"], summary["matchedLegs"]), (True, 2))

    def test_other_calls_and_different_subtotal(self):
        row, summary, _ = self.check(sample((32, 40), (2,)), "ordered")
        self.assertEqual((row["grossWei"], row["returnWei"]), ("72", "70"))
        self.assertEqual(row["otherNativeCalls"], [dict(path="trace:1.2", rawWei="2")])
        self.assertEqual(summary["multipleEqualWithoutExtras"], 0)
        self.assertIsNone(row["feeAttribution"])
        self.assertIsNone(row["changeAttribution"])
        self.assertEqual(self.check(sample(others=(5,)), "ordered")[1]["multipleEqualWithoutExtras"], 0)

    def test_aggregate_collisions(self):
        for a, b in ((40, 30), (31, 39), (0, 70)):
            f = sample()
            f.traces[4]["action"]["value"] = a
            f.traces[6]["action"]["value"] = b
            self.check(f)

    def test_missing_repeated_failed_and_wrong_legs(self):
        for i in (2, 3, 4, 5, 6, 7):
            f = sample()
            f.traces[i]["error"] = "reverted"
            self.check(f)
        f = sample()
        del f.traces[6]
        self.check(f)
        f = sample((35, 35))
        f.traces[6] = deepcopy(f.traces[4])
        self.check(f)
        f = sample()
        f.traces[6]["action"]["to"] = OTHER
        self.check(f)
        f = sample()
        f.traces[4]["blockHash"] = h(50)
        self.check(f)

    def test_repeated_log_wrong_wrapper_recipient_or_chain(self):
        for patch in (dict(logIndex=5), dict(address=OTHER), dict(removed=True),
                      dict(topics=[fixture.WITHDRAWAL, fixture.topic(OTHER)])):
            f = sample((35, 35))
            f.logs[4].update(patch)
            f.both()
            self.check(f)
        f = sample()
        f.ev["chainId"] = 8453
        self.check(f)

    def test_different_provider_log(self):
        f = sample()
        f.ev["index"]["logs"][4]["data"] = f.logs[3]["data"]
        self.check(f)

    def test_opt_in_only(self):
        self.assertFalse(requested(dict(version="intake-packet/4")))
        for v in ("saved-capacity/1", "intake-packet/4"):
            self.assertTrue(requested(dict(version=v, withdrawals=VERSION)))
        for version, value in (("intake-packet/3", VERSION), ("saved-capacity/1", True)):
            with self.assertRaises(ValueError):
                requested(dict(version=version, withdrawals=value))

"""Synthetic checks for the offline incident payment guard."""
from copy import deepcopy
import gzip
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from capacity import review, WARNING
from test_exchange_check import sample, h, log, A, T, POOL, OTHER
from reconcile import TRANSFER, topic


def move(n, size, src, dst, unit="ETH", j=None):
    return dict(tx=h(n), block=n, index=3, ok=True, asset=unit, raw=str(size),
                kind="outer" if j is None else "log", location="outer" if j is None else f"log:{j}",
                **{"from": src, "to": dst})


def capture(q, value):
    return dict(provider="dRPC", status=200, url="https://eth.drpc.org", payload=q, value=value)


def record(m, logs=None):
    n = m["block"]
    tx = dict(hash=m["tx"], blockNumber=n, transactionIndex=m["index"], blockHash=h(n+1),
              value=m["raw"] if m["kind"] == "outer" else "0",
              **{"from": m["from"], "to": m["to"]})
    if logs is None and m["kind"] == "log":
        logs = [log(int(m["location"][4:]), m["asset"],
                    [TRANSFER, topic(m["from"]), topic(m["to"])], int(m["raw"]))]
    rc = dict(tx, transactionHash=m["tx"], gasUsed=2, effectiveGasPrice=3, logs=logs or [], status=1)
    return capture([dict(method=method, params=[m["tx"]]) for method in
                    ("eth_getTransactionByHash", "eth_getTransactionReceipt")], [tx, rc])


def report(c, rows):
    c = dict(c, creditProof=dict(rpcLocation=c["location"], indexLocation=c["location"],
                                 blockHash=h(c["block"]+1)))
    return dict(version="incident-credits/1", notice=WARNING, chainId=1, cutoff=50, issues=[],
                credits=[dict(origin=1, credit=c)], movements=[dict(m, origin=1, basisAsset=c["asset"],
                amount=m.get("amount", m["raw"])) for m in rows])


class Capacity(unittest.TestCase):
    def setUp(self):
        self.c = move(1, 15, OTHER, A)
        self.d = move(2, 15, OTHER, A)
        self.pay = move(5, 10, A, OTHER)
        self.reports = [report(c, [dict(self.pay, amount=n)]) for c, n in ((self.c, 4), (self.d, 6))]
        self.chain = capture(dict(method="eth_chainId", params=[]), "0x1")
        self.rows = [self.chain, record(self.c), record(self.d), record(self.pay)]

    def check(self):
        return review(self.reports, self.rows)

    def test_shared(self):
        r = self.check()
        self.assertEqual((r["status"], r["acceptedPayments"]), ("within-capacity", 1))
        self.assertEqual(sorted(r["payments"][0]["claims"].values()), ["4", "6"])
        self.assertIsNone(r["combinedAmount"])
        self.assertEqual(review(self.reports[::-1], self.rows[::-1]), r)

    def test_overlapping_slices(self):
        # Multiple lots in one payment neither multiply capacity nor overwrite each other.
        self.reports[0]["movements"].append(dict(self.reports[0]["movements"][0], amount=3))
        r = self.check()
        self.assertEqual(r["acceptedPayments"], 0)
        self.assertEqual(r["payments"][0]["excess"], "3")
        self.assertEqual(r["unresolvedByAsset"], {"ETH": "30"})

    def test_joint_and_separate_agree(self):
        joint, extra = deepcopy(self.reports)
        joint["credits"].append(dict(extra["credits"][0], origin=2))
        joint["movements"].append(dict(extra["movements"][0], origin=2))
        self.assertEqual(review([joint], self.rows), self.check())
        with self.assertRaisesRegex(ValueError, "at least two"):
            review(self.reports[:1], self.rows)

    def test_disjoint(self):
        m = move(6, 5, A, OTHER)
        self.reports[1] = report(self.d, [m])
        self.rows.append(record(m))
        self.assertEqual(self.check()["acceptedPayments"], 2)

    def test_distinct_logs_and_mixed_units(self):
        c = move(2, 10**35, OTHER, A, T, 0)
        a, b = [move(9, 10**33, A, OTHER, T, n) for n in (3, 4)]
        self.reports[1] = report(c, [a, b])
        self.rows[2] = record(c)
        self.rows.append(record(a, [record(m)["value"][1]["logs"][0] for m in (a, b)]))
        r = self.check()
        self.assertEqual(r["acceptedPayments"], 3)
        self.assertIsNone(r["combinedAmount"])
        self.reports[1]["movements"][1]["basisAsset"] = "ETH"
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_log_index(self):
        self.rows[-1] = record(self.pay, [log(1, T, [], 1)] * 2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_wrong_credit(self):
        self.reports[1]["credits"][0]["credit"]["creditProof"]["blockHash"] = h(66)
        with self.assertRaisesRegex(ValueError, "credit evidence"):
            self.check()

    def test_position_and_credit_reuse(self):
        with self.assertRaises(ValueError):
            review(self.reports * 2, self.rows)
        self.reports[1]["movements"][0]["block"] = 2
        with self.assertRaises(ValueError):
            self.check()

    def test_inconsistent_receipt(self):
        for k, v in (("to", POOL), ("raw", 11), ("index", 7), ("location", "trace:0")):
            reports = deepcopy(self.reports)
            reports[0]["movements"][0][k] = v
            with self.assertRaises(ValueError):
                review(reports, self.rows)

    def test_failed_or_missing(self):
        self.rows[-1]["value"][1]["status"] = 0
        self.assertEqual(self.check()["status"], "held")
        self.rows.pop()
        self.assertFalse(self.check()["payments"][0]["receipt"])
        self.rows[0]["value"] = 137
        with self.assertRaises(ValueError):
            self.check()

    def test_unsupported_spender(self):
        x = move(7, 5, OTHER, A)
        self.rows.append(record(x))
        self.reports[0] = report(self.c, [dict(self.pay, amount=4), x])
        self.assertEqual(self.check()["status"], "held")
        self.reports[0]["movements"].reverse()
        with self.assertRaisesRegex(ValueError, "chronology"):
            self.check()

    def conversion(self):
        pay, _, ev, registry = sample()
        ev.update(tx=pay["tx"])
        ev["receipt"]["completeLogList"] = True
        pay["kind"] = "outer"
        out = dict(move(10, 101, POOL, A, T, 7), tx=pay["tx"])
        pay.update(swapOutput=T, swapRaw=101, outputEvidence=out)
        self.reports[0] = report(self.c, [pay, move(20, 101, A, OTHER, T, 0)])
        self.rows += [record(pay, ev["receipt"]["logs"]), record(self.reports[0]["movements"][1])]
        self.rows[-2]["value"][0]["blockHash"] = h(12)
        self.rows[-2]["value"][1]["blockHash"] = h(12)
        return dict(version="exchange-receipts/1", registry=registry, records=[ev])

    def test_event_bound_conversion(self):
        proof = self.conversion()
        self.assertEqual(self.check()["status"], "held")
        r = review(self.reports, self.rows, proof)
        self.assertEqual(r["acceptedPayments"], 3)
        self.assertTrue(r["payments"][1]["conversion"]["verified"])
        proof["records"][0]["blockHash"] = h(55)
        self.assertEqual(review(self.reports, self.rows, proof)["status"], "held")

    def test_reused_payment_after_verified_conversion(self):
        proof = self.conversion()
        self.rows[2] = record(move(2, 70, OTHER, A, T, 1))
        debit = self.reports[0]["movements"][1]
        debit.update(amount=75)
        self.reports[1] = report(move(2, 70, OTHER, A, T, 1), [dict(debit, amount=26)])
        self.assertEqual(review(self.reports, self.rows, proof)["acceptedPayments"], 2)
        debit.update(amount=76)
        r = review(self.reports, self.rows, proof)
        self.assertEqual(r["acceptedPayments"], 0)
        self.assertEqual(r["payments"][1]["excess"], "1")
        self.assertEqual(r["unresolvedByAsset"], {"ETH": "15", T: "70"})

    def test_joint_api_rejects_conflicting_payment(self):
        from incident_run import combine
        from test_incident import apply, X, Y
        from test_tracer import event, A as a, B as b, C as c
        allocations = apply(event(4, a, b, 120))
        allocations[1]["flows"][0]["to"] = c
        with self.assertRaisesRegex(ValueError, "payment identity"):
            combine([X, Y], allocations, {}, 1)

    def test_detached_output(self):
        proof = self.conversion()
        self.reports[0]["movements"][0]["outputEvidence"]["tx"] = h(9)
        with self.assertRaises(ValueError):
            review(self.reports, self.rows, proof)

    def test_duplicate_exchange(self):
        proof = self.conversion()
        proof["records"] *= 2
        with self.assertRaises(ValueError):
            review(self.reports, self.rows, proof)

    def test_unverified_output_capacity(self):
        proof = self.conversion()
        self.reports[0]["movements"][0]["swapRaw"] = 100
        self.assertEqual(review(self.reports, self.rows, proof)["status"], "held")

    def test_receipt_alias(self):
        proof = self.conversion()
        m = self.reports[0]["movements"][1]
        m.update(location="log:unindexed", sources={"dRPC": "log:0"})
        self.assertEqual(review(self.reports, self.rows, proof)["acceptedPayments"], 3)
        m["location"] = "log:1"
        with self.assertRaisesRegex(ValueError, "conflicting RPC"):
            review(self.reports, self.rows, proof)

    def test_cli_pins_and_privacy(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"history").mkdir()

            def write(name, obj, gz=False):
                b = json.dumps(obj).encode()
                if gz:
                    b = gzip.compress(b)
                (root/name).write_bytes(b)
                return sha256(b).hexdigest()
            self.reports[1]["movements"][0]["amount"] = 8
            self.reports[0]["private"] = "never-print-this"
            doc = dict(version="payment-inputs/1", exchange=None,
                       reports=[write(f"{j:03}.json", d) for j, d in enumerate(self.reports, 1)],
                       history=[write(f"history/{j:05}.gz", d, True) for j, d in enumerate(self.rows, 1)])

            def run(code):
                pin = write("review.json", doc)
                r = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("cli.py")),
                                    "--capacity", "--root", tmp, "--pin", pin], capture_output=True)
                self.assertEqual(r.returncode, code, r.stderr)
                self.assertNotIn(b"never-print-this", r.stdout + r.stderr)
                if code == 1:
                    self.assertFalse(r.stdout)
            run(2)
            doc["path"] = "../never-print-this"
            run(1)
            del doc["path"]
            p = root/"001.json"
            p.rename(root/"private")
            p.symlink_to(root/"private")
            run(1)
            doc["reports"][0] = "0"*64
            run(1)

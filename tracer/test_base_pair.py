import gzip
import json
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import base_pair as pair
import packet
from fetch import digest, encode
import test_base_weth as fixture


def captures():
    rows = fixture.TestReview().fixture()
    first = rows[0]
    first["payload"]["toBlock"] = 13
    first["value"].append(dict(header=dict(fixture.BLOCK, number=13, timestamp=1711000002)))
    for r in rows[-2:]:
        r["payload"]["params"][0]["toBlock"] = "0xd"
    for r in rows[7:11]:
        q = json.loads(encode(r))
        q["payload"]["params"][-2 if q["payload"]["method"] == "eth_getBlockByNumber" else -1] = "0xd"
        if q["payload"]["method"] == "eth_getBlockByNumber":
            q["value"].update(number=13, timestamp=1711000002)
        rows.append(q)
    for r in rows:
        r["key"] = digest(encode([r["url"], r["payload"]]))
    return rows


class Paired(unittest.TestCase):
    def setUp(self):
        key = patch("base_weth.balance_key", return_value=fixture.S)
        key.start()
        self.addCleanup(key.stop)
        self.spec = dict(fixture.scope(), cutoffs=[12, 13])

    def test_weth_only_cli_builder(self):
        with TemporaryDirectory() as d:
            root, out = Path(d)/"input", Path(d)/"out"
            (root/"history").mkdir(parents=True)
            pins = []
            for i, row in enumerate(captures(), 1):
                data = gzip.compress(encode(row))
                (root/"history"/f"{i:05d}.gz").write_bytes(data)
                pins.append(digest(data))
            plan = encode(dict(self.spec, history=pins))
            (root/"packet.json").write_bytes(plan)
            build = partial(packet.build, base_pair=True)
            for _ in range(2):
                self.assertEqual(packet.run(root, digest(plan), out, builder=build), "partial")
            diff = json.loads((out/"comparison.json").read_text())
            self.assertIsNone(diff["ethWei"])
            self.assertIsNone(diff["combinedPrincipal"])
            self.assertEqual(diff["wethRaw"]["selectedRaw"], "0")
            self.assertEqual(diff["snapshotPins"][0], digest((out/"early/check/snapshot.json").read_bytes()))
            (root/"history"/"00001.gz").write_bytes(b"altered")
            with self.assertRaises(ValueError):
                packet.run(root, digest(plan), out, builder=build)

    def test_unavailable_or_disputed_history(self):
        for index, value, state, reason in [
                (11, None, "partial", "transaction-or-receipt-unavailable"),
                (10, None, "partial", "weth-state-unavailable"),
                (13, None, "partial", "log-coverage-incomplete"),
                (13, [], "held", "conflicting-or-invalid-evidence"),
                (0, None, "partial", "history-incomplete")]:
            rows = captures()
            rows[index]["value"] = value
            if index == 0:
                rows[index]["status"] = 403
            s, reasons, _, eth = pair.evaluate(self.spec, {"history": rows})[0]
            self.assertEqual(s, state)
            self.assertIn(reason, reasons)
            self.assertIsNone(eth)

    def test_unknown_fee_is_never_zero(self):
        rows = captures()
        rows[11]["value"]["l1Fee"] = None
        s, reasons, w, eth = pair.evaluate(self.spec, {"history": rows})[0]
        self.assertEqual(s, "partial")
        self.assertIn("l1-cost-unavailable", reasons)
        self.assertEqual(w["senderFees"]["l2Execution"], "150")
        self.assertIsNone(w["senderFees"]["total"])
        self.assertIsNone(eth)

    def test_overlapping_records(self):
        a = captures()[1]
        with self.assertRaises(ValueError):
            pair.consistency({"history": [a], "native": [dict(a, value=1)]})
        pair.consistency({"history": [a], "native": [a]})
        with self.assertRaises(pair.Gap):
            pair.required(lambda *args: None)("eth_getBalance")

    def test_link(self):
        point = dict(height=12, blockHash=fixture.H, timestamp=1711000000, nonce=1)
        start = dict(point, height=11, timestamp=1710999998, nonce=0)
        window = dict(start=start, end=point, weth=dict(selectedWithdrawn="5"), senderFees=dict(total="3"))
        native = dict(checkpoints=[start, point], through=12, selectedCredit="5", totalFees="3")
        pair.check_link(window, native)
        for change in [dict(selectedCredit="4"), dict(totalFees="2"), dict(through=11),
                       dict(checkpoints=[start, dict(point, blockHash=fixture.T)])]:
            with self.assertRaises(ValueError):
                pair.check_link(window, dict(native, **change))

    def test_native_is_one_anchor(self):
        base = dict.fromkeys(pair.ETH, "0")
        base.update(selectedCredit=str(10**18), selectedRemaining=str(10**18))
        a = dict(through=1, wallet=fixture.A, packetPin="p", status="reconciled", weth=None,
                 senderFeesWei=None, selectedTransactionFeesWei=None, eth=base, withdrawal=dict(log=4))
        b = dict(a, through=2, eth=dict(base, selectedRemaining=str(10**18-1), selectedFees="1"))
        diff = pair.compare(a, b, "p")
        self.assertEqual(diff["ethWei"]["selectedCredit"], "0")
        self.assertEqual(diff["ethWei"]["selectedRemaining"], "-1")
        self.assertIsNone(diff["combinedPrincipal"])
        for change in [dict(through=1), dict(withdrawal=dict(log=5)), dict(eth=dict(base, selectedCredit="2"))]:
            with self.assertRaises(ValueError):
                pair.compare(a, dict(b, **change), "p")
        missing = pair.compare(dict(a, eth=None, status="held"), b, "p")
        self.assertEqual(missing["status"], "held")
        self.assertIsNone(missing["ethWei"])

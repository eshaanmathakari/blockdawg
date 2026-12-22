"""Offline synthetic controls for pinned token continuation packets."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import shutil

import packet
import test_prepare_token
from token_review import branch, distribute, event, inputs, build


def entry(i, amount):
    return dict(block=10, index=i, log=i, tx=str(i), assigned=str(amount), raw=str(amount))


class ContinuationReview(unittest.TestCase):
    def test_split_merge_and_gross_excess(self):
        credits = [entry(1, 30), entry(3, 20)]
        payments = [entry(2, 10), entry(4, 100), entry(5, 25)]
        distribute(credits, payments, True)
        self.assertEqual([p["allocated"] for p in payments], ["10", "40", "0"])
        self.assertEqual([v["amount"] for v in payments[1]["claims"]], ["20", "20"])
        self.assertEqual([c["remaining"] for c in credits], ["0", "0"])

    def test_future_credit_and_same_transaction(self):
        credits = [entry(2, 30), entry(3, 20)]
        payments = [entry(1, 60), dict(entry(2, 15), log=6)]
        distribute(credits, payments, True)
        self.assertTrue(all(p["allocated"] == "0" for p in payments))

    def test_repeated_or_reordered(self):
        for payments in ([entry(2, 10)]*2, [entry(3, 10), entry(2, 20)], [entry(1, 30)]):
            with self.assertRaises(ValueError):
                distribute([entry(1, 30)], payments, True)

    def test_no_extra_capacity_or_automatic_extension(self):
        for state in ("checked", "single-index", "reviewed-stop", "unsupported"):
            b = branch("w", [dict(entry(1, 30), recipient="w")],
                       [dict(entry(2, 60), sender="w")], 80, [], state)
            self.assertEqual(b["payments"][0]["allocated"], "30" if state == "checked" else "0")

    def test_log_identity(self):
        raw = dict(tx="0x"+"a"*64, block=3, index=0, raw="10", to="0x"+"b"*40)
        raw["from"] = "0x"+"c"*40
        self.assertEqual(event(dict(raw, location="log:0"))["raw"], "10")
        for name in ("log:00", "trace:1", "log:-1"):
            with self.assertRaises(ValueError):
                event(dict(raw, location=name))

    def test_reviewed_capture_roundtrip(self):
        fixture = test_prepare_token.PreparedTokenTest("test_live_then_offline")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.test_onward_preparation()
        folder = fixture.root/"packet"
        folder.mkdir()
        shutil.copytree(fixture.root/"first/evidence", folder/"evidence")
        report = folder/"report.json"
        shutil.copy(fixture.root/"first/review/report.json", report)
        out = fixture.root/"output"
        with patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("offline")):
            pin = inputs(folder)[0]
            for _ in range(2):
                self.assertEqual(packet.run(folder, pin, out, builder=build), "held")
            summary = json.loads((out/"summary.json").read_bytes())
            self.assertIsNone(summary["reason"])
            self.assertEqual(summary["allocated"], "0")
            data = json.loads(report.read_bytes())
            data["chainId"] = 1
            report.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                packet.run(folder, pin, out, builder=build)
            fresh = fixture.root/"conflict"
            packet.run(folder, inputs(folder)[0], fresh, builder=build)
            held = json.loads((fresh/"summary.json").read_bytes())
            self.assertEqual(held["reason"], "conflict")
            self.assertNotIn("allocated", held)

    def test_two_index_check_rejects_omitted_credit(self):
        from token_review import TRANSFER, topic, compare, MissingRecord
        from test_bnb_token import word, addr
        wallet, other, asset = addr(1), addr(2), addr(3)
        q = dict(type="evm", fromBlock=10, toBlock=10,
                 transactions=[{"from": [wallet]}, {"to": [wallet]}],
                 logs=[{"topic0": [TRANSFER], k: [topic(wallet)], "transaction": True}
                       for k in ("topic1", "topic2")])
        tx = dict(transactionIndex=1, hash=word(10), status=1, **{"from": other})
        log = dict(address=asset, topics=[TRANSFER, topic(other), topic(wallet)], data=word(123),
                   logIndex=3, transactionHash=word(10), transactionIndex=1)
        block = dict(header=dict(number=10, hash=word(11)), transactions=[tx], logs=[log])
        rows = [dict(provider="SQD", status=200, value=[block], payload=q)]
        for method in ("txlist", "tokentx"):
            url = (f"https://example.org/?module=account&address={wallet}&action={method}"
                   "&page=1&sort=asc&offset=10000&startblock=10&endblock=10")
            rows.append(dict(provider="Routescan", status=200, value=[], url=url))
        row = dict(tx, blockNumber=10, value="123", to=wallet, contractAddress=asset)

        def check():
            def rpc(method, *args):
                return False if method == "eth_getCode" else 0
            return compare(rows, rpc, wallet, asset, 10, 10, 10, word(11))

        with self.assertRaisesRegex(ValueError, "history disagreement"):
            check()
        rows[-1]["value"].append(row)
        self.assertEqual(check()[0][5:7], (123, 3))
        rows[-1]["value"].append(row)
        with self.assertRaisesRegex(ValueError, "history disagreement"):
            check()
        rows.pop()
        with self.assertRaises(MissingRecord):
            check()

    def test_unexpected_content(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for f in ("history", "support"):
                (root/f).mkdir()
            (root/"report.json").write_text("{}")
            inputs(root)
            (root/"support"/"note").write_text("extra")
            with self.assertRaises(ValueError):
                inputs(root)

    def test_configurable_max_recipients(self):
        from token_review import recipients
        seed = dict(raw="1000")
        carriers = {f"0x{i:040x}": 100 - i for i in range(1, 13)}
        nodes = {a: dict(label=None, checks=dict(code=False)) for a in carriers}
        report = dict(nodes=nodes)
        self.assertEqual(len(recipients(carriers, seed, report)), 4)
        self.assertEqual(len(recipients(carriers, seed, report, max_recipients=10)), 10)
        self.assertEqual(len(recipients(carriers, seed, report, max_recipients=16)), 12)
        with self.assertRaisesRegex(ValueError, "recipient limit"):
            recipients(carriers, seed, report, max_recipients=0)

    def test_isolate_unclassified_preserves_valid_direct_payments(self):
        credits = [dict(entry(1, 100), recipient="w")]
        payments = [dict(entry(2, 30), sender="w"), dict(entry(4, 50), sender="w")]
        excluded = [dict(entry(3, 40), sender="w")]

        # Strict default holds the entire branch.
        strict = branch("w", [dict(c) for c in credits], [dict(p) for p in payments], 0,
                        [dict(x) for x in excluded], "unsupported")
        self.assertEqual(strict["state"], "unsupported")
        self.assertEqual([p["allocated"] for p in strict["payments"]], ["0", "0"])

        # Isolated mode deducts excluded debit (40) and allocates valid direct sends (30, then 30 left).
        iso = branch("w", [dict(c) for c in credits], [dict(p) for p in payments], 0,
                     [dict(x) for x in excluded], "unsupported", isolate_unclassified=True)
        self.assertEqual(iso["state"], "isolated")
        self.assertEqual([p["allocated"] for p in iso["payments"]], ["30", "30"])
        self.assertEqual(iso["unclassifiedRaw"], "40")
        self.assertEqual(iso["credits"][0]["remaining"], "0")
        self.assertEqual(30 + 30 + 40 + int(iso["credits"][0]["remaining"]), 100)

    def test_review_accepts_deeper_max_hops_and_provisional(self):
        import token_review as tr
        from test_bnb_token import word, addr
        seed = dict(tx=word(1), block=10, index=0, location="log:0", raw="100",
                    asset=addr(3), ok=True, confidence="Confirmed",
                    **{"from": addr(1), "to": addr(2)})
        report = dict(
            version="first-pass-1", chainId=1, notice=tr.WARNING,
            seed=seed, cutoff=10, maxHops=6, aggregateFloor="1/1000", movements=[],
        )
        fake_data = ([], 0, 0, word(99), 1700000000)
        with patch.object(tr, "ethereum", return_value=fake_data) as mock_eth:
            # Default max_hops=2 rejects maxHops=6 report.
            with self.assertRaisesRegex(ValueError, "review scope"):
                tr.review(Path("."), [], Path("."), report, False, "a" * 64)
            # Configurable max_hops=6 + provisional=True succeeds and tags output.
            res = tr.review(Path("."), [], Path("."), report, False, "a" * 64,
                            max_hops=6, max_recipients=16, isolate_unclassified=True, provisional=True)
            self.assertEqual(res["finality"], "provisional")
            self.assertEqual(res["unclassified"], "0")
            self.assertEqual(mock_eth.call_args.kwargs["max_recipients"], 16)
            self.assertTrue(mock_eth.call_args.kwargs["isolate_unclassified"])
            self.assertTrue(mock_eth.call_args.kwargs["provisional"])


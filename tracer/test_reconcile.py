"""Synthetic direct-credit checks. No historical addresses or captures."""
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import reconcile as rc


def ident(n, width=64):
    return f"0x{n:0{width}x}"


A, B, C, TOKEN = (ident(i, 40) for i in range(1, 5))


def sample():
    credits, specs, moves, ends, history, logs = [], [], [], [], [], []

    def rpc(method, params, value):
        history.append(dict(provider="dRPC", url="https://polygon.drpc.org", status=200,
                            payload=dict(method=method, params=params), value=value))

    rpc("eth_chainId", [], "0x89")
    for b, qty in enumerate((7, 5, 9, 8), 1):
        tx, bh = ident(b), ident(b+10)
        src, dst = (A, B) if b <= 2 else (B, C)
        loc = f"log:{b}"
        entry = dict(address=TOKEN, topics=[rc.TRANSFER, rc.topic(src), rc.topic(dst)],
                     logIndex=b, data=ident(qty), removed=False)
        chain = dict(blockNumber=b, blockHash=bh, transactionIndex=0)
        event = dict(entry, transactionHash=tx, **chain)
        top = {"from": B, "to": TOKEN, "value": 0, "hash": tx, **chain}
        rpc("eth_getTransactionByHash", [tx], top)
        rpc("eth_getTransactionReceipt", [tx], dict(transactionHash=tx, status=1, logs=[entry],
            **chain, **{"from": B, "to": TOKEN}))
        rpc("eth_getBlockByNumber", [hex(b), False], dict(hash=bh, number=b))
        base = dict(block=b, index=0, tx=tx, kind="log", location=loc, asset=TOKEN, raw=qty)
        row = dict(base, sequence=b, fee=0, ok=True, **{"from": src, "to": dst})
        if b <= 2:
            history.append(dict(provider="SQD", status=200,
                                url="https://portal.sqd.dev/datasets/polygon-mainnet/stream",
                                payload=dict(fromBlock=b, toBlock=b, transactions=[{"from": [B]}]),
                                value=[dict(header=dict(hash=bh, number=b), logs=[event],
                                            transactions=[dict(top, status=1)])]))
            cite = dict(source="https://example.org/source", support="published transaction")
            specs.append(dict(base, sender=A, recipient=B, **cite))
            proof = dict(cite, blockHash=bh, rpcLocation=loc, indexLocation=loc, pairedDebit=None)
            credits.append(dict(credit=dict(row, creditProof=proof), origin=b, feeBasis="0"))
        else:
            logs.append(event)
            for origin, amount in ([(1, 7), (2, 2)] if b == 3 else [(2, 3)]):
                part = dict(origin=origin, basis=str(amount), basisAsset=TOKEN, hop=1)
                moves.append(dict(row, **part, confidence="Probable", sources={"dRPC": loc},
                                  amount=amount, lowerBound=0))
                ends.append(dict(part, raw=amount, asset=TOKEN, address=C))
    rpc("eth_getLogs", [dict(address=TOKEN, topics=[rc.TRANSFER, rc.topic(B)], fromBlock=1, toBlock=4)], logs)
    edge = dict(sender=B, receiver=C, asset=TOKEN, count=2, confidence="Probable", total=12, hops=[1],
                hashes=[ident(3), ident(4)], first=ident(3), last=ident(4),
                movementIds=[[ident(3), "log", 9, 1], [ident(4), "log", 8, 1]])
    totals = dict(principal=12, fees="0", labelledBasis=0, labelledShare="0.00000%", endpointBasis=12)
    scope = dict(chainId=137, cutoff=4, version="incident-credits/1")
    report = dict(scope, credits=credits, attempts=len(history), providers={"dRPC": 14, "SQD": 2},
                  notice="First pass, unreviewed, may contain errors.", byAsset={TOKEN: totals},
                  movements=moves, endpoints=ends, edges=[edge], nodes={})
    report.update(method=("Traced funds leave first, FIFO after receipt, capped by available traced units. "
                          "Fees consume POL separately. Same-transaction paired returns carry proportional seed value. "
                          "This accounting convention does not establish individual coin provenance."),
                  scope="Direct token debits only. One hop. Receipt and log records share one provider.")
    return report, dict(manifest=dict(scope, credits=specs), history=history, events=[])


class TestOffline(unittest.TestCase):
    def setUp(self):
        self.report, self.data = sample()
        self.moves = self.report["movements"]

    def refused(self, message):
        with self.assertRaisesRegex(ValueError, message):
            rc.reconcile(self.report, self.data)

    def test_two_credits_one_shared(self):
        result = rc.reconcile(self.report, self.data)
        self.assertEqual((result["payments"], result["allocations"], result["shared"]), (2, 3, 1))
        self.assertEqual(result["totals"]["unclassified"], "12")

    def test_double_count(self):
        self.moves.append(self.moves[-1])
        self.refused("movements count")

    def test_wrong_origin_preserves_global_sum(self):
        self.moves[0]["origin"] = 2
        self.refused("origin")

    def test_order(self):
        self.moves.reverse()
        self.refused("movements")

    def test_conflation_even_if_totals_match(self):
        self.moves[-1]["tx"] = self.moves[0]["tx"]
        self.refused("tx")

    def test_unsupported_corroboration(self):
        self.moves[-1].update(confidence="Confirmed", sources={"SQD": "log:4", "dRPC": "log:4"})
        self.refused("confidence|sources")

    def test_forged_credit_source(self):
        self.report["credits"][0]["credit"]["creditProof"]["source"] = "https://example.org/other"
        self.refused("source")

    def test_duplicate_credit(self):
        c = self.data["manifest"]["credits"]
        c[1] = c[0]
        self.refused("duplicate")

    def test_missing_history(self):
        self.data["history"].pop()
        self.refused("history")

    def test_partial_range(self):
        self.data["history"][-1]["payload"]["params"][0]["fromBlock"] = 2
        self.refused("gap")

    def test_conflicting_receipt(self):
        self.data["history"][2]["value"]["status"] = 0
        self.refused("failure")

    def test_conflicting_chain(self):
        self.data["history"][0]["value"] = "0x1"
        self.refused("chain")

    def test_extra_debit(self):
        logs = self.data["history"][-1]["value"]
        logs.append(logs[-1])
        self.refused("duplicate")

    def test_wrong_ending(self):
        self.report["endpoints"][0]["address"] = A
        self.refused("endpoints")

    def test_fee_change(self):
        self.report["byAsset"][TOKEN]["fees"] = 1
        self.refused("fees")

    def test_fake_label(self):
        self.report["nodes"][C] = {"label": "exchange"}
        self.refused("nodes")

    def test_group_id(self):
        self.report["edges"][0]["movementIds"][0][-1] = 2
        self.refused("movementIds")

    def test_unsupported_supplement(self):
        self.report["terminalEvents"] = [{}]
        self.refused("event tape")

    def test_duplicate_json_field(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            rc.parse(b'{"block":1,"block":2}')

    def test_fee_consumed_once_and_no_future_credit(self):
        seeds = [dict(block=i, index=0, raw=q) for i, q in [(1, 5), (2, 7), (4, 8)]]
        payment = {"block": 3, "index": 0, "tx": ident(7), "raw": 9, "fee": 4, "from": A, "to": B,
                   "asset": "ETH", "confidence": "Confirmed", "kind": "outer"}
        balances, fees, _, parts, used, _ = rc.allocate(seeds, [payment], False)
        self.assertEqual((balances, dict(fees), len(parts), len(used)), ([0, 0, 8], {1: 3}, 2, 1))

    def test_failed_parent_and_path_identity(self):
        tx, bh = ident(1), ident(2)
        call = dict(type="call", action={"callType": "call", "from": A, "to": B, "value": 6},
                    blockNumber=2, transactionHash=tx, transactionPosition=0, error=None)
        root = dict(call, traceAddress=[])
        child = dict(call, traceAddress=[0])
        tape = rc.Tape(self.data["history"], 137)
        tape.answers["trace_transaction", (tx,)].append([root, child])
        self.assertEqual(tape.call(tx, 2, 0, bh, (A, B, 6))[0], "trace:0")
        root["error"] = "failed"
        with self.assertRaisesRegex(ValueError, "failed"):
            tape.call(tx, 2, 0, bh, (A, B, 6))

    def test_cli_pin_is_external_to_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for i, row in enumerate(self.data["history"], 1):
                (d/f"{i:05d}.gz").write_bytes(gzip.compress(json.dumps(row).encode()))
            (d/"spec").write_text(json.dumps(self.data["manifest"]))
            (d/"report").write_text(json.dumps(self.report))
            cmd = [sys.executable, "-B", rc.__file__, "--tape", tmp, "--manifest", str(d/"spec")]
            pin = subprocess.check_output(cmd + ["--fingerprint"], text=True).strip()
            args = cmd + ["--report", str(d/"report"), "--pin", pin]
            self.assertEqual(json.loads(subprocess.check_output(args))["status"], "reconciled")
            (d/"spec").write_text(json.dumps(self.data["manifest"]) + "\n")
            bad = subprocess.run(args, capture_output=True)
            self.assertEqual(bad.returncode, 1)
            self.assertIn(b"digest mismatch", bad.stderr)
            self.assertEqual(bad.stdout, b"")

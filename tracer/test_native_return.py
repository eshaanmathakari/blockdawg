"""Synthetic token-to-native controls. No network or historical incident inputs."""
from copy import deepcopy
import unittest

from capacity import review
from native_return import EXCHANGE, NATIVE, SWAPPED, WITHDRAWAL
from reconcile import TRANSFER, topic
from test_capacity import capture, move, record, report
from test_exchange_check import A, OTHER, POOL, ROUTER, T, W, call, h, log

EXEC = h(9, 40)


class NativeReturn(unittest.TestCase):
    def setUp(self):
        self.credit = move(1, 100, OTHER, A, T, 0)
        second = move(2, 60, OTHER, A)
        debit = move(10, 100, A, EXEC, T, 2)
        debit["tx"] = h(11)
        self.out = dict(debit, kind="trace", asset="ETH", raw=70, location="trace:1.1",
                        **{"from": EXEC, "to": A})
        debit.update(swapOutput="ETH", swapRaw=70, outputEvidence=self.out)
        self.debit = debit
        onward = move(20, 130, A, OTHER)
        self.reports = [report(self.credit, [debit, dict(onward, amount=70)]),
                        report(second, [dict(onward, amount=60)])]
        self.logs = [
            log(2, T, [TRANSFER, topic(A), topic(EXEC)], 100),
            log(3, T, [TRANSFER, topic(EXEC), topic(POOL)], 100),
            log(4, W, [TRANSFER, topic(POOL), topic(EXEC)], 70),
            log(5, W, [WITHDRAWAL, topic(EXEC)], 70),
            log(6, ROUTER, [SWAPPED], int(A, 16), int(T, 16), NATIVE, int(A, 16), 100, 70),
            log(7, ROUTER, [EXCHANGE], int(EXEC, 16), 70, int(W, 16))]
        for e in self.logs:
            e.update(transactionHash=h(11), transactionIndex=3, blockNumber=10, blockHash=h(12))
        tx = dict(hash=h(11), blockNumber=10, transactionIndex=3, blockHash=h(12), value=0,
                  **{"from": A, "to": ROUTER})
        rc = dict(tx, transactionHash=h(11), status=1, gasUsed=5, effectiveGasPrice=2,
                  logs=self.logs, completeLogList=True, type=2)
        header = dict(hash=h(12), number=10, timestamp=1000)
        idx = dict(provider="SQD", dataset="ethereum-mainnet", header=dict(header), logs=deepcopy(self.logs), transactions=[deepcopy(rc)])
        self.traces = [call([], A, ROUTER, 0, 2), call([0], ROUTER, T, 0),
                       call([1], ROUTER, EXEC, 0, 2), call([1, 0], EXEC, W, 0, 1),
                       call([1, 0, 0], W, EXEC, 70), call([1, 1], EXEC, A, 70)]
        for t in self.traces:
            t["blockHash"] = h(12)
        self.ev = dict(profile="token-native/1", tx=h(11), chainId=1, blockHash=h(12), transaction=tx,
                       receipt=rc, index=idx, header=header, traces=self.traces)
        url = "https://example.org/router"
        self.venue = dict(profile="token-native/1", start=5, end=10, source=url, abiSource=url)
        registry = dict(chainId=1, source=url, wrapped=W, routers={ROUTER: self.venue})
        self.proof = dict(version="exchange-receipts/1", registry=registry, records=[self.ev])
        original = record(debit)
        original["value"] = deepcopy([tx, dict(rc, logs=self.logs[:3])])
        self.rows = [capture(dict(method="eth_chainId", params=[]), "0x1"),
                     record(self.credit), record(second), original, record(onward)]

    def result(self):
        return review(self.reports, self.rows, self.proof)

    def held(self, stage):
        r = self.result()
        self.assertEqual((r["status"], r["acceptedPayments"], r["combinedAmount"]), ("held", 0, None))
        self.assertEqual(r["unresolvedByAsset"], {"ETH": "60", T: "100"})
        self.assertEqual(r["payments"][0]["conversion"]["heldAt"], stage)

    def both(self):
        self.ev["index"]["logs"] = deepcopy(self.logs)

    def test_exact_and_shared_payment(self):
        r = self.result()
        self.assertEqual(r["acceptedPayments"], 2)
        x = r["payments"][0]["conversion"]
        self.assertEqual((x["networkFeeWei"], x["netWei"], x["canonicalLocation"]), ("10", "70", "trace:1.1"))
        self.assertEqual((x["swapLog"], x["exchangeLog"], x["withdrawalLog"]), (6, 7, 5))
        self.assertEqual(len(r["payments"][1]["claims"]), 2)
        self.assertIsNone(r["combinedAmount"])

    def test_unbound_ordinal(self):
        self.out.update(location="trace:99", sources={"Routescan": "trace:99"})
        self.held("history")
        row = dict(hash=h(11), blockNumber=10, traceId="99", type="call", value="70",
                   isError="0", **{"from": EXEC, "to": A})
        self.rows.append(dict(provider="Routescan", status=200, value=[row],
                              url="https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api?action=txlistinternal"))
        self.assertEqual(self.result()["payments"][0]["conversion"]["canonicalLocation"], "trace:1.1")
        row["value"] = 69
        self.held("history")

    def test_unsupported_direction(self):
        self.logs[4]["data"] = log(6, ROUTER, [], int(A, 16), NATIVE, int(T, 16), int(A, 16), 100, 70)["data"]
        self.both()
        self.held("event")

    def test_wrong_recipient(self):
        self.logs[4]["data"] = log(6, ROUTER, [], int(A, 16), int(T, 16), NATIVE, int(OTHER, 16), 100, 70)["data"]
        self.both()
        self.held("event")

    def test_wrong_output_hash(self):
        self.traces[-1]["transactionHash"] = h(12)
        self.held("execution")

    def test_failed_sibling(self):
        self.traces[1]["error"] = "reverted"
        self.held("execution")

    def test_incomplete(self):
        self.traces.pop(1)
        self.held("execution")

    def test_unrelated_credit(self):
        self.traces[-1]["action"]["from"] = OTHER
        self.held("execution")

    def test_extra_payment(self):
        self.traces[2]["subtraces"] += 1
        self.traces.append(dict(call([1, 2], EXEC, OTHER, 1), blockHash=h(12)))
        self.held("execution")

    def test_withdrawal_mismatch(self):
        self.logs[3]["data"] = h(71)
        self.both()
        self.held("execution")

    def test_stale_registration(self):
        self.venue["end"] = 9
        self.held("event")

    def test_missing_event(self):
        self.logs[4]["topics"] = [h(0)]
        self.both()
        self.held("event")

    def test_ambiguous_event(self):
        self.logs.append(dict(self.logs[4], logIndex=8))
        self.both()
        self.held("event")

    def test_removed_event(self):
        self.logs[5]["removed"] = True
        self.held("receipt")

    def test_wrong_index(self):
        self.ev["index"]["provider"] = "dRPC"
        self.held("receipt")

    def test_index_removed(self):
        self.ev["index"]["logs"][4]["removed"] = True
        self.held("receipt")

    def test_index_disagrees(self):
        self.ev["index"]["logs"][2]["data"] = h(63)
        self.held("receipt")

    def test_inconsistent_gas(self):
        self.ev["index"]["transactions"][0]["gasUsed"] += 1
        self.held("receipt")

    def test_prior_receipt_conflict(self):
        self.ev["receipt"]["gasUsed"] += 1
        self.held("history")

    def test_noncanonical_trace(self):
        self.out["location"] = "trace:2.1"
        self.held("execution")

    def test_wrong_header(self):
        self.ev["header"]["hash"] = h(16)
        self.held("receipt")

    def test_fee_or_refund(self):
        self.traces[0]["action"]["value"] = 9
        self.held("execution")

    def test_mismatched_chain(self):
        self.ev["chainId"] = 137
        self.held("receipt")

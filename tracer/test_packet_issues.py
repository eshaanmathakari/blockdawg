"""Synthetic saved-field controls. No live provider or contract operation."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from Crypto.Hash import keccak

from networks import hosts
from packet_issues import classify, creation_address, COVERAGE_NOTICE
from test_anchor import A, B, C, HASH, BLOCK


class NoticeReview(unittest.TestCase):
    def setUp(self):
        self.tx = dict(hash=HASH, value=0, blockNumber=10, transactionIndex=2,
                       blockHash=BLOCK, to=None, **{"from": A})
        self.receipt = dict(self.tx, transactionHash=HASH, status=1, gasUsed=10, effectiveGasPrice=2)
        self.header = dict(hash=BLOCK, number=10, timestamp=100)
        self.root = dict(transactionHash=HASH, transactionPosition=2, blockNumber=10, error=None,
                         traceAddress=[], type="create", action=dict(value=0, **{"from": A}))
        self.internal = dict(self.root, traceAddress=[0], type="call", action=dict(
            callType="call", to=A, value=90, **{"from": B}))
        self.credit = dict(tx=HASH, block=10, index=2, location="trace:0", kind="trace", raw="90",
                           asset="ETH", creditProof=dict(blockHash=BLOCK), to=A, **{"from": B})
        self.report = dict(issues=["outer disagreement "+HASH], chainId=1, credits=[dict(credit=self.credit)])
        self.sqd = dict(self.tx, gasUsed=10, effectiveGasPrice=2, status=1, nonce=1)
        created = creation_address(A, 1)
        self.route = dict(self.tx, nonce="1", to=created, contractAddress=created, timeStamp="100",
                          isError="0", txreceipt_status="1", gasUsed="10", gasPrice="2")
        endpoints = hosts(1)
        def rpc(name, data, params=None):
            return dict(provider="dRPC", status=200, url=endpoints["dRPC"], value=data,
                        payload=dict(method=name, params=params or [HASH]))
        self.rows = [rpc("eth_getTransactionByHash", self.tx),
                     rpc("eth_getTransactionReceipt", self.receipt),
                     rpc("trace_transaction", [self.root, self.internal]),
                     rpc("eth_getBlockByNumber", self.header, ["0xa", False]),
                     dict(provider="SQD", url=endpoints["SQD"]+"/ethereum-mainnet/stream",
                          payload=dict(fromBlock=10), status=200,
                          value=[dict(header=deepcopy(self.header), transactions=[self.sqd])]),
                     dict(provider="Routescan", status=200, value=[self.route],
                          url=endpoints["Routescan"]+"?action=txlist&address="+A)]

    def held(self):
        self.assertEqual(classify(self.report, self.rows)[0]["state"], "unresolved")

    def test_matched_zero_creation_preserves_inputs(self):
        original = deepcopy((self.rows, self.report))
        item, = classify(self.report, self.rows)
        self.assertEqual(item["state"], "creation-alias")
        self.assertEqual(item["outerFeeWei"], "20")
        self.assertEqual(item["outerValueWei"], "0")
        self.assertEqual(item["internalLocation"], "trace:0")
        self.assertEqual((self.rows, self.report), original)

    def test_nonce_encoding_boundaries(self):
        for nonce, suffix in [(0, "80"), (1, "01"), (127, "7f"), (128, "8180"), (256, "820100")]:
            payload = bytes.fromhex({2: "d6", 4: "d7", 6: "d8"}[len(suffix)]+"94"+A[2:]+suffix)
            want = keccak.new(digest_bits=256, data=payload).digest()[-20:]
            self.assertEqual(creation_address(A, nonce), "0x"+want.hex())
        for bad in (False, -1, 2**64-1):
            with self.assertRaises(ValueError):
                creation_address(A, bad)

    def test_duplicate_consensus(self):
        self.rows.append(deepcopy(self.rows[-1]))
        self.assertEqual(classify(self.report, self.rows)[0]["accountRecords"], [6, 7])
        self.rows[-1]["value"][0]["value"] = 1
        self.held()

    def test_checked_batch(self):
        a, b = self.rows[:2]
        self.rows[:2] = [dict(a, payload=[a["payload"], b["payload"]], value=[a["value"], b["value"]])]
        self.assertEqual(classify(self.report, self.rows)[0]["state"], "creation-alias")

    def test_shadowed_rpc_answer(self):
        copy = deepcopy(self.rows[0])
        copy["value"]["value"] = 1
        self.rows.insert(0, copy)
        self.held()

    def test_missing_provider_or_failed_response(self):
        for row in self.rows:
            with patch.dict(row, status=429):
                self.held()

    def test_explicit_null_required(self):
        for row in (self.receipt, self.tx, self.sqd):
            with patch.dict(row):
                del row["to"]
                self.held()

    def test_contract_address_requires_independent_derivation(self):
        with patch.dict(self.route, to=C, contractAddress=C):
            self.held()
        with patch.dict(self.receipt, contractAddress=B):
            self.held()
        with patch.dict(self.route, nonce="2"), patch.dict(self.sqd, nonce=2):
            self.held()

    def test_missing_digest_library(self):
        with patch("packet_issues.creation_address", side_effect=ImportError):
            self.held()

    def test_wrong_fee_or_status(self):
        for row, changed in ((self.receipt, dict(gasUsed=12, effectiveGasPrice=3, status=0)),
                             (self.sqd, dict(gasUsed=12, effectiveGasPrice=3, status=0)),
                             (self.route, dict(gasUsed="12", gasPrice="1", txreceipt_status="0", isError="1"))):
            for key, value in changed.items():
                with patch.dict(row, {key: value}):
                    self.held()

    def test_nonzero_ordinary_payment(self):
        for row in (self.tx, self.sqd, self.route):
            with patch.dict(row, value=1):
                self.held()
        with patch.dict(self.tx, to=C), patch.dict(self.receipt, to=C), patch.dict(self.sqd, to=C):
            self.held()

    def test_wrong_context(self):
        for row, changes in [(self.root, dict(type="call", error="Reverted")),
                             (self.internal, dict(traceAddress=[1], error="Reverted")),
                             (self.credit, dict(raw="91", location="trace:1", asset=A, kind="outer")),
                             (self.route, dict(transactionIndex="1", blockNumber="11", timeStamp="101")),
                             (self.sqd, dict(transactionIndex=1, nonce=2)),
                             (self.header, dict(hash=HASH, timestamp=99))]:
            for k, v in changes.items():
                with patch.dict(row, {k: v}):
                    self.held()

    def test_unrelated_issue_survives(self):
        self.report["issues"].extend(["outer disagreement "+BLOCK, "unknown", COVERAGE_NOTICE])
        self.assertEqual([v["state"] for v in classify(self.report, self.rows)],
                         ["creation-alias", "unresolved", "unresolved", "unresolved"])

    def test_only_exact_generated_notice(self):
        self.report["issues"] = [COVERAGE_NOTICE]
        self.assertEqual(classify(self.report, self.rows), [dict(state="coverage-notice")])
        self.report["issues"][0] += " "
        self.held()

    def test_wrong_chain(self):
        with patch.dict(self.report, chainId=137), self.assertRaises(ValueError):
            classify(self.report, self.rows)

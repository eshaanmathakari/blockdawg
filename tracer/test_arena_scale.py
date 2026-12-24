"""Offline controls for scaled archive capture. All account histories are synthetic."""
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arena_capture as arena
import arena_events as events
import arena_reads as reads
import dual_accounting as dual
import protocol_labels as protocols


def addr(i):
    return f"0x{i:040x}"


def tx(i):
    return f"0x{i:064x}"


def movement(i, src, dst, raw, **fields):
    return {"blockNumber": str(100 + i // 50), "transactionIndex": str(i % 50),
            "hash": tx(i), "from": src, "to": dst, "value": str(raw), **fields}


DEPOSIT_ROW = dict(functionName="depositWithExpiry()", methodId="0x44bc937b", input="0x44bc937b")
A, B, C = addr(11), addr(12), addr(13)
START = movement(1, addr(10), A, 100)
LABELS = protocols.build_independent_protocol_labels(include_defi_hops=True)


def crawl(rows, code=(), **kwargs):
    def index(action, address, lo, hi, page, size):
        matches = [r for r in rows if address in (r["from"], r["to"])
                   and lo <= int(r["blockNumber"]) <= hi]
        return matches[:size], "complete", ""

    def rpc(method, params):
        if method == "eth_getCode":
            return ("0x6001" if params[0] in code else "0x"), "complete", ""
        return {"status": "0x1", "transactionHash": params[0]}, "complete", ""

    return arena.capture_arena_slice("synthetic", A, [tx(1)], 100, "30m", index_fetch=index,
                                     rpc_call=rpc, actions=("txlist",), min_expand_wei=1, **kwargs)


class Expansion(unittest.TestCase):
    def check(self, data, total, bucket, remaining):
        for mode in ("exact", "scaled"):
            report = dual.trace_dual(data, LABELS, haircut_mode=mode)
            for m in report["methods"].values():
                self.assertTrue(m["conserved"])
                self.assertEqual(m["labeledTerminalTotalRaw"], str(total))
                self.assertEqual(m["coverageGaps"][bucket]["totalRaw"], str(remaining))

    def test_intermediary_spends_only_its_observed_credit(self):
        data = crawl([START, movement(2, A, B, 100), movement(3, B, events.ROUTER, 73, **DEPOSIT_ROW)],
                     [B, events.ROUTER])
        self.assertEqual(data["expandedContracts"], [B])
        self.assertEqual(set(data["knownCodeHashes"]), {B, events.ROUTER})
        self.assertEqual(data["crawlStats"]["addressesCrawled"], 2)
        self.check(data, 73, "still_in_wallet", 27)

    def test_router_payout_and_missing_direction_cannot_inflate_terminal_total(self):
        payout = dict(functionName="transferOut()", methodId="0x574da717", input="0x574da717")
        data = crawl([START, movement(2, A, events.ROUTER, 25, **DEPOSIT_ROW),
                      movement(3, A, events.ROUTER, 25, **payout),
                      movement(4, A, events.ROUTER, 25),
                      movement(5, A, events.ROUTER, 25, **dict(DEPOSIT_ROW, input="0x"))],
                     [events.ROUTER])
        self.assertEqual(data["crawlStats"]["routerOperations"],
                         {"deposit-call": 1, "unresolved": 2, "payout": 1})
        self.check(data, 25, "unknown_service", 75)

    def test_mixed_case_unexpanded_account_cannot_spend_incidental_rows(self):
        data = crawl([START, movement(2, A, B, 100),
                      movement(3, B, events.ROUTER, 100, **DEPOSIT_ROW)], [events.ROUTER])
        data["unexpandedAccounts"] = ["0x" + B[2:].upper()]
        data["unservedAccounts"] = [dict(address=B, reason="not expanded")]
        self.check(data, 0, "unserved_by_rpc", 100)

    def test_prior_debit_is_never_charged_to_later_seed(self):
        self.check(crawl([movement(0, A, events.ROUTER, 70), START], [events.ROUTER]),
                   0, "still_in_wallet", 100)

    def test_undeployed_router_has_no_credit(self):
        self.check(crawl([START, movement(2, A, events.ROUTER, 100)]), 0, "unserved_by_rpc", 100)

    def test_infrastructure_not_terminal_even_if_in_label_export(self):
        data = crawl([START, movement(2, A, events.WETH, 100)], [events.WETH])
        self.assertEqual(data["infrastructureStops"], [events.WETH])
        self.check(data, 0, "unknown_service", 100)

    def test_high_activity_and_no_incidental_re_spend(self):
        data = crawl([START, movement(2, A, B, 50), movement(3, A, C, 50),
                      movement(4, B, C, 50), movement(5, B, addr(70), 1)], [B], max_txs_per_address=2)
        self.assertEqual(data["crawlStats"]["addressesStoppedHighActivity"], 1)
        self.check(data, 0, "unknown_service", 50)

    def test_disabling_code_does_not_certify_router(self):
        data = crawl([START, movement(2, A, events.ROUTER, 100)], check_code_hashes=False)
        self.assertIn(events.ROUTER, data["unverifiedStops"])
        self.check(data, 0, "unserved_by_rpc", 100)

    def test_address_and_depth_exhaustion(self):
        rows = [START, movement(2, A, B, 100), movement(3, B, C, 100)]
        self.check(crawl(rows, max_addresses=1), 0, "unserved_by_rpc", 100)
        self.check(crawl(rows, max_hops=1), 0, "hop_limit", 100)

    def test_300_plus_priority_and_determinism(self):
        rows = [START] + [movement(i, A, addr(1000+i), i) for i in range(2, 330)]
        first = crawl(rows, max_addresses=310, workers=6)
        self.assertEqual(first["crawlStats"]["addressesCrawled"], 310)
        self.assertEqual(first["crawlStats"]["addressBudgetStops"], 19)
        self.assertIn(addr(1329), first["contractFlags"])
        self.assertNotIn(addr(1002), first["contractFlags"])
        self.assertEqual(first, crawl(rows, max_addresses=310, workers=6))

    def test_identical_payment_in_two_blocks_needs_canonical_receipt(self):
        one = movement(2, A, B, 100)
        def index(*args):
            return [START, one, dict(one, blockNumber="101", transactionIndex="9")], "complete", ""

        def rpc(method, params):
            if method == "eth_getCode":
                return "0x", "complete", ""
            return dict(transactionHash=params[0], status="0x1",
                        blockNumber="0x64" if params[0] == tx(1) else "0x65",
                        transactionIndex="0x9", **{"from": A, "to": B}), "complete", ""

        data = arena.capture_arena_slice("synthetic", A, [tx(1)], 100, "30m",
                                         actions=("txlist",), index_fetch=index, rpc_call=rpc)
        self.assertEqual(data["crawlStats"]["positionConflicts"], 1)
        self.assertEqual(data["crawlStats"]["positionsUnresolved"], 0)
        self.assertEqual([(r["block"], r["txIndex"]) for r in data["transfers"]], [(100, 1), (101, 9)])

    def test_accounting_cli_rejects_altered_intermediary_metadata(self):
        data = crawl([START, movement(2, A, B, 100)], [B])
        data["expandedContracts"] = []
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "tampered.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "pin mismatch"):
                dual.main(["--slice", str(path), "--labels", "unused", "--out", "unused"])

    def test_conflicting_position_not_resolved_by_guess(self):
        one = movement(2, A, B, 100)
        data = crawl([START, one, dict(one, transactionIndex="3")])
        self.assertEqual(data["crawlStats"]["positionsUnresolved"], 1)
        self.assertEqual(len(data["transfers"]), 1)
        self.check(data, 0, "unserved_by_rpc", 100)

    def test_disjoint_range_replacement_and_saturated_leaf(self):
        rows = [START, movement(51, A, B, 50), movement(101, A, C, 50)]
        result = crawl(rows, page_size=2)
        self.assertEqual(len(result["transfers"]), 3)
        self.assertGreater(result["crawlStats"]["rangeSplitRequests"], 0)
        self.assertFalse(result["unservedAccounts"])
        for limit in (1, 31):
            partial = crawl([START, movement(2, A, B, 50)], page_size=2, max_pages=limit)
            self.assertTrue(partial["unservedAccounts"])
            self.assertFalse(partial["seedTransfers"])

    def test_ignored_range(self):
        self.assertEqual(arena._history(lambda *a: ([START], "complete", ""),
                                        "txlist", A, 3, 4, 10, 4)[1], "error")


class Sources(unittest.TestCase):
    def test_official_roles_and_source_guards(self):
        by_name = {m["label"]: m for m in LABELS.values()}
        self.assertEqual(by_name["Circle CCTP: TokenMessenger V2"]["category"], "bridge")
        self.assertEqual(by_name["Circle CCTP: MessageTransmitter V2"]["role"], "swap_hop")
        okx = [v for k, v in by_name.items() if k.startswith("OKX")]
        self.assertEqual(len(okx), 3)
        self.assertTrue(all(v["role"] == "swap_hop" for v in okx))
        dual.validate_terminal_labels(LABELS)
        for field, value in [("source", "https://user@host/"), ("source", "http://host"),
                             ("source", ""), ("date", "2026-02-30")]:
            with self.assertRaises(ValueError):
                dual.validate_terminal_labels({A: {**okx[0], field: value}})

    def test_frozen_index_still_allows_scoped_rpc(self):
        with tempfile.TemporaryDirectory() as folder:
            r = reads.Readers(folder, offline_index=True)
            with patch.object(r, "_read", return_value=("0x1", "complete", "")) as network:
                self.assertEqual(r.index("txlist", A, 100, 104, 1, 10)[2], "checkpoint miss")
                network.assert_not_called()
                self.assertEqual(r.rpc("eth_chainId", [])[0], "0x1")
                self.assertEqual(network.call_count, 1)

    def test_partial_cache_reuse_and_bad_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            r = reads.Readers(folder)
            with patch.object(r, "_read", return_value=([START, movement(51, A, C, 1)], "complete", "")):
                r.index("txlist", A, 100, 104, 1, 3)
                r.index("txlist", A, 100, 104, 1, 2)
            offline = reads.Readers(folder, offline=True, reuse_through=104)
            self.assertEqual(offline.index("txlist", A, 100, 100, 1, 3)[0], [START])
            self.assertEqual(offline.index("txlist", A, 100, 100, 1, 2)[1], "error")
            for path in Path(folder).glob("*.gz"):
                record = json.loads(gzip.decompress(path.read_bytes()))
                record["data"][0] = []
                path.write_bytes(gzip.compress(json.dumps(record).encode()))
            with self.assertRaises(ValueError):
                offline.index("txlist", A, 100, 104, 1, 3)

    def test_failure_replays_as_a_gap_and_live_resume_can_fill_it(self):
        with tempfile.TemporaryDirectory() as folder:
            reader = reads.Readers(folder)
            failed = (None, "error", "HTTP 502")
            with patch.object(reader, "_read", return_value=failed):
                self.assertEqual(reader.rpc("eth_chainId", []), failed)
            replay = reads.Readers(folder, offline=True)
            self.assertEqual(replay.rpc("eth_chainId", []), failed)
            with patch.object(reader, "_read", return_value=("0x1", "complete", "")):
                self.assertEqual(reader.rpc("eth_chainId", [])[0], "0x1")
            self.assertEqual(replay.rpc("eth_chainId", [])[0], "0x1")

    def test_throttle_and_refusal_are_provider_wide(self):
        r = reads.Readers(retries=2)
        gate = r.gates["dRPC"]
        gate.interval = 0
        with patch.object(reads.request, "build_opener") as build, patch.object(gate, "pause") as wait:
            build.return_value.open.side_effect = [HTTPError("", c, "busy", {"Retry-After": "5"}, None)
                                                   for c in (429, 529, 403)]
            self.assertNotEqual(r.rpc("eth_chainId", [])[1], "complete")
            self.assertEqual(wait.call_count, 2)
            wait.assert_called_with(5)
            self.assertEqual(r.rpc("eth_chainId", [])[2], "HTTP 403")
            self.assertEqual(build.call_count, 3)
        with self.assertRaises(ValueError):
            r.rpc("unsupported", [])


class EventEvidence(unittest.TestCase):
    def setUp(self):
        self.edge = dict(tx=tx(1), block=100, txIndex=4, location="outer", asset="ETH",
                         raw="100", **{"from": A, "to": events.ROUTER})
        self.context = dict(blockHash=tx(11), transactionHash=tx(1), blockNumber="0x64",
                            transactionIndex="0x4")
        self.log = dict(self.context, address=events.ROUTER, topics=[events.DEPOSIT, tx(8), tx(0)],
                        removed=False, logIndex="0x1",
                        data=tx(100)+tx(64)[2:]+tx(7)[2:]+b"TRADE+:".hex()+"00"*25)
        self.receipt = dict(self.context, status="0x1", logs=[self.log], **{"from": A, "to": events.ROUTER})

    def test_sampling_flags_conflicts_without_synthesizing_an_edge(self):
        edge = dict(self.edge, routerOperation="deposit-call")
        result = events.sample([edge], 1, lambda *_: self.receipt)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(edge["routerOperation"], "deposit-event")
        self.log.update(removed=True)
        events.sample([edge], 1, lambda *_: self.receipt)
        self.assertEqual(edge["routerOperation"], "unresolved")

    def test_deposit_and_ambiguity(self):
        result = events.evidence(self.edge, self.receipt)
        self.assertEqual(result["kind"], "trade-deposit")
        self.assertNotIn("memo", result)
        self.assertIsNone(events.evidence(dict(self.edge, raw="90"), self.receipt))
        self.assertIsNone(events.evidence(self.edge, dict(self.receipt, status="0x0")))
        self.assertIsNone(events.evidence(self.edge, dict(self.receipt, logs=[self.log]*2)))
        self.log["removed"] = True
        self.assertIsNone(events.evidence(self.edge, self.receipt))

    def test_weth_requires_payout_and_complete_successful_ancestry(self):
        edge = dict(self.edge, location="internal:1", **{"from": events.WETH, "to": B})
        self.log.update(address=events.WETH, topics=[events.WITHDRAWAL, tx(12)], data=tx(100))
        base = dict(self.context, transactionPosition=4, result={}, type="call", action={})
        payout = dict(base, traceAddress=[0], action={"from": events.WETH, "to": B,
                                                   "value": "0x64", "callType": "call"})
        root = dict(base, traceAddress=[])
        self.assertEqual(events.evidence(edge, self.receipt, [root, payout])["traceAddress"], [0])
        for traces in ([], [payout], [dict(root, error="failed"), payout], [root, payout, payout],
                       [root, dict(payout, transactionPosition=5)]):
            self.assertIsNone(events.evidence(edge, self.receipt, traces))

"""Synthetic comparisons. No live requests or stored incident data."""
from copy import deepcopy
import json
import unittest

from fetch import encode
from handoff import sha
from index_compare import compare, through
import live
from networks import hosts, NETWORKS
from test_graph_checkpoint import A, B, S
import test_ledger_review
import test_ledger_collection


class Indexes(unittest.TestCase):
    net = NETWORKS[1]

    def setUp(self):
        self.f = test_ledger_review.LedgerChecks()
        self.f.setUp()
        self.h = self.f.hist
        self.f.receipt["logs"] = self.f.receipt["logs"][:1]
        self.rows = []
        self.wallet = A
        self.generate()

    def generate(self):
        self.rows.clear()
        list(live.stream(self, [self.wallet], 1, 2))
        for action in ("tokentx", "txlistinternal"):
            list(live.routes(self, self.wallet, 1, 2, action))
        self.stream, self.token, self.call = self.rows

    def ask(self, provider, suffix="", payload=None):
        if not suffix:
            return [self.net.dataset]
        url = hosts(1)[provider]+suffix
        if provider == "SQD":
            values = deepcopy(list(self.h.blocks.values()))
            values[0]["logs"] = deepcopy(self.f.receipt["logs"])
        else:
            entry = {"hash": self.f.h, "blockNumber": "1", "from": S, "to": A}
            if "tokentx" in suffix:
                entry.update(transactionIndex="0", value="123", contractAddress=B)
            else:
                entry.update(type="call", value="100", isError="0", traceId="789")
            values = [entry]
        self.rows.append(dict(url=url, provider=provider, value=values, status=200,
                              key=sha(encode([url, payload])), payload=payload))
        return values

    def result(self):
        return compare(self.rows, self.h, {self.wallet: 1})

    def test_exact_both_directions_ignore_opaque_id(self):
        for self.wallet, index in ((A, 0), (S, 1)):
            self.generate()
            r = self.result()
            self.assertEqual((r["status"], r["counts"]["matched"]), ("compared", 2))
            for section, location in ((index, "log:8"), (2+index, "trace:0")):
                row, = r["sections"][section]["comparisons"]
                self.assertEqual(row["positionBasis"], ["rpc"])
                self.assertEqual(row["routescan"][0]["location"], location)

    def test_event_absent_in_stream(self):
        self.stream["value"][0]["logs"].clear()
        self.stream["value"][0]["traces"].clear()
        r = self.result()
        self.assertEqual((r["status"], r["counts"]["routescan-only"]), ("held", 2))

    def test_event_absent_in_account(self):
        self.token["value"].clear()
        self.call["value"].clear()
        self.assertEqual(self.result()["counts"]["sqd-only"], 2)

    def test_failed_or_missing_pages_are_unknown(self):
        self.call["status"] = 503
        self.token["url"] = self.token["url"].replace("page=1", "page=2")
        self.token["key"] = sha(encode([self.token["url"], None]))
        r = self.result()
        self.assertEqual((r["status"], r["unknownRanges"]), ("partial", 4))
        self.assertEqual(r["counts"]["sqd-only"], 0)
        self.assertEqual(r["counts"]["unknown"], 1)

    def test_unsupported_operation_and_repeated_page(self):
        self.call["value"][0]["type"] = "create"
        self.rows.append(deepcopy(self.token))
        self.assertEqual(self.result()["unknownRanges"], 4)

    def test_one_direction_unrequested(self):
        q = self.stream["payload"]
        q["logs"].pop()
        self.stream["key"] = sha(encode([self.stream["url"], q]))
        r = self.result()
        self.assertEqual(r["unknownRanges"], 1)
        self.assertEqual(r["sections"][0]["rangeStatus"], "unknown")
        self.assertEqual(r["counts"]["routescan-only"], 0)

    def test_missing_cursor_or_overlapping_intervals(self):
        self.assertIsNone(through([(1, 3), (3, 5)], 1, 5))
        self.assertEqual(through([(1, 2), (4, 5)], 1, 5), 2)
        self.assertEqual(through([(3, 5), (1, 2)], 1, 5), 5)
        self.stream["value"].pop()
        self.assertEqual(self.result()["unknownRanges"], 4)

    def test_absent_direct_records_not_a_match(self):
        self.f.rpc.clear()
        r = self.result()
        self.assertEqual((r["status"], r["counts"]["unpositioned"]), ("partial", 2))

    def test_removed_or_disputed_observation(self):
        self.f.receipt["logs"][0]["removed"] = True
        self.assertEqual(self.result()["counts"]["conflicting"], 1)
        self.f.rpc["eth_getBlockByNumber", ("0x1", False)] = [dict(number=1, hash="other")]
        self.assertEqual(self.result()["counts"]["conflicting"], 2)

    def test_altered_value(self):
        self.call["value"][0]["value"] = "101"
        self.token["value"][0]["value"] = "124"
        self.assertEqual(self.result()["counts"]["conflicting"], 2)

    def test_rejected_position_preserves_valid_log(self):
        self.token["value"].append(dict(self.token["value"][0], transactionIndex="7"))
        r = self.result()
        self.assertEqual((r["status"], r["counts"]["matched"], r["counts"]["conflicting"]),
                         ("held", 2, 1))

    def test_duplicate_rows_cannot_reuse_one_position(self):
        self.call["value"] *= 2
        self.token["value"] *= 2
        self.assertEqual(self.result()["counts"]["ambiguous"], 2)
        self.stream["value"][0]["logs"] *= 2
        self.assertEqual(self.result()["unknownRanges"], 2)

    def test_equal_logs_need_distinct_positions(self):
        self.stream["value"][0]["logs"] = self.f.logs
        self.f.receipt["logs"] = self.f.logs
        first = self.token["value"][0]
        self.token["value"].append(dict(first))
        r = self.result()
        self.assertEqual(r["counts"]["ambiguous"], 1)
        self.assertEqual(len(r["sections"][0]["comparisons"][0]["routescan"]), 2)
        for i, item in enumerate(self.token["value"], 8):
            item.update(logIndex=i)
        self.assertEqual(self.result()["counts"]["matched"], 3)

    def test_prepare_without_public_reads(self):
        f = test_ledger_collection.Collect()
        self.addCleanup(f.doCleanups)
        f.setUp()
        r = f.cli("case", "--compare-indexes", offline=True)
        path = f.root/"case/ledger/indexes.json"
        self.assertEqual(f.requests, [])
        self.assertEqual(r["indexes"]["sha256"], sha(path.read_bytes()))
        self.assertEqual(r["indexes"]["counts"], json.loads(path.read_bytes())["counts"])

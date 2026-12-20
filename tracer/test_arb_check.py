"""Synthetic Arbitrum One projections. No public records or network."""
import copy
import unittest

import arb_check as arb
import check_graph as cg
from reconcile import TRANSFER, topic


def ident(n, width=64):
    return f"0x{n:0{width}x}"


S, P, A, D = [ident(k, 40) for k in range(1, 5)]
X, Y = ident(10), ident(11)


def action(src, dst, value, path):
    return dict(type="call", error=None, traceAddress=path, transactionIndex=1,
                action={"from": src, "to": dst, "value": value, "type": "call"})


def sample():
    spec = dict(asset="ETH", kind="trace", raw=100, sender=P, recipient=A, block=10,
                index=1, tx=X, location="trace:0")
    common = dict(chainId=42161, cutoff=12, maxHops=8, aggregateFloor="1/1000")
    data = dict(manifest=dict(common, version="graph-scope/1", credits=[spec]),
                events=[], history=[], labels={})
    records = data["history"]

    def rpc(method, params, value):
        records.append(dict(provider="dRPC", url=arb.RPC, status=200,
                            payload=dict(method=method, params=params), value=value))

    def stream(q, rows):
        records.append(dict(provider="SQD", url=arb.INDEX, status=200,
                            payload=dict(type="evm", **q), value=copy.deepcopy(rows)))

    def block(b, src, dst, raw, tx, nonce, traces):
        bh = ident(100+b)
        h = dict(number=b, hash=bh)
        payment = {"from": src, "to": dst, "transactionIndex": 1}
        anchor = dict(payment, blockNumber=b, blockHash=bh)
        rpc("eth_getBlockByNumber", [hex(b), False], h.copy())
        rpc("eth_getTransactionByHash", [tx], dict(anchor, value=raw, hash=tx, nonce=nonce))
        rpc("eth_getTransactionReceipt", [tx], dict(anchor, transactionHash=tx, gasUsed=2,
            gasUsedForL1=1, effectiveGasPrice=3, status=1, logs=[]))
        row = dict(payment, hash=tx, value=raw, nonce=nonce, status=1, gasUsed=2, effectiveGasPrice=3)
        return dict(header=h, transactions=[row], traces=traces)

    rpc("eth_chainId", [], 42161)
    seed = block(10, S, P, 0, X, 3, [action(S, P, 0, []), action(P, A, 100, [0])])
    pay = block(12, A, D, 130, Y, 7, [action(A, D, 130, [])])
    stream(dict(fromBlock=10, toBlock=10, transactions=[{"from": [S], "traces": True}]), [seed])
    seed["traces"].pop(0)
    fields = {"transaction": "hash nonce from to value status transactionIndex gasUsed effectiveGasPrice",
              "trace": "transactionIndex traceAddress callFrom callTo callValue callType type error",
              "log": "transactionHash transactionIndex address topics data logIndex", "block": "number hash"}
    stream(dict(fromBlock=10, toBlock=12, transactions=[{"from": [A]}, {"to": [A]}],
                traces=[{k: [A], "transaction": True} for k in ("callFrom", "callTo")],
                logs=[{k: [topic(A)], "topic0": [TRANSFER], "transaction": True} for k in ("topic1", "topic2")],
                fields={k: dict.fromkeys(v.split(), True) for k, v in fields.items()}), [seed, pay])
    detail = dict(provider="SQD", receiptProvider="dRPC", chainId=42161, recordType="call",
                  traceAddress=[0], movementId=f"42161/{X}/trace:0", blockHash=ident(110))
    credit = dict({"from": P, "to": A}, block=10, index=1, tx=X, raw=100, asset="ETH", sequence=2,
                  occurrence=1, kind="trace", location="trace:0", fee=0, confidence="Probable",
                  sources={"SQD": "trace:0"}, execution=detail, ok=True)
    move = dict({"from": A, "to": D}, block=12, index=1, tx=Y, raw=130, asset="ETH", sequence=0,
                occurrence=1, kind="outer", location="outer", fee=6, confidence="Confirmed",
                sources={"SQD": "outer", "dRPC": "outer"}, ok=True, amount=100, basis=100, hop=1, lowerBound=0)
    checks = dict(nonceMatch=False, nonceStart=None, nonceEnd=None, nonceDelta=None, priorWei=None,
                  mixed=None, unrelated={}, externalCount=1, distinctTransactions=2)
    nodes = {a: dict(totalReceivedBasis=100, label=None, firstAsset="ETH", hop=i,
                     checks=checks if i == 0 else {}) for i, a in enumerate([A, D])}
    for a, b in [(A, 10), (D, 12)]:
        nodes[a].update(firstBlock=b, firstRaw=100)
        nodes[a]["checks"].update(firstBlock=b, code=None, mixed=None, nonceEnd=None, nonceStart=None, priorWei=None)
    report = dict(common, coverage=[{"frontier": [A], "through": 12}], version="first-pass-1", network="Arbitrum", seed=credit,
                  notice="First pass, unreviewed, may contain errors.", movements=[move], nodes=nodes,
                  edges=[dict(sender=A, receiver=D, asset="ETH", first=Y, last=Y, count=1, total=100,
                              hashes=[Y], hops=[1], movementIds=[[Y, "outer", 130, 1]], confidence="Confirmed")],
                  endpoints=[dict(address=D, asset="ETH", raw=100, basis=100, hop=1, ending="history incomplete",
                                  label=None)], summary=dict(terminalEdgeBasis={}, hops=1, addresses=2, checked=2,
                  groupedEdges=1, feeBasis=0, confirmedGroups=1, labelledBasis=0, labelledShare="0.00000%",
                  nonceMatched=0, endings={"exchange": 0, "bridge": 0, "mixer": 0, "history incomplete": 100}))
    return report, data


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.r, self.d = sample()
        self.records = self.d["history"]
        self.tree = self.records[-2]["value"][0]["traces"]
        self.page = self.records[-1]
        self.b = self.page["value"][1]
        self.receipt = self.records[6]["value"]

    def reject(self):
        with self.assertRaises((ValueError, KeyError)):
            cg.graph(self.r, self.d)

    def test_native_tranche(self):
        q = cg.graph(self.r, self.d)
        self.assertEqual((q["status"], q["totals"]["unresolved"], q["totals"]["fees"]), ("partial", "100", "0"))
        self.assertEqual((q["totalObservedGrossWei"], q["totalObservedGasWei"]), ("130", "6"))
        self.assertEqual(q["observedDebits"][0]["allocatedWei"], "100")
        self.assertFalse(q["boundaryNoncesVerified"])

    def test_two_pages(self):
        end = copy.deepcopy(self.page)
        end["payload"]["fromBlock"] = 11
        end["value"][0] = dict(header=dict(number=11, hash=ident(111)))
        self.page["value"].pop()
        self.records.append(end)
        self.assertEqual(cg.graph(self.r, self.d)["pages"], 2)
        end["payload"]["fromBlock"] = 12
        self.reject()

    def test_conflicting_chain(self):
        self.records[0]["value"] = 1
        self.reject()

    def test_failed_ancestor(self):
        self.tree[0]["error"] = "reverted"
        self.reject()

    def test_broken_context(self):
        self.tree[0]["action"]["type"] = "staticcall"
        self.reject()

    def test_missing_parent(self):
        self.tree.pop(0)
        self.reject()

    def test_ambiguous_credit(self):
        self.tree.append(action(P, A, 100, [1]))
        self.reject()

    def test_duplicate_path(self):
        self.tree.append(self.tree[1])
        self.reject()

    def test_seed_value(self):
        self.tree[1]["action"]["value"] = 99
        self.reject()

    def test_failed_receipt(self):
        self.receipt["status"] = 0
        self.reject()

    def test_removed_log(self):
        self.receipt["logs"].append(dict(removed=True))
        self.reject()

    def test_sender_receives_token(self):
        self.receipt["logs"].append(dict(removed=False, topics=[TRANSFER, topic(D), topic(A)]))
        self.reject()

    def test_return_on_payment(self):
        self.b["traces"].append(action(D, A, 1, [0]))
        self.reject()

    def test_mixed_token_page(self):
        self.b["logs"] = [{}]
        self.reject()

    def test_nonstandard_internal_debit(self):
        self.b["traces"].append(action(A, P, 1, [1]))
        self.reject()

    def test_receipt_fee(self):
        self.receipt["gasUsed"] = 3
        self.reject()

    def test_l1_component(self):
        self.receipt["gasUsedForL1"] = 3
        self.reject()

    def test_nonce(self):
        self.records[5]["value"]["nonce"] = 6
        self.reject()

    def test_header(self):
        self.records[4]["value"]["hash"] = ident(999)
        self.reject()

    def test_partial_filter(self):
        self.page["payload"]["traces"].pop()
        self.reject()

    def test_truncated_range(self):
        self.page["value"].pop()
        self.reject()

    def test_duplicate_spend(self):
        self.r["movements"].append(self.r["movements"][0])
        self.reject()

    def test_claimed_complete(self):
        self.r["nodes"][A]["checks"]["nonceMatch"] = True
        self.reject()

    def test_unsupported_attribution(self):
        self.r["endpoints"][0]["label"] = "example"
        self.reject()

    def test_unrelated_inflow(self):
        extra = dict(header=dict(number=11, hash=ident(111)), transactions=[
            {"transactionIndex": 1, "hash": ident(12), "from": D, "to": A, "value": 70, "status": 1}],
            traces=[action(D, A, 70, [])])
        self.page["value"].insert(1, extra)
        self.r["nodes"][A]["checks"]["distinctTransactions"] += 1
        self.r["nodes"][A]["checks"]["unrelated"] = {"ETH": 70}
        q = cg.graph(self.r, self.d)
        self.assertEqual(q["otherObservedCredits"][0]["wei"], "70")
        self.assertEqual(q["totals"]["principal"], "100")

    def another_payment(self, nonce):
        extra = copy.deepcopy(self.b)
        extra["header"].update(number=13, hash=ident(113))
        extra["transactions"][0].update(hash=ident(13), nonce=nonce)
        self.page["value"].append(extra)
        self.r["coverage"][0]["through"] = 13
        self.page["payload"]["toBlock"] = self.r["cutoff"] = self.d["manifest"]["cutoff"] = 13
        hdr, tx, receipt = copy.deepcopy(self.records[4:7])
        hdr["payload"]["params"][0] = "0xd"
        hdr["value"] = extra["header"]
        for row in [tx, receipt]:
            row["payload"]["params"] = [ident(13)]
            row["value"].update(blockNumber=13, blockHash=ident(113))
        tx["value"].update(nonce=nonce, hash=ident(13))
        receipt["value"].update(transactionHash=ident(13))
        self.records.extend([hdr, tx, receipt])
        self.r["nodes"][A]["checks"].update(externalCount=2, distinctTransactions=3)

    def test_nonce_gap(self):
        self.another_payment(9)
        self.reject()

    def test_later_debit_gets_no_principal(self):
        self.another_payment(8)
        q = cg.graph(self.r, self.d)
        self.assertEqual([x["allocatedWei"] for x in q["observedDebits"]], ["100", "0"])
        self.assertEqual(q["totalObservedGasWei"], "12")

    def test_reassigned_principal(self):
        self.r["movements"][0].update(amount=130, basis=130)
        self.reject()

    def test_forged_claim(self):
        self.r["summary"]["labelledBasis"] = 100
        self.reject()

    def test_duplicate_receipt_projection_conflict(self):
        self.records.append(copy.deepcopy(self.records[6]))
        self.records[-1]["value"]["gasUsedForL1"] = 0
        self.reject()

    def test_missing_l1_field(self):
        del self.receipt["gasUsedForL1"]
        self.reject()

    def test_wrong_payload_chain(self):
        self.page["url"] = "https://portal.sqd.dev/datasets/ethereum-mainnet/stream"
        self.reject()

    def test_inflated_cutoff(self):
        self.r["coverage"][0]["through"] += 1
        self.reject()

    def test_second_internal_spend_at_anchor(self):
        self.tree.append(action(A, D, 20, [0, 0]))
        self.reject()

    def test_fabricated_recipient_state(self):
        self.r["nodes"][D]["checks"]["priorWei"] = 0
        self.reject()

    def test_no_cross_network_labels(self):
        self.d["labels"] = {D: {"category": "exchange"}}
        self.reject()

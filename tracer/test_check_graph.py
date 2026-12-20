"""Independent synthetic graph fixtures, no network or archived data."""
import unittest
from collections import Counter

import check_graph as cg


def ident(n, width=64):
    return f"0x{n:0{width}x}"


S, A, B, C, D, L = (ident(i, 40) for i in range(1, 7))
LABEL = dict(category="exchange", source="https://example.org/list", retrieved="2020-01-01")


def event(b, src, dst, n, asset="ETH", fee=1):
    return {"from": src, "to": dst, "asset": asset, "block": b, "index": 0, "tx": ident(b),
            "raw": n, "fee": fee, "ok": True, "kind": "outer", "location": "outer",
            "sequence": 0, "occurrence": 1, "confidence": "Probable", "sources": {"Routescan": "outer"}}


def sample():
    # S funds A. A splits to B/C. Both merge at D. D cycles value back to A.
    # Two payouts terminate at L. Seven units pay fees and A retains four.
    credit = event(1, S, A, 100)
    credit.update(confidence="Confirmed", sources=dict.fromkeys(("Routescan", "SQD", "dRPC"), "outer"))
    records = []

    def rpc(method, params, value):
        records.append(dict(provider="dRPC", url="https://eth.drpc.org", status=200,
                            payload=dict(method=method, params=params), value=value))

    def txlist(owner, rows):
        url = ("https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
               "?action=txlist&address=" + owner)
        records.append(dict(provider="Routescan", url=url, payload=None, status=200, value=rows))

    def raw(t, nonce):
        return {"from": t["from"], "to": t["to"], "value": t["raw"], "nonce": nonce,
                "hash": t["tx"], "blockNumber": t["block"], "transactionIndex": 0,
                "isError": "0", "txreceipt_status": "1", "gasPrice": 1, "gasUsed": 1}

    txlist(A, [raw(credit, 0)])
    seed = dict(raw(credit, 0), status=1, blockHash=ident(19))
    rpc("eth_getTransactionByHash", [ident(1)], seed)
    rpc("eth_getTransactionReceipt", [ident(1)], dict(seed, transactionHash=ident(1), effectiveGasPrice=1))
    block = dict(header=dict(number=1, hash=ident(19)), transactions=[seed])
    records.append(dict(provider="SQD", status=200, payload=dict(toBlock=9),
                        url="https://portal.sqd.dev/datasets/ethereum-mainnet/stream", value=[block]))
    movements, edges = [], []
    nonces = Counter()
    for b, (src, dst, n, hop, splits) in enumerate([
            (A, B, 60, 1, [60]), (A, C, 38, 1, [38]), (B, D, 59, 2, [59]),
            (C, D, 37, 2, [37]), (D, A, 65, 3, [59, 6]), (A, L, 60, 4, [59, 1]),
            (D, L, 29, 3, [29])], 2):
        pay = event(b, src, dst, n)
        txlist(src, [raw(pay, nonces[src])])
        nonces[src] += 1
        for v in splits:
            movements.append(dict(pay, amount=v, basis=v, hop=hop, lowerBound=0))
        edges.append(dict(sender=src, receiver=dst, asset="ETH", hops=[hop], count=1, total=n,
                          hashes=[ident(b)], first=ident(b), last=ident(b), confidence="Probable",
                          movementIds=[[ident(b), "outer", n, 1]]))
    for a, nonce in nonces.items():
        rpc("eth_getCode", [a, "0x9"], False)
        rpc("eth_getTransactionCount", [a, "0x0"], 0)
        rpc("eth_getTransactionCount", [a, "0x9"], nonce)
    nodes = {a: dict(totalReceivedBasis=n, label=LABEL if a == L else None)
             for a, n in [(A, 165), (B, 60), (C, 38), (D, 96), (L, 89)]}
    for a, nonce in nonces.items():
        nodes[a]["checks"] = dict(code=False, nonceMatch=True, nonceStart=0, nonceEnd=nonce,
                                   nonceDelta=nonce, externalCount=nonce)
    endings = [dict(address=a, asset="ETH", basis=n, raw=n, hop=h, label=nodes[a]["label"],
                    ending="exchange" if a == L else "residual balance")
               for a, n, h in [(A, 4, 3), (L, 59, 4), (L, 1, 4), (L, 29, 3)]]
    summary = dict(terminalEdgeBasis={"Probable": 89}, hops=4, addresses=5, groupedEdges=7, confirmedGroups=0, feeBasis=7,
                   labelledBasis=89, labelledShare="89.00000%",
                   endings={"exchange": 89, "mixer": 0, "bridge": 0, "residual balance": 4})
    common = dict(chainId=1, cutoff=9, maxHops=8, aggregateFloor="1/1000")
    report = dict(common, version="first-pass-1", seed=credit, nodes=nodes, summary=summary,
                  movements=movements, edges=edges, endpoints=endings,
                  notice="First pass, unreviewed, may contain errors.")
    spec = dict(kind="outer", asset="ETH", tx=ident(1), block=1, index=0, location="outer",
                sender=S, recipient=A, raw=100)
    manifest = dict(common, version="graph-scope/1", credits=[spec])
    return report, dict(manifest=manifest, history=records, labels={L: LABEL}, events=[])


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.r, self.d = sample()

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            cg.graph(self.r, self.d)

    def test_complete_split_merge_cycle(self):
        q = cg.graph(self.r, self.d)
        self.assertEqual((q["payments"], q["allocations"], q["shared"]), (7, 9, 2))
        self.assertEqual(q["totals"], dict(principal="100", labelled="89", fees="7", unresolved="4"))

    def test_two_origins_merge_and_return(self):
        seeds = [event(1, S, A, 7), event(2, S, B, 9)]
        payments = [event(3, A, D, 6), event(4, B, D, 8), event(5, D, A, 9), event(6, A, L, 6)]
        parts, _, lots, fees, _, _ = cg.replay(seeds, reversed(payments), 8)
        self.assertEqual([(x["origin"], x["amount"]) for x in parts], [(1, 6), (2, 8), (1, 6), (2, 3), (1, 6)])
        self.assertEqual(fees, {1: 1, 2: 3})
        self.assertEqual(list(lots[A, "ETH"]), [(2, 2, 2)])
        self.assertEqual(list(lots[D, "ETH"]), [(2, 1, 4)])

    def test_separate_units(self):
        token = ident(32, 40)
        seeds = [event(1, S, A, 7), event(2, S, A, 4, token)]
        rows = [event(3, A, B, 15, token, 0), event(4, A, B, 3)]
        parts, _, _, fee, _, _ = cg.replay(seeds, rows, 8)
        self.assertEqual([(x["origin"], x["amount"]) for x in parts], [(2, 4), (1, 3)])
        self.assertEqual(fee, {1: 1})

    def test_cap_lot_does_not_fund_another_payment(self):
        seeds = [event(1, S, A, 9), event(4, S, C, 5)]
        rows = [event(2, A, B, 8), event(3, B, C, 7), event(5, C, L, 6)]
        parts, _, lots, _, _, _ = cg.replay(seeds, rows, 2)
        self.assertEqual((parts[-1]["origin"], parts[-1]["amount"]), (2, 5))
        self.assertEqual(list(lots[C, "ETH"]), [(1, 2, 7)])

    def test_reused_identity(self):
        rows = [event(2, A, B, 4), event(3, B, L, 3)]
        rows[1]["tx"] = rows[0]["tx"]
        with self.assertRaisesRegex(ValueError, "reused"):
            cg.replay([event(1, S, A, 5)], rows, 8)

    def test_credit_not_usable_retroactively(self):
        parts = cg.replay([event(2, S, A, 5)], [event(1, A, L, 4)], 8)[0]
        self.assertFalse(parts)

    def test_reordered(self):
        self.r["movements"].reverse()
        self.reject("movements")

    def test_false_ending(self):
        self.r["endpoints"][0]["ending"] = "exchange"
        self.reject("endpoints")

    def test_cycle_duplicated_principal(self):
        self.r["summary"]["labelledBasis"] = 154
        self.reject("labelledBasis")

    def test_false_corrob(self):
        self.r["movements"][0]["sources"]["dRPC"] = "outer"
        self.reject("sources")

    def test_unaccounted_payment(self):
        self.r["movements"].pop()
        self.reject("allocation count")

    def test_mixed_asset(self):
        self.r["movements"][1]["asset"] = ident(32, 40)
        self.reject("asset")

    def test_missing_state(self):
        self.d["history"].pop()
        self.reject("allocation count|state")

    def test_duplicate_position(self):
        with self.assertRaisesRegex(ValueError, "position"):
            cg.replay([event(1, S, A, 7)], [event(1, A, B, 6)], 8)

    def test_conversion_claim(self):
        self.r["swaps"] = [{"amount": 30}]
        self.reject("conversion")

    def test_token_return_on_payment(self):
        self.d["history"].append(dict(provider="Routescan", status=200, payload=None,
            url="https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api?action=tokentx&address="+A,
            value=[{"from": L, "to": A, "value": 7, "blockNumber": 7, "hash": ident(7)}]))
        q = cg.graph(self.r, self.d)
        self.assertEqual((q["status"], q["affectedWei"]), ("partial", "60"))

    def test_final_nonce_tampering(self):
        self.r["nodes"][A]["checks"]["nonceEnd"] += 1
        self.reject("nonceEnd")

    def test_wrong_terminal_tier(self):
        self.r["summary"]["terminalEdgeBasis"] = {"Confirmed": 89}
        self.reject("terminalEdgeBasis")

    def test_unsupported_asset_scope(self):
        self.d["manifest"]["credits"][0]["asset"] = ident(31, 40)
        self.reject("unsupported asset")

    def test_source_nonce_gap(self):
        self.d["history"][-1]["value"] += 1
        self.reject("allocation count|nonce")

    def test_hidden_second_hop(self):
        self.r["movements"].pop(2)
        self.reject("allocation count")

    def test_reordered_split_same_hash(self):
        pieces = self.r["movements"]
        pieces[4], pieces[5] = pieces[5], pieces[4]
        self.reject("movements")

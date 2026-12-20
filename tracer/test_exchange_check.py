"""Synthetic controls for offline exchange evidence."""
import unittest

import exchange_check as ex


def h(n, size=64):
    return "0x" + f"{n:0{size}x}"


A, ROUTER, W, T, POOL, OTHER = (h(i, 40) for i in range(1, 7))


def log(n, address, topics, *raw):
    data = "0x" + "".join(f"{x % (2**256):064x}" for x in raw)
    return dict(address=address, topics=topics, data=data, removed=False, logIndex=n)


def call(path, sender, receiver, amount, children=0):
    return dict(transactionHash=h(11), transactionPosition=3, blockNumber=10, type="call",
                traceAddress=path, error=None, subtraces=children,
                action={"from": sender, "to": receiver, "value": amount, "callType": "call"})


def sample():
    a, r, p = map(ex.topic, (A, ROUTER, POOL))
    logs = [log(5, W, [ex.DEPOSIT, r], 10), log(6, W, [ex.TRANSFER, r, p], 10),
            log(7, T, [ex.TRANSFER, p, a], 101), log(8, POOL, [ex.V2, r, a], 10, 0, 0, 101)]
    receipt = dict(transactionHash=h(11), blockHash=h(12), transactionIndex=3, blockNumber=10,
                   gasUsed=2, effectiveGasPrice=3, logs=logs, status=1, **{"from": A, "to": ROUTER})
    ev = dict(chainId=1, blockHash=h(12), receipt=receipt, fullLogs=True, traces=[
        call([], A, ROUTER, 10, 2), call([0], ROUTER, W, 10), call([1], ROUTER, POOL, 0)])
    reg = dict(chainId=1, wrapped=W, source="https://example.org/wrap",
               pools={POOL: dict(token0=W, token1=T, abi="v2", start=1, end=11, source="https://example.org/pair")})
    pay = dict(tx=h(11), block=10, index=3, fee=6, raw=10, asset="ETH", ok=True, location="outer",
               **{"from": A, "to": ROUTER})
    parts = [dict(origin=i, tx=h(11), asset="ETH", amount=n, basis=n) for i, n in ((1, 3), (2, 7))]
    return pay, parts, ev, reg


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.args = sample()
        self.pay, self.parts, self.ev, self.reg = self.args
        self.logs = self.ev["receipt"]["logs"]

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            ex.exchange(*self.args)

    def test_two_origins_exact(self):
        x = ex.exchange(*self.args)
        self.assertEqual([q["tokenRaw"] for q in x["credits"]], ["303/10", "707/10"])
        self.assertEqual((x["feeWei"], x["inputWei"], x["outputRaw"]), ("6", "10", "101"))

    def test_v3_reverse_order(self):
        self.reg["pools"][POOL].update(abi="v3", token0=T, token1=W)
        self.logs[-1] = log(8, POOL, [ex.V3, ex.topic(ROUTER), ex.topic(A)], -101, 10, 1, 1, -1)
        self.assertEqual(ex.exchange(*self.args)["outputRaw"], "101")

    def test_unrelated_credit(self):
        self.logs[2]["topics"][1] = ex.topic(OTHER)
        self.reject("unrelated")

    def test_token_fee(self):
        self.logs[2]["data"] = h(100)
        self.reject("fee")

    def test_extra_credit(self):
        self.logs.append(log(9, T, [ex.TRANSFER, ex.topic(OTHER), ex.topic(A)], 9))
        self.reject("unrelated")

    def test_no_swap(self):
        self.logs.pop()
        self.reject("swap event")

    def test_duplicate(self):
        self.logs.append(self.logs[-1])
        self.reject("duplicate")

    def test_removed_log(self):
        self.logs[2]["removed"] = True
        self.reject("removed")

    def test_refund(self):
        self.ev["traces"].append(call([2], ROUTER, A, 1))
        self.ev["traces"][0]["subtraces"] = 3
        self.reject("refund")

    def test_partial(self):
        self.parts.pop()
        self.reject("partial")

    def test_failed_execution(self):
        self.ev["traces"][1]["error"] = "failed"
        self.reject("failed")

    def test_receipt_projection(self):
        self.ev["fullLogs"] = False
        self.reject("projected")

    def test_unknown_pool(self):
        self.logs[-1]["address"] = OTHER
        self.reject("pool")

    def test_missing_execution(self):
        self.ev["traces"].pop()
        self.reject("incomplete")

    def test_altered_fee(self):
        self.pay["fee"] = 7
        self.reject("gas")

    def test_unrelated_value(self):
        self.ev["traces"][1]["action"]["value"] = 9
        self.reject("split")

    def test_duplicate_swap(self):
        self.logs.append(dict(self.logs[-1], logIndex=9))
        self.reject("ambiguous")


def aggregated():
    pay, parts, ev, reg = sample()
    reg.update(routers={ROUTER: dict(start=1, end=20, source="https://example.org/router",
                                    abiSource="https://example.org/abi")})
    logs = ev["receipt"]["logs"]
    logs.append(log(9, ROUTER, [ex.ORDER], int("e"*40, 16), int(T, 16), int(A, 16), 10, 101))
    for entry in logs:
        entry.update(transactionHash=h(11), transactionIndex=3)
    ev["traces"][0]["subtraces"] += 1
    ev["traces"].append(call([2], ROUTER, T, 0))
    row = {"from": A, "to": ROUTER, "hash": h(11), "transactionIndex": 3, "value": 10,
           "status": 1, "gasUsed": 2, "effectiveGasPrice": 3}
    ev.update(index=dict(header=dict(number=10, hash=h(12)), transactions=[row],
                         logs=[dict(x) for x in logs if x["topics"][0] != ex.V2]))
    return pay, parts, ev, reg


class OrderTests(unittest.TestCase):
    def setUp(self):
        self.args = aggregated()
        self.pay, self.parts, self.ev, self.reg = self.args
        self.logs = self.ev["receipt"]["logs"]

    def reject(self, msg):
        with self.assertRaisesRegex(ValueError, msg):
            ex.order_boundary(*self.args)

    def test_two_sources(self):
        result = ex.order_boundary(*self.args)
        self.assertEqual(result["providers"], ["dRPC", "SQD"])
        self.assertEqual(result["outputLogs"], [{"logIndex": 7, "raw": "101"}])
        self.assertEqual(result["credits"][0]["tokenRaw"], "303/10")

    def test_payload_digest(self):
        data = self.logs[-1].pop("data")
        self.logs[-1]["payloadSHA256"] = ex.hashlib.sha256(data.encode()).hexdigest()
        self.assertEqual(ex.order_boundary(*self.args)["orderLog"], 9)
        self.logs[-1]["payloadSHA256"] = "f"*64
        self.reject("payload")

    def test_extra_credit(self):
        extra = dict(self.logs[2], logIndex=4)
        self.logs.insert(0, extra)
        self.ev["index"]["logs"].append(extra)
        self.reject("credit before input")

    def test_inconsistent_net(self):
        self.logs[2]["data"] = h(99)
        self.ev["index"]["logs"][2]["data"] = h(99)
        self.reject("net output")

    def test_other_currency(self):
        self.logs[2]["address"] = OTHER
        self.ev["index"]["logs"][2]["address"] = OTHER
        self.reject("mixed")

    def test_registry_range(self):
        self.reg["routers"][ROUTER]["start"] = 12
        self.reject("unregistered")

    def test_native_refund(self):
        self.ev["traces"][0]["subtraces"] += 1
        self.ev["traces"].append(call([3], ROUTER, A, 1))
        self.reject("refund")

    def test_missing_index_legs(self):
        self.ev["index"]["logs"].pop()
        self.reject("sets disagree")

    def test_wrong_transaction(self):
        self.ev["index"]["transactions"][0]["hash"] = h(50)
        self.reject("indexed transaction")

    def test_wrong_sender(self):
        for item in (self.logs[-1], self.ev["index"]["logs"][-1]):
            item["data"] = item["data"].replace(h(int(A, 16))[2:], h(int(OTHER, 16))[2:], 1)
        self.reject("payment conflict")

    def test_secondary_order_with_digest_and_block(self):
        ev = self.ev
        data = self.logs[-1].pop("data")
        self.logs[-1]["payloadSHA256"] = ex.hashlib.sha256(data.encode()).hexdigest()
        ev["indexedOrder"] = dict(ev.pop("index")["logs"][-1], blockNumber=10, blockHash=h(12))
        self.assertEqual(ex.order_boundary(*self.args)["providers"], ["dRPC", "Routescan"])
        ev["indexedOrder"]["blockHash"] = h(17)
        self.reject("block")

    def test_missing_log_multiplicity(self):
        ex.cross_transfers(self.logs, A, [(T, POOL, 101)])
        with self.assertRaisesRegex(ValueError, "disagree"):
            ex.cross_transfers(self.logs, A, [(T, POOL, 101)]*2)

    def test_duplicate_or_extra_record(self):
        proof = {"version": "exchange-receipts/1", "records": [{"tx": h(42)}]*2}
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ex.audit([], None, proof)
        proof["records"].pop()
        with self.assertRaisesRegex(ValueError, "outside"):
            ex.audit([], None, proof)

    def test_missing_order_abstains(self):
        class History:
            returns = {(h(11), A)}
        proof = {"version": "exchange-receipts/1", "records": []}
        q = ex.audit([(self.pay, self.parts)], History(), proof)
        self.assertEqual((q["boundWei"], q["abstainedWei"]), ("0", "10"))


class BalanceTests(unittest.TestCase):
    def setUp(self):
        from check_graph import History
        from test_check_graph import sample, ident, S, A
        report, data = sample()
        self.history = History(data["history"], 1, 9)
        self.spec = dict(data["manifest"]["credits"][0], location="trace:1", kind="trace")
        self.evidence = self.history.answers["trace_transaction", (ident(1),)]
        top = dict(traceAddress=[], transactionHash=ident(1), blockHash=ident(19),
                   transactionPosition=0, blockNumber=1, error=None, type="call")
        self.row = dict(top, traceAddress=[1], type="suicide",
                        action=dict(address=S, refundAddress=A, balance=100))
        self.evidence.append([top, self.row])
        indexed = {"hash": ident(1), "from": S, "to": A, "value": 100, "blockNumber": 1,
                   "traceId": "5", "isError": "0", "type": "selfdestruct"}
        self.history.routes["txlistinternal", ident(1)].append(indexed)

    def test_ordinal_distinct(self):
        result = self.history.credit(self.spec, True)
        self.assertEqual(result["sources"], {"Routescan": "index:5", "dRPC": "trace:1"})

    def test_absent_value(self):
        self.row["action"] = {}
        with self.assertRaisesRegex(ValueError, "complete balance"):
            self.history.credit(self.spec, True)

    def test_altered_value(self):
        self.row["action"]["balance"] = 101
        with self.assertRaisesRegex(ValueError, "amount"):
            self.history.credit(self.spec, True)

    def test_failed_parent(self):
        self.evidence[0][0]["error"] = "failed"
        with self.assertRaisesRegex(ValueError, "execution"):
            self.history.credit(self.spec, True)

"""Synthetic single-pool settlement controls. No chain reads."""
from unittest import TestCase
from base_settlement import bind, observed, topics, join, sources
from base_weth import TRANSFER, WETH
from fetch import Missing


def addr(i):
    return "0x"+format(i, "040x")


def words(*items):
    return "0x"+"".join(format(x, "064x") for x in items)


def pad(a):
    return words(int(a, 16))


A, POOL, TOKEN, FEE, ROUTER = map(addr, range(1, 6))
TX, BLOCK = words(10), words(20)


class Settlement(TestCase):
    def setUp(self):
        self.debit = dict(tx=TX, kind="log", origin=1, location="log:2", asset=TOKEN,
                          amount=100, raw=100, block=9, index=1, to=POOL, hop=1,
                          confidence="Confirmed", **{"from":A})
        self.credit = dict(tx=TX, height=9, blockHash=BLOCK, log=3, raw="70",
                           position=1, peer=POOL, operation="in", draws=[])
        cost, swap = topics()
        events = [(TOKEN,[TRANSFER,pad(A),pad(POOL)],words(100)),
                  (WETH,[TRANSFER,pad(POOL),pad(A)],words(70)),
                  (TOKEN,[TRANSFER,pad(POOL),pad(FEE)],words(2)),
                  (POOL,[cost,pad(ROUTER)],words(2,0)),
                  (POOL,[swap,pad(ROUTER),pad(A)],words(100,0,0,70))]
        self.logs = [dict(logIndex=i, topics=t, data=d, address=a, blockHash=BLOCK, removed=False,
                     transactionHash=TX, transactionIndex=1, blockNumber=9)
                     for i,(a,t,d) in enumerate(events, 2)]
        self.receipt = dict(status=1, transactionHash=TX, transactionIndex=1,
                            blockNumber=9, blockHash=BLOCK, to=ROUTER, logs=self.logs, **{"from":A})
        self.index = self.indexed()

    def indexed(self):
        return 9, BLOCK, 1, [observed(l, TX, 1, 9, BLOCK, False) for l in self.logs]

    def verify(self):
        return bind(self.debit, self.credit, self.receipt, self.indexed(), ROUTER)

    def test_exact_fee_inside_input(self):
        x = self.verify()
        self.assertEqual((x["feeRaw"], x["netInputRaw"], x["outputWethRaw"]), ("2","98","70"))
        self.assertEqual((x["movement"],x["allocation"]), ("Confirmed","Probable"))

    def test_credit_conservation(self):
        seed = dict(tx=words(100), asset=TOKEN, to=A, raw=150, location="log:5")
        direct = dict(credits=[dict(credit=seed)], movements=[self.debit])
        out = dict(tx=words(11), log=1, operation="withdraw",
                   draws=[dict(tx=TX, log=3, raw="20")])
        weth = dict(credits=[dict(tx=TX,log=3,left="50")], ledger=[self.credit,out],
                    selectedRaw="70", selectedRemaining="50", selectedWithdrawn="20")
        ledger = dict(end=dict(height=10),wallet=A,asset=WETH,weth=weth,senderFees={"total":"12"},
                      charges=[dict(tx=TX,height=9,index=1,status=1,fees={"total":"5"})],
                      senderFeesOnSelectedTx={"total":"5"})
        args = direct, ledger, {TX:self.receipt}, {TX:self.index}, ROUTER
        row = join(*args)
        self.assertEqual((row["unallocatedRaw"],row["feeRaw"],row["senderFeesWei"]["total"]),
                         ("50","2","12"))
        self.assertIsNone(row["terminalShare"])
        self.assertIsNone(row["combinedPrincipal"])
        self.assertEqual(row["payments"][0]["networkFeeWei"]["total"], "5")
        ledger["charges"][0]["index"] = 7
        with self.assertRaisesRegex(ValueError,"network fee"):
            join(*args)
        ledger["charges"][0]["index"] = 1
        out["draws"][0]["raw"] = "21"
        with self.assertRaisesRegex(ValueError,"unbalanced"):
            join(*args)

    def test_missing_leg(self):
        self.logs.pop(3)
        with self.assertRaises(ValueError):
            self.verify()

    def test_disagreement(self):
        self.logs[2]["data"] = words(3)
        with self.assertRaisesRegex(ValueError,"disagree"):
            bind(self.debit, self.credit, self.receipt, self.index, ROUTER)

    def test_partial_payment(self):
        self.debit["amount"] = 20
        with self.assertRaises(ValueError):
            self.verify()

    def test_false_swap_or_different_asset(self):
        self.logs[-1]["data"] = words(100,0,0,71)
        with self.assertRaises(ValueError):
            self.verify()
        self.logs[-1]["data"] = words(100,0,0,70)
        self.logs[2]["address"] = WETH
        with self.assertRaises(ValueError):
            self.verify()

    def test_charge_mismatch_or_router_conflict(self):
        self.logs[3]["data"] = words(1,0)
        with self.assertRaises(ValueError):
            self.verify()
        self.logs[3]["data"] = words(2,0)
        self.logs[3]["topics"][1] = pad(FEE)
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_log_or_altered_recipient(self):
        self.logs[2]["logIndex"] = 3
        with self.assertRaises(ValueError):
            self.verify()
        self.logs[2]["logIndex"] = 4
        self.logs[2]["topics"][2] = pad(A)
        with self.assertRaises(ValueError):
            self.verify()

    def test_failure_or_detached_output(self):
        self.receipt["status"] = 0
        with self.assertRaises(ValueError):
            self.verify()
        self.receipt["status"] = 1
        self.credit["log"] = 4
        with self.assertRaises(ValueError):
            self.verify()

    def test_incomplete_index(self):
        with self.assertRaises(Missing):
            sources([], dict(first=5, cutoffs=[8,10], wallet=A), ROUTER, {TX})

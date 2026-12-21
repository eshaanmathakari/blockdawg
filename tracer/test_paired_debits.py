"""Synthetic Base-style events only."""
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from copy import deepcopy

import paired_debits as review
from test_tracer import A, B, C, T
from live import TRANSFER
from normalize import token
from flow import allocate_many
from incident_run import combine


def digest(n):
    return '0x' + format(n, '064x')


def transfer(n, j, src, dst, amount):
    return dict(transactionHash=digest(n), blockNumber=hex(n), blockHash=digest(n+100),
                transactionIndex='0x1', address=T, topics=[TRANSFER, digest(int(src,16)), digest(int(dst,16))],
                logIndex=hex(j), data=digest(amount), removed=False)


def indexed(n, logs):
    return dict(header=dict(number=n, hash=digest(n+100)),
                transactions=[dict(hash=digest(n), transactionIndex=1, status=1)], logs=[
                    dict(v, transactionIndex=1, logIndex=int(v['logIndex'],16)) for v in logs])


class Paired(unittest.TestCase):
    def setUp(self):
        seed = transfer(1, 3, C, A, 100)
        self.seed, = token(seed, digest(1), 1, 1, True)
        self.seed['creditProof'] = dict(blockHash=digest(101))
        self.logs = [transfer(101, j, A, B, 60) for j in (4, 5)]
        self.blocks = [indexed(1,[seed]), indexed(2,[transfer(2,2,B,A,80)]), indexed(101,self.logs)]
        self.receipt = deepcopy(self.logs)
        self.pages = []
        self.tape = SimpleNamespace(ask=self.page, rpc=lambda *_:dict(number=101, hash=digest(201), timestamp=8))

    def page(self, host, suffix, payload):
        q, = payload['params']
        self.assertEqual((host, suffix, payload['method'], q['address']), ('dRPC', '', 'eth_getLogs', T))
        self.assertEqual(q['topics'], [TRANSFER, digest(int(A,16))])
        self.pages.append((q['fromBlock'], q['toBlock']))
        return self.logs if q['toBlock'] == hex(101) else []

    def check(self):
        tx = dict(hash=digest(101), blockNumber=101, transactionIndex=1)
        result = tx, dict(logs=self.receipt), dict(hash=digest(201)), []
        with patch.object(review,'stream',return_value=self.blocks), patch.object(review,'canonical',return_value=result):
            return review.verify(self.tape, self.seed, 101)

    def test_equal_debits_distinct_locations_capped_and_other_credit_excluded(self):
        events, info = self.check()
        self.assertEqual(self.pages, [('0x1','0x64'),('0x65','0x65')])
        self.assertEqual([x['location'] for x in events], ['log:4','log:5'])
        self.assertEqual(info['additionalIndexCredits'][0]['raw'],80)
        lots = allocate_many([self.seed], events, {A}, set(), 1, incident=True)
        r = combine([self.seed], lots, {}, 8453)
        review.describe(r, info)
        self.assertEqual([x['amount'] for x in r['movements']], [60,40])
        self.assertEqual((info['grossDebits'], info['allocated'], info['remaining']), (120,100,0))
        self.assertEqual(r['edges'][0]['count'],2)
        self.assertIsNone(info['terminalShare'])

    def test_one_sided_or_repeated_log(self):
        self.logs.pop()
        with self.assertRaisesRegex(ValueError,'disagree'):
            self.check()
        self.logs.append(self.logs[0])
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.check()

    def test_removed_receipt_or_missing_leg(self):
        self.receipt[0]['removed'] = True
        with self.assertRaisesRegex(ValueError,'removed'):
            self.check()
        self.receipt.pop(0)
        with self.assertRaisesRegex(ValueError,'disagree'):
            self.check()

    def test_missing_cursor_or_mismatched_end(self):
        self.blocks[-1]['header']['hash'] = digest(1001)
        with self.assertRaisesRegex(ValueError,'cutoff'):
            self.check()
        self.blocks.pop()
        with self.assertRaisesRegex(ValueError,'boundary'):
            self.check()

    def test_empty_history_does_not_establish_holdings(self):
        self.blocks[-1]['logs'] = []
        self.logs.clear()
        events, info = self.check()
        self.assertFalse(events)
        self.assertIsNone(info['closingBalance'])

    def test_hidden_receipt_debit(self):
        self.receipt.append(transfer(101, 6, A, B, 10))
        with self.assertRaisesRegex(ValueError,'receipt'):
            self.check()

    def test_ambiguous_order(self):
        self.blocks[-1]['logs'][1].update(transactionIndex=0,transactionHash=digest(600))
        self.blocks[-1]['transactions'].append(dict(hash=digest(600),transactionIndex=0,status=1))
        self.logs[1].update(transactionIndex='0x0',transactionHash=digest(600))
        with self.assertRaisesRegex(ValueError,'order'):
            self.check()

    def test_misplaced_and_wrong_asset(self):
        self.logs[0]['blockNumber'] = '0x64'
        with self.assertRaisesRegex(ValueError, 'misplaced'):
            self.check()
        self.logs[0]['blockNumber'] = '0x65'
        self.logs[0]['address'] = B
        with self.assertRaisesRegex(ValueError,'filter'):
            self.check()

    def test_malformed_rpc(self):
        self.assertIn('error', review.project('dRPC',[dict(id=1),dict(id=2)],
            b'[{"id":1,"result":[]},{"id":1,"result":[]}]'))

    def test_scope(self):
        review.preflight(8453,[self.seed],5000)
        for network, end in [(1,101),(8453,5001)]:
            with self.assertRaises(ValueError):
                review.preflight(network,[self.seed],end)

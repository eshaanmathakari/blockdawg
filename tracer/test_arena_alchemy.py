"""Synthetic historical transport and end-to-end accounting controls."""
import gzip
import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arena_alchemy as aa
import arena_capture as arena
import dual_accounting as dual
import test_arena_scale as fixture

A, B, C, tx = fixture.A, fixture.B, fixture.C, fixture.tx
KEY = 'dummy_OFFLINE_8347'


def reply(i, result):
    return dict(jsonrpc='2.0', id=i, result=result)


def measured(reader_type):
    """Seed history with 21 transactions, followed by an over-limit 41-tx account."""
    items, receipts = [], {}
    for i in range(1, 62):
        src, dst = (C, A) if i <= 20 else (A, B) if i == 21 else (B, C)
        pair = {'from': src, 'to': dst}
        items.append(dict(pair, category='external', hash=tx(i), blockNum='0x64',
                          rawContract={'value': '0x64'}, uniqueId='opaque-' + str(i)))
        receipts[tx(i)] = dict(pair, transactionHash=tx(i), blockNumber='0x64', blockHash=tx(99),
                               transactionIndex=hex(i), gasUsed='0x2', effectiveGasPrice='0x3',
                               status='0x1', logs=[])
    methods = []

    def one(call):
        methods.append(call['method'])
        p = call['params'][0]
        if call['method'] == aa.TRANSFERS:
            direction = 'from' if 'fromAddress' in p else 'to'
            result = dict(transfers=[x for x in items if x[direction] == p[direction+'Address']])
        elif call['method'] == aa.RECEIPT:
            result = receipts[p]
        else:
            assert call['method'] == 'eth_getCode'
            result = '0x'
        return reply(call['id'], result)

    def send(payload, key):
        return [one(c) for c in reversed(payload)] if isinstance(payload, list) else one(payload)

    with tempfile.TemporaryDirectory() as tmp:
        reader = reader_type(tmp, retries=0)
        reader.gates['Alchemy'].interval = 0
        with patch.object(reader, '_send', side_effect=send) as transport:
            data = arena.capture_arena_slice('synthetic', A, [tx(1)], 100, '30m',
                                             index_fetch=reader.index, rpc_call=reader.rpc,
                                             workers=1, actions=('txlist',), max_txs_per_address=25,
                                             min_expand_wei=1)
        return data, transport.call_count, len(methods)


@patch.dict(os.environ, ALCHEMY_API_KEY=KEY)
class Batch(unittest.TestCase):
    def test_scope_and_conservation(self):
        data, http, methods = measured(aa.Alchemy)
        self.assertEqual((http, methods), (8, 27))
        self.assertEqual(data['crawlStats']['addressesStoppedHighActivity'], 1)
        self.assertEqual(data['crawlStats']['gasFeesPaidWei'], '126')
        self.assertEqual([t['txIndex'] for t in data['transfers']], list(range(1, 22)))
        report = dual.trace_dual(data, fixture.LABELS, haircut_mode='scaled')
        for method in report['methods'].values():
            self.assertTrue(method['conserved'])

    def test_partial_retry_unordered_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = aa.Alchemy(tmp, retries=1, rate=10000)
            with patch.object(r.gate, 'pause'), patch.object(r, '_send', side_effect=[
                    [reply(3, 'c'), dict(id=2, jsonrpc='2.0', error={'code': 429}),
                     dict(id=4, jsonrpc='2.0', error={'code': -32602})],
                    [reply(2, 'b'), reply(1, 'a')]]) as send:
                result = r.transactions(aa.RECEIPT, [tx(i) for i in (1, 2, 3, 4, 2)])
            self.assertEqual([v[0] for v in result.values()], ['a', 'b', 'c', None])
            self.assertEqual([x['id'] for x in send.call_args.args[0]], [1, 2])
            self.assertEqual((r.gate.calls, r.gate.cu, r.gate.methods.total()), (2, 120, 6))
            with patch.dict(os.environ, ALCHEMY_API_KEY='another_OFFLINE'):
                self.assertEqual(aa.Alchemy(tmp, offline=True).transactions(aa.RECEIPT, result), result)

    def test_invalid_envelopes_and_secrets(self):
        url = 'https://example.invalid/' + KEY
        for bad in ([reply(1, 1)]*2, [reply(True, 1)], [reply(3, 1)],
                    [reply(2, url)], RuntimeError(url)):
            with tempfile.TemporaryDirectory() as tmp:
                r = aa.Alchemy(tmp, retries=0)
                with patch.object(r, '_send', side_effect=[bad]):
                    results = r.transactions(aa.RECEIPT, [tx(1), tx(2)])
                self.assertTrue(all(v[1] == 'error' for v in results.values()))
                for path in Path(tmp).iterdir():
                    raw = gzip.decompress(path.read_bytes()).decode() + repr(results) + path.name
                    self.assertNotIn(KEY, raw)
                    self.assertNotIn('https://', raw)

    def test_limits_and_refusal(self):
        for options in (dict(index_budget=6), dict(cu_limit=120)):
            r = aa.Alchemy(**options)
            with patch.object(r, '_send') as send:
                r.transactions(aa.RECEIPT, [tx(i) for i in range(7)])
                send.assert_not_called()
            self.assertTrue(r.gate.refusal)
        r = aa.Alchemy()
        with patch.object(r, '_send', side_effect=HTTPError('', 429, '', {'Retry-After': '61'}, None)) as send:
            r.rpc('eth_chainId', [])
            r.rpc('eth_chainId', [])
            self.assertEqual(send.call_count, 1)
        self.assertEqual(r.gate.refusal, 'cooldown exceeds limit')

    def test_trace_singletons_and_rate(self):
        r = aa.Alchemy(rate=200)
        with patch.object(r, '_send', return_value=reply(1, [])) as send:
            r.transactions(aa.TRACE, [tx(1), tx(2), tx(1)])
            self.assertEqual(send.call_count, 2)
            self.assertTrue(all(isinstance(c.args[0], dict) for c in send.call_args_list))
        self.assertEqual(r.gate.cu, 80)
        self.assertEqual(r.gate.after - r.gate.window[-1][0], 200000000 - 10**10)

    def test_router_direction(self):
        f = fixture.EventEvidence()
        f.setUp()
        row = dict(f.edge, hash=tx(1), blockNumber=100, transactionIndex=4, value='100')
        transaction = dict(row, blockHash=tx(11), input='0x44bc937b', value='0x64')
        r = aa.Alchemy()
        with patch.object(r, 'required', return_value=transaction):
            self.assertEqual(r.direction(row, f.receipt), 'deposit-event')
            transaction['input'] = '0x574da717'
            self.assertEqual(r.direction(row, f.receipt), 'payout')
            transaction['input'] = '0x44bc937b'
            transaction['value'] = '0x61'
            self.assertEqual(r.direction(row, f.receipt), 'unresolved')
            transaction['value'] = '0x64'
            f.receipt['logs'] *= 2
            self.assertEqual(r.direction(row, f.receipt), 'unresolved')

    def test_opaque_id_cannot_replace_successful_ancestry(self):
        r = aa.Alchemy()
        item = {'hash': tx(1), 'from': A, 'to': B, 'category': 'internal',
                'blockNum': '0x64', 'uniqueId': 'internal:5.9', 'rawContract': {'value': '0x7'}}
        receipt = dict(transactionHash=tx(1), blockNumber='0x64', blockHash=tx(3),
                       transactionIndex='0x8', status='0x1')
        frame = dict(receipt, type='call', result={}, transactionPosition=8,
                     action={'from': A, 'to': B, 'callType': 'call', 'value': '0x7'})
        root, child = dict(frame, traceAddress=[]), dict(frame, traceAddress=[4])
        with patch.object(r, 'required', return_value=[root, child]) as lookup:
            self.assertEqual(r.normalize(item, receipt)['traceId'], '4')
            for traces in ([], [child], [dict(root, error='failed'), child],
                           [root, dict(child, transactionPosition=7)],
                           [root, child, dict(child, traceAddress=[5])]):
                lookup.return_value = traces
                with self.assertRaises(ValueError):
                    r.normalize(item, receipt)
            for invalid in (dict(receipt, status='0x0'), dict(receipt, transactionHash=tx(2))):
                with self.assertRaises(ValueError):
                    r.normalize(item, invalid)

    def test_circuit_and_chunk_bounds(self):
        for size in (19, 51):
            with self.assertRaises(ValueError):
                aa.Alchemy(batch_size=size)
        r = aa.Alchemy(rate=10000, interval_ms=10, retries=0)
        with patch.object(r, '_send', return_value={'id': 1, 'error': {'code': -32602}}) as send:
            for _ in range(6):
                r.rpc('eth_chainId', [])
            self.assertEqual(send.call_count, 5)
            self.assertEqual(r.gate.refusal, 'five consecutive provider failures')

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
        r = aa.Alchemy(require_traces=True)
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


@patch.dict(os.environ, ALCHEMY_API_KEY=KEY)
class Indexed(unittest.TestCase):
    def setUp(self):
        self.item = {'hash': tx(1), 'from': C, 'to': A, 'category': 'internal',
                     'blockNum': '0x64', 'uniqueId': tx(1) + ':internal:0_1',
                     'rawContract': {'value': '0x20000000000001'}}
        self.receipt = dict(transactionHash=tx(1), blockNumber='0x64', blockHash=tx(3),
                            transactionIndex='0x8', status='0x1', logs=[])

    def test_identity_and_reverts(self):
        reader = aa.Alchemy()
        normalize = reader.normalize
        first = normalize(self.item, self.receipt)
        self.assertNotIn('traceId', first)
        self.assertEqual(first, normalize(self.item, self.receipt))
        other = dict(self.item, uniqueId=tx(1) + ':internal:1')
        self.assertNotEqual(first['indexedLocation'], normalize(other, self.receipt)['indexedLocation'])
        for uid in (None, '', 12, 'internal:1', tx(2) + ':internal:1', tx(1) + ':internal: '):
            with self.assertRaises(ValueError):
                normalize(dict(self.item, uniqueId=uid), self.receipt)
        for change in (dict(reverted=True), dict(isError='1'), dict(error='revert'),
                       dict(transactionIndex='0x7'), dict(rawContract={'value': '0x0'})):
            with self.assertRaises(ValueError):
                normalize(dict(self.item, **change), self.receipt)
        for change in (dict(status='0x0'), dict(blockNumber='0x65'), dict(transactionHash=tx(2))):
            with self.assertRaises(ValueError):
                normalize(self.item, dict(self.receipt, **change))
        for key in ('transactionIndex', 'blockHash', 'status', 'transactionHash', 'blockNumber'):
            with self.assertRaises((KeyError, ValueError)):
                normalize(self.item, {k: v for k, v in self.receipt.items() if k != key})
        with patch.object(reader, 'required', return_value=self.receipt), self.assertRaises(ValueError):
            reader.resolve([self.item, dict(self.item, rawContract={'value': '0x1'})])

    def test_method_scope(self):
        for code in (-32601, 403):
            reader = aa.Alchemy(require_traces=True, retries=2)
            with patch.object(reader, '_send', side_effect=[
                    dict(id=1, error={'code': code}), reply(1, self.receipt)]) as send:
                with self.assertRaises(ValueError):
                    reader.normalize(self.item, self.receipt)
                reader.rpc(aa.TRACE, [tx(2)])
                result = reader.rpc(aa.RECEIPT, [tx(1)])
                self.assertEqual(send.call_count, 2 if code == -32601 else 1)
                self.assertEqual(result[1], 'complete' if code == -32601 else 'error')

    def test_indexed_entrypoint(self):
        import contextlib
        import io
        import json
        methods = []
        items = [self.item]

        def send(call, key):
            method = call['method']
            methods.append(method)
            if method == aa.TRANSFERS:
                query, = call['params']
                return reply(1, dict(transfers=items if 'toAddress' in query else []))
            return reply(1, {'eth_chainId': '0x1', aa.RECEIPT: self.receipt}[method])

        with tempfile.TemporaryDirectory() as tmp, patch.object(aa.Alchemy, '_send', side_effect=send), \
                contextlib.redirect_stdout(io.StringIO()), patch.dict(os.environ, ARENA_CU_RATE='10000'):
            out = Path(tmp) / 'slice.json'
            args = ['--source', 'alchemy', '--incident', 'synthetic', '--seed-address', A,
                    '--seed-tx', tx(1), '--seed-block', '100', '--window', '30m',
                    '--actions', 'txlistinternal', '--event-checks', '2', '--no-code-check',
                    '--out', str(out)]
            self.assertEqual(arena.main(args), 0)
            data = json.loads(out.read_text())
            self.assertEqual(data['seedVerification'][tx(1)]['indexedInternalMatches'], 1)
            self.assertTrue(data['seedTransfers'][0]['location'].startswith('alchemy-index:'))
            report = dual.trace_dual(data, fixture.LABELS, haircut_mode='scaled')
            self.assertEqual(report['seedPrincipalRaw'], '9007199254740993')
            self.assertTrue(report['conserved'])
            items.append(dict(self.item, uniqueId=tx(1) + ':internal:2'))
            with self.assertRaises(ValueError):
                arena.main(args)
            self.assertNotIn(aa.TRACE, methods)

    def test_ambiguous_nonseed_held(self):
        reader = aa.Alchemy(rate=10000)
        payments = [dict(self.item, hash=tx(2), uniqueId=tx(2) + ':internal:' + i,
                         **{'from': A, 'to': B}) for i in ('1', '2')]

        def send(call, key):
            if isinstance(call, list):
                return [send(c, key) for c in call]
            if call['method'] == aa.TRANSFERS:
                query, = call['params']
                return reply(1, dict(transfers=payments if 'fromAddress' in query else [self.item]))
            self.assertEqual(call['method'], aa.RECEIPT)
            h, = call['params']
            return reply(call['id'], dict(self.receipt, transactionHash=h,
                                 transactionIndex='0x8' if h == tx(1) else '0x9'))

        with patch.object(reader, '_send', side_effect=send):
            data = arena.capture_arena_slice('synthetic', A, [tx(1)], 100, '30m',
                                             index_fetch=reader.index, rpc_call=reader.rpc,
                                             actions=('txlistinternal',), max_addresses=1,
                                             check_code_hashes=False)
        self.assertEqual([t['tx'] for t in data['transfers']], [tx(1)])
        self.assertIn(A, data['unexpandedAccounts'])
        self.assertTrue(dual.trace_dual(data, fixture.LABELS, haircut_mode='scaled')['conserved'])

    def test_failure_allowlist(self):
        import json
        from tracer.arena_failure import summary
        bad = 'https://example.invalid/' + KEY + A
        record = dict(status=bad, error=bad, usage=dict(logicalAttempts=12, estimatedCU=bad,
                      batchAttempts=True), crawlStats=dict(transfersCount=-1, unservedCount=4))
        self.assertEqual(json.loads(summary(1, record)), dict(exitCode=1, failure='capture_error',
                                                              logicalAttempts=12, unservedCount=4))

"""Offline regression cases. Never use a real provider credential."""
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scanner.test_scanner import CLEAN_SOLIDITY
from tracer import autopilot as ap, arena_alchemy as aa
from tracer.test_dual_accounting import make_slice, addr, tx_hash

DUMMY = 'invented_TEST_9199'


@patch.dict(os.environ, ALCHEMY_API_KEY=DUMMY)
class Transport(unittest.TestCase):
    def test_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = aa.Alchemy(tmp, retries=0)
            with patch.object(obj, '_send', return_value={'error': {'message': DUMMY}}):
                result = obj.rpc('eth_chainId', [])
            self.assertEqual(result[1], 'error')
            self.assertNotIn(DUMMY, repr(result))
            path, = Path(tmp).iterdir()
            with gzip.open(path, 'rt') as stream:
                self.assertNotIn(DUMMY, path.name + stream.read())
            with self.assertRaises(ValueError):
                obj.rpc('eth_sendTransaction', [])

    def test_retry_and_refusal(self):
        obj = aa.Alchemy(retries=1)
        gate = obj.gates['Alchemy']
        gate.interval = 0
        with patch.object(gate, 'pause') as pause, patch.object(obj, '_send', side_effect=[
                HTTPError(DUMMY, 429, DUMMY, {'Retry-After': '3'}, None),
                HTTPError(DUMMY, 403, DUMMY, {}, None)]) as send:
            for _ in range(2):
                self.assertNotIn(DUMMY, repr(obj.rpc('eth_chainId', [])))
            self.assertEqual(send.call_count, 2)
            pause.assert_called_once_with(3)

    def test_pages_and_receipt(self):
        obj = aa.Alchemy()
        item = {'from': addr(1), 'to': addr(2), 'category': 'external', 'hash': tx_hash(1),
                'blockNum': '0xa', 'rawContract': {'value': '0x13'}}
        receipt = dict(transactionHash=tx_hash(1), blockHash=tx_hash(8), blockNumber='0xa', transactionIndex='0x5',
                       gasUsed='0x2', effectiveGasPrice='0x3', status='0x1',
                       **{'from': addr(1), 'to': addr(2)})
        with patch.object(obj, 'required', side_effect=[dict(transfers=[], pageKey='next'),
                          dict(transfers=[item]), receipt, dict(transfers=[])]) as req:
            rows, status, _ = obj.index('txlist', addr(1), 10, 20, 1, 100)
            self.assertEqual(status, 'complete')
            self.assertEqual(req.call_args_list[1].args[1][0]['pageKey'], 'next')
            row = aa.reads.rc._row_to_transfer('txlist', rows[0], 0)
            self.assertEqual((row['txIndex'], row['gasFeeWei'], row['raw']), (5, '6', '19'))
            self.assertEqual(aa.arena_events.router_operation(rows[0]), 'unresolved')

    def test_internal_requires_path(self):
        obj = aa.Alchemy(require_traces=True)
        item = {'from': addr(1), 'to': addr(2), 'category': 'internal', 'hash': tx_hash(1),
                'blockNum': '0xa', 'rawContract': {'value': '0x13'}}
        receipt = dict(transactionHash=tx_hash(1), blockHash=tx_hash(8), blockNumber='0xa',
                       transactionIndex='0x5', status='0x1')
        frame = dict(transactionHash=tx_hash(1), blockHash=tx_hash(8), blockNumber=10,
                     transactionPosition=5, type='call', result={},
                     action={'callType': 'call', 'from': addr(1), 'to': addr(2), 'value': '0x13'})
        traces = [dict(frame, traceAddress=[]), dict(frame, traceAddress=[7])]
        with patch.object(obj, 'required', side_effect=[receipt, traces, receipt, []]):
            self.assertEqual(obj.normalize(item)['traceId'], '7')
            with self.assertRaises(ValueError):
                obj.normalize(item)

    def test_checkpoint_and_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader = aa.Alchemy(tmp)
            with patch.object(reader, '_send', return_value={'id': 1, 'result': '0x1'}) as send:
                self.assertEqual(reader.rpc('eth_chainId', []), reader.rpc('eth_chainId', []))
                self.assertEqual(send.call_count, 1)
            file, = Path(tmp).iterdir()
            with gzip.open(file, 'rt') as stream:
                raw = stream.read()
            self.assertNotIn(DUMMY, raw)
            file.write_bytes(gzip.compress(raw.replace('0x1', '0x2').encode()))
            with self.assertRaises(ValueError):
                reader.rpc('eth_chainId', [])

    def test_smoke(self):
        block = hex(14442835)
        item = {'hash': tx_hash(1), 'category': 'internal', 'blockNum': block,
                'from': addr(1), 'to': aa.reads.rc.RONIN_EXPLOITER,
                'uniqueId': tx_hash(1) + ':internal:0', 'rawContract': {'value': '0x13'}}
        receipt = dict(transactionHash=tx_hash(1), blockHash=tx_hash(8), blockNumber=block,
                       transactionIndex='0x5', status='0x1')
        with patch.object(aa.Alchemy, '_send', side_effect=[
                {'id': 1, 'result': '0x1'}, {'id': 1, 'result': {'transfers': [item]}},
                [dict(jsonrpc='2.0', id=1, result=receipt)]]) as send:
            self.assertTrue(aa.smoke())
            self.assertEqual(send.call_count, 3)
            self.assertEqual(send.call_args.args[0][0]['method'], aa.RECEIPT)
        with patch.object(aa.Alchemy, '_send', side_effect=RuntimeError(DUMMY)):
            self.assertFalse(aa.smoke())


class Jobs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.work = self.root / 'private'

    def invoke(self, *args):
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            code = ap.main([*args, '--work-dir', str(self.work)])
        return code, log.getvalue()

    def test_private_and_overlap(self):
        for directory in [ap.ROOT, self.root]:
            with self.assertRaises(ValueError):
                ap.private(directory, self.work)

    def test_review(self):
        src = self.root / 'owner'
        src.mkdir()
        (src / 'local.sol').write_text(CLEAN_SOLIDITY)
        code, output = self.invoke('review-repo', '--authorized-owner-source', str(src))
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output)['privateDisclosureRequired'])
        self.assertNotIn('CleanVault', output)
        self.assertNotIn('local.sol', output)
        self.assertTrue((self.work / 'review.sarif').exists())
        self.assertIn('Defensive checklist', (self.work / 'draft.md').read_text())
        (src / 'local.sol').unlink()
        self.assertEqual(self.invoke('review-repo', '--authorized-owner-source', str(src))[0], 1)

    def test_child_failure(self):
        for message, code in [(b'Ethereum archive unavailable', 2), (b'failure', 1)]:
            with patch.object(ap, 'child', return_value=subprocess.CompletedProcess([], 2, b'', message)):
                result, log = self.invoke('investigate', '--case', 'ronin_full', '--source', 'routescan')
                self.assertEqual(result, code)
                self.assertIn('--source routescan', json.loads(log)['resume'])

    def test_exact(self):
        data = ap.arena_capture.rc._pin_slice(dict(make_slice(3, []), seedTotalsByAsset={'ETH': '3'}))
        report = ap.dual.trace_dual(data, ap.protocol_labels.build_independent_protocol_labels(),
                                    haircut_mode='scaled')
        ap.verify(data, report)
        report['methods']['fifo']['coverageGaps']['gas_fees']['totalRaw'] = '1/9999999999999999999'
        del report['reportSha256']
        report['reportSha256'] = ap.dual.sha256_hex(report)
        with self.assertRaises(ValueError):
            ap.verify(data, report)

    def test_partial_resume(self):
        name = 'ronin_full'
        account, tx, start, end = ap.CASES[name]

        def capture(module, args):
            data = make_slice(3, [], seed_to=account)
            data['seedTransfers'][0].update(tx=tx, block=start)
            data.update(seedAddress=account, seedTx=tx, incident=name, fromBlock=start,
                        cutoffBlock=end, seedVerification={tx: {'receiptOk': True}},
                        seedTotalsByAsset={'ETH': '3'}, unservedAccounts=[],
                        unexpandedAccounts=[addr(7)], crawlStats={'addressBudgetStops': 1})
            data = ap.arena_capture.rc._pin_slice(data)
            ap.save(self.work / 'slice.json', data)
            result = dict(sliceSha256=data['sliceSha256'], cachedReads={}, httpAttempts={},
                          providerStops={})
            return subprocess.CompletedProcess(args, 0, json.dumps(result).encode(), b'')

        with patch.object(ap, 'child', side_effect=capture):
            code, log = self.invoke('investigate', '--case', name, '--source', 'routescan')
            self.assertEqual(code, 2)
            first = json.loads(log)
            self.assertEqual(first['status'], 'partial_resumable')
            code, log = self.invoke('investigate', '--case', name, '--source', 'auto')
            self.assertEqual(first['reportSha256'], json.loads(log)['reportSha256'])
            self.assertEqual(self.invoke('investigate', '--case', name, '--source', 'alchemy')[0], 1)

    @patch.dict(os.environ, ALCHEMY_API_KEY=DUMMY)
    def test_capture_logs(self):
        import arena_alchemy
        args = ['--incident', 'test', '--seed-address', addr(1), '--seed-tx', tx_hash(1),
                '--window', '30m', '--source', 'alchemy', '--checkpoint-dir', str(self.work),
                '--out', str(self.root / 'slice.json')]
        log = io.StringIO()
        with patch.object(arena_alchemy.Alchemy, '_send', return_value={'error': {'message': DUMMY}}), \
                contextlib.redirect_stdout(log), contextlib.redirect_stderr(log), \
                self.assertRaises(SystemExit):
            ap.arena_capture.main(args)
        self.assertNotIn(DUMMY, log.getvalue())
        self.assertNotIn('Traceback', log.getvalue())

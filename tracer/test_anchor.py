"""Offline synthetic credit and state checks."""
import unittest
from copy import deepcopy
from unittest.mock import MagicMock, patch
from anchor import checked_credit, resolve_path, indexed, corroborated_balances
from batch import state
from discover import trace_seed
from fetch import Missing, compact
from flow import allocate_many
from normalize import Book, index_rows, row


def ident(n, width=40):
    return '0x' + format(n, f'0{width}x')


A, B, C, TOKEN = map(ident, range(1, 5))
HASH, BLOCK = ident(8, 64), ident(9, 64)


class TestCredit(unittest.TestCase):
    def setUp(self):
        self.tx = dict(hash=HASH, blockNumber='0xa', transactionIndex='0x2', blockHash=BLOCK,
                       value='0x0', to=B, **{'from': A})
        self.receipt = dict(transactionHash=HASH, transactionIndex='0x2', blockHash=BLOCK,
                            blockNumber='0xa', status='0x1', to=B, logs=[], gasUsed='0x4',
                            effectiveGasPrice='0x3', **{'from': A})
        self.header = dict(number=10, hash=BLOCK)
        self.rows = [self.action([], A, B, 0), self.action([0], B, C, 12)]
        self.transfer = dict(address=B, refundAddress=C, balance='0xc')
        self.index = dict(hash=HASH, blockNumber='10', to=C, type='selfdestruct', value='12',
                          traceId='51', isError='0', **{'from': B})

    def action(self, path, a, b, value):
        return dict(traceAddress=path, type='call', error=None, transactionHash=HASH, blockNumber=10,
                    transactionPosition=2, blockHash=BLOCK,
                    action=dict(to=b, value=hex(value), callType='call', **{'from':a}))

    def get(self):
        return resolve_path(self.tx, self.receipt, self.header, self.rows, C, 'dRPC', 1)

    def balance(self):
        self.rows[1].update(type='suicide', action=self.transfer)
        return self.get()

    def portal(self):
        tr = []
        for x in self.rows:
            a = x['action'].copy()
            a['type'] = a.pop('callType')
            tr.append(dict(action=a, type='call', traceAddress=x['traceAddress'], transactionIndex=2, error=None))
        return [dict(header=self.header, transactions=[dict(self.tx, status=1)], traces=tr)]

    def test_provider_absence(self):
        t = MagicMock(chain=42161)
        t.head.return_value = 200
        t.header.return_value = self.header
        t.rpc.side_effect = [self.tx, self.receipt, Missing('method unavailable'), 42161]
        with patch('anchor.portal', return_value=self.portal()):
            seed, rows = trace_seed(t, HASH, recipient=C)
        self.assertEqual(rows, [seed])
        self.assertEqual((t.seed_source, seed['execution']['receiptProvider']), ('SQD','dRPC'))
        self.assertEqual(seed['execution']['movementId'], f'42161/{HASH}/trace:0')
        self.assertEqual(seed['raw'], 12)

    def test_no_index_no_record(self):
        t = MagicMock(chain=1)
        t.rpc.return_value = 1
        t.head.return_value = 200
        t.header.return_value = self.header
        with patch('anchor.portal', side_effect=Missing('absent')), self.assertRaises(Missing):
            checked_credit(t, self.tx, self.receipt, [], C, 'dRPC')

    def test_network_and_age(self):
        t = MagicMock(chain=42161)
        for height, chain in [(74,42161),(200,1)]:
            t.head.return_value = height
            t.rpc.return_value = chain
            with self.assertRaises(ValueError):
                checked_credit(t, self.tx, self.receipt, self.rows, C, 'dRPC')

    def test_balance_projection(self):
        self.balance()
        self.rows[1]['action']['input'] = 'omit'
        self.rows = compact('trace_transaction', self.rows)
        self.assertNotIn('input', self.rows[1]['action'])
        self.assertEqual(self.get()['execution']['recordType'], 'suicide')
        self.rows[1]['type'] = 'selfdestruct'
        self.assertEqual(self.get()['raw'], 12)

    def test_index_is_not_path(self):
        seed = self.balance()
        other = corroborated_balances([self.index], [seed])
        b = Book()
        b.add([seed], 'dRPC')
        b.add(other, 'Routescan')
        x, = b.events()
        self.assertEqual((x['location'], x['raw'], x['confidence']), ('trace:0',12,'Confirmed'))
        self.assertEqual(x['sources']['Routescan'], 'index:51')
        self.assertEqual(list(index_rows([self.index], 'txlistinternal')), [])

    def test_index_duplicate_failed_conflict(self):
        seed = self.balance()
        for rows in [[self.index]*2, [dict(self.index,isError='1')], [dict(self.index,value='20')],
                     [dict(self.index,transactionIndex=1)], [dict(self.index,traceId=None)]]:
            self.assertEqual(corroborated_balances(rows, [seed]), [])

    def test_ambiguous_alias(self):
        self.balance()
        self.rows.append(self.action([1], B, C, 12))
        with self.assertRaises(ValueError):
            self.get()

    def test_duplicate_or_gapped(self):
        self.rows.append(deepcopy(self.rows[1]))
        for path in [[0], [5], [1, 2], [True], []]:
            self.rows[-1]['traceAddress'] = path
            with self.assertRaises(ValueError):
                self.get()

    def test_failed_parent(self):
        self.rows[1]['action']['to'] = A
        self.rows[1]['error'] = 'reverted'
        self.rows.append(self.action([0, 0], A, C, 123))
        with self.assertRaises(ValueError):
            self.get()

    def test_wrong_evidence(self):
        for obj, key, value in [(self.receipt,'status',0), (self.header,'hash',HASH),
                                (self.rows[0],'error','failed'), (self.rows[1],'error','failed'),
                                (self.rows[1],'transactionPosition',1), (self.rows[1],'blockNumber',11),
                                (self.rows[1],'transactionHash',BLOCK), (self.rows[1],'blockHash',HASH),
                                (self.rows[1]['action'],'value',0), (self.rows[1]['action'],'callType','delegatecall')]:
            old,obj[key] = obj[key],value
            with self.assertRaises(ValueError):
                self.get()
            obj[key] = old

    def test_no_self_credit_or_zero(self):
        self.balance()
        for key, value in [('balance',0),('balance',False),('address',C),('refundAddress',B)]:
            old,self.transfer[key] = self.transfer[key],value
            with self.assertRaises(ValueError):
                self.get()
            self.transfer[key] = old

    def test_portal_disagrees(self):
        blocks = self.portal()
        blocks[0]['transactions'][0]['hash'] = BLOCK
        with self.assertRaises(ValueError):
            indexed(self.tx, blocks)

    def test_joint_accounting(self):
        native = self.balance()
        token = row(HASH,10,2,'log',A,C,3,'log:7',asset=TOKEN)
        events = [row(ident(10,64),11,0,'outer',C,A,50,'outer'),
                  row(ident(11,64),12,0,'log',C,B,2,'log:1',asset=TOKEN)]
        x,y=allocate_many([native,token],events,{C},set())
        self.assertEqual([r['amount'] for r in x['flows']], [12])
        self.assertEqual([r['amount'] for r in y['flows']], [2])
        self.assertEqual(sum(r['raw'] for r in y['left']), 3)

    def test_unknown_state_never_zero(self):
        t=MagicMock(chain=42161)
        t.ask.side_effect=Missing('pruned')
        t.rpc.side_effect=Missing('pruned')
        result=state(t,[(C,10,10,30)])[C]
        for key in ['code','priorWei','nonceStart','nonceEnd']:
            self.assertIsNone(result[key])

    def test_backup_state_has_network_check(self):
        t=MagicMock(chain=42161)
        t.ask.side_effect=Missing('pruned')
        def rpc(k,*args,host='dRPC'):
            if host=='dRPC':raise Missing('pruned')
            return {'eth_chainId':42161, 'eth_getCode':False, 'eth_getBalance':0,
                    'eth_getTransactionCount':2}[k]
        t.rpc.side_effect=rpc
        result=state(t,[(C,10,10,30)])[C]
        self.assertEqual((result['code'],result['priorWei'],result['nonceEnd']), (False,0,2))

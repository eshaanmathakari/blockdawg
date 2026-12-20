"""Offline adapter and network isolation checks."""
import tempfile
import unittest
from unittest.mock import patch
from fetch import Tape,Missing
from networks import NETWORKS,hosts,render
from reporting import txlink
from live import stream,routes

class NetworkTests(unittest.TestCase):
    def test_matrix(self):
        self.assertEqual(set(NETWORKS),{1,56,137,42161,8453})
        self.assertEqual(len(set(n.dataset for n in NETWORKS.values())),5)
        self.assertEqual(len(set(hosts(i)['dRPC'] for i in NETWORKS)),5)

    def test_explorers(self):
        for i,n in NETWORKS.items():
            self.assertEqual(txlink('test',i),'[test](https://'+n.explorer+'/tx/test)')

    def test_denominations(self):
        for chain in (56,137,8453,42161):
            r=render(dict(asset='ETH',method='Fees consume ETH separately.',callAccounting=dict(note='')),chain)
            self.assertEqual(r['asset'],NETWORKS[chain].native)
            self.assertEqual(r['chainId'],chain)
            self.assertIn(NETWORKS[chain].native,r['method'])

    def test_history_url(self):
        for i,n in NETWORKS.items():
            with tempfile.TemporaryDirectory() as tmp:
                t=Tape(tmp,chain=i)
                self.assertIn('/evm/'+str(i)+'/',t.hosts['Routescan'])
                with patch.object(t,'ask',side_effect=([n.dataset],[{'header':{'number':15}}])) as ask:
                    self.assertEqual(len(list(stream(t,['0x'+'1'*40],15,15))),1)
                    self.assertEqual(ask.call_args.args[1],'/'+n.dataset+'/stream')

    def test_keyless_index_failure_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Tape(tmp,chain=56)
            with patch.object(t,'ask',return_value={'error':'unsupported network'}):
                with self.assertRaises(Missing):list(routes(t,'0x'+'1'*40,1,2,'txlist'))

    def test_no_ethereum_label_leak(self):
        from discover import run
        from test_tracer import seed
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run(Tape(tmp,chain=137),seed,[],2,hops=0)[3],{})

    def test_successful_index_seed_is_not_an_rpc_vote(self):
        from discover import trace_seed,Book
        from test_tracer import A,B
        h='0x'+'f'*64
        with tempfile.TemporaryDirectory() as tmp:
            t=Tape(tmp,chain=56)
            tx=dict(hash=h,transactionIndex=1,**{'from':A,'to':B},status=1,value='0x7')
            t.cache={'sample':dict(provider='SQD',payload=dict(transactions=[{}]),
                    value=[dict(header=dict(number=11),transactions=[tx])])}
            with patch.object(t,'head',return_value=300):
                s,rows=trace_seed(t,h,recipient=B)
                b=Book();b.add(rows,t.seed_source);b.add(rows,'SQD')
                self.assertEqual((s['raw'],b.events()[0]['confidence']),(7,'Probable'))
                tx['status']=0
                with self.assertRaises(Missing):trace_seed(t,h,recipient=B)

    def test_sample_only_with_history_and_matching_recipient(self):
        from discover import trace_seed
        from test_tracer import A,B
        h='0x'+'e'*64
        with tempfile.TemporaryDirectory() as tmp:
            t=Tape(tmp,chain=56)
            tx=dict(hash=h,transactionIndex=1,**{'from':A,'to':B},status=1,value='0x7')
            t.cache={'sample':dict(provider='SQD',payload=dict(transactions=[{}]),
                    value=[dict(header=dict(number=11),transactions=[tx])])}
            with patch.object(t,'head',return_value=75):
                with self.assertRaises(Missing):trace_seed(t,h,recipient=B)
            with patch.object(t,'head',return_value=76):
                with self.assertRaises(Missing):trace_seed(t,h,recipient=A)

    def test_address_seed_disagreement(self):
        from cli import resolve
        from test_tracer import A,seed,ETH
        class Args:tx=None;address=A;block=1;asset=ETH
        class Fake:
            def head(self):return 150
        with patch('cli.from_sqd'),patch('cli.read_index',side_effect=lambda t,b,*args:b.add([seed],'SQD')),patch('cli.trace_seed',return_value=(seed|dict(raw=888),[])):
            with self.assertRaisesRegex(ValueError,'disagree'):resolve(Fake(),Args())

    def test_zero_hop_index_sources(self):
        from discover import run
        from test_tracer import seed
        with tempfile.TemporaryDirectory() as tmp:
            t=Tape(tmp,chain=56)
            t.seed_index={'SQD':'outer'}
            b=run(t,seed,[seed],2,hops=0)[0]
            self.assertEqual(len(b.events()),1)
            self.assertEqual(b.events()[0]['confidence'],'Confirmed')

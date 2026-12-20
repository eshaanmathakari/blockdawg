import tempfile,unittest
from unittest.mock import patch
from discover import *
from reporting import make,markdown,WARNING

A,B,C,D,E,T=['0x'+str(i)*40 for i in range(1,7)]
def event(i,a,b,v,k=ETH,idx=0):
    return row('0x'+format(i,'064x'),i,idx,'outer' if k==ETH else 'log',a,b,v,'outer' if k==ETH else 'log:1',asset=k)|dict(confidence='Probable',sources={'Routescan':'x'},occurrence=1)
seed=event(1,E,A,1000)
def simulate(*e,depth=8,stop=(),fees=()):
    return allocate(seed,list(e),{A,B,C,D},set(stop),depth,fees)
def amount(r,a):
    return sum(x['basis'] for x in r['left'] if x['address']==a)
class Ledger(unittest.TestCase):
    def test_split(self):
        r=simulate(event(3,A,C,800),event(2,A,B,400))
        self.assertEqual((amount(r,B),amount(r,C)),(400,600))
    def test_merge(self):
        r=simulate(event(2,A,C,700),event(3,A,B,300),event(4,B,C,300),event(5,C,D,880))
        self.assertEqual((amount(r,C),amount(r,D)),(120,880))
        g=group_edges(r['flows'])[-1]
        self.assertEqual((g['total'],g['count'],len(g['hashes'])),(880,1,1))
    def test_cycle(self):
        r=simulate(event(2,A,B,1000),event(3,B,A,900),event(4,A,C,1000))
        self.assertEqual((amount(r,B),amount(r,C)),(100,900))
    def test_dust_floor_aggregates(self):
        r=simulate(event(2,A,B,6),event(3,A,B,6),event(4,A,D,2),stop=[D])
        self.assertEqual(frontier(r,{A},{D},seed,8,Fraction(1,100)),[B])
        self.assertEqual(amount(r,D),2)
    def test_hop_limit(self):
        r=simulate(event(2,A,B,300),event(3,B,C,300),depth=1)
        self.assertEqual(amount(r,B),300)
    def test_self_and_duplicate(self):
        b=Book();x=event(2,A,B,10,T)
        b.add([event(2,A,A,25),x,x],'SQD');b.add([x,x],'Routescan')
        self.assertEqual(len(b.events()),2)
        self.assertEqual(b.events()[1]['confidence'],'Confirmed')
    def test_prior_threshold(self):
        self.assertFalse(is_mixed(10,ETH,100))
        self.assertTrue(is_mixed(11,ETH,100))
        self.assertIsNone(is_mixed(11,T,100))
        self.assertIsNone(is_mixed(None,ETH,100))
    def test_mixed(self):
        r=simulate(event(2,E,A,1500),event(3,A,C,2100))
        self.assertEqual(r['unrelated'][A][ETH],1500)
        self.assertEqual(amount(r,C),1000)
        self.assertEqual(r['flows'][0]['lowerBound'],0)
    def test_swap(self):
        r=simulate(event(2,A,B,1000),event(2,B,A,200,T),event(3,A,C,90,T))
        self.assertEqual(amount(r,C),450);self.assertEqual(amount(r,A),550)
    def test_partial_swap(self):
        r=simulate(event(2,A,B,2000),event(2,B,A,400,T))
        self.assertEqual(r['left'][0]['raw'],200)
    def test_no_invented_swap(self):
        r=simulate(event(2,A,B,1000),event(2,C,A,200,T),event(3,A,D,200,T))
        self.assertEqual(amount(r,D),0)
    def test_no_asset_bleed(self):
        self.assertEqual(amount(simulate(event(2,A,B,40,T)),B),0)
    def test_prior_outflow(self):
        r=simulate(event(2,B,C,1000),event(3,A,B,1000))
        self.assertEqual(amount(r,C),0)
    def test_fee(self):
        r=simulate(event(3,A,C,1000),fees=[event(2,A,B,0)|dict(fee=21)])
        self.assertEqual((r['fees'],amount(r,C)),(21,979))
    def test_failures_and_nonce(self):
        b=Book();b.add([event(2,A,B,100)|dict(ok=False)],'dRPC')
        self.assertEqual(b.events(),[])
        self.assertTrue(completeness(b,A,dict(nonceStart=2,nonceEnd=3,code=False))['nonceMatch'])
        self.assertFalse(completeness(b,A,dict(nonceStart=2,nonceEnd=4,code=False))['nonceMatch'])
    def test_nonce_not_contract(self):
        self.assertFalse(completeness(Book(),A,dict(nonceStart=0,nonceEnd=0,code=True))['nonceMatch'])
    def test_reverted_ancestor(self):
        rs=[dict(traceAddress=[0],error='revert'),dict(traceAddress=[0,1],action=dict(callType='call',value='0x1',**{'from':A,'to':B}))]
        self.assertEqual(list(calls(rs,seed['tx'],2,0,True)),[])
    def test_out_of_order(self):
        self.assertEqual(simulate(event(3,A,B,100),event(2,A,C,950))['flows'][1]['amount'],50)
    def test_label_stops(self):
        r=simulate(event(2,A,B,1000),event(3,B,D,1000),stop=[B])
        self.assertEqual(amount(r,B),1000)
class Reading(unittest.TestCase):
    def test_short_stream(self):
        starts=[]
        class Fake:
            def ask(self,h,s=None,q=None):
                if not q:return ['ethereum-mainnet']
                starts.append(q['fromBlock'])
                return [dict(header=dict(number=q['fromBlock']+1))]
        self.assertEqual(len(list(stream(Fake(),[A,B],1,6))),3)
        self.assertEqual(starts,[1,3,5])
    def test_stall(self):
        class Fake:
            def ask(self,h,s=None,q=None):
                return [dict(header=dict(number=0))] if q else ['ethereum-mainnet']
        with self.assertRaises(Missing):list(stream(Fake(),[A],1,6))
    def test_replay_offline(self):
        with tempfile.TemporaryDirectory() as d,patch('fetch.http.build_opener') as net:
            with self.assertRaises(Missing):Tape(d).ask('SQD')
            net.assert_not_called()
    def test_retry_delay(self):
        self.assertEqual(delay('15',3),15);self.assertEqual(delay('1',3),8)
    def test_refusal(self):
        with tempfile.TemporaryDirectory() as d,patch('fetch.http.build_opener') as net:
            resp=net.return_value.open.return_value
            resp.code=403;resp.read.return_value=b'';resp.headers={}
            t=Tape(d,True)
            for s in ('','/something'):
                with self.assertRaises(Missing):t.ask('SQD',s)
            self.assertEqual(t.calls,1)
    def test_five_retries(self):
        with tempfile.TemporaryDirectory() as d,patch('fetch.http.build_opener') as net,patch('fetch.time.sleep'):
            resp=net.return_value.open.return_value
            resp.code=529;resp.read.return_value=b'';resp.headers={'Retry-After':'10'}
            t=Tape(d,True)
            with self.assertRaises(Missing):t.ask('SQD')
            self.assertEqual(t.calls,6)
    def test_address_select(self):
        from cli import resolve
        class Args:tx=None;address=A;block=1;asset=ETH
        class Fake:
            def head(self):return 150
        with patch('cli.from_sqd'),patch('cli.read_index',side_effect=lambda t,b,*args:b.add([seed],'SQD')),patch('cli.trace_seed',return_value=(seed,[])):
            self.assertEqual(resolve(Fake(),Args())[0],seed)

from fractions import Fraction
from unittest import TestCase
from unittest.mock import patch
from types import SimpleNamespace

from flow import allocate_many,incident_frontier
from test_tracer import A,B,C,D,E,T,event,amount
from credit_records import policy,select,checked
from incident_run import combine,debit_window

X=event(1,E,A,100)
Y=event(3,E,A,50)


def apply(*moves,seeds=(X,Y),fees=()):
    return allocate_many(seeds,moves,{A,B,C,D},set(),8,fees,incident=True)


def spec(m):
    return dict(tx=m['tx'],block=m['block'],index=m['index'],raw=str(m['raw']),kind=m['kind'],
                recipient=m['to'],sender=m['from'],asset=m['asset'],location=m['location'],
                support='published transaction',source='https://example.org/data')


class Incident(TestCase):
    def test_chronology(self):
        a,b=apply(event(2,A,B,120),event(4,A,C,60))
        self.assertEqual((amount(a,B),amount(b,C)),(100,50))
        self.assertFalse(amount(b,B))

    def test_same_block(self):
        y=dict(Y,block=1,index=2)
        x,b=apply(dict(event(2,A,C,120),block=1,index=1),y,seeds=(X,y))
        self.assertEqual((amount(x,C),amount(b,A)),(100,50))

    def test_fee_once_across_lots(self):
        a,b=apply(event(4,A,B,90),fees=[dict(event(4,A,B,90),fee=15)])
        self.assertEqual((a['fees'],b['fees'],amount(b,A)),(10,5,45))

    def test_duplicate_and_ambiguous(self):
        for y in (X,dict(Y,block=1),dict(Y,index=None),dict(Y,ok=False)):
            with self.assertRaises(ValueError):apply(seeds=(X,y))
        for m in (dict(event(4,A,C,1),block=3),dict(event(4,A,C,1),block=1,index=None)):
            with self.assertRaises(ValueError):apply(m)

    def test_no_reseed(self):
        later=event(3,B,C,50)
        with self.assertRaises(ValueError):apply(event(2,A,B,50),seeds=(X,later))

    def test_no_reseed_conversion(self):
        later=event(3,B,A,50,T)
        with self.assertRaises(ValueError):apply(event(3,A,B,100),later,seeds=(X,later))

    def test_aggregate_floor(self):
        # Neither 7-unit path alone reaches a 14-unit threshold.
        y=event(3,E,C,40)
        rs=apply(event(2,A,B,7),event(4,C,B,7),seeds=(X,y))
        self.assertEqual(incident_frontier([X,y],rs,{A,C},set(),8,Fraction(1,10)),[B])
        self.assertFalse(incident_frontier([X,y],rs,{A,C},set(),8,Fraction(11,100)))

    def test_no_cross_asset_floor(self):
        y=event(3,E,C,100,T)
        rs=apply(event(2,A,B,7),event(4,C,B,7,T),seeds=(X,y))
        self.assertFalse(incident_frontier([X,y],rs,{A,C},set(),8,Fraction(1,10)))

    def test_split_joint_capacity(self):
        allocations=apply(event(4,A,B,120))
        r=combine([X,Y],allocations,{},1)
        self.assertEqual((r['edges'][0]['count'],r['edges'][0]['total']),(1,120))
        self.assertEqual([x['amount'] for x in r['movements']],[100,20])
        allocations[1]['flows'][0]['amount']+=1
        with self.assertRaises(ValueError):combine([X,Y],allocations,{},1)

    def test_merge_cycle(self):
        a,b=apply(event(2,A,B,60),event(4,A,B,90),event(5,B,A,150),event(6,A,C,200))
        self.assertEqual((amount(a,C),amount(b,C)),(100,50))

    def test_multi_asset(self):
        y=event(3,E,A,900,T)
        a,b=apply(event(4,A,B,150),event(5,A,C,300,T),seeds=(X,y))
        r=combine([X,y],[a,b],{B:{}},1)
        self.assertEqual(len(r['byAsset']),2)
        self.assertEqual(r['byAsset'][T]['labelledBasis'],0)
        self.assertEqual(r['byAsset']['ETH']['labelledBasis'],100)

    def test_manifest(self):
        d=dict(chainId=1,version='incident-credits/1',credits=[spec(Y),spec(X)],cutoff=4)
        self.assertEqual(policy(d,1)[0],spec(X))
        for changes in (dict(cutoff=2),dict(chainId=56),dict(credits=[spec(Y)]*2),
                        dict(credits=[dict(spec(X),source='')]),dict(credits=[])):
            with self.assertRaises(ValueError):policy(d|changes,1)

    def test_missing_or_duplicate(self):
        for rows in ([],[X,X],[dict(X,ok=False)],[dict(X,raw=1)]):
            with self.assertRaises(ValueError):select(rows,spec(X))

    def test_paired_debit(self):
        m=event(1,A,E,1000,T)
        d=dict(spec(X),pairedDebit=dict(asset=T,raw='1000',location='log:1'))
        self.assertEqual(select([X,m],d),X)
        for rows in ([X],[X,m,m],[X,dict(m,raw=999)]):
            with self.assertRaises(ValueError):select(rows,d)

    def test_no_log_gaps(self):
        with self.assertRaises(ValueError):
            debit_window(SimpleNamespace(live=False,cache={}),[event(1,E,A,100,T)],8)

    def test_missing_second_provider(self):
        with patch('credit_records.canonical',return_value=({}, {}, {}, [])),patch('credit_records.rpc_rows',return_value=[dict(X)]):
            with self.assertRaisesRegex(ValueError,'corroborating'):
                checked(SimpleNamespace(live=False,cache={}),spec(X))

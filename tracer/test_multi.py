"""Offline checks for joint accounting, validation and private replay."""
import json
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from unittest.mock import patch

from flow import allocate_many,frontier
from multi import assets_for,check_allocations,trace_many
from normalize import ETH,Book
from test_tracer import A,B,C,D,E,T,event,amount

U='0x'+'a'*40
X=event(1,E,A,100,ETH)
Y=event(1,E,A,200,T)
def apply(*moves,seeds=(X,Y),fees=(),hops=8):
    return allocate_many(seeds,moves,{A,B,C,D},set(),hops,fees)

class MultipleCredits(unittest.TestCase):
    def test_sorted_distinct_assets(self):
        self.assertEqual(assets_for(1,[U,T,'eth']),sorted([U,T,ETH]))
        for seq in ([U,U.upper()],['ETH','eth'],['USDC',U]):
            with self.assertRaises(ValueError):assets_for(1,seq)

    def test_duplicate_or_wrong_scope(self):
        for s in (X,Y|dict(block=2),Y|dict(to=B),Y|dict(ok=False),
                  Y|dict(raw=0),Y|dict(index=None),Y|dict(tx=event(5,E,A,1)['tx'])):
            with self.assertRaises(ValueError):apply(seeds=[X,s])

    def test_two_credits_one_transaction(self):
        x,y=apply(event(2,A,B,160),event(3,A,C,45,T))
        self.assertEqual((amount(x,B),amount(y,C),amount(y,A)),(100,45,155))
        self.assertEqual((amount(x,C),amount(y,B)),(0,0))

    def test_activation_in_block(self):
        later=event(2,E,A,200,T,idx=3)|dict(block=1)
        before=event(3,A,C,50,T,idx=2)|dict(block=1)
        after=event(4,A,C,70,T,idx=4)|dict(block=1)
        x,y=apply(before,after,later,seeds=[X,later])
        self.assertEqual((amount(y,C),amount(y,A)),(70,130))
        self.assertFalse(x['flows'])

    def test_cannot_reseed_converted_principal(self):
        later=event(2,B,A,200,T,idx=3)|dict(block=1)
        debit=event(2,A,B,100,idx=3)|dict(block=1)
        with self.assertRaisesRegex(ValueError,'earlier traced'):
            apply(debit,later,seeds=[X,later])

    def test_convergent_swap_fifo_no_shared_debit_twice(self):
        x,y=apply(event(2,A,B,100),event(2,B,A,80,T),event(3,A,C,240,T))
        self.assertEqual((amount(x,C),amount(y,C),amount(x,A)),(50,200,50))
        self.assertEqual(sum(f['amount'] for r in (x,y) for f in r['flows'] if f['to']==C),240)

    def test_convergent_conversion_rounding(self):
        x,y=apply(event(2,A,B,100),event(2,B,A,80,T),
                  event(3,A,B,280,T),event(3,B,A,11,U),event(4,A,D,11,U))
        self.assertEqual((amount(x,D),amount(y,D)),(100,200))
        self.assertEqual(sum(e['raw'] for r in [x,y] for e in r['left']),11)

    def test_common_fee_consumed_once(self):
        x,y=apply(event(2,A,B,200,T),event(2,B,A,100),fees=[event(3,A,D,0)|dict(fee=125)])
        self.assertEqual((x['fees'],y['fees']),(100,50))
        self.assertEqual((amount(x,A),amount(y,A)),(0,150))

    def test_unrelated_asset_credit_separate(self):
        x,y=apply(event(2,D,A,1000,T),event(3,A,B,600,T))
        self.assertEqual((amount(x,A),amount(y,B)),(100,200))
        self.assertEqual(y['unrelated'][A][T],1000)

    def test_dust_threshold_in_native_units(self):
        x,y=apply(event(2,A,B,9),event(3,A,C,10,T),event(4,A,C,10,T))
        self.assertEqual(frontier(x,{A},set(),X,8,Fraction(1,10)),[])
        self.assertEqual(frontier(y,{A},set(),Y,8,Fraction(1,10)),[C])

    def test_conflicting_transfer_excluded_for_all_seeds(self):
        moves=[event(2,A,B,100),event(3,A,D,40,T)]
        b=Book();b.add(moves,'SQD')
        runs=[[b,allocation,{}, {}, {}, {A},[]] for allocation in apply(*moves)]
        def dispute(t,seed,book,alloc):
            for f in alloc['flows']:
                if f['to']==B:f['confidence']='Disputed'
            return len(alloc['flows'])
        with patch('multi.annotate',side_effect=dispute):
            check_allocations(None,[X,Y],runs,8)
        self.assertEqual((amount(runs[0][1],A),amount(runs[1][1],D)),(100,40))

    def test_invariant_over_split_merge_and_cycle(self):
        for requested in range(401):
            x,y=apply(event(2,A,B,100),event(2,B,A,80,T),event(3,A,C,requested,T),
                      event(4,C,A,210,T),event(5,A,D,400,T))
            for s,r in zip([X,Y],[x,y]):
                self.assertEqual(sum(z['basis'] for z in r['left'])+r['fees'],s['raw'])
            self.assertEqual(sum(z['raw'] for r in [x,y] for z in r['left']),280)
            for h in {f['tx'] for r in (x,y) for f in r['flows']}:
                fs=[f for r in (x,y) for f in r['flows'] if f['tx']==h]
                self.assertLessEqual(sum(f['amount'] for f in fs),fs[0]['raw'])


    def test_joint_receipts_keep_origin_and_currency(self):
        class Trace:
            calls=4
            counts={'dRPC':4}
            chain=1
            seed_source='dRPC'
            def head(self):return 120
        class Args:
            history_only=index_fallback=False
            tx=X['tx'];recipient=A;through=3;days=1;chain=1
            hops=8;floor=Fraction(1,1000);budget=5000;reason=None
        def resolve(t,args):
            t.seed_index={'SQD':'outer' if args.asset==ETH else 'log:1'}
            return (X if args.asset==ETH else Y),[X,Y]
        stop={A:dict(code=True,priorWei=0,firstBlock=1,nonceStart=None,nonceEnd=None)}
        with tempfile.TemporaryDirectory() as tmp,patch('discover.state',return_value=stop):
            a=Args();a.out=Path(tmp)/'result'
            # The synthetic receiver has no label. Never require a local
            # production map, a network fetch or a private fixture.
            (Path(tmp)/'labels.json').write_text('{}')
            with patch('discover.__file__',str(Path(tmp)/'discover.py')):
                trace_many(Trace(),a,[ETH,T],resolve)
            p=json.loads((a.out/'portfolio.json').read_text())
            self.assertEqual((p['addressCount'],p['callAccounting']['total']),(1,4))
            for meta,r,seed in zip(p['assets'],p['traces'],(X,Y)):
                self.assertEqual(r,json.loads((a.out/meta['report']).read_text()))
                self.assertEqual(meta['confidence'],'Confirmed')
                self.assertEqual(meta['raw'],str(seed['raw']))
                self.assertEqual(meta['asset'],seed['asset'])
                self.assertEqual(len(r['endpoints']),1)
                self.assertEqual(r['endpoints'][0]['ending'],'unresolved contract')

    def test_missing_second_credit_no_partial_success(self):
        class Args:
            history_only=index_fallback=False
            tx=X['tx'];recipient=A
        class Trace:
            seed_source='dRPC'
        def resolve(t,a):
            if a.asset==T:raise ValueError('missing second credit')
            return X,[X]
        with tempfile.TemporaryDirectory() as tmp:
            a=Args();a.out=Path(tmp)/'absent'
            with self.assertRaisesRegex(ValueError,'missing second'):
                trace_many(Trace(),a,[ETH,T],resolve)
            self.assertFalse(a.out.exists())

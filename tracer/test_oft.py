from copy import deepcopy
import tempfile
import unittest
from unittest.mock import patch

import oft
from oft_records import SENT, EventTape, candidates, events

def hexid(n, width=64):
    return '0x'+format(n, '0'+str(width)+'x')

def frame(path, src, dst, amount):
    return dict(type='call', transactionIndex=1, error=None, traceAddress=path,
                action={'from':src,'to':dst,'value':amount,'type':'call'})

class NativeEntry(unittest.TestCase):
    def setUp(self):
        a,b,c,d = [hexid(n,40) for n in range(1,5)]
        self.p=dict(address=b, messaging=c, chainId=1, fromBlock=1, throughBlock=200,
                    asset='ETH', source='https://example.org/pool')
        common={'from':a,'to':b,'blockHash':hexid(80),'blockNumber':80,'transactionIndex':1}
        self.tx=dict(common,hash=hexid(100),value=105)
        self.log=dict(address=b,topics=[SENT,hexid(4),hexid(1)],transactionHash=hexid(100),
                      transactionIndex=1,logIndex=0,blockHash=hexid(80),blockNumber=80,
                      removed=False,data=hexid(9)+hexid(100)[2:]+hexid(98)[2:])
        self.rc=dict(common,transactionHash=hexid(100),events=[self.log],status=1,
                     gasUsed=3,effectiveGasPrice=2)
        self.header=dict(number=80,hash=hexid(80),timestamp=1000)
        self.tree=[frame([],a,b,105),frame([0],b,c,5),frame([0,0],c,d,5)]
        self.b=dict(header=self.header.copy(),logs=[deepcopy(self.log)],traces=self.tree,
                    transactions=[dict(self.tx,gasUsed=3,effectiveGasPrice=2,status=1)])
        self.m=dict(common,tx=hexid(100),index=1,block=80,asset='ETH',raw='105',fee=6,amount='70',
                    basis='70',confidence='Confirmed',kind='outer',location='outer',ok=True)
        self.r=dict(chainId=1,cutoff=200,movements=[self.m])
        self.d={}
        self.data=(self.tx,self.rc,self.header,self.b)

    def classify(self):
        return oft.classify(self.r['movements'],self.p,self.data,self.d)

    def reject(self):
        with self.assertRaises(ValueError):
            self.classify()

    def test_partial_and_nested(self):
        e=self.classify()
        self.assertEqual((e['location'],e['allocated'],e['raw'],e['confidence']),('log:0','70','100','Confirmed'))
        self.assertEqual((self.d['feeFirst'], self.d['messagingForwarded'], self.d['gas']),('65','5','6'))
        self.assertEqual(self.d['nested'][0]['location'],'trace:0.0')
        self.assertNotIn('destination',e)

    def test_two_lots_account_once(self):
        self.r['movements'].append(dict(self.m,amount='35',basis='35'))
        self.assertEqual(self.classify()['allocated'],'100')
        self.assertEqual(self.d['messagingAllocated'],'5')
        self.r['movements'].append(self.m)
        self.reject()

    def test_zero_fee(self):
        self.tx['value']=self.b['transactions'][0]['value']=self.tree[0]['action']['value']=100
        self.m['raw']='100'
        self.tree[1:]=[]
        self.assertEqual(self.classify()['allocated'],'70')
        self.assertEqual(self.d['direct'],[])

    def test_unknown_event(self):
        self.rc['events']=[]
        self.reject()

    def test_duplicate_log(self):
        self.b['logs'].append(deepcopy(self.log))
        self.reject()
        self.rc['events'].append(self.log)
        self.reject()

    def test_failed_receipt(self):
        self.rc['status']=0
        self.reject()

    def test_failed_parent(self):
        self.tree[1]['error']='failed'
        self.reject()

    def test_removed_or_wrong_identity(self):
        for k,v in [('removed',True),('removed',None),('logIndex',1),('address',hexid(4,40)),
                    ('transactionHash',hexid(2)),('blockHash',hexid(3)),('transactionIndex',2)]:
            with self.subTest(key=k):
                self.rc['events']=[dict(self.log,**{k:v})]
                self.reject()

    def test_abi_and_sender(self):
        for words in [(0,100,98),(2**32,100,98),(1,0,0),(1,110,90),(1,100)]:
            log=dict(self.log,data='0x'+''.join(hexid(n)[2:] for n in words))
            self.rc['events']=self.b['logs']=[log]
            self.reject()
        self.log['topics'][2]=hexid(3)
        self.rc['events']=self.b['logs']=[self.log]
        self.reject()

    def test_reorg(self):
        self.b['header']['hash']=hexid(8)
        self.reject()

    def test_disagreement(self):
        self.b['logs'][0]['data']=hexid(8)+self.log['data'][66:]
        self.reject()

    def test_fee_evidence_required(self):
        del self.tree[1:]
        self.reject()

    def test_wrong_fee(self):
        self.tree[1]['action']['value']=4
        self.reject()

    def test_competing_payment(self):
        self.tree.append(frame([1],self.p['address'],hexid(8,40),1))
        self.reject()

    def test_payer_return(self):
        self.tree[2]['action']['to']=self.tx['from']
        self.reject()
        self.assertEqual(self.d['payerReturns'][0]['raw'],'5')

    def test_malformed_tree(self):
        self.tree[2]['traceAddress']=[0,1]
        self.reject()
        self.tree[2]['traceAddress']=[0]
        self.reject()

    def test_lookalikes(self):
        for k,v in [('kind','internal'),('asset','token'),('ok',False),('to',hexid(4,40)),('block',201)]:
            self.assertFalse(candidates(dict(self.r,movements=[dict(self.m,**{k:v})]),self.p))
        self.assertEqual(events([dict(self.log,topics=[hexid(8)])]),[])

    def test_missing_tape(self):
        with tempfile.TemporaryDirectory() as folder, patch('oft.registry',return_value=self.p):
            oft.review(self.r,'policy',folder)
            self.assertEqual(self.r['terminalEvents'],[])
            self.assertEqual(self.r['nativeBridgeReview']['abstained'],1)

    def test_repeated_guid(self):
        other=deepcopy(self.data)
        h=hexid(101)
        other[0]['hash']=other[1]['transactionHash']=other[1]['events'][0]['transactionHash']=h
        other[3]['transactions'][0]['hash']=other[3]['logs'][0]['transactionHash']=h
        self.r['movements'].append(dict(self.m,tx=h))
        with tempfile.TemporaryDirectory() as folder, patch('oft.registry',return_value=self.p), \
                patch('oft.read',side_effect=[self.data,other]):
            oft.review(self.r,'policy',folder)
            self.assertEqual(self.r['terminalEvents'],[])
            self.assertEqual([d['reason'] for d in self.r['nativeBridgeReview']['transactions']],
                             ['repeated event GUID']*2)

    def test_foreign_nested(self):
        self.tree[-1]['action']['from']=hexid(6,40)
        self.reject()

    def test_duplicate_partial(self):
        self.m['amount']='25'
        self.r['movements'].append(dict(self.m))
        self.reject()

    def test_batch_duplicate(self):
        self.assertEqual(EventTape.projection('dRPC',[{'id':1}],b'[{"id":1},{"id":1}]'),[])

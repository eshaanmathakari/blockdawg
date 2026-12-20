import unittest
from networks import hosts
from recovery_benchmark import VERSION, recover, breakdown


class Recovery(unittest.TestCase):
    def setUp(self):
        self.r=dict(chain=56,case='sample',block=7,blockHash='0x'+'1'*64,index=3,
                    sender='0x'+'1'*40,to='0x'+'2'*40,tx='0x'+'3'*64,
                    asset='BNB',location='outer',raw=str(2**80+1),provider='source',
                    source='https://example.org/note',tier='published-return',success=True,date='2025-01-01')
        self.panel=dict(version=VERSION,references=[self.r])
        self.obs=dict(self.r,provider='secondary')

    def test_copy_with_distinct_evidence(self):
        self.assertEqual(recover(self.panel,[self.obs])['recovered']['numerator'],'1')

    def test_empty(self):
        self.assertEqual(recover(self.panel,[])['recovered']['numerator'],'0')

    def test_duplicate(self):
        self.assertEqual(recover(self.panel,[self.obs]*2)['rows'][0]['outcome'],'ambiguous')
        self.panel['references']*=2
        with self.assertRaises(ValueError):recover(self.panel,[])

    def test_disagreements(self):
        for k,v in dict(chain=1,block=8,blockHash='0x'+'c'*64,index=4,sender='0x'+'4'*40,
                        to='0x'+'d'*40,tx='0x'+'6'*64,asset='ETH',location='log:0',raw=str(2**80),
                        provider='SOURCE ',success=False).items():
            with self.subTest(field=k):
                self.assertEqual(recover(self.panel,[dict(self.obs,**{k:v})])['recovered']['numerator'],'0')

    def test_empty_denominator(self):
        with self.assertRaises(ValueError):
            recover(dict(self.panel,references=[]),[])

    def test_unsupported(self):
        for k,v in dict(tier='address',success=False,source='',raw='0',location='unknown').items():
            with self.assertRaises(ValueError):
                recover(dict(self.panel,references=[dict(self.r,**{k:v})]),[])

    def test_shortfall(self):
        row=dict(self.r,chainId=1,asset='ETH',outcome='partial',raw='5',credited='2')
        rows=[row,dict(row,location='log:1',credited='0',outcome='no allocation')]
        d,=breakdown(rows)
        self.assertEqual(d['uncredited'],'8')
        self.assertEqual(d['deficitByOutcome'],{'partial':'3','no allocation':'5'})
        self.assertEqual(d['exactEvents']['fraction'],'1/2')
        self.assertEqual(d['material']['fraction'],'1/5')

    def test_separation(self):
        r=dict(self.r,chainId=1,asset='ETH',outcome='full',credited=self.r['raw'])
        self.assertEqual(len(breakdown([r,dict(r,chainId=2),dict(r,asset='0x'+'9'*40,location='log:2')])),3)
        with self.assertRaises(ValueError):breakdown([r,r])
        with self.assertRaises(ValueError):breakdown([dict(r,credited='1')])

    def test_bsc_endpoint_scoped(self):
        self.assertEqual(hosts(56)['BSC'],'https://bsc-dataseed.bnbchain.org')
        self.assertNotIn('BSC',hosts(1))

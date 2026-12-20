"""One-shot screening checks. No requests."""
import unittest
from feed import project_feed,screen,SOURCE

def candidate(name='example',chain='Ethereum',amount='1000000',date=1,**kwargs):
    return dict(name=name,chain=chain,amount=amount,date=date,**kwargs)

class Screening(unittest.TestCase):
    def read(self,*rows):
        return screen(project_feed(list(rows)),100)

    def test_threshold(self):
        self.assertEqual([r['usd'] for r in self.read(candidate(),candidate(amount='999999.9999'))],['1000000'])

    def test_supported_chains(self):
        found=self.read(candidate(chain=['Tron','BNB Chain','BSC','ETH','Arbitrum One','Polygon PoS','Base']),candidate(chain='Tron'))
        self.assertEqual([r['supportedChainIds'] for r in found],[[1,56,137,8453,42161]])

    def test_dated_and_ordered(self):
        found=self.read(candidate('first'),candidate('future',date=101),candidate('other',date=4),candidate('last',date=4))
        self.assertEqual([r['project'] for r in found],['other','last','first'])

    def test_bad_rows(self):
        self.assertFalse(self.read(None,{},candidate(amount=None),candidate(amount='NaN'),candidate(amount='Inf'),
                                   candidate(date='bad'),candidate(date=0),candidate(chain=None)))
        with self.assertRaises(ValueError):project_feed({'error':'missing'})

    def test_exact_duplicate(self):
        self.assertEqual(len(self.read(candidate(),candidate(),candidate(chain='Base'))),2)

    def test_projection(self):
        row=self.read(candidate(name='@untrusted',txHash='unsafe',description='private text',source='https://invalid/'))[0]
        self.assertTrue(row['seedField'])
        self.assertEqual(row['source'],SOURCE)
        for word in ('@','unsafe','private','invalid'):self.assertNotIn(word,str(row))

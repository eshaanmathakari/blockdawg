"""Historical, non-incident, one-hop native transfer smoke. Never count as theft coverage."""
import argparse,subprocess,sys
from live import *
from reporting import write,WARNING

def rpc_sample(t,start):
    # If the historical index is unavailable, confirm both external receipts.
    credits={}
    for n in range(start,start+128,3):
        req=[dict(id=i+1,jsonrpc='2.0',method='eth_getBlockByNumber',params=[hex(n+i),True])
             for i in range(min(3,start+128-n))]
        result=t.ask('dRPC','',req)
        if not isinstance(result,list):raise Missing('RPC sample unavailable')
        for b in result:
            if not b or 'transactions' not in b:raise Missing('incomplete block')
            for r in b['transactions']:
                if not r.get('to') or r['to']==r['from']:continue
                if r['from'] in credits and r['to']!=credits[r['from']]['from']:
                    earlier=credits[r['from']]
                    pair=[t.rpc('eth_getTransactionReceipt',x['hash']) for x in [earlier,r]]
                    if all(number(x['status'])==1 for x in pair):
                        return dict(notice=WARNING,chain=t.chain,kind='network smoke only',seed=earlier['hash'],
                            recipient=r['from'],start=number(earlier['blockNumber']),through=number(r['blockNumber']),
                            observed=r['hash'],selection='dRPC')
                credits[r['to']]=r
    raise Missing('no onward pair in RPC sample')

def select(t):
    start=t.net.sample
    if number(t.rpc('eth_chainId'))!=t.chain or t.head()-start<1000:
        raise ValueError('wrong network or sample too recent')
    try:
        if t.net.dataset not in str(t.ask('SQD')):raise Missing('dataset unavailable')
        return indexed_sample(t,start)
    except Missing as exc:
        print('Historical sample fallback',exc,flush=True)
        return rpc_sample(t,start)

def indexed_sample(t,start):
    incoming={}
    # Choose a public two-transfer sequence without any hard-coded transaction or account.
    # No inputs, signatures, entity labels, token calls or attribution are collected.
    through=start+127
    while start<=through:
        q=dict(type='evm',fromBlock=start,toBlock=through,transactions=[{}],
               fields=dict(block=fields('number hash'),
                           transaction=fields('transactionIndex hash from to value status')))
        blocks=t.ask('SQD','/'+t.net.dataset+'/stream',q)
        if not blocks:raise Missing('empty sample')
        for b in blocks:
            n=b['header']['number']
            if not start<=n<=through:raise Missing('sample stalled')
            start=n+1
            for r in b.get('transactions',[]):
                if not r.get('to') or r['to']==r['from'] or number(r.get('status',0))!=1 or number(r['value'])<=0:continue
                if r['from'] in incoming and r['to']!=incoming[r['from']]['from']:
                    earlier=incoming[r['from']]
                    return dict(notice=WARNING,chain=t.chain,kind='network smoke only',seed=earlier['hash'],
                                recipient=r['from'],start=earlier['block'],through=n,observed=r['hash'])
                incoming[r['to']]=r|dict(block=n)
    raise Missing('no positive onward pair in fixed sample')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--chain',type=int,choices=[56,42161,8453,137],required=True)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--live',type=Path);mode.add_argument('--replay',type=Path)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    cache=a.live or a.replay
    t=Tape(cache,bool(a.live),chain=a.chain)
    sample=select(t)
    print(sample,flush=True)
    cmd=[sys.executable,'-B',str(Path(__file__).with_name('cli.py')),'--chain',str(a.chain),
         '--tx',sample['seed'],'--recipient',sample['recipient'],'--through',str(sample['through']),
         '--hops','1','--live' if a.live else '--replay',str(cache),'--out',str(a.out)]
    subprocess.run(cmd,check=True)
    r=json.loads((a.out/'report.json').read_text())
    sample['observedReproduced']=any(sample['observed'] in e['hashes'] for e in r['edges'])
    write(a.out/'sample.json',sample)
    print('matched onward',sample['observedReproduced'])
if __name__=='__main__':main()
